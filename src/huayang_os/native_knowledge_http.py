"""Narrow, authenticated WeKnora text adapter to the existing host Codex lane.

This is a local protocol adapter, not a paid model provider. Exact repeated
requests read their durable original result, including after client timeouts.
"""
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
import time

from .credentials import CredentialError
from .native_knowledge_queue import EFFORT, MODEL, WEKNORA_SOURCE_PROTOCOL, NativeKnowledgeQueue, request_digest
from .locking import LockBusy


MODEL_ALIAS = 'huayang-codex-sol-medium'
SERVICE = 'Huayang Native Knowledge'
PREFIX = '/internal/codex-knowledge/v1'
ADMISSION_DATABASE_WAIT = 20

_QA_SOURCES = re.compile(
    r'^\s*(?:## Reference materials \(source data\)|Reference materials \(source data\):|'
    r'Potentially relevant reference materials \(source data\):)[ \t]*\r?\n'
    r'(.*?)(?=^## (?:Request metadata|User request)[ \t]*\r?$|^User request:)',
    re.MULTILINE | re.DOTALL,
)
_RETRIEVAL = re.compile(r'^<retrieval type="(knowledge|web)"[^>\r\n]*>\r?\n(.*?)^</retrieval>',
                        re.MULTILINE | re.DOTALL)
_HANDLE = {'knowledge': re.compile(r'^    <chunk id="(c[0-9]+)"(?=[ >])', re.MULTILINE),
           'web': re.compile(r'^  <page id="(w[0-9]+)"(?=[ >])', re.MULTILINE)}
_CITATION = re.compile(r'<ref\s+id\s*=\s*"([cw][0-9]+)"\s*/?>', re.IGNORECASE)


def _qa_evidence(body, normalize):
    if body.get('response_format') not in (None, {'type': 'text'}):
        return None
    messages, _ = normalize(body)
    system = next((item['content'] for item in messages if item['role'] == 'system'), '')
    if WEKNORA_SOURCE_PROTOCOL not in system:
        return None
    current = next((item['content'] for item in reversed(messages) if item['role'] == 'user'), '')
    sources = _QA_SOURCES.match(current)
    if not sources:
        return None  # A custom or older prompt has no recognized evidence envelope.
    scope = sources.group(1).strip()
    handles = {handle for kind, block in _RETRIEVAL.findall(scope) for handle in _HANDLE[kind].findall(block)}
    enabled = 'Source citations are disabled for this answer' not in system
    return handles, bool(scope), enabled, system


def _qa_answer(text, evidence):
    if evidence is None:
        return text, None
    handles, nonempty, enabled, system = evidence
    references = _CITATION.findall(text) if enabled else []
    matched = {ref.lower() for ref in references} & handles
    unmatched = {ref.lower() for ref in references} - handles
    if nonempty and not handles:
        status = 'evidence_format_unverified'
    elif not handles:
        status = 'sources_missing'
    elif not enabled:
        status = 'citations_disabled'
    elif unmatched:
        status = 'unmatched_handles'
    elif not matched:
        status = 'references_missing'
    else:
        status = 'matched_current_handles'
    if status != 'evidence_format_unverified':
        text = _CITATION.sub(lambda found: found[0] if enabled and found[1].lower() in handles else '', text)
    notices = {
        'sources_missing': ('本轮没有可核对的检索资料。', 'No source passages were supplied for this answer.'),
        'unmatched_handles': ('部分引用无法在本轮资料中核对。', 'Some references could not be matched to this request.'),
        'references_missing': ('本轮回答未附可核对引用。', 'The answer has no matching source references.'),
    }
    if status in notices and not text.lstrip().startswith(('{', '[', '```')):
        chinese = re.search(r'[\u4e00-\u9fff]', text) or re.search(r'Default response language:\s*(?:zh|Chinese)', system, re.I)
        text = f'{text.rstrip()}\n\n{notices[status][0 if chinese else 1]}'.lstrip()
    return text, {'reference_status': status, 'matched_references': len(matched),
                  'source_version_verified': False, 'claims_verified': False}


class NativeKnowledgeService:
    def __init__(self, runtime, *, queue=None, clock=time.time, sleep=time.sleep,
                 wait_seconds=240):
        self.runtime = runtime
        self.queue = queue or NativeKnowledgeQueue(runtime.work_root / 'cli-worker')
        self.clock, self.sleep, self.wait_seconds = clock, sleep, wait_seconds

    def policy(self):
        path = Path(self.runtime.work_root) / 'model-settings/native-knowledge.json'
        try:
            if path.is_symlink() or path.stat().st_size > 4096:
                raise ValueError()
            value = json.loads(path.read_text(encoding='utf-8-sig'))
            if (set(value) != {'schema_version', 'enabled', 'revision', 'model_alias',
                               'credential_id', 'authorizing_event_id'}
                    or value['schema_version'] != 1 or type(value['enabled']) is not bool
                    or type(value['revision']) is not int or value['revision'] < 1
                    or value['model_alias'] != MODEL_ALIAS
                    or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', value['credential_id'])
                    or not re.fullmatch(r'evt-[a-f0-9]{32}', value['authorizing_event_id'])):
                raise ValueError()
            return value
        except (OSError, ValueError, TypeError, KeyError):
            raise CredentialError('本机知识模型尚未配置', 503) from None

    def authorize(self, header):
        policy = self.policy()
        supplied = header.removeprefix('Bearer ') if isinstance(header, str) else ''
        try:
            vault = self.runtime.vault()
            row = vault.get(policy['credential_id'])
            if (not supplied or not header.startswith('Bearer ')
                    or row.get('enabled') is not True or row.get('kind') != 'model_api'
                    or row.get('service') != SERVICE):
                raise ValueError()
            secret = vault.model_secret(policy['credential_id'], actor='native-knowledge-http')
            if not hmac.compare_digest(supplied, secret) or vault.get(policy['credential_id']) != row:
                raise ValueError()
        except (CredentialError, ValueError, TypeError):
            raise CredentialError('未授权', 401) from None
        return policy

    def admission(self, policy):
        from .background_tasks import MaintenanceDrain
        from .engineering_rsi import _running
        from .flow_state import FlowError, FlowState
        from .model_bindings import load_config
        directory = Path(self.runtime.work_root) / 'knowledge-flow'
        drain = MaintenanceDrain(directory)
        if not policy['enabled'] or drain.active():
            raise CredentialError('本机知识模型正在暂停或维护', 503)
        try:
            state = FlowState.open_existing(directory)
            with state.database_wait(ADMISSION_DATABASE_WAIT), state.db() as db:
                running = _running(db, policy['authorizing_event_id'])
        except (FlowError, LockBusy, OSError, sqlite3.Error, json.JSONDecodeError):
            raise CredentialError('本机知识运行状态暂时无法读取，请稍后重试', 503) from None
        if not running:
            raise CredentialError('本机知识模型已暂停', 503)
        if drain.active():
            raise CredentialError('本机知识模型正在暂停或维护', 503)
        connection = load_config(self.runtime)['connections'].get('codex-native', {})
        if (connection.get('enabled') is not True
                or connection.get('transport') != 'codex_cli'
                or connection.get('auth_mode') != 'existing_codex_account'):
            raise CredentialError('本机 CLI 账号连接尚未启用', 503)
        try:
            path = Path(self.runtime.work_root) / 'cli-worker/native-knowledge/host.json'
            if path.is_symlink() or path.stat().st_size > 8192:
                raise ValueError()
            host = json.loads(path.read_text(encoding='utf8'))
            if (host.get('schema_version') != 1
                    or not 0 <= self.clock() - host.get('updated_at', 0) <= 25
                    or host.get('phase') not in ('idle', 'running')
                    or host.get('model') != MODEL
                    or host.get('reasoning_effort') != EFFORT):
                raise ValueError()
        except (OSError, ValueError, TypeError):
            raise CredentialError('本机知识执行器暂时不可用', 503) from None

    @staticmethod
    def normalize(body):
        # WeKnora's OpenAI client sends these bounded sampling hints. They do
        # not alter the fixed account/model/effort or grant tools to the CLI.
        allowed = {'model', 'messages', 'stream', 'stream_options', 'max_tokens',
                   'max_completion_tokens', 'temperature', 'top_p',
                   'frequency_penalty', 'presence_penalty', 'response_format', 'n', 'stop',
                   'store', 'prompt_cache_key', 'prompt_cache_retention', 'chat_template_kwargs'}
        try:
            if (not isinstance(body, dict) or set(body) - allowed
                    or body.get('model') != MODEL_ALIAS
                    or type(body.get('stream', False)) is not bool
                    or body.get('n', 1) != 1):
                raise ValueError()
            supplied_messages = body['messages']
            if not isinstance(supplied_messages, list) or not 1 <= len(supplied_messages) <= 40:
                raise ValueError()
            messages = []
            for item in supplied_messages:
                if (not isinstance(item, dict) or set(item) != {'role', 'content'}
                        or item['role'] not in ('system', 'developer', 'user', 'assistant')):
                    raise ValueError()
                content = item['content']
                if isinstance(content, list):
                    if (not 1 <= len(content) <= 64 or any(not isinstance(part, dict)
                            or set(part) != {'type', 'text'} or part['type'] != 'text'
                            or not isinstance(part['text'], str) for part in content)):
                        raise ValueError()
                    content = '\n'.join(part['text'] for part in content)
                if not isinstance(content, str):
                    raise ValueError()
                messages.append({'role': item['role'], 'content': content})
            if not any(item['role'] == 'user' and item['content'].strip() for item in messages):
                raise ValueError()
            for key in ('max_tokens', 'max_completion_tokens'):
                if key in body and (type(body[key]) is not int or not 1 <= body[key] <= 32768):
                    raise ValueError()
            for key in ('temperature', 'top_p', 'frequency_penalty', 'presence_penalty'):
                if key in body and (type(body[key]) not in (int, float) or not -2 <= body[key] <= 2):
                    raise ValueError()
            if 'stream_options' in body and body['stream_options'] not in (None, {}, {'include_usage': True}, {'include_usage': False}):
                raise ValueError()
            if body.get('stop') not in (None, []):
                raise ValueError()
            if body.get('store') not in (None, False):
                raise ValueError()
            if body.get('prompt_cache_key') is not None and (not isinstance(body['prompt_cache_key'], str)
                                                           or len(body['prompt_cache_key']) > 256):
                raise ValueError()
            if body.get('prompt_cache_retention') not in (None, 'in-memory', '24h'):
                raise ValueError()
            if 'chat_template_kwargs' in body:
                template = body['chat_template_kwargs']
                if (not isinstance(template, dict) or set(template) != {'enable_thinking'}
                        or type(template['enable_thinking']) is not bool):
                    raise ValueError()
                # WeKnora's generic provider supplies this boolean hint. The
                # local account execution still uses the fixed medium effort.
            fmt = body.get('response_format') or {'type': 'text'}
            if fmt not in ({'type': 'text'}, {'type': 'json_object'}):
                raise ValueError()
            if len(json.dumps(body, ensure_ascii=False).encode('utf8')) > 131072:
                raise ValueError()
            return messages, fmt['type']
        except (ValueError, KeyError, TypeError):
            raise CredentialError('本机知识模型仅接受有界文本请求', 400) from None

    def submit(self, body, policy):
        messages, output_format = self.normalize(body)
        # Client SDK retries after a lost HTTP connection must never create a
        # second model call. Policy revision is the explicit cache boundary.
        identity = {'revision': policy['revision'], 'model': MODEL_ALIAS,
                    'messages': messages, 'output_format': output_format}
        request_id = 'native-http-' + hashlib.sha256(json.dumps(identity,
            ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        try:
            digest = request_digest(request_id, purpose='qa', messages=messages,
                                    output_format=output_format)
            current = self.queue.poll(request_id, digest)
        except ValueError:
            raise CredentialError('本机知识请求未通过文本与身份检查', 400) from None
        except (LockBusy, sqlite3.Error):
            raise CredentialError('本机知识队列正在处理，请稍后读取原请求', 503) from None
        if current['state'] == 'missing':
            self.admission(policy)
            # A configuration change during admission is not an authorization.
            if self.policy() != policy:
                raise CredentialError('本机知识模型配置已变化', 409)
            try:
                self.queue.enqueue(request_id, purpose='qa', messages=messages,
                                   output_format=output_format)
            except ValueError:
                raise CredentialError('本机知识队列繁忙或请求身份冲突', 409) from None
            except (LockBusy, sqlite3.Error):
                raise CredentialError('本机知识队列正在处理，请稍后读取原请求', 503) from None
        return request_id, digest

    @staticmethod
    def result_error(result):
        if result['state'] in ('not_sent', 'unknown', 'invalid', 'missing'):
            raise CredentialError('原请求暂未取得有效结果，已保留原回执', 503)

    def wait(self, request_id, digest):
        deadline = self.clock() + self.wait_seconds
        while True:
            try:
                result = self.queue.poll(request_id, digest)
            except (LockBusy, sqlite3.Error, ValueError):
                raise CredentialError('本机知识结果暂时不可读取，原请求已保留', 503) from None
            self.result_error(result)
            if result['state'] == 'completed':
                return result
            if self.clock() >= deadline:
                raise CredentialError('本机知识请求仍在处理，重试将读取原结果', 503)
            self.sleep(1)

    def completion(self, request_id, result, *, chunk=False, delta=None, finish=None, evidence=None):
        value = {'id': 'chatcmpl-' + request_id, 'object': 'chat.completion.chunk' if chunk else 'chat.completion',
                 'created': int(self.clock()), 'model': MODEL_ALIAS}
        if chunk:
            value['choices'] = [{'index': 0, 'delta': delta or {}, 'finish_reason': finish}]
        else:
            value['choices'] = [{'index': 0, 'message': {'role': 'assistant', 'content': result['text']},
                                 'finish_reason': 'stop'}]
        if result is not None:
            value['usage'] = result['usage']
        if evidence is not None:
            value['huayang_evidence'] = evidence
        return value

    def handle(self, handler, path):
        policy = self.authorize(handler.headers.get('Authorization', ''))
        if path == PREFIX + '/models' and handler.command == 'GET':
            handler.send(200, {'object': 'list', 'data': [{'id': MODEL_ALIAS, 'object': 'model',
                          'created': 0, 'owned_by': 'local-codex-account'}]})
            return
        if path != PREFIX + '/chat/completions' or handler.command != 'POST':
            raise CredentialError('页面或接口不存在', 404)
        body = handler.body(max_bytes=131072)
        try:
            request_id, digest = self.submit(body, policy)
        except CredentialError as exc:
            if exc.status == 400:
                # Record only a protocol shape, never selected source text or
                # user values, so upstream SDK compatibility is diagnosable.
                from .cli_executor import save_json
                rows = body.get('messages')
                shape = {'at': self.clock(), 'field_types': {key[:80]: type(value).__name__
                            for key, value in body.items()}, 'message_shapes': []}
                if isinstance(rows, list):
                    for item in rows[:40]:
                        if isinstance(item, dict):
                            shape['message_shapes'].append({'fields': sorted(item),
                                'content_type': type(item.get('content')).__name__})
                save_json(Path(self.runtime.work_root)/'model-settings/native-request-shape.json', shape)
            raise
        evidence = _qa_evidence(body, self.normalize)
        if not body.get('stream'):
            result = self.wait(request_id, digest)
            text, verified = _qa_answer(result['text'], evidence)
            handler.send(200, self.completion(request_id, {**result, 'text': text}, evidence=verified))
            return
        # WeKnora accepts SSE; heartbeats keep its read deadline alive while
        # the native CLI completes. The final text is buffered, not token-live.
        handler.send_response(200)
        handler.send_header('Content-Type', 'text/event-stream; charset=utf-8')
        handler.send_header('Cache-Control', 'no-store')
        handler.send_header('X-Accel-Buffering', 'no')
        handler.send_header('Connection', 'close')
        handler.end_headers()
        handler.close_connection = True
        def emit(value):
            handler.wfile.write(('data: ' + json.dumps(value, ensure_ascii=False) + '\n\n').encode())
            handler.wfile.flush()
        try:
            emit(self.completion(request_id, None, chunk=True, delta={'role': 'assistant'}))
            deadline, heartbeat = self.clock() + self.wait_seconds, 0
            while True:
                result = self.queue.poll(request_id, digest)
                self.result_error(result)
                if result['state'] == 'completed':
                    text, verified = _qa_answer(result['text'], evidence)
                    emit(self.completion(request_id, None, chunk=True, delta={'content': text}))
                    emit(self.completion(request_id, result, chunk=True, finish='stop', evidence=verified))
                    break
                if self.clock() >= deadline:
                    raise CredentialError('本机知识请求仍在处理，重试将读取原结果', 503)
                if self.clock() >= heartbeat:
                    handler.wfile.write(b': keep-alive\n\n')
                    handler.wfile.flush()
                    heartbeat = self.clock() + 5
                self.sleep(1)
        except CredentialError as exc:
            emit({'error': {'message': str(exc), 'type': 'native_knowledge_pending', 'code': str(exc.status)}})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            raise
        except Exception:
            # Headers already went out. Local queue contention or a corrupt
            # receipt must not be followed by a second HTTP status response.
            emit({'error': {'message': '本机知识结果暂时不可读取，原请求已保留',
                            'type': 'native_knowledge_unavailable', 'code': '503'}})
        handler.wfile.write(b'data: [DONE]\n\n')
        handler.wfile.flush()
