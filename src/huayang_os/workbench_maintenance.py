"""Explicit, authenticated read-only workbench preview using existing knowledge data."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from time import monotonic
from urllib.parse import urlsplit

from .config import _origin, _loopback
from .flow import KnowledgeFlow
from .flow_state import FlowError
from .knowledge_lock import shared_database_lock
from .knowledge import KnowledgeClient, KnowledgeError, identifier
from .knowledge_maintenance import KnowledgeMaintenance


class ReadState:
    def __init__(self, directory, *, verify_service_on_read=False):
        self.directory = Path(directory).resolve()
        self.path = self.directory / 'state.sqlite3'
        if not self.path.is_file():
            raise FlowError('知识流程登记尚未准备好')
        # Network reads can legitimately take the first few seconds. Keep a
        # bounded lock wait available within the browser's 15-second deadline.
        self._wait_until = monotonic() + 12
        self.verify_service_on_read = verify_service_on_read
        self.expected_service = None

    @contextmanager
    def db(self):
        remaining = max(0, self._wait_until - monotonic())
        if not self.verify_service_on_read:
            remaining = min(5, remaining)
        with shared_database_lock(self.path.with_suffix('.access.lock'), timeout=remaining):
            remaining = max(0, self._wait_until - monotonic())
            db = sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True, timeout=min(2, remaining))
            try:
                db.row_factory = sqlite3.Row
                if self.verify_service_on_read:
                    binding = db.execute("SELECT value FROM meta WHERE key='service'").fetchone()
                    if not self.expected_service or not binding or binding[0] != self.expected_service:
                        raise FlowError('流程状态属于另一知识库实例，须核验迁移，不能当作空库')
                yield db
            finally:
                db.close()


class InternalReadClient(KnowledgeClient):
    def __init__(self, config, vault, auth_url):
        super().__init__({**config, 'write_enabled': False, 'wiki_enabled': False}, vault)
        target = urlsplit(auth_url)
        if (target.path != '/api/v1/auth/me' or target.scheme not in ('http','https')
                or not target.hostname or target.username or target.password or target.query or target.fragment):
            raise KnowledgeError('内部知识服务地址未配置')
        self.internal = target.scheme + '://' + target.netloc

    @staticmethod
    def _bounded_integer(value, minimum, maximum=None):
        return type(value) is int and value >= minimum and (maximum is None or value <= maximum)

    @staticmethod
    def _text(value, minimum, maximum):
        return isinstance(value, str) and minimum <= len(value) <= maximum

    def _read_tool(self, name, arguments):
        if not isinstance(arguments, dict):
            return False
        integer, text = self._bounded_integer, self._text
        if name == 'list_knowledge_bases':
            return not arguments
        if name == 'list_documents':
            return (set(arguments) in ({'knowledge_base_id', 'page', 'page_size'},
                                      {'knowledge_base_id', 'page', 'page_size', 'keyword'})
                    and isinstance(arguments['knowledge_base_id'], str)
                    and arguments['knowledge_base_id'] in self.mcp_kb_ids
                    and integer(arguments['page'], 1) and integer(arguments['page_size'], 1, 100)
                    and text(arguments.get('keyword', ''), 0, 200))
        if name == 'search_knowledge':
            scope = arguments.get('knowledge_base_ids')
            return (set(arguments) == {'query', 'mode', 'limit', 'knowledge_base_ids'}
                    and text(arguments['query'], 1, 2000) and arguments['mode'] == 'keyword'
                    and integer(arguments['limit'], 1, 30) and isinstance(scope, list) and bool(scope)
                    and all(isinstance(kb, str) and kb in self.mcp_kb_ids for kb in scope)
                    and len(scope) == len(set(scope)))
        if name == 'read_document':
            if (set(arguments) != {'knowledge_id', 'offset', 'limit'}
                    or not integer(arguments['offset'], 0) or not integer(arguments['limit'], 1, 100)):
                return False
            try:
                identifier(arguments['knowledge_id'])
            except KnowledgeError:
                return False
            return True
        return False

    def _read_rpc(self, body):
        if not isinstance(body, dict) or body.get('jsonrpc') != '2.0' or not isinstance(body.get('params'), dict):
            return False
        method, params = body.get('method'), body['params']
        if method == 'notifications/initialized':
            return set(body) == {'jsonrpc', 'method', 'params'} and not params
        if set(body) != {'jsonrpc', 'method', 'params', 'id'} or not self._bounded_integer(body['id'], 1):
            return False
        if method == 'initialize':
            return params == {'protocolVersion': '2025-03-26', 'capabilities': {},
                              'clientInfo': {'name': 'huayang-os', 'version': '0.1'}}
        if method == 'tools/list':
            return not params or (set(params) == {'cursor'} and self._text(params['cursor'], 1, 2000))
        return (method == 'tools/call' and set(params) == {'name', 'arguments'}
                and self._read_tool(params['name'], params['arguments']))

    def _read_post(self, url, kwargs):
        body = kwargs.get('body')
        if kwargs.get('mcp'):
            return url == self.mcp_url and self._read_rpc(body)
        return (any(url == self.base + '/api/v1/knowledge-bases/' + kb + '/hybrid-search'
                    for kb in self.kb_ids)
                and isinstance(body, dict)
                and set(body) == {'query_text', 'match_count', 'disable_vector_match', 'disable_keywords_match'}
                and self._text(body['query_text'], 1, 2000)
                and self._bounded_integer(body['match_count'], 1, 30)
                and body['disable_vector_match'] is True and body['disable_keywords_match'] is False)

    def _request(self, url, **kwargs):
        # The service's trusted auth origin is configured by deployment, never by
        # browser input. Preserve the public origin in receipt identities.
        method = kwargs.get('method') or ('POST' if kwargs.get('body') is not None else 'GET')
        if (kwargs.get('mutation') or kwargs.get('tag_write') or kwargs.get('content_type')
                or not isinstance(url, str) or not url.startswith(self.base + '/')
                or kwargs.get('method') not in (None, 'GET', 'POST')
                or method not in ('GET', 'POST')
                or (method == 'GET' and (kwargs.get('body') is not None or kwargs.get('mcp')))
                or (method == 'POST' and not self._read_post(url, kwargs))):
            raise KnowledgeError('整理预览只允许读取已配置的知识服务')
        return super()._request(self.internal + url[len(self.base):], **kwargs)


def preview_factory(config_path, state_directory, vault, auth_url, *, public_base_url=None):
    def preview():
        path = Path(config_path)
        if path.stat().st_size > 32768:
            raise FlowError('知识配置超限')
        config = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(config, dict):
            raise FlowError('知识配置须为对象')
        if public_base_url is not None:
            # Match RuntimeConfig's local instance projection: knowledge.json
            # stores references, while deployment owns the public origin. Keep
            # this origin in receipt identities; only transport uses auth_url.
            legacy = config.pop('base_url', None)
            if legacy is not None and not _loopback(urlsplit(_origin(legacy)).hostname):
                raise FlowError('工作台整理须使用当前本机实例的知识配置')
            config['base_url'] = _origin(public_base_url)
        client = InternalReadClient(config, vault, auth_url)
        if len(client.kb_ids) > 3:
            raise FlowError('请按知识库缩小本轮整理范围')
        flow = KnowledgeFlow(ReadState(state_directory), client, read_only=True)
        libraries = [KnowledgeMaintenance(flow).preview(kb) for kb in sorted(client.kb_ids)]
        return {'libraries': libraries, 'read_only': True, 'model_calls': 0,
                'checked_at': datetime.now(timezone.utc).isoformat()}
    return preview
