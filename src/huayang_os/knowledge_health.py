"""Bounded native health recovery and content-reviewed research retirement.

The ledger is an operation receipt, never a document store. Routes are pinned to
WeKnora 3e8b0bfc80b845b2d4b2ed683994748741450a97 routes_knowledge.go.
No upload, guessed task-retry endpoint, model route or deletion is introduced.
"""
import json
import hashlib
import re
import math
from urllib.parse import quote

from .background_model import ModelReview, ReviewDeferred, input_hash, model_for, review_key
from .background_maintenance import _install_transport_guard
from .engineering_rsi import _running
from .flow import KnowledgeFlow
from .flow_budget import check_budget
from .flow_state import FlowError, canonical, fingerprint, redact
from .gateway import request_json
from .knowledge import KnowledgeError, WriteNotSent, identifier
from .knowledge_lock import shared_database_lock, writer_lock
from .native_records import NativeRecordClient
from .native_user import NativeUserClient, NativeUserError, NativeWriteNotSent
from .source_archive import SourceArchive

PREFIX = 'knowledge-health:'
TRANSIENT = frozenset(('rate_limited', 'dependency_unavailable'))
READ_ONLY_FENCE = PREFIX + 'failed-run-read-only'
NATIVE_WAITING = frozenset(('pending', 'processing', 'finalizing'))


def public_health_summary(value):
    if not isinstance(value, dict) or value.get('selection') not in ('none','invalid','unknown','evaluated','unavailable'):
        return None
    counts = ('documents_checked', 'documents_failed')
    if any(type(value.get(key)) is not int or value[key] < 0 for key in counts):
        return None
    return {key:value[key] for key in (*counts, 'selection')}


def release_failed_catalog_read(state, task, queue):
    """Allow the next scheduled scan after a legacy pre-request failure; keep the failed run."""
    run_id = task.get('active_run_id')
    if task.get('status') != 'needs_attention' or task.get('task_id') != 'knowledge-health' or not run_id:
        return False
    key = 'system:' + run_id
    receipt = queue.receipt(key)
    if not receipt or receipt.get('active') or (receipt['status'], receipt['reason']) != ('failed', 'handler_error'):
        return False
    try:
        failure = json.loads((queue.directory / 'last-handler-error.json').read_text(encoding='utf8'))
        frames = [(row['file'], row['function']) for row in failure['frames'][-5:]]
    except (OSError, TypeError, ValueError, KeyError):
        return False
    catalog_read = [('knowledge_health.py','run'), ('flow.py','catalog'), ('knowledge.py','catalog_documents'),
                    ('knowledge.py','_request'), ('credentials.py','api_secret')]
    if (failure.get('task_sha256') != hashlib.sha256(key.encode()).hexdigest()
            or failure.get('error_type') != 'OperationalError' or frames != catalog_read):
        return False
    with state.db() as db:
        return db.execute("""UPDATE system_tasks SET active_run_id=NULL,status='ready',next_run_at=?
            WHERE task_id='knowledge-health' AND active_run_id=? AND status='needs_attention'""",
            (state.clock(), run_id)).rowcount == 1


def continue_read_only_after_owner_failure(state, task, queue):
    """Preserve a failed owner and allow later cycles to inspect current state."""
    run_id = task['active_run_id']
    if (not run_id or task['task_id'] != 'knowledge-health' or task['status'] != 'needs_attention'
            or task['next_run_at'] is None or task['next_run_at'] > state.clock()):
        return False
    key = 'system:' + run_id
    try:
        failure = json.loads((queue.directory / 'last-handler-error.json').read_text(encoding='utf8'))
        frames = failure['frames']
        if (failure['task_sha256'] != hashlib.sha256(key.encode()).hexdigest()
                or failure['error_type'] != 'PermissionError'
                or [row['function'] for row in frames[-3:]] != ['writer_lock', '_publish_owner', 'unlink']
                or [row['file'] for row in frames[-3:-1]] != ['knowledge_lock.py', 'knowledge_lock.py']):
            return False
    except (OSError, TypeError, ValueError, KeyError):
        return False
    with shared_database_lock(queue.database.with_suffix('.access.lock'), timeout=1), state.db() as db:
        receipt = queue.receipt(key)
        if not receipt or (receipt['status'], receipt['reason'], receipt['reconcile'], receipt['active']) != (
                'failed', 'handler_error', 1, False):
            return False
        run = db.execute('SELECT * FROM system_task_runs WHERE run_id=? AND task_id=? AND queue_key=?',
                         (run_id, 'knowledge-health', key)).fetchone()
        if not run or run['status'] != 'needs_attention' or run['receipt_updated'] != receipt['updated']:
            return False
        current = db.execute('SELECT * FROM system_tasks WHERE task_id=?', ('knowledge-health',)).fetchone()
        payload = json.loads(run['payload'])
        if (not current or dict(current) != task or not _running(db, task['event_id'])
                or payload.get('event_id') != task['event_id']
                or payload.get('_system_run') != {'task_id':'knowledge-health', 'run_id':run_id, 'queue_key':key}):
            return False
        proof = {'schema_version': 1, 'event_id': task['event_id'], 'run_id': run_id, 'queue_receipt': receipt,
                 'original_failure': failure, 'observed_at': state.clock()}
        db.execute('INSERT INTO meta VALUES (?,?)', (READ_ONLY_FENCE + ':' + run_id, canonical(proof)))
        db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
                   (READ_ONLY_FENCE, canonical({'event_id': task['event_id'], 'run_id': run_id})))
        db.execute("UPDATE system_tasks SET active_run_id=NULL,status='ready' WHERE task_id='knowledge-health'")
    return True


def failure_class(message):
    """Classify ephemeral native error text; never persist the message itself."""
    text = message.lower() if isinstance(message, str) else ''
    if any(token in text for token in ('free-tier', 'freetieronly', 'insufficient_quota', 'invalid api key', 'unauthorized', 'forbidden')):
        return 'permanent_provider_error'
    if re.search(r'\b429\b|rate.?limit|too many requests', text):
        return 'rate_limited'
    if re.search(r'\b50[234]\b|timeout|timed out|temporarily unavailable|connection refused|connection reset|dependencies are unavailable', text):
        return 'dependency_unavailable'
    return 'unknown'


def retirement_candidate(result, original, *, execution=None):
    """Bind model meaning to an exact read; model identities never control writes."""
    plan = result.get('record')
    keys = {'action', 'reason', 'evidence', 'conditions_preserved', 'independent_value'}
    if (result.get('decision') != 'accept' or not isinstance(plan, dict) or set(plan) != keys
            or plan['action'] not in ('keep', 'retire')
            or not isinstance(plan['reason'], str) or not 1 <= len(plan['reason']) <= 512
            or redact(plan['reason']) != plan['reason']
            or not isinstance(plan['evidence'], list) or not 1 <= len(plan['evidence']) <= 8
            or any(not isinstance(item, str) or not 1 <= len(item) <= 512 or redact(item) != item for item in plan['evidence'])
            or type(plan['conditions_preserved']) is not bool or type(plan['independent_value']) is not bool):
        raise ReviewDeferred('health_retirement_judgment_invalid')
    if plan['action'] == 'keep':
        return None
    if plan['conditions_preserved'] is not True or plan['independent_value'] is not False:
        raise ReviewDeferred('health_retirement_independent_value_unresolved')
    return {key: original[key] for key in ('document_id', 'version', 'content_hash')} | {
        'evaluation': {'outcome': 'retired', 'evaluator': {'kind': 'model', 'id': (execution or {}).get('actual_model', 'mimo-v2.6-pro'),
                **({'execution': execution} if execution else {})},
            **{key: plan[key] for key in ('reason', 'evidence', 'conditions_preserved', 'independent_value')}}}


def _current_inactive_retirement(row, current, info):
    """Recognize an exact inactive original without claiming native index retirement."""
    from .records import record_metadata, RecordError
    try:
        content, meta = current.get('content'), current.get('metadata')
        return (isinstance(content, str) and isinstance(meta, dict)
                and meta.get('status') in ('superseded', 'retired')
                and record_metadata(content) == meta and fingerprint(content) == current.get('content_hash')
                and row['id'] == current.get('document_id') == info.get('id')
                and row['knowledge_base_id'] == info.get('knowledge_base_id')
                and isinstance(current.get('version'), str) and bool(current['version'])
                and row['updated_at'] == current.get('version') == info.get('updated_at')
                and info.get('parse_status') == 'completed')
    except (RecordError, ValueError, TypeError, KeyError, AttributeError):
        return False


class KnowledgeHealth:
    def __init__(self, runtime, state, *, flow=None, client=None, archive=None, model=None, disposition=None,
                 budget_check=None):
        self.runtime, self.state = runtime, state
        self.flow, self.client, self.archive = flow, client, archive
        self.model = model or ModelReview(runtime, state)
        self.disposition = disposition
        self.read_only = False
        self.budget_check = budget_check or (lambda: check_budget(runtime, request=getattr(runtime, 'request_json', request_json)))

    def _get(self, key, default=None):
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (PREFIX + key,)).fetchone()
        return json.loads(row[0]) if row else default

    def _put(self, key, value):
        with self.state.db() as db:
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (PREFIX + key, canonical(value)))

    def _progress(self, stage, *, scanned=False):
        if scanned:
            self.scanned += 1
        self.progress_total = max(self.progress_total, self.scanned)
        if self.payload.get('_system_run'):
            from .system_scheduler import report_system_progress
            # Acquire the shared gate before the validator's broad exception
            # boundary. Local contention must remain LockBusy for the original
            # queue's retry, never masquerade as an invalid run identity. The
            # gate is reentrant for the validation read and progress write.
            with self.state.db():
                report_system_progress(self.state, self.payload, stage=stage,
                                       completed=self.scanned, total=self.progress_total)

    def _result(self, status, reason, stage):
        labels = {'document':'文档', 'parse':'来源解析', 'summary':'文档摘要', 'kb_summary':'知识库摘要',
                  'library':'知识库', 'wiki':'Wiki 检查', 'wiki_page':'Wiki 页面',
                  'source_refresh':'来源引用检查', 'retirement':'研究价值判断'}
        items = []
        for row in self.items:
            identity = row.get('identity') or row.get('document_id') or row.get('id')
            identity = identity if isinstance(identity, str) else fingerprint(canonical(row))[:32]
            title = labels.get(row.get('kind'), '知识检查')
            native_title = self.titles.get(identity)
            if native_title:
                title += '：' + native_title[:100]
            items.append(dict(row, id=identity, title=title, status=row.get('state', 'waiting')))
        result = {'status':status, 'reason':reason, 'stage':stage, 'operations':self.used,
                  'health_summary':{'documents_checked':self.documents_checked, 'documents_failed':self.documents_failed,
                                    'selection':self.selection},
                  'progress':{'completed':self.scanned, 'total':self.progress_total}, 'items':items}
        if self.refresh_pending:
            result.update(continuation={'scope':PREFIX+'source-refresh',
                'mode':'progress' if self.refresh_progress else 'native_wait',
                'fingerprint':fingerprint(canonical(self.refresh_pending))}, recovery_continuation=True)
        return result

    def _guard(self, operation):
        # Pause covers reads and reconciliation too; no new native requests after pause.
        with self.state.db() as db:
            running = _running(db, self.policy['authorization_event_id'])
        if not running:
            raise ReviewDeferred('background_maintenance_paused')
        if self.read_only and operation not in ('read', 'native_read'):
            raise ReviewDeferred('health_original_failure_requires_review')
        if getattr(self, 'payload', {}).get('_background_recovery') and operation in (
                'model_write', 'model_send', 'connection_retry_dispatch', 'connection_fallback_dispatch'):
            raise ReviewDeferred('original_run_recovery_receipts_only')
        self.state.ensure_writable()
        if operation in ('native_write', 'commit'):
            self.budget_check()

    def _configure(self, payload):
        path = self.runtime.work_root / 'config/knowledge-health.json'
        if not path.is_file() or path.is_symlink():
            raise ReviewDeferred('health_not_enabled')
        policy = json.loads(path.read_text(encoding='utf-8-sig'))
        fields = {'schema_version', 'enabled', 'authorization_event_id', 'knowledge_base_ids',
                  'retirement_knowledge_base_ids', 'retirement_enabled', 'wiki_repair',
                  'max_documents_per_run', 'limit', 'max_attempts', 'retry_delay_seconds'}
        if (not isinstance(policy, dict) or set(policy) - fields or policy.get('schema_version') != 1
                or policy.get('enabled') is not True):
            raise ReviewDeferred('health_not_enabled')
        config = self.runtime.knowledge_config()
        allowed = set(config['knowledge_base_ids']) | set(config.get('source_knowledge_base_ids', []))
        kbs = policy.get('knowledge_base_ids')
        research = policy.get('retirement_knowledge_base_ids', [])
        if (not isinstance(kbs, list) or not 1 <= len(kbs) <= 12 or len(set(kbs)) != len(kbs)
                or not set(kbs) <= allowed or set(kbs) & set(config.get('profile_knowledge_base_ids', []))
                or not isinstance(research, list) or len(set(research)) != len(research)
                or not set(research) <= set(kbs) & set(config.get('research_knowledge_base_ids', []))):
            raise ReviewDeferred('health_scope_invalid')
        for field, default, low, high in (('limit', 3, 1, 3), ('max_documents_per_run', 12, 1, 30),
                ('max_attempts', 3, 1, 3), ('retry_delay_seconds', 300, 60, 86400)):
            value = policy.setdefault(field, default)
            if type(value) is not int or not low <= value <= high:
                raise ReviewDeferred('health_policy_invalid')
        for field in ('retirement_enabled', 'wiki_repair'):
            if type(policy.setdefault(field, False)) is not bool:
                raise ReviewDeferred('health_policy_invalid')
        options = payload.get('task_options', {})
        if not isinstance(options, dict) or set(options) - {'limit', 'knowledge_base_ids'}:
            raise ReviewDeferred('health_options_invalid')
        chosen = options.get('knowledge_base_ids', kbs)
        limit = options.get('limit', policy['limit'])
        if (not isinstance(chosen, list) or not chosen or not set(chosen) <= set(kbs)
                or type(limit) is not int or not 1 <= limit <= policy['limit']):
            raise ReviewDeferred('health_options_invalid')
        self.policy, self.kbs, self.limit = policy, sorted(set(chosen)), limit
        self.scope = input_hash(self.kbs)
        self.full_scope = self.kbs == sorted(kbs)
        fence = self._get('failed-run-read-only', {})
        self.read_only = isinstance(fence, dict) and fence.get('event_id') == policy['authorization_event_id']
        self.research = set(research) & set(chosen)
        self.source_kbs = set(config.get('source_knowledge_base_ids', [])) & set(chosen)
        self.formal_kbs = set(config['knowledge_base_ids']) - set(config.get('profile_knowledge_base_ids', []))
        self._guard('read')
        if self.flow is None:
            factory = getattr(self.runtime, 'native_record_client', None)
            record_client = factory() if factory else NativeRecordClient.from_runtime(self.runtime, actor='knowledge-health')
            self.flow = KnowledgeFlow(self.state, _install_transport_guard(record_client, self._guard))
        if self.client is None:
            factory = getattr(self.runtime, 'native_user_client', None)
            self.client = factory('knowledge-health') if factory else NativeUserClient(self.runtime, actor='knowledge-health')
        self.archive = self.archive or SourceArchive(self.flow)

    def _read(self, path):
        self._guard('native_read')
        result = self.client.request(path)
        if not isinstance(result, dict):
            raise ReviewDeferred('health_native_response_invalid')
        return result

    def _document(self, doc, kb):
        result = self._read('/api/v1/knowledge/' + identifier(doc))
        data = result.get('data')
        if result.get('success') is not True or not isinstance(data, dict) or data.get('id') != doc or data.get('knowledge_base_id') != kb:
            raise ReviewDeferred('health_document_scope_changed')
        return data

    def _library(self, kb):
        result = self._read('/api/v1/knowledge-bases/' + identifier(kb))
        data = result.get('data')
        if result.get('success') is not True or not isinstance(data, dict) or data.get('id') != kb:
            raise ReviewDeferred('health_library_scope_changed')
        return data

    def _attempt(self, kind, identity, version, status, failure, path, *, evidence=None, parse=False):
        if self.read_only:
            return {'kind': kind, 'identity': identity, 'state': status, 'observed_version': version}
        key = 'operation:' + fingerprint(canonical([kind, identity]))[:32]
        row = self._get(key, {'kind': kind, 'identity': identity, 'attempts': 0, 'state': 'observed'})
        now = self.state.clock()
        if status == 'completed':
            row.update(state='completed', observed_version=version)
            row.pop('reason', None)
            self._put(key, row)
            return row
        if row['state'] in ('intent', 'unknown'):
            # A changed failure version is not proof that a lost request failed.
            return row
        if row.get('state') == 'completed' and row.get('observed_version') != version:
            # A completed receipt covers one observed revision. Persist the new
            # observation before waiting returns; keep attempts and send receipts.
            row.update(state='observed', observed_version=version)
            self._put(key, row)
        if status in NATIVE_WAITING:
            return row if row['state'] == 'submitted' else dict(row, state='waiting', native_status=status)
        if row['state'] == 'submitted' and row.get('version') == version:
            return row
        retryable = failure in TRANSIENT or failure == 'terminal_summary_failure' and row['attempts'] == 0
        if (not retryable or row['attempts'] >= self.policy['max_attempts']
                or row.get('next_retry', 0) > now or self.used >= self.limit):
            row['state'] = 'held' if not retryable or row['attempts'] >= self.policy['max_attempts'] else 'waiting'
            row.update(observed_version=version, reason='health_retry_exhausted' if row['attempts'] >= self.policy['max_attempts'] else 'health_retry_wait' if retryable else 'health_failure_requires_review')
            self._put(key, row)
            return row
        self._guard('native_write')
        row.update(state='intent', version=version, attempts=row['attempts'] + 1,
                   next_retry=now + self.policy['retry_delay_seconds'] * 2 ** (row['attempts']),
                   failure=failure)
        if evidence is not None:
            row['evidence_hash'] = fingerprint(canonical(evidence))
        self._put(key, row)  # Crash before sender is conservatively unknown.
        self.used += 1
        try:
            self._guard('native_write')
            if parse:
                result = self.archive.retry_parse(identity, version, allow_model_cost=True)
                row['state'] = 'completed' if result.get('parse_status') == 'completed' else 'submitted'
                if result.get('last_error', {}).get('phase') == 'reparse_submission':
                    row['state'] = 'unknown'
            else:
                with writer_lock(self.flow.lock):
                    self._guard('native_read')
                    if kind == 'summary':
                        # Recheck scope/version after acquiring the shared mutation gate.
                        live = self._document(identity, row['knowledge_base_id'])
                        if live.get('updated_at') != version or live.get('summary_status') != 'failed':
                            raise NativeWriteNotSent('原生文档修订或状态改变')
                    elif kind == 'kb_summary':
                        live = self._library(identity)
                        if fingerprint(canonical(live.get('generated_profile') or {})) != version:
                            raise NativeWriteNotSent('原生知识库摘要已改变')
                    self._guard('native_write')
                    result = self.client.request(path, method='POST', body={})
                # A valid HTTP response still needs endpoint-specific acceptance.
                accepted = (isinstance(result, dict) and
                    result.get('success') is True)
                row['state'] = 'submitted' if accepted else 'unknown'
        except (WriteNotSent, NativeWriteNotSent):
            row.update(state='not_sent', reason='health_write_not_sent', attempts=row['attempts'] - 1)
            self.used -= 1
        except ReviewDeferred:
            # Guard failed before dispatch; restore controlled unsent state.
            row.update(state='not_sent', reason='health_paused_before_send', attempts=row['attempts'] - 1)
            self.used -= 1
            self._put(key, row)
            raise
        except (KnowledgeError, NativeUserError, OSError, ValueError, FlowError):
            row.update(state='unknown', reason='health_request_unknown_no_resend')
        self._put(key, row)
        return row

    def _scan_document(self, doc, kb):
        info = self._document(doc, kb)
        version = info.get('updated_at')
        if not isinstance(version, str) or not version:
            raise ReviewDeferred('health_document_version_missing')
        if self.read_only:
            return {'kind': 'document', 'identity': doc, 'state': info.get('parse_status', 'unknown'),
                    'summary_status': info.get('summary_status'), 'observed_version': version}
        if info.get('parse_status') == 'completed':
            self._close_verified_parse(doc, kb, version)
        if (info.get('parse_status') == 'completed' and info.get('summary_status') not in NATIVE_WAITING | {'failed'}
                and kb in self.source_kbs):
            self._source_refresh_hint(doc, kb, version)
        if info.get('parse_status') == 'failed':
            # SourceArchive requires archived bytes, an open owner job and exact failed revision.
            with self.state.db() as db:
                receipts = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ?', ('source-upload:%',))]
            matched = [r for r in receipts if r.get('document_id') == doc and r.get('kb') == kb]
            if len(matched) != 1:
                return {'kind': 'parse', 'identity': doc, 'state': 'held', 'reason': 'health_registered_source_required'}
            receipt = matched[0]
            job = self.state.get_job(receipt.get('job_id'))
            if not job or job.get('closed') is not None:
                return {'kind': 'parse', 'identity': doc, 'state': 'held', 'reason': 'health_active_source_owner_required'}
            failure = failure_class(info.get('error_message'))
            if failure == 'unknown':
                failure = receipt.get('last_error', {}).get('category', 'unknown')
            return self._attempt('parse', doc, version, 'failed', failure, None, parse=True)
        if info.get('parse_status') == 'completed' and info.get('summary_status') in NATIVE_WAITING | {'failed', 'completed'}:
            key = 'operation:' + fingerprint(canonical(['summary', doc]))[:32]
            prior = self._get(key, {'kind': 'summary', 'identity': doc, 'attempts': 0, 'state': 'observed'})
            prior['knowledge_base_id'] = kb
            self._put(key, prior)
            failure = failure_class(info.get('error_message'))
            # This upstream often persists only terminal summary_status. One
            # cautious recovery is allowed when parsing finished and the error
            # is absent; a second unexplained failure requires actual evidence.
            if info['summary_status'] == 'failed' and not str(info.get('error_message') or '').strip():
                failure = 'terminal_summary_failure'
            return self._attempt('summary', doc, version, info['summary_status'],
                failure, '/api/v1/knowledge/' + doc + '/regenerate-summary')
        return {'kind': 'document', 'identity': doc, 'state': info.get('parse_status', 'unknown')}

    def _close_verified_parse(self, doc, kb, version):
        key = 'operation:' + fingerprint(canonical(['parse', doc]))[:32]
        with self.state.db() as db:
            raw = db.execute('SELECT value FROM meta WHERE key=?', (PREFIX + key,)).fetchone()
            if not raw:
                return
            row = json.loads(raw[0])
            if row.get('state') not in ('intent', 'unknown', 'submitted') or not row.get('version'):
                return
            matches = [receipt for r in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'")
                       if (receipt := json.loads(r[0])).get('document_id') == doc and receipt.get('kb') == kb]
            if len(matches) != 1:
                return
            archive = matches[0]
            proof = archive.get('source_document') or {}
            sha = archive.get('sha256')
            if (archive.get('state') != 'verified' or archive.get('parse_status') != 'completed'
                    or archive.get('reparse_version') != row['version'] or archive.get('version') != version
                    or not isinstance(sha, str) or not re.fullmatch('[a-f0-9]{64}', sha)
                    or any(proof.get(field) != expected for field, expected in (
                        ('document_id', doc), ('knowledge_base_id', kb), ('version', version), ('sha256', sha)))):
                return
            row.update(state='completed', observed_version=version)
            row.pop('reason', None)
            db.execute('UPDATE meta SET value=? WHERE key=? AND value=?', (canonical(row), PREFIX + key, raw[0]))

    def _source_refresh_hint(self, doc, kb, version):
        with self.state.db() as db:
            receipts = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ?', ('source-upload:%',))]
        matches = [r for r in receipts if r.get('document_id') == doc and r.get('kb') == kb]
        if len(matches) != 1:
            return
        receipt = matches[0]
        prior = receipt.get('source_document')
        if (prior and prior.get('version') == version and receipt.get('reparse_version')
                and receipt['reparse_version'] != version):
            prior = dict(prior, version=receipt['reparse_version'])
        if not prior and receipt.get('reparse_version'):
            prior = {'document_id': doc, 'knowledge_base_id': kb, 'sha256': receipt['sha256'],
                     'title': receipt['title'], 'version': receipt['reparse_version']}
        if not prior or not prior.get('version') or prior['version'] == version:
            return
        key = 'source_refresh:' + fingerprint(canonical([doc, prior['version'], version]))[:32]
        existing = self._get(key)
        if existing:
            if not existing.get('scope_complete') and self.formal_kbs <= self.catalog_complete_kbs:
                existing.update(scope_complete=True, remaining=[r['id'] for r in self.catalog if r['knowledge_base_id'] in self.formal_kbs])
                self._put(key, existing)
            return
        self._guard('native_read')
        raw, verified = self.flow.client._original_bytes(doc)
        if (verified['updated_at'] != version or verified['knowledge_base_id'] != kb
                or hashlib.sha256(raw).hexdigest() != prior['sha256']):
            self.items.append({'kind': 'source_refresh', 'identity': doc, 'state': 'held', 'reason': 'health_source_bytes_changed'})
            return
        self._put(key, {'id': key, 'state': 'pending', 'scope_complete': self.formal_kbs <= self.catalog_complete_kbs, 'old_source': prior,
            'new_source': dict(prior, version=version), 'remaining': [r['id'] for r in self.catalog
                if r['knowledge_base_id'] in self.formal_kbs], 'operations': {}})

    def _refresh_sources(self):
        from .knowledge_lifecycle import KnowledgeLifecycle
        from .flow import metadata
        lifecycle = KnowledgeLifecycle(self.flow)
        with self.state.db() as db:
            hints = [json.loads(r[0]) for r in db.execute('SELECT value FROM meta WHERE key LIKE ? ORDER BY key', (PREFIX+'source_refresh:%',))]
        current_versions = {row['id']:row['updated_at'] for row in self.catalog}
        active = [r for r in hints if r['state'] != 'completed']
        active.sort(key=lambda row: (row['state'] == 'held', row['id']))
        for hint in active[:3]:
            if self.used >= self.limit:
                break
            if (hint['old_source']['knowledge_base_id'] not in self.source_kbs
                    or not hint.get('scope_complete') or not self.formal_kbs <= self.catalog_complete_kbs):
                self.items.append({'kind': 'source_refresh', 'identity': hint['old_source']['document_id'],
                                   'state': 'held', 'reason': 'health_source_consumer_scope_incomplete'})
                continue
            failures, held = hint.setdefault('failures', {}), hint.setdefault('held', {})
            # A changed native consumer revision allows a fresh bounded check;
            # unchanged format/authorization failures do not spin forever.
            for doc, failure in list(held.items()):
                if current_versions.get(doc) and current_versions[doc] != failure.get('version'):
                    hint['remaining'].append(doc)
                    del held[doc]
                    failures.pop(doc, None)
                    hint['state'] = 'pending'
            hint.setdefault('total', max(len([row for row in self.catalog if row['knowledge_base_id'] in self.formal_kbs]),
                                        len(hint['remaining']) + len(hint['operations']) + len(held)))
            ready = [doc for doc in hint['remaining'] if failures.get(doc, {}).get('next_retry', 0) <= self.state.clock()]
            self.progress_total += min(len(ready), self.policy['max_documents_per_run'])
            for doc in ready[:self.policy['max_documents_per_run']]:
                if self.used >= self.limit:
                    break
                phase = 'read'
                self._progress('核对来源引用')
                try:
                    self._guard('native_read')
                    original = self.source_originals.get(doc)
                    if original is None:
                        original = self.flow.client.read_original(doc)
                        if len(self.source_originals) < 30 and len(original.get('content', '').encode('utf8')) <= 131072:
                            self.source_originals[doc] = original
                    if original.get('knowledge_base_id') not in self.formal_kbs:
                        raise ReviewDeferred('health_source_consumer_scope_changed')
                    phase = 'protocol'
                    try:
                        record = metadata(original['content'])
                    except (FlowError, KnowledgeError, ValueError):
                        # Unstructured content with no source identity cannot
                        # contain this protocol reference; don't force a rewrite.
                        if hint['old_source']['document_id'] in original['content']:
                            raise
                        record = {}
                    source = next((source for source in record.get('source_documents', [])
                        if all(source.get(key) == hint['old_source'][key] for key in ('document_id','knowledge_base_id','sha256'))
                        and source.get('version') and source['version'] != hint['new_source']['version']), None)
                    if source:
                        phase = 'prepare'
                        # Retain the actual consumer title and all other fields;
                        # the only permitted change is its same-byte version.
                        intent = lifecycle.prepare_source_refresh(doc, source, dict(source, version=hint['new_source']['version']),
                            event_id=self.policy['authorization_event_id'], group_id=hint['id'])
                        hint['operations'][doc] = intent['id']
                    hint['remaining'].remove(doc)
                    failures.pop(doc, None)
                    self.refresh_progress = True
                except (ReviewDeferred, KnowledgeError, FlowError, ValueError) as exc:
                    if str(exc) == 'background_maintenance_paused':
                        raise
                    count = failures.get(doc, {}).get('attempts', 0) + 1
                    reason = ('health_source_consumer_read_unavailable' if phase == 'read' else
                              'health_source_consumer_format_requires_review' if phase == 'protocol' else
                              'health_source_consumer_prepare_deferred')
                    failure = {'reason':reason, 'attempts':count, 'version':current_versions.get(doc),
                               'next_retry':self.state.clock() + self.policy['retry_delay_seconds'] * 2 ** (count-1)}
                    failures[doc] = failure
                    if count >= self.policy['max_attempts']:
                        held[doc] = failure
                        hint['remaining'].remove(doc)
                self._progress('已核对来源引用', scanned=True)
                self._put(hint['id'], hint)
            for doc, operation in list(hint['operations'].items()):
                if self.used >= self.limit:
                    break
                self.progress_total += 1
                self._progress('恢复来源引用更新')
                self._guard('native_read')
                try:
                    result = lifecycle.advance(operation, guard=self._guard)
                    self.used += 1
                    previous = hint.setdefault('operation_states', {}).get(doc)
                    hint['operation_states'][doc] = result['state']
                    if previous != result['state']:
                        self.refresh_progress = True
                    if result['state'] == 'completed':
                        del hint['operations'][doc]
                        hint['operation_states'].pop(doc, None)
                except (ReviewDeferred, KnowledgeError, FlowError, ValueError) as exc:
                    if str(exc) == 'background_maintenance_paused':
                        raise
                    self.used += 1
                    hint.setdefault('operation_states', {})[doc] = 'reconcile_pending'
                self._progress('已核对来源引用回执', scanned=True)
                self._put(hint['id'], hint)
            if not hint['remaining'] and not hint['operations']:
                hint['state'] = 'held' if held else 'completed'
                self._put(hint['id'], hint)
            if hint['remaining'] or hint['operations']:
                self.refresh_pending.append({key:hint.get(key) for key in ('id','remaining','operations','operation_states','failures')})
            reason = ('health_source_consumer_requires_review' if held else
                      'health_dependency_refresh_required' if hint['operations'] else
                      'health_source_dependency_scan_pending' if hint['remaining'] else '')
            complete = hint['total'] - len(hint['remaining']) - len(hint['operations']) - len(held)
            self.items.append({'kind':'source_refresh', 'identity':hint['old_source']['document_id'],
                'state':hint['state'], 'reason':reason, 'conclusion':
                '已核对 %d/%d；待检查 %d；更新中 %d；待复核 %d' %
                (complete, hint['total'], len(hint['remaining']), len(hint['operations']), len(held))})
            for doc, failure in list(held.items())[:3]:
                self.items.append({'kind':'source_refresh', 'identity':doc, 'state':'held', 'reason':failure['reason']})

    def _scan_library(self, kb):
        info = self._library(kb)
        profile = info.get('generated_profile') or {}
        if not isinstance(profile, dict):
            raise ReviewDeferred('health_profile_invalid')
        state = profile.get('status')
        profile_config = info.get('profile_config') or {}
        if profile_config.get('enabled') is True and state in ('failed', 'ready', 'empty'):
            self.items.append(self._attempt('kb_summary', kb, fingerprint(canonical(profile)),
                'completed' if state in ('ready', 'empty') else state,
                failure_class(profile.get('error')), '/api/v1/knowledge-bases/' + kb + '/profile/generate'))
        if (info.get('indexing_strategy') or {}).get('wiki_enabled') is not True:
            return
        report = self._read('/api/v1/knowledgebase/' + kb + '/wiki/lint')
        issues = report.get('issues')
        if report.get('knowledge_base_id') != kb or not isinstance(issues, list) or len(issues) > 1000:
            raise ReviewDeferred('health_wiki_report_invalid')
        findings = [{key: issue.get(key) for key in ('type', 'page_slug', 'target_slug', 'auto_fixable')}
                    for issue in issues if isinstance(issue, dict)]
        if len(findings) != len(issues):
            raise ReviewDeferred('health_wiki_report_invalid')
        self.items.append({'kind': 'wiki', 'identity': kb, 'state': 'findings' if findings else 'completed',
                           'issue_count': len(findings), 'reason': 'health_wiki_semantic_issues_require_review' if findings else ''})
        if self.policy['wiki_repair'] and not self.read_only:
            # auto-fix can DELETE stale pages. Repair only broken links through the
            # native content-only PUT with its actual optimistic version guard.
            groups = {}
            for row in findings:
                if row['type'] == 'broken_link' and row['auto_fixable'] is True:
                    groups.setdefault(row['page_slug'], []).append(row['target_slug'])
            for slug, targets in list(groups.items())[:3]:
                self.items.append(self._repair_links(kb, slug, targets))

    def _repair_links(self, kb, slug, targets):
        if (not isinstance(slug, str) or not 1 <= len(slug) <= 300 or '..' in slug.split('/')
                or any(not isinstance(t, str) or not 1 <= len(t) <= 300 for t in targets)):
            raise ReviewDeferred('health_wiki_slug_invalid')
        path = '/api/v1/knowledgebase/' + kb + '/wiki/pages/' + quote(slug, safe='/')
        page = self._read(path)
        if (page.get('knowledge_base_id') != kb or page.get('slug') != slug
                or type(page.get('version')) is not int or page['version'] <= 0
                or not isinstance(page.get('content'), str) or len(page['content'].encode('utf8')) > 65536):
            raise ReviewDeferred('health_wiki_page_invalid')
        key = 'wiki:' + fingerprint(canonical([kb, slug]))[:32]
        row = self._get(key, {'kind': 'wiki_page', 'identity': fingerprint(canonical([kb, slug]))[:32],
                              'state': 'observed', 'attempts': 0})
        if row.get('after_hash') == fingerprint(page['content']):
            row.update(state='completed', observed_version=page['version'])
            self._put(key, row)
            return row
        if row['state'] in ('intent', 'unknown', 'submitted'):
            return row
        desired = page['content']
        for target in targets:
            desired = desired.replace('[[' + target + ']]', target)
        if desired == page['content'] or self.used >= self.limit or row.get('next_retry', 0) > self.state.clock():
            return row
        if row['attempts'] >= self.policy['max_attempts']:
            return dict(row, reason='health_retry_exhausted')
        self._guard('native_write')
        row.update(state='intent', version=page['version'], before_hash=fingerprint(page['content']),
                   after_hash=fingerprint(desired), attempts=row['attempts'] + 1,
                   next_retry=self.state.clock() + self.policy['retry_delay_seconds'])
        self._put(key, row)
        self.used += 1
        try:
            self._guard('native_write')
            result = self.client.request(path, method='PUT', body={'content': desired, 'version': page['version']})
            row['state'] = ('completed' if isinstance(result, dict) and result.get('knowledge_base_id') == kb
                and result.get('slug') == slug and result.get('content') == desired
                and type(result.get('version')) is int and result['version'] > page['version'] else 'unknown')
        except NativeWriteNotSent:
            row.update(state='not_sent', reason='health_write_not_sent')
        except ReviewDeferred:
            row.update(state='not_sent', reason='health_paused_before_send')
            self._put(key, row)
            raise
        except (NativeUserError, OSError, ValueError):
            row.update(state='unknown', reason='health_request_unknown_no_resend')
        self._put(key, row)
        return row

    def _end_received_invalid_selection(self, subject):
        """End only this exact received-invalid catalog selection, never unknown.

        Model receipts and billing are immutable here. The consumer records no
        usefulness verdict and preserves every unreviewed knowledge document.
        """
        from .background_model import receipt_matches, execution_fields
        digest, model = input_hash(subject), model_for(subject)
        receipt_key = review_key(digest, model)
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (receipt_key,)).fetchone()
        if not row:
            return False
        receipt = json.loads(row[0])
        received = receipt.get('received_at')
        if (receipt.get('state') != 'response_invalid' or receipt.get('input_sha256') != digest
                or receipt.get('subject_kind') != subject['kind']
                or receipt.get('owner') != subject['owner'] or not isinstance(receipt.get('response_id'), str)
                or not receipt['response_id'] or type(received) not in (int,float)
                or not math.isfinite(received) or received <= 0):
            return False
        with self.state.db() as db:
            if not receipt_matches(db, receipt_key, receipt, role=subject['kind'], slot=model,
                                   digest=digest, owner=subject['owner']):
                return False
            execution = execution_fields(db, receipt_key, receipt, role=subject['kind'], slot=model,
                                         digest=digest, owner=subject['owner'])
        key = 'selection:' + digest
        if not self._get(key):
            self._put(key, {'state':'ended_received_invalid', 'model_input':digest,
                'receipt_key':receipt_key, 'ended_at':self.state.clock(), 'disposition':'no_judgment_no_disposal',
                **({'execution':execution} if execution else {})})
        self.selection_ended = True
        self.selection = 'invalid'
        self.items.append({'kind':'retirement', 'identity':digest, 'state':'selection_ended',
            'action':'not_disposed', 'reason':'health_retirement_selection_received_invalid',
            'conclusion':'已结束，未形成退出判断；未处置任何未审知识，仍全部保留。'})
        return True

    def _show_unknown_selection_end(self, subject):
        from .health_model_receipt_closure import REASON

        self.selection_ended = True
        self.selection = 'unknown'
        self.selection_end_reason = REASON
        self.items.append({'kind': 'retirement', 'identity': input_hash(subject), 'state': 'selection_ended',
            'action': 'not_disposed', 'reason': REASON,
            'conclusion': '原筛选已结束，未形成退出判断；原请求结果仍待核，知识全部保留。'})

    def _retirement_current(self, doc, kb):
        try:
            return self.flow.resolve(doc)
        except FlowError:
            # The adoption protocol rejects literal retired. Health may recognize
            # that exact inactive original, while preserving all other failures.
            from .records import record_metadata
            reader = getattr(self.flow.client, 'read_original', None)
            if not callable(reader):
                raise
            original = reader(doc)
            if not isinstance(original, dict) or not isinstance(original.get('content'), str):
                raise
            meta = record_metadata(original['content'])
            if (meta.get('status') != 'retired' or original.get('knowledge_id') != doc
                    or original.get('knowledge_base_id') != kb
                    or not isinstance(original.get('updated_at'), str) or not original['updated_at']
                    or not meta.get('sources') or not meta.get('applies_to')
                    or any(not isinstance(meta.get(key, []), list)
                           or any(not isinstance(value, str) for value in meta.get(key, []))
                           for key in ('applies_to','excludes','sources','supersedes'))):
                raise
            return {'document_id':doc, 'version':original['updated_at'], 'content':original['content'],
                    'content_hash':fingerprint(original['content']), 'metadata':meta, 'reference_eligible':False}

    def _retire(self, observed):
        if not self.policy['retirement_enabled'] or not self.research or self.used >= self.limit:
            return
        from .health_model_receipt_closure import health_catalog_wait_ended

        if self.disposition is None:
            from .research_disposition import ResearchDisposition
            self.disposition = ResearchDisposition(self.flow)
        # Use one short local read after the complete native catalog, and only
        # decode current exact doc/version keys.
        with self.state.db() as db:
            reviews = dict(db.execute("SELECT key,value FROM meta WHERE key >= 'knowledge-health:review:' "
                                      "AND key < 'knowledge-health:review;'"))
            catalog = []
            for row in observed:
                key = PREFIX + 'review:' + fingerprint(canonical([row['id'], row['updated_at']]))[:32]
                receipt = json.loads(reviews[key]) if key in reviews else {}
                if receipt.get('state') not in ('kept', 'queued', 'current_inactive'):
                    catalog.append(row)
            if not catalog:
                return
            subject = {'kind': 'knowledge_retirement_catalog', 'schema_version': 1, 'catalog': catalog,
                       'owner': {'event_id': self.policy['authorization_event_id']}}
            ended = health_catalog_wait_ended(db, self.state, subject)
        if ended:
            return self._show_unknown_selection_end(subject)
        if self._end_received_invalid_selection(subject):
            return
        # Share the organization's exact current binding/lane contract. A
        # title, historical lane label or ambiguous revision cannot exclude a
        # reference. This projection does not configure/run organization or
        # call a model; it only reads the existing scoped local receipts.
        from .knowledge_organization import KnowledgeOrganization
        organization = KnowledgeOrganization(self.runtime, self.state, flow=self.flow, model=self.model)
        organization.kbs = self.research
        excluded = organization._channel_exclusions(catalog)
        if excluded:
            # Narrowing a catalog must not create another input around an
            # unresolved selection of that same original catalog.
            original_key = review_key(input_hash(subject), model_for(subject))
            catalog = [row for row in catalog if row['id'] not in excluded]
            narrowed = dict(subject, catalog=catalog)
            with self.state.db() as db:
                row = db.execute('SELECT value FROM meta WHERE key=?', (original_key,)).fetchone()
                ended = bool(catalog) and health_catalog_wait_ended(db, self.state, narrowed)
            prior = json.loads(row[0]) if row else None
            if prior and prior.get('state') not in ('completed', 'not_sent'):
                raise ReviewDeferred('model_response_invalid_no_resend' if prior.get('state') == 'response_invalid'
                                     else 'model_request_unknown_no_resend')
            for value in excluded.values():
                self.items.append({'kind': 'retirement', 'identity': value['document_id'], 'state': 'skipped',
                    'reason': 'health_retirement_outside_durable_channel', 'lane': value['lane'],
                    'version': value['version'], 'unit_id': value['unit_id'],
                    'conclusion': '此修订属于其他明确消费通道，未执行长期研究退休判断或原生处置。'})
            if not catalog:
                return
            subject = narrowed
            if ended:
                return self._show_unknown_selection_end(subject)
            if self._end_received_invalid_selection(subject):
                return
        self._progress('筛选研究价值候选')
        try:
            result = self.model.review(subject, guard=self._guard)
        except ReviewDeferred as exc:
            if str(exc) == 'model_response_invalid_no_resend' and self._end_received_invalid_selection(subject):
                return
            if str(exc) == 'model_request_not_verified_no_resend':
                from .health_model_receipt_closure import record_health_catalog_return

                if record_health_catalog_return(self.state, subject, self.payload):
                    self.items.append({'kind': 'retirement', 'identity': input_hash(subject),
                        'state': 'selection_returned', 'reason': 'model_request_not_verified_no_resend'})
            raise
        plan = result.get('record')
        if (result.get('decision') != 'accept' or not isinstance(plan, dict) or set(plan) != {'ids'}
                or not isinstance(plan['ids'], list) or len(plan['ids']) > 3
                or not all(isinstance(doc, str) for doc in plan['ids']) or len(set(plan['ids'])) != len(plan['ids'])
                or not set(plan['ids']) <= {row['id'] for row in catalog}):
            self.selection = 'invalid'
            self.selection_ended = True
            self.selection_end_reason = 'health_retirement_selection_invalid'
            self.items.append({'kind':'retirement', 'identity':input_hash(subject), 'state':'selection_ended',
                'action':'not_disposed','reason':self.selection_end_reason})
            return
        self.selection = 'evaluated'
        known = {row['id']: row for row in catalog}
        for doc in plan['ids']:
            if self.used >= self.limit:
                break
            row = known[doc]
            key = 'review:' + fingerprint(canonical([doc, row['updated_at']]))[:32]
            self._guard('native_read')
            try:
                current = self._retirement_current(doc, row['knowledge_base_id'])
                info = self._document(doc, row['knowledge_base_id'])
                if _current_inactive_retirement(row, current, info):
                    receipt = {'state':'current_inactive', 'document_id':doc, 'version':current['version'],
                               'content_hash':current['content_hash'], 'knowledge_base_id':row['knowledge_base_id'],
                               'reason':'health_retirement_current_inactive', 'native_retirement_verified':False,
                               'conclusion':'此精确原文版本已退出，未执行新的退休判断或原生处置。'}
                    self._put(key, receipt)
                    self.items.append(dict(receipt, kind='retirement'))
                    continue
                if (current['version'] != row['updated_at'] or info['updated_at'] != current['version']
                        or not current['reference_eligible'] or current['metadata']['status'] != 'reference'):
                    raise ReviewDeferred('health_retirement_current_research_required')
                from .knowledge_lifecycle import original_record
                original = {'document_id': doc, 'version': current['version'], 'content_hash': current['content_hash'],
                            'knowledge_base_id': row['knowledge_base_id'], 'record': original_record({'content': current['content']})}
                subject = {'kind': 'knowledge_retirement', 'schema_version': 1, 'original': original,
                           'owner': {'event_id': self.policy['authorization_event_id']}, 'trust': 'accepted_research_retire_only'}
                self._progress('核对研究完整正文与独立价值')
                judgment = self.model.review(subject, guard=self._guard)
                from .background_model import review_execution
                execution = review_execution(self.state, subject)
                candidate = retirement_candidate(judgment, original, execution=execution)
                self.used += 1
                if candidate is None:
                    receipt = {'state': 'kept', 'document_id': doc, 'model_input': input_hash(subject)}
                else:
                    self._guard('native_read')
                    ingested = self.disposition.ingest([candidate], event_id=self.policy['authorization_event_id'], limit=1)[0]
                    receipt = {'state': 'queued' if ingested.get('id') else 'held', 'document_id': doc,
                               'operation_id': ingested.get('id'), 'model_input': input_hash(subject)}
                if execution:
                    receipt['execution'] = execution
                self._put(key, receipt)
                self.items.append(dict(receipt, kind='retirement'))
            except (ReviewDeferred, KnowledgeError, FlowError, ValueError, OSError) as exc:
                if str(exc) == 'background_maintenance_paused':
                    raise
                self.items.append({'kind': 'retirement', 'identity': doc, 'state': 'held', 'reason': 'health_retirement_requires_review'})

    def run(self, payload):
        self.used, self.items = 0, []
        self.payload = payload
        if isinstance(self.model, ModelReview):
            from .system_scheduler import validate_system_run
            self.model.native_run_scope = payload.get('_system_run') if validate_system_run(self.state, payload) else None
        self.scanned, self.progress_total = 0, 0
        self.documents_checked, self.documents_failed, self.selection = 0, 0, 'none'
        self.refresh_pending, self.refresh_progress, self.titles = [], False, {}
        self.source_originals = {}
        self.selection_ended = False
        self.selection_end_reason = 'health_retirement_selection_received_invalid'
        try:
            with writer_lock(self.state.directory / 'knowledge-health.lock'):
                self._configure(payload)
                # Rotate all identities, so a broken first document or KB cannot starve the others.
                catalog = []
                self.catalog_complete_kbs = set()
                self.progress_total = len(self.kbs)
                for kb in self.kbs:
                    self._progress('读取知识库目录')
                    self._guard('native_read')
                    try:
                        try:
                            rows = self.flow.catalog(kb)
                        except KnowledgeError as exc:
                            if exc.category != 'credential_read_failed' or not exc.retryable:
                                raise
                            self._guard('native_read')
                            rows = self.flow.catalog(kb)
                        catalog.extend(dict(row, knowledge_base_id=kb) for row in rows)
                        self.catalog_complete_kbs.add(kb)
                    except (KnowledgeError, FlowError, NativeUserError):
                        self.items.append({'kind': 'library', 'identity': kb, 'state': 'read_failed', 'reason': 'health_catalog_unavailable'})
                    self._progress('已读取知识库目录', scanned=True)
                cursor_key = 'cursor:' + self.scope
                cursor = self._get(cursor_key)
                if cursor is None:
                    cursor = self._get('cursor', {}) if self.full_scope else {}
                cursor = cursor.get('document', '')
                self.catalog = catalog
                ordered = sorted(catalog, key=lambda r: r['id'])
                self.titles = {row['id']:str(row.get('title') or '') for row in catalog}
                rotated = [r for r in ordered if r['id'] > cursor] + [r for r in ordered if r['id'] <= cursor]
                self.progress_total += min(len(rotated), self.policy['max_documents_per_run']) + min(len(self.kbs), 3)
                for row in rotated[:self.policy['max_documents_per_run']]:
                    self._progress('检查文档解析与摘要')
                    try:
                        self.items.append(self._scan_document(row['id'], row['knowledge_base_id']))
                        self.documents_checked += 1
                    except ReviewDeferred as exc:
                        if str(exc) == 'background_maintenance_paused':
                            raise
                        self.documents_failed += 1
                        self.items.append({'kind': 'document', 'identity': row['id'], 'state': 'held', 'reason': str(exc)})
                    except (KnowledgeError, NativeUserError, FlowError, ValueError):
                        self.documents_failed += 1
                        self.items.append({'kind': 'document', 'identity': row['id'], 'state': 'read_failed', 'reason': 'health_document_unavailable'})
                    self._put(cursor_key, {'document': row['id']})
                    self._progress('已检查文档解析与摘要', scanned=True)
                kb_cursor_key = 'kb_cursor:' + self.scope
                kb_cursor = self._get(kb_cursor_key)
                if kb_cursor is None:
                    kb_cursor = self._get('kb_cursor', {}) if self.full_scope else {}
                kb_cursor = kb_cursor.get('kb', '')
                rotated_kbs = [k for k in self.kbs if k > kb_cursor] + [k for k in self.kbs if k <= kb_cursor]
                for kb in rotated_kbs[:3]:
                    self._progress('检查知识库摘要与 Wiki')
                    try:
                        self._scan_library(kb)
                    except ReviewDeferred as exc:
                        if str(exc) == 'background_maintenance_paused':
                            raise
                        self.items.append({'kind': 'library', 'identity': kb, 'state': 'held', 'reason': str(exc)})
                    except (KnowledgeError, NativeUserError, FlowError, ValueError):
                        self.items.append({'kind': 'library', 'identity': kb, 'state': 'read_failed', 'reason': 'health_library_unavailable'})
                    self._put(kb_cursor_key, {'kb': kb})
                    self._progress('已检查知识库摘要与 Wiki', scanned=True)
                if self.read_only:
                    if self.research:
                        self.selection = 'unavailable'
                    return self._result('completed', 'health_read_only_after_failed_run', '本轮只读检查结束，原失败轮仍待核')
                self._refresh_sources()
                if self.research <= self.catalog_complete_kbs:
                    self._retire([row for row in catalog if row['knowledge_base_id'] in self.research])
                else:
                    self.selection = 'unavailable'
                waiting = any(item.get('state') in NATIVE_WAITING | {'held', 'unknown', 'intent', 'submitted', 'waiting', 'not_sent', 'queued'} for item in self.items)
                if not waiting and any(item.get('state') in ('read_failed', 'findings') for item in self.items):
                    return self._result('completed', 'health_scan_partial', '检查已结束，部分资料仍需核对')
                return self._result('deferred' if waiting else 'completed',
                    'health_recovery_pending' if waiting else self.selection_end_reason
                        if self.selection_ended else 'health_scan_completed',
                    '检查完成，来源引用继续核对' if self.refresh_pending else
                        '已结束，未形成退出判断' if self.selection_ended else '健康检查完成')
        except ReviewDeferred as exc:
            return self._result('deferred', str(exc), '健康检查待恢复')
        except (OSError, ValueError, FlowError, KnowledgeError, NativeUserError):
            return self._result('deferred', 'health_precondition_unavailable', '健康检查待恢复')
