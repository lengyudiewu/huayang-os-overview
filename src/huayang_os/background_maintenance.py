"""Event-driven bounded maintenance using the existing knowledge coordinators.

This handler never captures conversations, bootstraps a feed, retries an unknown
submission, or installs skills. Queue/service lifetime belongs to the caller.
"""
import json
import os
import re
from urllib.parse import urlsplit

from .background_model import ModelReview, ReviewDeferred, input_hash, validate_review, model_for, review_key, QUALITY_MODEL, ended_invalid_selection, receipt_matches
from .background_model_receipts import legacy_closure_is_valid, is_ended_consumer
from .background_sources import GitHubSource, PublicGitHubSource, SourceUnavailable, read_published_unit
from .feed_checks import FeedChecks
from .feed_commands import complete_unit, dispatch_check
from .flow import KnowledgeFlow, StaleDiscovery
from .flow_budget import check_budget
from .flow_state import FlowState, canonical
from .gateway import request_json
from .native_records import NativeRecordClient
from .native_user import NativeUserClient
from .personal_memory import PersonalMemory
from .published_units import PublishedUnits
from .research_feed import ResearchFeed
from .skill_sync import SkillSync, configured_entries, local_status
from .locking import LockBusy
from .knowledge import KnowledgeError

UNCERTAIN = ('submit_intent', 'submission_unknown', 'submitted', 'tags_pending')
UNIT_HOLD_POLICY = 'trusted_published_v1'
STOP_NEW_WORK = frozenset(('background_maintenance_paused', 'background_maintenance_not_enabled',
    'budget_or_token_plan_unavailable', 'model_dispatch_paused_not_sent',
    'approved_quality_model_route_unavailable', 'approved_model_route_preflight_unavailable',
    'model_request_unknown_no_resend', 'model_request_closed_no_resend', 'model_request_already_claimed',
    'model_request_not_verified_no_resend', 'original_submission_not_verified'))


class _GuardedClient:
    """Recheck control immediately at every native transport/mutation boundary."""
    def __init__(self, client, guard):
        self._client, self._guard = client, guard

    def __getattr__(self, name):
        value = getattr(self._client, name)
        if not callable(value):
            return value
        def guarded(*args, **kwargs):
            mutation = (name in ('add_document', '_mutate', '_write_guard', '_backup_before_change')
                        or kwargs.get('mutation') or kwargs.get('method', 'GET') not in ('GET', 'HEAD'))
            self._guard('native_write' if mutation else 'native_read')
            return value(*args, **kwargs)
        return guarded


class _GuardedOpener:
    def __init__(self, opener, guard):
        self.opener, self.guard = opener, guard

    def open(self, request, *args, **kwargs):
        method = request.get_method()
        read = method in ('GET', 'HEAD')
        path = urlsplit(request.full_url).path
        if method == 'POST' and '/mcp/' in path:
            try:
                rpc = json.loads(request.data)
                read = (rpc.get('method') in ('initialize', 'notifications/initialized', 'tools/list')
                        or rpc.get('method') == 'tools/call' and rpc.get('params', {}).get('name') in
                        ('list_knowledge_bases', 'list_documents', 'search_knowledge', 'read_document',
                         'wiki_search', 'wiki_read_page', 'wiki_index'))
            except (ValueError, TypeError, AttributeError):
                read = False
        self.guard('native_read' if read else 'native_write')
        return self.opener.open(request, *args, **kwargs)


def _install_transport_guard(client, guard):
    """Fence the actual opener, including a native client created after preflight."""
    if isinstance(client, _GuardedClient):
        client = client._client
    attributes = vars(client)
    opener = attributes.get('opener')
    if opener is not None:
        if isinstance(opener, _GuardedOpener):
            opener = opener.opener
        client.opener = _GuardedOpener(opener, guard)
    native = attributes.get('native')
    if native is not None:
        client.native = _install_transport_guard(native, guard)
    factory = attributes.get('_native_factory')
    if factory is not None:
        client._native_factory = lambda: _install_transport_guard(factory(), guard)
    return _GuardedClient(client, guard)


class Maintenance:
    @staticmethod
    def continuation_scope(payload):
        session = payload.get('session')
        return 'maintenance:' + input_hash(session) if isinstance(session, str) and session else None

    def __init__(self, runtime, *, source=None, reviewer=None):
        self.runtime = runtime
        self.state = FlowState(runtime.work_root / 'knowledge-flow')
        self.source = source or GitHubSource(runtime)
        # Immutable public bytes and confirmed rate windows are shared by this
        # consumer's natural events, with bounds enforced by the reader.
        self.public_source = PublicGitHubSource()
        # Injection replaces only semantic I/O; durable intent, budget, hashes
        # and unknown-request protection remain exercised in all callers.
        # ModelReview owns the selected text provider's preflight. Native
        # indexing uses _budget separately; a native-only configuration must
        # not change the authorization of an original historical API binding.
        self.model = ModelReview(runtime, self.state, sender=reviewer)
        self.units = PublishedUnits(self.state)
        self.feed = ResearchFeed(self.state)
        self.flow = None
        self.payload = None
        self.recovering = False
        self._active_subject_session = None
        self._new_work_fence = None
        self._continuation_stopped = False
        self._catalog_retry_wait = False

    def _pipeline_limit(self):
        configured = getattr(self.runtime, 'background_ingestion_limit', None)
        if configured is None:
            path = self.state.directory / 'ingestion-policy.json'
            if path.is_symlink():
                raise ReviewDeferred('background_ingestion_config_invalid')
            if not path.exists():
                return 1
            try:
                data = json.loads(path.read_text(encoding='utf8'))
                if not isinstance(data, dict) or set(data) != {'pipeline_limit'}:
                    raise ValueError()
                configured = data['pipeline_limit']
            except (OSError, ValueError, KeyError):
                raise ReviewDeferred('background_ingestion_config_invalid') from None
        if type(configured) is not int or not 1 <= configured <= 16:
            raise ReviewDeferred('background_ingestion_config_invalid')
        return configured

    def priority_event_keys(self):
        """Bounded local proofs for existing original queue rows, never new events."""
        events = {}
        with self.state.db() as db:
            registry = self.units._load(db)
            if not registry or len(registry['rows']) > 2000:
                return []
            for unit in registry['rows'].values():
                prepared = unit.get('prepared')
                if not unit['pending'] or not prepared:
                    continue
                job = db.execute('SELECT * FROM jobs WHERE id=?', (prepared['job_id'],)).fetchone()
                event = db.execute('SELECT * FROM events WHERE id=?', (prepared['event_id'],)).fetchone()
                if (not job or not event or event['kind'] != 'UserPromptSubmit'
                        or job['event_id'] != event['id'] or job['session'] != event['session']
                        or job['turn'] != event['turn'] or prepared['session'] != event['session']
                        or prepared['turn'] != event['turn']):
                    continue
                if job['current_proposal']:
                    p = db.execute('SELECT * FROM proposals WHERE id=?', (job['current_proposal'],)).fetchone()
                    if (not p or p['job_id'] != job['id'] or p['state'] != job['stage']
                            or p['state'] not in ('proposal','submit_intent','submission_unknown','submitted','tags_pending','verified')):
                        continue
                    try:
                        PublishedUnits.assert_prepared(db, json.loads(p['manifest']), job['id'],
                            decision=p['decision'], expected_version=p['expected_version'])
                    except (ValueError, TypeError, KeyError):
                        continue
                elif job['stage'] != 'awaiting_analysis' or job['closed'] is not None:
                    continue
                events[event['id']] = {key: event[key] for key in ('session','turn','kind')} | {'event_id': event['id']}
                if len(events) == 16:
                    break
        return [{'key': key, **payload} for event_id, payload in events.items()
                for key in (event_id, 'backfill:' + event_id)]

    def _budget(self):
        self._guard('budget_read')
        try:
            return check_budget(self.runtime, request=getattr(self.runtime, 'request_json', request_json))
        except Exception:
            self._new_work_fence = 'budget_or_token_plan_unavailable'
            raise ReviewDeferred('budget_or_token_plan_unavailable') from None

    def _get(self, key):
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def _put(self, key, value):
        with self.state.db() as db:
            db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                       (key, canonical(value)))

    def _record_unit_failure(self, item, exc, *, stage=None):
        """Persist a bounded stack location, never exception text or frame data."""
        def identifier(value, pattern, limit):
            return value if isinstance(value, str) and len(value) <= limit and re.fullmatch(pattern, value) else None

        value = {
            'event_id': identifier(self.payload.get('event_id'), r'[A-Za-z0-9:_-]+', 128),
            'stage': stage or identifier(item.get('next_action'), r'[a-z][a-z0-9_-]*', 40),
            'error_type': identifier(type(exc).__name__, r'[A-Za-z_][A-Za-z0-9_]*', 80),
        }
        unit_id = identifier(item.get('unit_id'), r'[A-Za-z0-9._:-]+', 128)
        if unit_id:
            value['unit_id'] = unit_id
        frames = []
        tb = exc.__traceback__
        while tb is not None:
            code = tb.tb_frame.f_code
            filename = identifier(os.path.basename(code.co_filename), r'[A-Za-z_][A-Za-z0-9_.]*\.py', 100)
            function = identifier(code.co_name, r'[A-Za-z_][A-Za-z0-9_]*', 80)
            if filename and function and type(tb.tb_lineno) is int and tb.tb_lineno > 0:
                frames.append({'file': filename, 'function': function, 'line': tb.tb_lineno})
            tb = tb.tb_next
        value['frames'] = frames[-8:]
        if isinstance(exc, KnowledgeError):
            raw = exc.failure()
            categories = {'unknown', 'auth_or_permission', 'rate_limited',
                          'dependency_unavailable', 'protocol_invalid', 'native_tool_error'}
            phases = {'request', 'catalog', 'preflight', 'request_preparation'}
            value['failure'] = {
                'category': raw.get('category') if raw.get('category') in categories else None,
                'phase': raw.get('phase') if raw.get('phase') in phases else None,
                'http_status': raw.get('http_status') if type(raw.get('http_status')) is int
                               and 100 <= raw['http_status'] <= 599 else None,
                'retryable': raw.get('retryable') if type(raw.get('retryable')) is bool else None,
            }
        self._put('background-maintenance:last-unit-failure', value)

    def _drain_checkpoint(self):
        """Yield between complete items, never cancel an in-flight transport."""
        from .background_tasks import MaintenanceDrain
        if MaintenanceDrain(self.state.directory).active():
            # Existing queue recovery retains the original row and receipts.
            raise LockBusy('Framework maintenance is draining between items')

    def _guard(self, operation):
        if operation in {'local_disposition', 'continuation_scan', 'unit_scan', 'job_scan', 'job_read', 'source_read'}:
            self._drain_checkpoint()
        # Unknown remote results may always be checked by reads. Their local
        # audit updates are necessary to preserve the original request identity.
        if operation == 'reconcile_read' or self.recovering and operation == 'native_read':
            return
        if operation in ('model_read', 'job_write'):
            # Ordinary conclusion processing catches item errors internally.
            # Keep its next item from dispatching after an unknown request.
            self._new_work_fence = self._new_work_fence or self._unresolved_reason()
        if self._new_work_fence and operation in ('model_read', 'model_write', 'model_send',
                'job_write', 'unit_write', 'native_write', 'unit_receipt', 'unit_progress'):
            raise ReviewDeferred(self._new_work_fence)
        sessions = {self.payload['session']}
        if self._active_subject_session:
            sessions.add(self._active_subject_session)
        keys = ['background-maintenance:control'] + ['background-maintenance:session:' + session for session in sorted(sessions)]
        for key in keys:
            control = self._get(key)
            if key.endswith(':control') and control is None:
                raise ReviewDeferred('background_maintenance_not_enabled')
            if control and (control.get('enabled') is False or control.get('paused') is True
                            or control.get('cancelled') is True
                            or control.get('status') in ('paused', 'cancelled', 'disabled', 'stopped')):
                raise ReviewDeferred('background_maintenance_paused')
        custom = getattr(self.runtime, 'background_guard', None)
        if custom and custom(self.payload, operation) is False:
            raise ReviewDeferred('background_maintenance_paused')
        self.state.ensure_writable()

    def _revoked_analysis_execution(self, db, key, receipt):
        """Prove an old ModelReview chat cannot dispatch executable tools.

        These API roles use ModelReview's chat/completions JSON-only request
        contract. Revocation isolates uncertainty; it never resolves the answer.
        """
        from .model_bindings import API_PARAMETERS, BindingError, load_config, validate_receipt_execution
        if (receipt.get('schema_version') != 2
                or receipt.get('subject_kind') not in ('public_conclusion', 'research_absorption', 'weknora_upgrade_assessment')
                or receipt.get('state') not in ('intent', 'unknown', 'response_invalid')
                or not isinstance(receipt.get('owner'), dict) or not receipt['owner'].get('event_id')):
            return None
        try:
            proof = validate_receipt_execution(db, key, receipt,
                expected_role=receipt['subject_kind'], input_sha256=receipt['input_sha256'],
                expected_owner=receipt['owner'])
            body = proof['binding']
            parameters = body.get('request_parameters')
            if (body['transport'] != 'litellm' or not isinstance(parameters, dict)
                    or not set(parameters) <= API_PARAMETERS
                    or body['role_policy']['transport'] != 'litellm'
                    or set(body['role_policy']['required_capabilities']) != {'chat', 'json_object'}):
                return None
            connection = load_config(self.runtime)['connections'].get(body['connection_id'])
            return proof if connection and connection.get('enabled') is False else None
        except (BindingError, ValueError, TypeError, KeyError, OSError, AttributeError):
            return None

    def _ordinary_model_scan_available(self):
        """A scan hint only; each concrete job must still prove independence."""
        from .background_conclusions import deferred_quality_owner_is_verified
        from .model_bindings import BindingError, validate_receipt_execution

        found = False
        with self.state.db() as db:
            for row in db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%'"):
                receipt = json.loads(row['value'])
                if (receipt.get('state') in ('completed', 'not_sent')
                        or legacy_closure_is_valid(db, row['key'], receipt, now=self.state.clock())
                        or is_ended_consumer(db, row['key'], receipt, now=self.state.clock())
                        or ended_invalid_selection(db, row['key'], receipt, now=self.state.clock())):
                    continue
                if self._scoped_catalog_review(db, row['key'], receipt):
                    found = True
                    continue
                if (receipt.get('schema_version') != 2
                        or receipt.get('subject_kind') != 'saved_conclusion'
                           and not deferred_quality_owner_is_verified(db, row['key'], receipt)
                           and self._revoked_analysis_execution(db, row['key'], receipt) is None
                        or not isinstance(receipt.get('owner'), dict)
                        or not receipt['owner'].get('event_id')):
                    return False
                if receipt['subject_kind'] == 'saved_conclusion':
                    owner = receipt['owner']
                    if set(owner) != {'job_id', 'event_id', 'session', 'turn'}:
                        return False
                    job = db.execute("SELECT j.event_id,j.session,j.turn FROM jobs j JOIN events e ON e.id=j.event_id "
                        "WHERE j.id=? AND e.kind='UserPromptSubmit' AND j.session=e.session AND j.turn=e.turn",
                        (owner['job_id'],)).fetchone()
                    if not job or any(job[field] != owner[field] for field in ('event_id', 'session', 'turn')):
                        return False
                    try:
                        validate_receipt_execution(db, row['key'], receipt, expected_role='saved_conclusion',
                            input_sha256=receipt['input_sha256'], expected_owner=owner)
                    except (BindingError, ValueError, TypeError, KeyError):
                        return False
                found = True
        return found

    @staticmethod
    def _scoped_catalog_review(db, key, receipt):
        """Recognize a frozen native catalog selection with no write authority."""
        from .model_bindings import BindingError, native_knowledge_binding, validate_receipt_execution
        request_id, queue_hash = receipt.get('request_id'), receipt.get('native_queue_input_sha256')
        if (receipt.get('schema_version') != 2 or receipt.get('subject_kind') != 'duplicate_catalog'
                or receipt.get('owner') not in (None,{})
                or receipt.get('state') not in ('intent','unknown','response_invalid')
                or receipt.get('authorization') != 'existing_codex_account'
                or not isinstance(request_id,str) or not re.fullmatch(r'background-[0-9a-f]{32}',request_id)
                or not isinstance(queue_hash,str) or not re.fullmatch(r'[0-9a-f]{64}',queue_hash)):
            return False
        try:
            proof = validate_receipt_execution(db,key,receipt,expected_role='duplicate_catalog',
                input_sha256=receipt['input_sha256'],expected_owner={})
            return native_knowledge_binding(proof['binding'])
        except (BindingError, ValueError, TypeError, KeyError):
            return False

    def _independent_conclusion_model(self, db, key, receipt):
        """Isolate a frozen pure-analysis consumer from one ordinary job.

        This proves only permission to process the current ordinary job. It
        never closes the foreign receipt, changes its binding or permits replay.
        Missing identities, uncertain writes and references retain the fence.
        """
        from .background_conclusions import deferred_quality_owner_is_verified
        from .model_bindings import BindingError, validate_receipt_execution
        job = getattr(self, '_active_conclusion_job', None)
        if not isinstance(job, dict) or receipt.get('schema_version') != 2:
            return False
        role, owner = receipt.get('subject_kind'), receipt.get('owner')
        catalog = role == 'duplicate_catalog'
        if catalog:
            if not self._scoped_catalog_review(db,key,receipt):
                return False
        elif (role not in ('saved_conclusion', 'public_conclusion', 'research_absorption', 'weknora_upgrade_assessment')
                or receipt.get('state') not in ('intent', 'unknown', 'response_invalid')
                or not isinstance(owner, dict) or not owner.get('event_id')):
            return False
        def mentions(value, tokens):
            if isinstance(value, str):
                return any(token in value for token in tokens)
            if isinstance(value, dict):
                return any(mentions(v, tokens) for v in value.values())
            if isinstance(value, list):
                return any(mentions(v, tokens) for v in value)
            return False
        try:
            current = db.execute('SELECT * FROM jobs WHERE id=?', (job['id'],)).fetchone()
            if not current:
                return False
            current = dict(current)
            current['evidence'] = json.loads(current['evidence'])
            fields = ('id', 'event_id', 'session', 'turn', 'summary', 'evidence',
                      'stage', 'current_proposal', 'closed')
            if (any(current.get(field) != job.get(field) for field in fields)
                    or current['closed'] is not None or current['stage'] in UNCERTAIN
                    or current['current_proposal'] and current['stage'] != 'proposal'):
                return False
            current_event = db.execute('SELECT * FROM events WHERE id=?', (current['event_id'],)).fetchone()
            if (not current_event or current_event['kind'] != 'UserPromptSubmit'
                    or any(current_event[f] != current[f] for f in ('session', 'turn'))):
                return False
            if catalog:
                if (current_event['state'] != 'work' or not current['session'] or not current['turn']
                        or current['stage'] not in ('awaiting_analysis','needs_evidence','proposal')):
                    return False
                tokens = {key,receipt['input_sha256'],receipt['request_id'],
                          receipt['native_queue_input_sha256'],receipt['execution_binding']['id']}
                audit = db.execute('SELECT value FROM meta WHERE key=?',
                    ('background-conclusion:' + current['id'],)).fetchone()
                manifest = db.execute('SELECT manifest,result FROM proposals WHERE id=? AND job_id=? AND state=\'proposal\'',
                                      (current['current_proposal'],current['id'])).fetchone()
                # Exact matching catalog inputs still use ModelReview's original
                # receipt key and queue readback before using any selection.
                return (not current['current_proposal'] or manifest is not None) and not mentions(
                    [current['summary'],current['evidence'],audit[0] if audit else '',list(manifest) if manifest else []],tokens)
            proof = validate_receipt_execution(db, key, receipt, expected_role=role,
                input_sha256=receipt['input_sha256'], expected_owner=owner)
            scoped_quality = deferred_quality_owner_is_verified(db, key, receipt)
            if role != 'saved_conclusion' and not scoped_quality and self._revoked_analysis_execution(db, key, receipt) is None:
                return False
            if owner['event_id'] == current['event_id']:
                return False
            event = db.execute('SELECT * FROM events WHERE id=?', (owner['event_id'],)).fetchone()
            if (not event or event['kind'] != 'UserPromptSubmit'
                    or (event['session'],event['turn']) == (current['session'],current['turn'])):
                return False
            foreign = [dict(row) for row in db.execute('SELECT * FROM jobs WHERE event_id=?',
                                                      (owner['event_id'],))]
            if role in ('saved_conclusion', 'public_conclusion') and (
                    set(owner) != {'job_id', 'event_id', 'session', 'turn'} or len(foreign) != 1
                    or foreign[0]['id'] != owner['job_id']
                    or any(foreign[0][f] != owner[f] or event[f] != owner[f]
                           for f in ('session', 'turn'))
                    or foreign[0]['event_id'] != owner['event_id']):
                return False
            if role in ('research_absorption', 'weknora_upgrade_assessment') and set(owner) != {'event_id'}:
                return False
            # A local unsent proposal may advance under _process's completed
            # review/audit checks and Flow CAS. Native uncertainty never does.
            job_ids = [current['id']] + [row['id'] for row in foreign]
            placeholders = ','.join('?' for _ in job_ids)
            proposals = [dict(row) for row in db.execute('SELECT * FROM proposals WHERE job_id IN (' + placeholders + ')', job_ids)]
            if any(row['job_id'] != current['id'] or row['state'] != 'proposal'
                   or row['id'] != current['current_proposal'] for row in proposals):
                return False
            foreign_tokens = {key, receipt['input_sha256'], proof['execution_binding']['id'], owner['event_id']}
            foreign_tokens.update(row['id'] for row in foreign)
            current_tokens = {current['id'], current['event_id']}
            if mentions([current['summary'], current['evidence']], foreign_tokens):
                return False
            if any(mentions([json.loads(row['manifest']), json.loads(row['result'] or '{}')], foreign_tokens)
                   for row in proposals):
                return False
            def sources(evidence):
                return {row['source'] for row in evidence
                        if isinstance(row, dict) and isinstance(row.get('source'), str)}
            current_sources = sources(current['evidence'])
            for other in foreign:
                evidence = json.loads(other['evidence'])
                if (mentions([other['summary'], evidence], current_tokens)
                        or (role == 'saved_conclusion' or scoped_quality) and (
                            current_sources & sources(evidence)
                            or ' '.join(current['summary'].split()) == ' '.join(other['summary'].split()))):
                    return False
            # Existing semantic audits can bind even an unproposed job to an
            # old execution. Same binding or receipt references remain blocked.
            for identifier in job_ids:
                audit = db.execute('SELECT value FROM meta WHERE key=?', ('background-conclusion:' + identifier,)).fetchone()
                if audit and mentions(json.loads(audit[0]), foreign_tokens if identifier == current['id'] else current_tokens):
                    return False
            return True
        except (BindingError, ValueError, TypeError, KeyError):
            return False

    def _unresolved_reason(self, *, include_models=True, allow_pipeline=False):
        from .background_model_receipts import ReadOnlyReceiptSnapshot
        with self.state.db() as connection:
            connection.execute('PRAGMA query_only=ON')
            connection.execute('BEGIN')
            with ReadOnlyReceiptSnapshot(connection) as db:
                if include_models:
                    models = db.execute("SELECT key,value FROM meta WHERE key IN (SELECT key FROM meta WHERE key LIKE 'background-model:%')")
                    if any(receipt.get('state') not in ('completed', 'not_sent')
                           and not legacy_closure_is_valid(db, row['key'], receipt, now=self.state.clock())
                           and not is_ended_consumer(db, row['key'], receipt, now=self.state.clock())
                           and not ended_invalid_selection(db, row['key'], receipt, now=self.state.clock())
                           and not self._independent_conclusion_model(db, row['key'], receipt)
                           for row in models for receipt in (json.loads(row['value']),)):
                        return 'model_request_unknown_no_resend'
                has_pending = db.execute("SELECT 1 FROM proposals WHERE state IN "
                        "('submit_intent','submission_unknown','submitted','tags_pending') LIMIT 1").fetchone()
                sources = db.execute("SELECT value FROM meta WHERE key IN (SELECT key FROM meta WHERE key LIKE 'source-upload:%')")
                if any(json.loads(row[0]).get('state') in ('submitted', 'submission_unknown') for row in sources):
                    return 'original_submission_not_verified'
        if has_pending:
            job = getattr(self, '_active_conclusion_job', None)
            if job is not None and self._knowledge_flow().conclusion_read_scope(job):
                return None
            if not allow_pipeline:
                return 'original_submission_not_verified'
            pipeline = self._knowledge_flow().pipeline_status()
            if pipeline['blocked'] or pipeline['full'] or pipeline['needs_reconcile']:
                return 'original_submission_not_verified'
        return None

    def _unit_candidates(self):
        # The existing registry is bounded at 2000 rows. Read one consistent
        # local snapshot, preserving its coordinator-computed next actions.
        items = []
        with self.state.db() as db:
            registry = self.units._load(db)
            if registry and len(registry['rows']) > 2000:
                raise ReviewDeferred('unit_registry_exceeds_bound')
            offset = 0
            while True:
                view = self.units._view(registry, limit=30, offset=offset, db=db, session=self.payload['session'])
                items.extend(view['items'])
                if view['next_offset'] is None:
                    break
                offset = view['next_offset']
        cursor = self._get('background-maintenance:unit-cursor') or {}
        last = cursor.get('last_unit_id', '')
        if not isinstance(last, str):
            last = ''
        return [item for item in items if item['unit_id'] > last] + [item for item in items if item['unit_id'] <= last]

    def _unit_progress(self, item, reason=None, *, accepted=False):
        self._guard('unit_progress')
        if reason:
            # Informational only: never closes a unit or suppresses a future
            # retry. New revisions and repaired sources remain eligible.
            self._put('background-unit-hold:' + item['unit_id'], {
                **{key: item[key] for key in ('unit_id', 'revision', 'commit', 'payload_sha256')},
                'reason': reason, 'needs_review': True, 'policy': UNIT_HOLD_POLICY})
        elif accepted:
            # A successful current direct reception supersedes old model and
            # external-source prerequisites as well as a repaired current hold.
            with self.state.db() as db:
                db.execute('DELETE FROM meta WHERE key=?', ('background-unit-hold:' + item['unit_id'],))
        self._put('background-maintenance:unit-cursor', {'last_unit_id': item['unit_id']})

    def _unit_batch(self):
        self._drain_checkpoint()
        deferred, reason, attempted = False, 'maintenance_completed', 0
        try:
            self._original_event()
            can_prepare = True
        except ReviewDeferred as exc:
            if str(exc) != 'original_user_event_required':
                raise
            can_prepare = False
        candidates = self._unit_candidates()
        candidates.sort(key=lambda item: item['next_action'] not in ('receipt', 'sync-tags', 'reconcile'))
        for item in candidates:
            self._guard('unit_scan')
            if (item['active_other_session'] or item['next_action'] == 'skip_active'
                    or item.get('job_session') and item['job_session'] != self.payload['session']):
                deferred, reason = True, 'skip_active_other_session'
                continue
            if (not can_prepare and not item['prepared']
                    and item['next_action'] not in ('reconcile', 'receipt', 'sync-tags')):
                # Wake signals grant no replacement user identity. Keep these
                # units untouched, including their rotation/hold metadata.
                deferred, reason = True, 'original_user_event_required'
                continue
            # _recover already read the exact receipts. A known processing body
            # needs no second reconcile and must not consume all three slots.
            if item['next_action'] == 'reconcile':
                pipeline = self._knowledge_flow().pipeline_status()
                if any(row[0] == item['proposal_id'] for row in pipeline.get('isolated', [])):
                    deferred, reason = True, 'original_submission_not_verified'
                    continue
                if not pipeline['blocked'] and item['proposal_id'] not in pipeline['needs_reconcile'] and any(row[0] == item['proposal_id'] and row[1] == 'submitted'
                                                   for row in pipeline['native']):
                    deferred, reason = True, 'original_submission_not_verified'
                    continue
            # Published reception has no dependency on old semantic requests.
            # Native body/tag/source uncertainty keeps its original write fence.
            pending = self._unresolved_reason(include_models=False, allow_pipeline=True)
            if pending and item['next_action'] not in ('reconcile', 'receipt', 'sync-tags'):
                deferred, reason = True, pending
                # Recovery/tag/receipt items were prioritized above. Once the
                # first new body is fenced, every later new body is fenced too;
                # do not repeat remote capacity reads for the waiting catalogue.
                break
            if attempted == 3:
                deferred = True
                if reason == 'maintenance_completed':
                    reason = 'published_units_pending'
                break
            attempted += 1
            try:
                self._unit_with_catalog_refresh(item)
            except (ReviewDeferred, SourceUnavailable) as exc:
                deferred, reason = True, str(exc)
                if reason == 'published_catalog_changed_retry':
                    # Both attempts were rejected before native dispatch. Keep
                    # the original prepare and let the bounded lane back off.
                    self._unit_progress(item)
                    self._catalog_retry_wait = True
                    break
                if isinstance(exc, SourceUnavailable):
                    # Transport/credential/rate windows require a new event,
                    # rather than a continuing source retry lane.
                    self._continuation_stopped = True
                pending = self._unresolved_reason(include_models=False, allow_pipeline=True)
                if pending or reason in STOP_NEW_WORK or reason.startswith('github_credential'):
                    self._new_work_fence = pending or reason
                    break
                if reason in ('public_source_primary_rate_limited', 'public_source_secondary_rate_limited',
                              'public_source_rate_limited'):
                    # A confirmed transport window is not a semantic rejection.
                    # Yield this batch; a later natural event may retry, while
                    # the shared reader prevents HTTP calls during cooldown.
                    self._unit_progress(item)
                    break
                transient = isinstance(exc, SourceUnavailable) and (reason in (
                    'github_read_unavailable', 'public_source_read_unavailable', 'source_commit_unavailable')
                    or reason in ('public_source_http_408', 'public_source_http_429',
                                  'public_source_http_500', 'public_source_http_502',
                                  'public_source_http_503', 'public_source_http_504'))
                self._unit_progress(item, None if transient else reason)
            except LockBusy:
                raise
            except Exception as exc:
                deferred, reason = True, 'unit_processing_requires_review'
                self._new_work_fence = reason
                try:
                    self._record_unit_failure(item, exc)
                except Exception:
                    pass
                break
            else:
                self._unit_progress(item, accepted=True)
        # An earlier unknown may have been resolved by its exact receipt/tag
        # action. Only the authoritative remaining uncertainty fences new work.
        pending = self._unresolved_reason(include_models=False, allow_pipeline=True)
        if pending:
            self._new_work_fence = self._new_work_fence or pending
            deferred, reason = True, pending
        return deferred, reason

    def _unit_with_catalog_refresh(self, item):
        for attempt in range(2):
            try:
                return self._unit(item)
            except (StaleDiscovery, ReviewDeferred) as exc:
                if not isinstance(exc, StaleDiscovery) and str(exc) != 'duplicate_catalog_version_changed':
                    raise
                # Never replace a dispatched/uncertain proposal. Reusing the
                # prepare preserves job, event, identity and expected version.
                with self.state.db() as db:
                    registry = self.units._load(db)
                    prepared = registry['rows'][item['unit_id']].get('prepared')
                    job = self.state.get_job(prepared['job_id']) if prepared else None
                    if job and (job['stage'] not in ('proposal', 'awaiting_analysis') or job['closed'] is not None):
                        raise ReviewDeferred('original_submission_not_verified') from None
                if attempt:
                    raise ReviewDeferred('published_catalog_changed_retry') from None
                item = {**item, 'next_action': 'discover'}

    def _knowledge_flow(self):
        if self.flow is None:
            factory = getattr(self.runtime, 'native_record_client', None)
            client = factory() if factory else NativeRecordClient.from_runtime(self.runtime, actor='background-maintenance')
            self.flow = KnowledgeFlow(self.state, _install_transport_guard(client, self._guard),
                                      pipeline_session=self.payload['session'], pipeline_limit=self._pipeline_limit(),
                                      retirement_factory=getattr(self.runtime,'native_retirement_factory',None))
        return self.flow

    def _user_client(self, actor, *, reconcile=False):
        factory = getattr(self.runtime, 'native_user_client', None)
        client = factory(actor) if factory else NativeUserClient(self.runtime, actor=actor)
        return _install_transport_guard(client, lambda op: self._guard('reconcile_read' if reconcile and op == 'native_read' else op))

    def _local_checks(self):
        self._drain_checkpoint()
        result = {'skills': 'unavailable', 'memory': 'unavailable'}
        # Each maintenance lane is independent of GitHub and of the other lane.
        try:
            entry_factory = getattr(self.runtime, 'knowledge_skill_entries', None)
            entries = entry_factory() if entry_factory else configured_entries(self.runtime)
            local = (SkillSync(self.runtime.work_root / 'skill-sync', entries).local()
                     if entry_factory else local_status(self.runtime))
            result['skills'] = 'needs_review' if local.get('attention_required') else 'checked'
            rows = local.get('items', [])
            if any(row.get('status') != 'verified_local' for row in rows):
                result['skills'] = 'needs_review'
            uncertain = [row for row in rows if row.get('status') == 'unknown']
            changed = [row for row in rows if row.get('status') in ('changed', 'unverified')]
            # Verified local bytes already match the last exact native receipt.
            # Do not re-download every skill on every PostToolUse event.
            if entries and (uncertain or changed):
                sync = SkillSync(self.runtime.work_root / 'skill-sync', entries,
                                 self._user_client('background-skill-inspect', reconcile=True))
                # Existing uncertain skill mirrors are checked by their exact
                # receipt; inspect differences never authorize a replacement.
                for row in uncertain[:50]:
                    self._drain_checkpoint()
                    self._guard('reconcile_read')
                    try:
                        sync.reconcile(row['name'])
                    except LockBusy:
                        raise
                    except Exception:
                        result['skills'] = 'needs_review'
                if changed:
                    fingerprint = input_hash([[row.get('name'), row.get('source_hash')] for row in changed])
                    previous = self._get('background-maintenance:skills-inspect')
                    if not previous or previous.get('fingerprint') != fingerprint:
                        self._guard('local_read')
                        view = sync.inspect()
                        self._put('background-maintenance:skills-inspect', {
                            'fingerprint': fingerprint, 'checked_at': self.state.clock(),
                            'needs_review': any(row.get('status') != 'matching' for row in view['items'])})
                    # Inspect never publishes or changes a local package. A
                    # matching new version still needs its normal sync receipt.
                    result['skills'] = 'needs_review'
        except LockBusy:
            raise
        except Exception:
            result['skills'] = 'needs_review'
        try:
            memory = PersonalMemory(self.runtime, actor='background-memory-reconcile', state=self.state)
            rows = memory.pending()
            result['memory'] = 'checked'
            if rows:
                memory.client = self._user_client('background-memory-reconcile', reconcile=True)
            for row in rows[:10]:
                self._drain_checkpoint()
                self._guard('reconcile_read')
                try:
                    checked = memory.reconcile(row['operation_id'])
                    if checked.get('state') in ('intent', 'unknown'):
                        result['memory'] = 'needs_review'
                except LockBusy:
                    raise
                except Exception:
                    result['memory'] = 'needs_review'
        except LockBusy:
            raise
        except Exception:
            result['memory'] = 'needs_review'
        self._put('background-maintenance:local-check', {**result, 'checked_at': self.state.clock()})
        return result

    def _recover(self, *, owner_only=False):
        self._drain_checkpoint()
        # Native CLI completions may arrive after the original caller timed
        # out. Read that exact durable result before computing unknown fences;
        # recovery itself never creates another model or knowledge request.
        self.model.reconcile_native_receipts(guard=self._guard, limit=12)
        with self.state.db() as db:
            proposals = [dict(row) for row in db.execute(
                "SELECT p.id,p.job_id,p.state,p.manifest,p.result FROM proposals p JOIN jobs j ON j.id=p.job_id "
                "WHERE p.state IN ('submit_intent','submission_unknown','submitted','tags_pending') "
                + 'AND j.session=? AND j.current_proposal=p.id '
                + 'ORDER BY p.created,p.id LIMIT 16', (self.payload['session'],))]
            source_pending = any(json.loads(row[0]).get('state') in ('submitted', 'submission_unknown')
                                 for row in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'"))
        unresolved = False
        self.recovering = True
        try:
            for proposal in proposals:
                self._drain_checkpoint()
                cycle = self.payload.get('_system_run', {}).get('run_id', self.payload['event_id'])
                key = 'background-maintenance:unknown-recovery:' + proposal['id']
                signature = input_hash([proposal['manifest'], proposal['result']])
                prior = self._get(key)
                if proposal['state'] == 'submission_unknown' and prior and prior.get('cycle') == cycle and prior.get('signature') == signature:
                    unresolved = True
                    continue
                self._guard('reconcile_read')
                if proposal['state'] == 'submission_unknown':
                    self._put(key, {'cycle': cycle, 'signature': signature})
                try:
                    checked = self._knowledge_flow().reconcile(proposal['id'])
                    unresolved |= checked.get('state') != 'verified'
                    if checked.get('state') == 'submission_unknown':
                        current = self._knowledge_flow()._proposal(proposal['id'])
                        self._put(key, {'cycle': cycle, 'signature': input_hash([canonical(current['manifest']), current['result']])})
                except LockBusy:
                    raise
                except Exception:
                    unresolved = True
            if source_pending and not owner_only:
                self._drain_checkpoint()
                self._guard('reconcile_read')
                try:
                    self._knowledge_flow().recover_sources(offset=None)
                except LockBusy:
                    raise
                except Exception:
                    unresolved = True
        finally:
            self.recovering = False
        # Re-read the authoritative coordinator after recovery; submitted and
        # tags_pending block new bodies but do not stop exact receipt/tag work.
        with self.state.db() as db:
            unresolved = bool(db.execute("SELECT 1 FROM proposals WHERE state IN "
                "('submit_intent','submission_unknown','submitted','tags_pending') LIMIT 1").fetchone()) or unresolved
        return unresolved

    def _continuation_hint(self):
        """Describe only locally proved work owned by this original event.

        A short display reason cannot distinguish a known native parse wait
        from an unknown write. Re-read actual proposal/job/receipt identities.
        Unknown model requests fence conclusions but not trusted Dots units.
        """
        if self._continuation_stopped:
            return None
        try:
            self._guard('continuation_scan')
            from .background_conclusions import conclusion_page_hint, local_disposition_hint
            local = local_disposition_hint(self)
            if local:
                return {'scope':'maintenance:' + input_hash(self.payload['session']), 'mode':'progress',
                        'fingerprint':local['fingerprint']}
            if self._new_work_fence not in (
                    None, 'original_submission_not_verified', 'published_catalog_changed_retry',
                    'model_request_unknown_no_resend', 'model_request_already_claimed',
                    'model_request_not_verified_no_resend'):
                return None
            ordinary = conclusion_page_hint(self)
            if ordinary and (self._new_work_fence in (None, 'original_submission_not_verified')
                    or self._new_work_fence == 'model_request_unknown_no_resend' and self._ordinary_model_scan_available()):
                return {'scope':'maintenance:' + input_hash(self.payload['session']), 'mode':'progress',
                        'fingerprint':ordinary['fingerprint']}
            pipeline = self._knowledge_flow().pipeline_status()
            if pipeline['blocked']:
                return None
            native = pipeline['native']
            items = self._unit_candidates()
            eligible = []
            try:
                self._original_event()
                can_prepare = True
            except ReviewDeferred:
                can_prepare = False
            for item in items:
                if (item['active_other_session'] or item.get('job_session') and item['job_session'] != self.payload['session']
                        or item['state'] != 'active' or item['next_action'] not in ('prepare', 'discover', 'commit', 'receipt')):
                    continue
                if not can_prepare and not item['prepared']:
                    continue
                hold = self._get('background-unit-hold:' + item['unit_id'])
                if hold and hold.get('policy') == UNIT_HOLD_POLICY and hold.get('needs_review') and all(hold.get(k) == item[k] for k in
                        ('revision', 'commit', 'payload_sha256')):
                    continue
                eligible.append([item['unit_id'], item['revision'], item['commit'], item['next_action'],
                                 item['proposal_id'] if item['next_action'] == 'receipt' else None])
            if not native and not eligible:
                return None
            self._budget()
            return {'scope': 'maintenance:' + input_hash(self.payload['session']),
                    'mode': 'native_wait' if self._catalog_retry_wait else 'progress' if eligible and not pipeline['full'] and not pipeline['needs_reconcile'] else 'native_wait' if native else 'progress',
                    'fingerprint': input_hash({'native': sorted(native), 'units': sorted(eligible)})}
        except LockBusy:
            raise
        except Exception:
            return None

    def _continue(self):
        """Continue the active owner only, without periodic global upkeep."""
        deferred, reason = False, 'maintenance_completed'
        unit_stage = None
        try:
            self._guard('continuation_scan')
            from .background_conclusions import process_local_dispositions
            local = process_local_dispositions(self)
            self._local_disposition_items.extend(local['items'])
            if local['remaining']:
                return {'status':'deferred', 'reason':'local_conclusions_continue',
                        'items':self._local_disposition_items, 'continuation':self._continuation_hint()}
            self._budget()
            self._recover(owner_only=True)
            unit_stage = 'continuation_unit_batch'
            deferred, reason = self._unit_batch()
            unit_stage = None
            # Own ordinary submissions may finish tags; never reopen bodies or
            # semantic work and never write another session's proposal here.
            with self.state.db() as db:
                native = [row[0] for row in db.execute(
                    "SELECT p.id FROM proposals p JOIN jobs j ON j.id=p.job_id "
                    "WHERE p.state='tags_pending' AND j.session=? AND j.current_proposal=p.id",
                    (self.payload['session'],))]
            for pid in native[:3]:
                if self._new_work_fence == 'original_submission_not_verified':
                    self._new_work_fence = None
                self._guard('native_write')
                checked = self._knowledge_flow().sync_tags(pid)
                deferred |= checked.get('state') != 'verified'
            self._new_work_fence = self._unresolved_reason()
            if (self._new_work_fence is None or self._new_work_fence == 'model_request_unknown_no_resend'
                    and self._ordinary_model_scan_available()):
                from .background_conclusions import conclusion_page_hint
                if conclusion_page_hint(self):
                    self._new_work_fence = None
                    deferred |= self._ordinary_jobs()
                    self._new_work_fence = self._new_work_fence or self._unresolved_reason()
            if self._new_work_fence:
                deferred, reason = True, self._new_work_fence
        except LockBusy:
            raise
        except Exception as exc:
            deferred = True
            reason = str(exc) if isinstance(exc, ReviewDeferred) else 'unit_processing_requires_review'
            self._new_work_fence = reason
            if unit_stage and not isinstance(exc, ReviewDeferred):
                try:
                    self._record_unit_failure({}, exc, stage=unit_stage)
                except Exception:
                    pass
        return self._scan_result(deferred, reason)

    def _scan_result(self, deferred, reason, *, blocked=False):
        from .background_conclusions import SCOPED_MAINTENANCE_COMPLETE

        result = {'status': 'blocked' if blocked else 'deferred' if deferred else 'completed',
                  'reason': reason[:160]}
        items = self._local_disposition_items + self._conclusion_scan_items
        if items:
            result['items'] = items
        if blocked:
            return result
        hint = self._continuation_hint()
        if hint:
            return result | {'status': 'deferred', 'continuation': hint}
        run_id = self.payload.get('_system_run', {}).get('run_id')
        if run_id and reason in ('maintenance_completed', 'model_request_unknown_no_resend',
                                 'saved_conclusions_require_review'):
            page = self._get('background-conclusions:page:' + run_id)
            if (page and page['done'] and page.get('retained_count') and page.get('unsettled') is False
                    and not self._unresolved_reason(include_models=False, allow_pipeline=True)
                    and (reason != 'model_request_unknown_no_resend' or self._ordinary_model_scan_available())):
                return result | {'status': 'completed', 'reason': SCOPED_MAINTENANCE_COMPLETE}
        return result

    def _catalog_check(self):
        self._guard('source_read')
        checks = FeedChecks(self.state)
        claim = checks.claim(self.payload['session'])
        if claim['decision'] == 'already_checked_today':
            return 'already_checked_today'
        if claim['decision'] != 'claimed':
            raise ReviewDeferred('catalog_check_in_progress')
        try:
            self._guard('source_read')
            if isinstance(self.source, GitHubSource):
                self.source.guard = self._guard
            snapshot = self.source.snapshot()
            if not isinstance(snapshot, dict) or set(snapshot) != {'commit', 'catalog', 'manifest', 'report_map'}:
                raise SourceUnavailable('catalog_snapshot_invalid')
            # Both existing coordinators must independently validate the same
            # pinned snapshot before the daily observation can be marked done.
            self._guard('catalog_write')
            self.feed.inspect(snapshot['catalog'], snapshot['commit'], limit=3)
            self._guard('catalog_write')
            self.units.inspect(snapshot['manifest'], snapshot['catalog'], snapshot['report_map'], snapshot['commit'], limit=3)
            self._guard('catalog_write')
            dispatch_check(self.state, 'complete', {'session': self.payload['session'], 'nonce': claim['nonce'],
                                                  'commit': snapshot['commit']})
            return 'checked'
        except Exception:
            try:
                checks.fail(self.payload['session'], claim['nonce'], 'background_catalog_check_incomplete')
            except Exception:
                pass
            raise

    def _original_event(self):
        event = self.state.get_event(self.payload['event_id'])
        if not event or any(event[key] != self.payload[key] for key in ('session', 'turn', 'kind')):
            raise ReviewDeferred('trigger_event_identity_mismatch')
        if event['kind'] == 'UserPromptSubmit':
            return event
        with self.state.db() as db:
            row = db.execute("SELECT id FROM events WHERE session=? AND turn=? AND kind='UserPromptSubmit' "
                             'ORDER BY created DESC,id DESC LIMIT 1', (event['session'], event['turn'])).fetchone()
        if not row:
            raise ReviewDeferred('original_user_event_required')
        return self.state.get_event(row[0])

    def _current_unit(self, uid):
        # Do not use a stale pending view after any network/model operation.
        with self.state.db() as db:
            registry = self.units._load(db)
            if not registry or uid not in registry['rows']:
                raise ReviewDeferred('unit_identity_changed')
            row = registry['rows'][uid]
            prepared = row.get('prepared')
            if prepared:
                job = self.state.get_job(prepared['job_id'])
                if not job or job['closed'] is not None:
                    # verified proposals close their jobs before unit receipt.
                    if job and job['stage'] == 'verified':
                        return registry, row
                    raise ReviewDeferred('unit_prepared_job_unavailable')
                if job['session'] != self.payload['session']:
                    raise ReviewDeferred('skip_active_other_session')
            return registry, row

    def _unit_guard(self, item):
        self._guard('unit_write')
        registry, row = self._current_unit(item['unit_id'])
        if (row['descriptor']['revision'] != item['revision'] or row['source_commit'] != item['commit']
                or row['descriptor']['payload_sha256'] != item['payload_sha256']):
            raise ReviewDeferred('unit_revision_changed')
        return registry, row

    def _complete(self, item, proposal_id):
        self._guard('unit_receipt')
        return complete_unit(self._knowledge_flow(), self.units, {
            'unit_id': item['unit_id'], 'revision': item['revision'], 'commit': item['commit'], 'proposal_id': proposal_id})

    def _unit(self, item):
        action = item['next_action']
        if action in ('skip_active', 'blocked', 'review_existing', 'retry-not-sent'):
            raise ReviewDeferred('skip_active_other_session' if action == 'skip_active' else 'unit_requires_manual_review')
        if action in ('reconcile', 'receipt', 'sync-tags'):
            self.recovering = True
            try:
                checked = self._knowledge_flow().reconcile(item['proposal_id'])
            finally:
                self.recovering = False
            if checked.get('state') == 'tags_pending':
                self._unit_guard(item)
                checked = self._knowledge_flow().sync_tags(item['proposal_id'])
            if checked.get('state') != 'verified':
                raise ReviewDeferred('original_submission_not_verified')
            self._complete(item, item['proposal_id'])
            return
        registry, row = self._unit_guard(item)
        event = None
        legacy_tags = None
        audit_key = 'background-unit-review:' + input_hash([item['unit_id'], item['revision'], item['commit']])
        if row.get('prepared'):
            audit = self._get(audit_key)
            if not audit or audit.get('unit_payload_sha256') != item['payload_sha256']:
                raise ReviewDeferred('existing_prepare_requires_original_review_receipt')
            if audit.get('acceptance') == 'trusted_published':
                if (row['prepared'].get('acceptance') != 'trusted_published'
                        or row['prepared'].get('reviewed') is not False
                        or audit.get('manifest_sha256') != row['prepared']['manifest_sha256']
                        or audit.get('input_sha256') != input_hash({key: audit[key] for key in
                            ('unit_payload_sha256', 'manifest_sha256', 'acceptance', 'event_id', 'session', 'turn')})):
                    raise ReviewDeferred('existing_prepare_review_hash_mismatch')
            else:
                # Legacy prepared units retain their actual original model
                # receipt and user identity; never synthesize a replacement.
                model_receipt = self._get(review_key(audit.get('input_sha256', ''), QUALITY_MODEL))
                if (not model_receipt or model_receipt.get('state') != 'completed'
                    or model_receipt.get('input_sha256') != audit.get('input_sha256')
                    or not isinstance(model_receipt.get('result'), dict)
                    or input_hash(model_receipt['result']) != model_receipt.get('result_sha256')
                    or model_receipt['result_sha256'] != audit.get('model_result_sha256')):
                    raise ReviewDeferred('existing_prepare_review_hash_mismatch')
                with self.state.db() as db:
                    if not receipt_matches(db, review_key(audit['input_sha256'], QUALITY_MODEL), model_receipt,
                            role='published_unit', slot=QUALITY_MODEL, digest=audit['input_sha256'], audit=audit):
                        raise ReviewDeferred('existing_prepare_review_hash_mismatch')
                validate_review(model_receipt['result'], audit['input_sha256'])
                legacy_tags = model_receipt['result']['tags']
            event = self.state.get_event(row['prepared']['event_id'])
            if (not event or event['kind'] != 'UserPromptSubmit' or event['id'] != audit.get('event_id')
                    or event['session'] != audit.get('session') or event['turn'] != audit.get('turn')
                    or event['session'] != self.payload['session']):
                raise ReviewDeferred('original_user_event_required')
            if action == 'commit':
                self._unit_guard(item)
                self._budget()
                checked = self._knowledge_flow().commit(item['proposal_id'], allow_model_cost=True)
                if checked.get('state') != 'verified':
                    if self._known_pending(item['proposal_id']):
                        return
                    raise ReviewDeferred('original_submission_not_verified')
                self._complete(item, item['proposal_id'])
                return
        if event is None:
            event = self._original_event()
        subject = read_published_unit(self.source, item, guard=self._guard)
        self._guard('native_read')
        flow = self._knowledge_flow()
        discovery = flow.discover(item.get('knowledge_base_id', registry['knowledge_base_id']), subject['unit']['title'],
                                  published_unit={key: item[key] for key in ('unit_id', 'revision', 'commit')})
        pipeline = flow.pipeline_status()
        if pipeline['blocked'] or pipeline['full'] or pipeline['needs_reconcile']:
            raise ReviewDeferred('original_submission_not_verified')
        binding = row.get('current_binding') or row.get('binding')
        self._published_duplicates(flow, discovery, subject['unit'], binding,
            published_unit={key: item[key] for key in ('unit_id', 'revision', 'commit')})
        # Existing topic names present in the result can be reused without
        # reclassifying its research. Otherwise use one neutral carrier tag.
        text = ' '.join(subject['unit'][key] for key in ('title', 'question', 'statement', 'scope'))
        tags = [tag['name'] for tag in discovery['existing_tags'] if tag['name'] in text][:3] or ['研究成果']
        self._unit_guard(item)
        if row.get('prepared'):
            # Reuse exact old prepared bytes/tags when a crash preceded propose.
            # Manual/model-reviewed prepares must keep their original identity.
            tags = legacy_tags or row['prepared']['tags']
        prepared = self.units.prepare(item['unit_id'], item['revision'], item['commit'], subject['unit'],
                                      legacy_tags is not None, event['session'], event['turn'], tags, event['id'],
                                      acceptance='manual_review' if legacy_tags is not None else 'trusted_published')
        if not row.get('prepared'):
            audit = {'unit_payload_sha256': item['payload_sha256'], 'manifest_sha256': prepared['manifest_sha256'],
                     'acceptance': 'trusted_published', 'event_id': event['id'],
                     'session': event['session'], 'turn': event['turn']}
            self._put(audit_key, {**audit, 'input_sha256': input_hash(audit), 'received_at': self.state.clock()})
        self._unit_guard(item)
        proposal = flow.propose(prepared['job_id'], discovery['id'], prepared['manifest'],
                                decision=prepared['decision'], reason='Receive accepted fixed-commit published unit; reference only',
                                reviewed_ids=[candidate['id'] for candidate in discovery['catalog']],
                                expected_version=prepared['expected_version'])
        self._unit_guard(item)
        self._budget()
        checked = flow.commit(proposal['id'], allow_model_cost=True)
        if checked.get('state') != 'verified':
            if self._known_pending(proposal['id']):
                return
            raise ReviewDeferred('original_submission_not_verified')
        self._complete(item, proposal['id'])

    def _known_pending(self, pid):
        pipeline = self._knowledge_flow().pipeline_status()
        return not pipeline['blocked'] and any(row[0] == pid for row in pipeline['native'])

    def _published_duplicates(self, flow, discovery, unit, binding, *, published_unit):
        """Check stable identity and relevant candidates without model research."""
        from .background_duplicates import _keyword_ids, _snapshot, MAX_ORIGINALS, MAX_ORIGINAL_BYTES
        from .flow_state import redact
        from .published_units import PROJECT, _record_id
        from .records import record_identity, RecordError, RecordStore
        catalog = {item['id']: item for item in discovery['catalog']}
        target = (PROJECT, _record_id(unit['unit_id']))
        expected = binding['document_id'] if binding else None
        pipeline = flow.pipeline_status()
        unrelated_unknown = {entry[2] for entry in pipeline.get('isolated', []) if entry[2] and entry[2] != expected}
        required = set(_keyword_ids(discovery['keyword_candidates'])) - unrelated_unknown
        required.update(item['id'] for item in discovery['catalog'] if item['title'] == unit['title'] and item['id'] not in unrelated_unknown)
        if expected:
            required.add(expected)
        for registered in discovery['registered_identities']:
            if registered['identity'] == RecordStore._key(*target):
                if not expected or registered['document'] != expected:
                    raise ReviewDeferred('unit_duplicate_identity_requires_review')
        if not required <= catalog.keys() or len(required) > MAX_ORIGINALS:
            raise ReviewDeferred('duplicate_required_identity_outside_bound')
        kb = _snapshot(self, flow, discovery, self._guard, published_unit=published_unit)
        size = 0
        for did in sorted(required):
            self._guard('native_read')
            original = flow.client.read_original(did)
            content = original.get('content')
            if (not isinstance(content, str) or original.get('updated_at') != catalog[did]['updated_at']
                    or original.get('knowledge_base_id') != kb or redact(content) != content):
                raise ReviewDeferred('duplicate_original_version_changed_or_sensitive')
            size += len(content.encode('utf8'))
            if size > MAX_ORIGINAL_BYTES:
                raise ReviewDeferred('duplicate_originals_exceed_bound')
            try:
                identity = record_identity(content)
            except RecordError:
                raise ReviewDeferred('unit_duplicate_identity_requires_review') from None
            if did == expected:
                if identity != target or original['updated_at'] != binding['version']:
                    raise ReviewDeferred('unit_duplicate_identity_requires_review')
            elif identity == target:
                raise ReviewDeferred('unit_duplicate_identity_requires_review')
        _snapshot(self, flow, discovery, self._guard, published_unit=published_unit)

    def _ordinary_jobs(self, *, recovery_only=False):
        self._drain_checkpoint()
        try:
            from .background_conclusions import process_conclusions
        except ImportError:
            pass
        else:
            deferred = process_conclusions(self, recovery_only=recovery_only)
            if not recovery_only and self._new_work_fence == 'model_request_unknown_no_resend':
                # A page can contain held and independent items. Continue its
                # bounded cursor; every next item must establish its own proof.
                owner = self.payload.get('_system_run', {}).get('run_id') or self.payload.get('event_id')
                key = 'background-conclusions:page:' + owner if owner else None
                page = self._get(key) if key else None
                if page and not page.get('done'):
                    self._put(key, dict(page, continuable=True))
            return deferred
        if recovery_only:
            return bool(self._unresolved_reason())
        deferred = False
        examined = 0
        for job in self.state.pending():
            if job['id'].startswith('job-unit-') or job['stage'] in UNCERTAIN or job['current_proposal']:
                continue
            from .turn_completion import ready_turn
            stopped = ready_turn(self.state, job['session'], job['turn'])
            if not stopped:
                continue
            if examined == 3:
                deferred = True
                break
            examined += 1
            event = self.state.get_event(job['event_id']) if job['event_id'] else None
            self._guard('job_write')
            if event and event['state'] in ('casual', 'no_capture'):
                self.state.finish(job['id'], 'no_capture', reason='Explicit original no-capture classification')
                continue
            if not job['summary'].strip() or not job['evidence']:
                deferred = True
                continue
            # A saved job can contain private or otherwise unapproved material.
            # A deliberate public-summary attestation must precede external
            # semantic review; references alone do not authorize private export.
            if not any(isinstance(e, dict) and e.get('classification') == 'public_summary'
                       and e.get('complete') is True for e in job['evidence']):
                deferred = True
                continue
            # Only summaries deliberately saved by the foreground Agent are
            # input. No prompt excerpts, transcript paths or chat read happens.
            subject = {'kind': 'saved_conclusion', 'summary': job['summary'], 'evidence': job['evidence'],
                       'instruction': 'No new formal record is authorized by classification alone.'}
            reviewed = self.model.review(subject, guard=self._guard)
            self._guard('job_write')
            current = self.state.get_job(job['id'])
            if not current or current['closed'] is not None or any(current[k] != job[k]
                    for k in ('summary', 'evidence', 'stage', 'current_proposal')):
                raise ReviewDeferred('saved_conclusion_changed')
            if reviewed['decision'] == 'no_value':
                self.state.finish(job['id'], 'no_capture', reason=reviewed['reason'])
            else:
                # Procedures, rules, private material and substantive facts
                # require their own carrier/evidence review; never auto-create.
                deferred = True
        return deferred

    def _finish_retained_scan(self, intent):
        """Only summarize original ineligible jobs; no source/model/native work."""
        from .background_conclusions import retained_scan_plan
        self._guard('job_scan')
        with self.state.db() as db:
            row = db.execute('SELECT trigger,gate_fingerprint FROM system_task_runs WHERE run_id=?',
                (self.payload['_system_run']['run_id'],)).fetchone()
        plan = retained_scan_plan(self.state, json.loads(row['trigger'] or '{}')) if row else None
        if (not plan or plan['fingerprint'] != intent.get('fingerprint')
                or row['gate_fingerprint'] != 'retained-scan:' + plan['fingerprint']):
            return {'status':'deferred','reason':'retained_scan_original_changed'}
        unresolved = self._unresolved_reason()
        if unresolved:
            return {'status':'deferred','reason':unresolved}
        entries = configured_entries(self.runtime)
        local = SkillSync(self.runtime.work_root / 'skill-sync', entries).local()
        if any(item['status'] != 'verified_local' for item in local['items']):
            return {'status':'deferred','reason':'local_maintenance_requires_review'}
        self._guard('job_scan')
        self._put('background-conclusions:scan:' + self.payload['_system_run']['run_id'],
            {'items':plan['items'],'eligible_pending':False,'checked_at':self.state.clock(),
             'mode':'original_retained_scan_summary'})
        result = {'status':'completed','reason':'maintenance_scan_completed_retained_items',
                  'stage':'本轮扫描已完成，原待办保留且未入库','items':plan['items']}
        self._put('system-scheduler:result:' + self.payload['_system_run']['run_id'], result)
        return result

    def __call__(self, payload):
        if (not isinstance(payload, dict) or set(payload) - {'id', 'event_id', 'session', 'turn', 'kind', '_background_recovery', '_background_continuation', '_system_run', '_system_dispatch_key'}
                or any(not isinstance(payload.get(k), str) or not payload[k] or len(payload[k]) > 200
                       for k in ('event_id', 'session', 'kind')) or not isinstance(payload.get('turn'), str)
                or len(payload['turn']) > 200):
            return {'status': 'failed', 'reason': 'maintenance_event_invalid'}
        self.payload = payload
        event = self.state.get_event(payload['event_id'])
        if not event or any(event[k] != payload[k] for k in ('session', 'turn', 'kind')):
            return {'status': 'failed', 'reason': 'maintenance_event_identity_mismatch'}
        marker = payload.get('_background_recovery')
        continuation = payload.get('_background_continuation')
        owner_keys = (payload['event_id'], 'backfill:' + payload['event_id'])
        if '_system_dispatch_key' in payload and '_system_run' not in payload:
            return {'status': 'failed', 'reason': 'maintenance_system_run_invalid'}
        if '_system_run' in payload:
            from .system_scheduler import validate_system_run
            if not validate_system_run(self.state, payload):
                return {'status': 'failed', 'reason': 'maintenance_system_run_invalid'}
            owner_keys += (payload['_system_run']['queue_key'],)
        self.model.native_run_scope = payload.get('_system_run')
        if continuation is not None and (marker is not None or not isinstance(continuation, dict)
                or set(continuation) != {'key', 'scope', 'mode'} or continuation.get('key') not in owner_keys
                or continuation.get('scope') != 'maintenance:' + input_hash(payload['session'])
                or continuation.get('mode') not in ('progress', 'native_wait')):
            return {'status': 'failed', 'reason': 'maintenance_continuation_marker_invalid'}
        if marker is not None and (not isinstance(marker, dict)
                or set(marker) != {'key', 'previous_status', 'action'}
                or marker.get('key') not in owner_keys or marker.get('previous_status') != 'running'
                or marker.get('action') != 'reconcile'):
            return {'status': 'failed', 'reason': 'maintenance_recovery_marker_invalid'}
        self.flow = None
        self.recovering = False
        self._active_subject_session = None
        self._new_work_fence = None
        self._continuation_stopped = False
        self._catalog_retry_wait = False
        self._conclusion_scan_items = []
        self._local_disposition_items = []
        from .retained_closure import PREFIX, _get, consume
        if '_system_run' not in payload and _get(self.state, PREFIX + 'plan:' + payload['event_id']):
            return consume(self, recovery_only=marker is not None)
        if '_system_run' in payload and marker is None and continuation is None:
            intent = self._get('knowledge-maintenance:retained-scan-recovery:' + payload['_system_run']['run_id'])
            if intent:
                return self._finish_retained_scan(intent)
        if continuation is not None:
            return self._continue()
        if marker is not None:
            # A process death may have happened after any request. A recovering
            # queue item is therefore readback-only. Once the original owner's
            # exact receipt was recovered, a separate continuation may finish
            # it or original-event-authorized pending work after a short lock.
            try:
                unresolved = self._recover(owner_only=True)
                result = {'status': 'deferred' if unresolved else 'completed',
                          'reason': 'original_receipts_require_review' if unresolved else 'recovery_readonly_completed'}
                # The original event remains the authorization when a short
                # local lock happened before any native intent. The hint checks
                # authoritative uncertainty/owner/receipt state first, so this
                # read-only pass never assumes an unknown request was unsent.
                hint = self._continuation_hint()
                if hint:
                    result.update(status='deferred', continuation=hint, recovery_continuation=True)
                return result
            except LockBusy:
                raise
            except Exception:
                unresolved = True
            return {'status': 'deferred' if unresolved else 'completed',
                    'reason': 'original_receipts_require_review' if unresolved else 'recovery_readonly_completed'}
        try:
            self._guard('local_disposition')
            from .background_conclusions import process_local_dispositions
            local_dispositions = process_local_dispositions(self)
            self._local_disposition_items.extend(local_dispositions['items'])
            if local_dispositions['remaining']:
                return {'status':'deferred','reason':'local_conclusions_continue',
                        'items':self._local_disposition_items,'continuation':self._continuation_hint()}
        except ReviewDeferred as exc:
            return {'status':'deferred','reason':str(exc)}
        local = self._local_checks()
        deferred, reason = False, 'maintenance_completed'
        try:
            self._recover()
        except LockBusy:
            raise
        except Exception:
            deferred, reason = True, 'original_receipts_require_review'
            self._new_work_fence = reason
        try:
            self._catalog_check()
        except SourceUnavailable as exc:
            # These exceptions are our small public reason codes, not remote
            # response bodies. Keep local checks/ordinary jobs independent.
            reason = str(exc)
            deferred = True
            blocked = reason.startswith('github_credential')
        except LockBusy:
            raise
        except Exception:
            reason, deferred, blocked = 'catalog_check_deferred', True, False
        else:
            blocked = False
        if not blocked:
            try:
                unit_deferred, unit_reason = self._unit_batch()
                deferred |= unit_deferred
                if unit_deferred:
                    reason = unit_reason
            except LockBusy:
                raise
            except Exception as exc:
                deferred = True
                reason = str(exc) if isinstance(exc, ReviewDeferred) else 'unit_processing_requires_review'
                self._new_work_fence = reason
                if not isinstance(exc, ReviewDeferred):
                    try:
                        self._record_unit_failure({}, exc, stage='maintenance_unit_batch')
                    except Exception:
                        pass
        try:
            self._new_work_fence = self._new_work_fence or self._unresolved_reason()
            self._guard('job_scan')
            if (self._new_work_fence == 'original_submission_not_verified'
                    or self._new_work_fence == 'model_request_unknown_no_resend' and self._ordinary_model_scan_available()):
                # Each ordinary item re-proves public source/identity separation;
                # unknown originals are read back only, never re-submitted.
                self._new_work_fence = None
                deferred |= self._ordinary_jobs()
                self._new_work_fence = self._new_work_fence or self._unresolved_reason()
                if self._new_work_fence:
                    deferred, reason = True, self._new_work_fence
            elif self._new_work_fence:
                deferred, reason = True, self._new_work_fence
            elif self._ordinary_jobs():
                deferred = True
                if reason == 'maintenance_completed':
                    reason = 'saved_conclusions_require_review'
        except LockBusy:
            raise
        except Exception as exc:
            deferred = True
            if reason == 'maintenance_completed':
                reason = 'saved_conclusions_deferred'
            try:
                self._record_unit_failure({}, exc, stage='saved_conclusions_scan')
            except Exception:
                pass
        if local['skills'] == 'needs_review' or local['memory'] == 'needs_review':
            deferred = True
            if reason == 'maintenance_completed':
                reason = 'local_maintenance_requires_review'
        return self._scan_result(deferred, reason, blocked=blocked)
