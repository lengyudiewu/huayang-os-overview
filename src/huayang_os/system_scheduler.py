"""Durable application-level scheduling; BackgroundTasks remains the consumer.

Registration cites one real authorization event. A periodic run is a durable
reference to that event, never an invented chat event or a replacement receipt.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager, nullcontext
from copy import copy
from datetime import datetime

import json
import hashlib
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
import traceback
from uuid import uuid4

from .background_model_receipts import (legacy_closure_is_valid, rsi_analysis_closure_is_valid, is_ended_consumer,
                                      close_rsi_analysis_wait, ReceiptClosureError)
from .background_model import ModelReview, ended_selection_recovery_fingerprint, input_hash, native_review_wait_identity
from .background_conclusions import SCOPED_MAINTENANCE_COMPLETE
from .background_tasks import BackgroundPayloadTooLarge, encode_background_payload
from .flow_state import canonical
from .knowledge_lock import writer_lock, shared_database_lock
from .locking import LockBusy


TASK_ID = 'knowledge-maintenance'
_LOG = logging.getLogger(__name__)
_STOPPED = frozenset(('paused', 'cancelled', 'disabled', 'stopped'))
_CONTROL_BLOCKED = frozenset(('background_maintenance_paused', 'background_maintenance_not_enabled',
                            'model_dispatch_paused_not_sent'))
_BUDGET_BLOCKED = frozenset(('budget_or_token_plan_unavailable', 'approved_quality_model_route_unavailable',
                           'approved_model_route_preflight_unavailable'))
_UNKNOWN = frozenset(('original_receipts_require_review', 'original_submission_not_verified',
    'model_request_unknown', 'model_request_closed_no_resend', 'model_receipt_unknown', 'continuation_stalled_requires_review',
    'invalid_handler_result', 'handler_error', 'native_review_pending',
    'research_initialization_requires_review', 'research_business_receipt_requires_review'))
_NATIVE_REVIEW_TASKS = frozenset((TASK_ID, 'knowledge-organization', 'knowledge-health', 'research-disposition'))
_NATIVE_REVIEW_WAIT = frozenset(('native_review_pending', 'model_request_unknown_no_resend',
    'health_recovery_pending', 'organization_progress', 'continuation_stalled_requires_review'))
_LOCAL_MAINTENANCE_WAIT = 'local_maintenance_requires_review'
_MAINTENANCE_TRIGGER_VERSION = 'maintenance-scoped-round-v2'
_REQUEST_PREFIX = 'system-scheduler:request:'
_MANUAL_REQUEST_SECONDS = 24 * 60 * 60


def _run_payload(task_id, run_id, definition, options):
    payload = dict(definition, _system_run={'task_id': task_id, 'run_id': run_id, 'queue_key': 'system:' + run_id})
    if options is not None:
        payload['task_options'] = options
    return payload


def validate_system_run(state, payload):
    """Prove exact queue payload and key against the persistent registration/run."""
    if not isinstance(payload, dict):
        return False
    marker = payload.get('_system_run')
    if (not isinstance(marker, dict) or set(marker) != {'task_id', 'run_id', 'queue_key'}
            or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}', str(marker.get('task_id', '')))
            or payload.get('_system_dispatch_key') != marker.get('queue_key')
            or any(not isinstance(value, str) or not value or len(value) > 200 for value in marker.values())):
        return False
    original = {key: value for key, value in payload.items()
                if key not in ('_background_recovery', '_background_continuation', '_system_dispatch_key')}
    try:
        with state.db() as db:
            row = db.execute('''SELECT r.payload,r.queue_key,t.event_id FROM system_task_runs r
                JOIN system_tasks t ON t.task_id=r.task_id WHERE r.run_id=? AND r.task_id=?''',
                (marker['run_id'], marker['task_id'])).fetchone()
        return bool(row and row['queue_key'] == marker['queue_key']
                    and row['event_id'] == payload.get('event_id') and row['payload'] == canonical(original))
    except LockBusy:
        # Contention cannot disprove a persistent run identity. Preserve the
        # original queue row for BackgroundTasks' receipt recovery and backoff.
        raise
    except Exception:
        return False


def report_system_progress(state, payload, *, stage, completed=None, total=None):
    """Persist bounded executor progress against this exact authorized run."""
    if not validate_system_run(state, payload) or not isinstance(stage, str) or not stage or len(stage) > 100:
        raise ValueError('invalid system run progress')
    result = {'status': 'running', 'stage': stage, 'progress_at': state.clock()}
    if completed is not None:
        if (type(completed) is not int or completed < 0
                or total is not None and (type(total) is not int or total < completed)):
            raise ValueError('invalid system run progress count')
        result['progress'] = {'completed': completed, 'total': total}
    elif total is not None:
        raise ValueError('system run progress requires a processed count')
    run_id = payload['_system_run']['run_id']
    with state.db() as db:
        db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
            ('system-scheduler:result:' + run_id, canonical(result)))
        db.execute("UPDATE system_task_runs SET result=?,updated=? WHERE run_id=? AND status IN ('queued','running')",
                   (canonical(result), state.clock(), run_id))
    return result


class SystemScheduler:
    """Registered independent task queues, with durable runs and bounded retries."""
    def __init__(self, queue, state, *, authorizing_event_id=None, interval_seconds=300,
                 poll_seconds=2, retry_limit=3, conclusion_runtime=None):
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float))
                or not math.isfinite(interval_seconds) or interval_seconds <= 0
                or isinstance(poll_seconds, bool) or not isinstance(poll_seconds, (int, float))
                or not math.isfinite(poll_seconds) or poll_seconds <= 0
                or type(retry_limit) is not int or not 1 <= retry_limit <= 10):
            raise ValueError('invalid system scheduler configuration')
        self.queue, self.state = queue, state
        self.conclusion_runtime = conclusion_runtime
        self._queues = {TASK_ID: queue}
        self._recovery_hints = {}
        self.interval_seconds, self.poll_seconds, self.retry_limit = interval_seconds, poll_seconds, retry_limit
        self._stop = threading.Event()
        self._thread = None
        self._thread_lock = threading.Lock()
        self._research_preflight_lock = threading.Lock()
        self._research_preflight_thread = None
        self._research_preflight_seen = set()
        self._local_maintenance_probe_lock = threading.Lock()
        self._local_maintenance_probe_context = threading.local()
        self._local_maintenance_last_probe = None
        self._service_state = 'stopped'
        self._status_snapshot = None
        self._status_refresh_failed = False
        self._feedback_expiry = None
        self._feedback_expiry_due = 0
        with state.db() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS system_tasks (
                    task_id TEXT PRIMARY KEY, name TEXT NOT NULL, event_id TEXT NOT NULL,
                    event_payload TEXT NOT NULL, interval_seconds REAL NOT NULL,
                    next_run_at REAL, last_run_at REAL, last_result TEXT,
                    active_run_id TEXT, status TEXT NOT NULL DEFAULT 'ready');
                CREATE TABLE IF NOT EXISTS system_task_runs (
                    run_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, queue_key TEXT UNIQUE NOT NULL,
                    payload TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL,
                    updated REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    receipt_updated REAL, retry_at REAL, result TEXT, trigger TEXT);
                CREATE TABLE IF NOT EXISTS system_queue_receipts (
                    task_key TEXT PRIMARY KEY, receipt_updated REAL, fingerprint TEXT,
                    attempts INTEGER NOT NULL, retry_at REAL, status TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS system_manual_requests (
                    task_id TEXT NOT NULL, request_id TEXT NOT NULL, intent_hash TEXT NOT NULL,
                    run_id TEXT NOT NULL, accepted_at REAL NOT NULL, PRIMARY KEY (task_id, request_id));
                CREATE INDEX IF NOT EXISTS system_manual_requests_by_age
                    ON system_manual_requests(accepted_at);
            ''')
            if 'trigger' not in {row[1] for row in db.execute('PRAGMA table_info(system_task_runs)')}:
                db.execute('ALTER TABLE system_task_runs ADD COLUMN trigger TEXT')
            for table in ('system_task_runs', 'system_queue_receipts'):
                if 'gate_fingerprint' not in {row[1] for row in db.execute('PRAGMA table_info(' + table + ')')}:
                    db.execute('ALTER TABLE ' + table + ' ADD COLUMN gate_fingerprint TEXT')
        if authorizing_event_id is not None:
            self.register(authorizing_event_id)
        if queue.directory == state.directory / 'background':
            from .maintenance_notifications import coalesce_maintenance_wakes, acknowledge_maintenance_wake
            queue._wake_coalescer = lambda before, protected: coalesce_maintenance_wakes(
                state, queue, lambda: self._trigger(state.clock()), retry_before=before, protected=protected)
            queue._wake_observer = lambda plan, payload, result: acknowledge_maintenance_wake(
                state, queue, lambda: self._trigger(state.clock()), plan, payload, result)
            queue._wake_coalescing_day = lambda: int((state.clock() + 28800) // 86400)

    def add_handler(self, task_id, handler, *, recovery_hint=None):
        """Bind an executor without authorizing or scheduling any model work."""
        from .background_tasks import BackgroundTasks
        if not isinstance(task_id, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}', task_id):
            raise ValueError('invalid system task identity')
        if task_id in self._queues or not callable(handler):
            raise ValueError('system task handler already bound or invalid')
        if recovery_hint is not None:
            if task_id != 'engineering-rsi' or not callable(recovery_hint):
                raise ValueError('local recovery hints are restricted to engineering-rsi')
            self._recovery_hints[task_id] = recovery_hint
        self._queues[task_id] = BackgroundTasks(
            self.state.directory / 'system-queues' / task_id, self._record_handler(handler), batch_limit=1)

    def _record_handler(self, handler):
        @self.state.database_wait(20)
        def run(payload):
            if not validate_system_run(self.state, payload):
                return {'status': 'blocked', 'reason': 'system_run_identity_mismatch'}
            result = handler(payload)
            marker = payload.get('_system_run', {})
            if isinstance(result, dict) and validate_system_run(self.state, payload):
                with self.state.db() as db:
                    prior = db.execute('SELECT value FROM meta WHERE key=?',
                        ('system-scheduler:result:' + marker['run_id'],)).fetchone()
                summary = {key: result[key] for key in ('status', 'reason', 'stage') if isinstance(result.get(key), str)}
                if result.get('display_reason') == 'rsi_local_result_pending':
                    summary['display_reason'] = result['display_reason']
                if marker['task_id'] == 'knowledge-health':
                    from .knowledge_health import public_health_summary
                    if health := public_health_summary(result.get('health_summary')):
                        summary['health_summary'] = health
                if prior:
                    previous = json.loads(prior[0])
                    if isinstance(previous.get('progress_at'), (int, float)):
                        summary['progress_at'] = previous['progress_at']
                    if isinstance(previous.get('progress'), dict):
                        summary['progress'] = previous['progress']
                progress = result.get('progress')
                if (isinstance(progress, dict) and type(progress.get('completed')) is int and progress['completed'] >= 0
                    and (progress.get('total') is None or type(progress['total']) is int and progress['total'] >= progress['completed'])):
                    summary['progress'] = {k: progress.get(k) for k in ('completed','total')}
                items = result.get('items')
                if isinstance(items, list):
                    from .flow_state import redact
                    fields = ('theme','title','purpose','status','conclusion','action','reason','id',
                              'request_id','template_id','phase','task_id')
                    summary['items'] = []
                    for item in items[:50]:
                        if not isinstance(item, dict):
                            continue
                        projection = {k:redact(item[k][:2000]) for k in fields if isinstance(item.get(k), str)}
                        retry_at = item.get('retry_at')
                        if type(retry_at) in (int, float) and math.isfinite(retry_at) and retry_at >= 0:
                            projection['retry_at'] = retry_at
                        summary['items'].append(projection)
                for attempt in range(3):
                    try:
                        with self.state.db() as db:
                            if not validate_system_run(self.state,payload):
                                return result
                            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
                                ('system-scheduler:result:' + marker['run_id'], canonical(summary)))
                        break
                    except sqlite3.OperationalError as exc:
                        code = getattr(exc,'sqlite_errorcode',None)
                        busy = ((code & 255) in (5,6) if type(code) is int else
                                code is None and str(exc) in ('database is locked','database table is locked'))
                        if not busy:
                            raise
                        if attempt == 2:
                            # The handler has already returned; retain its
                            # original queue/receipts for the existing local
                            # reconciliation lane, never claim model-not-sent.
                            raise LockBusy('system_result_database_busy') from None
                        # Retry only this frozen summary after releasing the DB
                        # gate/transaction; never call the business handler here.
                        time.sleep((.05,.15)[attempt])
            return result
        return run

    def register(self, event_id, *, interval_seconds=None, task_id=TASK_ID, name=None, payload=None):
        """Explicit, idempotent registration; never clears an unresolved run."""
        if task_id not in self._queues:
            raise ValueError('system task executor is not bound')
        if name is not None and (not isinstance(name, str) or not name.strip() or len(name)>100):
            raise ValueError('invalid system task name')
        event = self.state.get_event(event_id)
        if (not event or event['kind'] != 'UserPromptSubmit' or not event['session'] or not event['turn']):
            raise ValueError('system scheduler requires an original user authorization event')
        interval = self.interval_seconds if interval_seconds is None else interval_seconds
        if (isinstance(interval, bool) or not isinstance(interval, (int, float))
                or not math.isfinite(interval) or interval <= 0):
            raise ValueError('invalid system scheduler interval')
        options = self._options(payload)
        payload = {key: event[key] for key in ('session', 'turn', 'kind')} | {'event_id': event['id']}
        if options:
            payload['task_options'] = options
        with self.state.db() as db:
            row = db.execute('SELECT * FROM system_tasks WHERE task_id=?', (task_id,)).fetchone()
            if row and row['event_id'] != event_id:
                # Keep all historical run proofs bound to their original event.
                raise ValueError('system task already has an authorization event')
            db.execute('''INSERT INTO system_tasks
                (task_id,name,event_id,event_payload,interval_seconds,next_run_at)
                VALUES (?,?,?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET interval_seconds=excluded.interval_seconds,name=excluded.name,event_payload=excluded.event_payload''',
                (task_id, name or ('知识维护' if task_id == TASK_ID else task_id), event_id, canonical(payload), interval, self.state.clock()))
        return self.status()

    @staticmethod
    def _options(value):
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError('system task options must be a bounded object')
        if any(not isinstance(key, str) or key.startswith('_') or key in
               ('session', 'turn', 'kind', 'event_id') for key in value):
            raise ValueError('reserved system task option')
        encoded = canonical(value)
        if len(encoded) > 8192:
            raise BackgroundPayloadTooLarge('system task options must be a bounded object')
        return json.loads(encoded)

    def request_run(self, task_id, *, payload=None, request_id=None, request_intent=None):
        """Accept one durable trigger, or find an existing client submission."""
        request_key = _REQUEST_PREFIX + task_id
        # A periodic scan owns this same gate briefly. Wait within the existing
        # API recovery deadline instead of failing every concurrent request.
        with shared_database_lock(self.state.directory / 'system-scheduler.lock', timeout=5):
            with self.state.db() as db:
                row = db.execute('SELECT * FROM system_tasks WHERE task_id=?', (task_id,)).fetchone()
                if not row or task_id not in self._queues:
                    raise ValueError('system task is not configured')
                definition = json.loads(row['event_payload'])
                if request_id is not None:
                    cutoff = self.state.clock() - _MANUAL_REQUEST_SECONDS
                    intent_hash = input_hash(request_intent)
                    saved = db.execute('SELECT * FROM system_manual_requests '
                        'WHERE task_id=? AND request_id=? AND accepted_at>=?',
                        (task_id, request_id, cutoff)).fetchone()
                    if saved:
                        if saved['intent_hash'] != intent_hash:
                            raise ValueError('manual request scope differs from the accepted intent')
                        return self._manual_reply(db, task_id, saved['run_id'], definition['session'])
                if row['active_run_id'] or row['status'] in ('needs_attention', 'paused'):
                    raise ValueError('system task already active or requires recovery')
                if db.execute('SELECT 1 FROM meta WHERE key=?', (request_key,)).fetchone():
                    raise ValueError('system task already has an accepted request')
                event = db.execute('SELECT session,turn,kind FROM events WHERE id=?', (row['event_id'],)).fetchone()
                if (not event or definition.get('event_id') != row['event_id'] or event['kind'] != 'UserPromptSubmit'
                        or any(event[key] != definition.get(key) for key in ('session', 'turn', 'kind'))):
                    raise ValueError('system authorization is unavailable')
                if self._control(definition['session'], db=db) != 'running':
                    raise ValueError('system task is paused')
                options = self._options(payload() if callable(payload) else payload)
                accepted_at = self.state.clock()
                run_id = 'system-run-' + uuid4().hex
                encode_background_payload(_run_payload(task_id, run_id, definition, options))
                db.execute('INSERT INTO meta VALUES (?,?)', (request_key, canonical({
                    '_system_run_id': run_id, 'accepted_at': accepted_at, 'options': options})))
                if request_id is not None:
                    db.execute('DELETE FROM system_manual_requests WHERE accepted_at<?', (cutoff,))
                    db.execute('INSERT INTO system_manual_requests VALUES (?,?,?,?,?)',
                               (task_id, request_id, intent_hash, run_id, accepted_at))
                db.execute("UPDATE system_tasks SET status='ready',next_run_at=? WHERE task_id=?",
                           (accepted_at, task_id))
            reply = {'task_id': task_id, 'run_id': run_id, 'status': 'accepted'}
            try:
                self._tick_task(dict(row) | {'status': 'ready', 'next_run_at': accepted_at})
            except Exception as exc:
                # Dispatch is a fast path. The scheduler owns recovery after
                # acceptance, including a failure between intent and enqueue.
                _LOG.warning('Accepted manual run %s dispatch deferred (%s)', run_id, type(exc).__name__)
            try:
                with self.state.db() as db:
                    reply = self._manual_reply(db, task_id, run_id, definition['session'])
            except Exception:
                pass  # The durable acceptance is already known.
            return reply

    def _manual_reply(self, db, task_id, run_id, session):
        reply = {'task_id': task_id, 'run_id': run_id, 'status': 'accepted'}
        run = db.execute('SELECT status FROM system_task_runs WHERE task_id=? AND run_id=?',
                         (task_id, run_id)).fetchone()
        if run and run['status'] != 'accepted':
            reply['status'] = 'queued'
        elif self._control(session, db=db) != 'running':
            reply['waiting_for'] = 'maintenance_resume'
        else:
            row = db.execute('SELECT value FROM meta WHERE key=?', (_REQUEST_PREFIX + task_id,)).fetchone()
            marker = json.loads(row[0]) if row else {}
            if marker.get('_system_run_id') == run_id and (waiting := marker.get('waiting_for')):
                reply['waiting_for'] = waiting
        return reply

    @staticmethod
    def _retry_fingerprint(queue_key, receipt):
        return 'retry:' + hashlib.sha256(canonical([queue_key] +
            [receipt.get(key) for key in ('status','reason','updated','reconcile')]).encode()).hexdigest()

    @staticmethod
    def _health_original_recovery(task_id, receipt):
        # A sticky queue recovery marker is an instruction to reconcile inside
        # this exact owner, not evidence that its whole inventory is unknown.
        return (task_id == 'knowledge-health' and isinstance(receipt, dict)
                and receipt.get('status') == 'deferred'
                and receipt.get('reason') in ('health_recovery_pending', 'continuation_stalled_requires_review')
                and type(receipt.get('reconcile')) is int and receipt['reconcile'] in (0, 1)
                and (receipt['reason'] != 'continuation_stalled_requires_review' or receipt['reconcile'] == 1))

    @staticmethod
    def _research_original_recovery(task_id, receipt):
        return (task_id == 'research-disposition' and isinstance(receipt, dict)
                and receipt.get('status') == 'deferred'
                and receipt.get('reason') == 'continuation_stalled_requires_review'
                and type(receipt.get('reconcile')) is int and receipt['reconcile'] == 1)

    @contextmanager
    def _original_retry_gates(self, run_id):
        # A busy target must not consume the scheduler's time while the owner
        # waits. Acquire scheduler -> state -> target in order. Only the first
        # acquisition may wait. Release all gates before another attempt.
        deadline = time.monotonic() + 5
        while True:
            with ExitStack() as gates:
                try:
                    gates.enter_context(shared_database_lock(self.state.directory / 'system-scheduler.lock',
                        timeout=max(0, deadline - time.monotonic())))
                    gates.enter_context(shared_database_lock(self.state.path.with_suffix('.access.lock'),
                        timeout=0, defer_publication_retry=True))
                    with self.state.db() as db:
                        row = db.execute('''SELECT r.*,t.active_run_id,t.status AS task_status,
                            t.event_id,t.event_payload FROM system_task_runs r JOIN system_tasks t
                            ON t.task_id=r.task_id WHERE r.run_id=?''', (run_id,)).fetchone()
                    if not row or (queue := self._queues.get(row['task_id'])) is None:
                        raise ValueError('original run unavailable')
                    gates.enter_context(shared_database_lock(queue.database.with_suffix('.access.lock'),
                        timeout=0, defer_publication_retry=True))
                except LockBusy:
                    if time.monotonic() >= deadline:
                        raise
                else:
                    # Once the caller starts committing its original intent an
                    # exception is a receipt to reconcile, never an automatic replay.
                    yield dict(row), queue
                    return
            time.sleep(min(.1, max(0, deadline - time.monotonic())))

    def retry_run(self, run_id):
        """Target one stopped original run; never reopen unknown receipts."""
        if not isinstance(run_id, str) or not re.fullmatch(r'system-run-[0-9a-f]{32}', run_id):
            raise ValueError('invalid system run identity')
        with self._original_retry_gates(run_id) as (run, queue):
            if (run['active_run_id'] != run_id
                    or run['status'] != 'needs_attention' or run['task_status'] != 'needs_attention'):
                raise ValueError('original run not stopped')
            payload = json.loads(run['payload'])
            dispatched = dict(payload, _system_dispatch_key=run['queue_key'])
            event = self.state.get_event(run['event_id'])
            if (not validate_system_run(self.state, dispatched) or not event
                    or event['kind'] != 'UserPromptSubmit'
                    or any(event[k] != payload.get(k) for k in ('session','turn','kind'))
                    or self._control(payload['session']) != 'running'):
                raise ValueError('original authorization unavailable')
            receipt = queue.receipt(run['queue_key'])
            recoverable = {'saved_conclusions_deferred'}
            if run['task_id'] == 'knowledge-health':
                # A bounded health inventory may stop at the generic retry
                # limit. Resume its exact handler/receipts after repair;
                # ambiguous native writes still reconcile inside that owner.
                recoverable.update(('health_recovery_pending', 'continuation_stalled_requires_review'))
            health_recovery = self._health_original_recovery(run['task_id'], receipt)
            research_recovery = self._research_original_recovery(run['task_id'], receipt)
            if research_recovery:
                recoverable.add('continuation_stalled_requires_review')
            from .research_runtime import INITIALIZATION_RECOVERY, legacy_initialization_evidence
            initialization = legacy_initialization_evidence(queue, run, receipt)
            if not initialization and (not receipt or receipt['active'] or receipt['status'] != 'deferred'
                    or self._unknown(receipt) and not (health_recovery or research_recovery)
                    or receipt['reason'] not in recoverable):
                raise ValueError('original receipt requires reconciliation')
            def commit_intent():
                with self.state.db() as db:
                    if initialization:
                        markers = (INITIALIZATION_RECOVERY + run_id,
                                   'research-registration-recovery:' + run_id,
                                   'system-scheduler:result:' + run_id)
                        current = db.execute('SELECT status,receipt_updated,payload FROM system_task_runs WHERE run_id=?',
                                             (run_id,)).fetchone()
                        if (not current or tuple(current) != (run['status'],run['receipt_updated'],run['payload'])
                                or db.execute('SELECT 1 FROM meta WHERE key IN (?,?,?)', markers).fetchone()
                                or self._control(payload['session'], db=db) != 'running'
                                or legacy_initialization_evidence(queue, run, receipt) != initialization):
                            raise ValueError('original initialization evidence changed')
                        db.execute('INSERT INTO meta VALUES (?,?)',
                                   (markers[0],canonical(initialization | {'state':'pending'})))
                    db.execute("UPDATE system_task_runs SET status='resume_pending',updated=?,gate_fingerprint=? WHERE run_id=?",
                               (self.state.clock(),self._retry_fingerprint(run['queue_key'],receipt),run_id))
                    db.execute("UPDATE system_tasks SET status='running' WHERE task_id=?", (run['task_id'],))
            result = queue.retry_checked(run['queue_key'], expected_payload=payload,
                                         expected_receipt=receipt, commit_intent=commit_intent,
                                         allow_health_receipt_recovery=health_recovery,
                                         allow_research_registration_recovery=research_recovery,
                                         allow_research_initialization_recovery=bool(initialization))
            if result.get('status') != 'accepted':
                raise ValueError('original consumer unavailable or receipt changed')
        return {'run_id':run_id,'task_id':run['task_id'],'status':'accepted'}

    def start(self):
        with self._thread_lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._work, name='system-scheduler', daemon=True)
            self._thread.start()

    def close(self):
        self._stop.set()
        with self._thread_lock:
            worker = self._thread
        if worker and worker is not threading.current_thread():
            worker.join(timeout=3)
        with self._research_preflight_lock:
            preflight = self._research_preflight_thread
        if preflight and preflight is not threading.current_thread():
            preflight.join(timeout=2)  # In-flight I/O retains its lane until it actually ends.
        for task_id, queue in self._queues.items():
            if task_id != TASK_ID:
                queue.close()
        self._service_state = 'stopped'

    def _work(self):
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                self._service_state = 'unavailable'
            self._stop.wait(self.poll_seconds)

    def _control(self, session, *, db=None):
        if db is None:
            with self.state.db() as connection:
                return self._control(session, db=connection)
        keys = ('background-maintenance:control', 'background-maintenance:session:' + session)
        controls = [db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone() for key in keys]
        if not controls[0]:
            return 'paused'
        for row in controls:
            if row:
                value = json.loads(row[0])
                if (value.get('enabled') is False or value.get('paused') is True or value.get('cancelled') is True
                        or value.get('status') in _STOPPED):
                    return 'cancelled' if value.get('cancelled') or value.get('status') == 'cancelled' else 'paused'
        return 'running'

    def tick(self):
        """One lightweight service scan, serialized across service instances."""
        if self._stop.is_set():
            return
        try:
            self._prepare_local_maintenance_recovery()
            if self._stop.is_set():
                return
            with writer_lock(self.state.directory / 'system-scheduler.lock'):
                self._tick()
                if self._thread is threading.current_thread():
                    self._refresh_status_snapshot()
            self._expire_old_feedback_selections()
        except LockBusy:
            return
        finally:
            self._local_maintenance_probe_context.proof = None

    def _expire_old_feedback_selections(self):
        if (self._stop.is_set() or self.queue.directory != self.state.directory / 'background'
                or time.monotonic() < self._feedback_expiry_due):
            return
        self._feedback_expiry_due = time.monotonic() + 60
        try:
            with self.state.db() as db:
                task = db.execute('SELECT event_id FROM system_tasks WHERE task_id=?', (TASK_ID,)).fetchone()
            if not task:
                return
            if self._feedback_expiry is None:
                from .feedback_pending_expiry import FeedbackPendingExpiry
                self._feedback_expiry = FeedbackPendingExpiry(self.state)
            result = self._feedback_expiry.apply(authorization_event_id=task['event_id'])
            if result['has_more']:
                self._feedback_expiry_due = time.monotonic() + 5
        except (LockBusy, OSError, sqlite3.Error, ValueError):
            pass  # No closure is inferred from an unavailable local proof.

    def _local_maintenance_inputs(self):
        from .skill_sync import SkillSync, configured_entries
        runtime = self.conclusion_runtime
        directory = runtime.work_root / 'skill-sync'
        if not directory.is_dir() or directory.is_symlink():
            raise ValueError('Original local skill receipt directory unavailable')
        entry_factory = getattr(runtime, 'knowledge_skill_entries', None)
        entries = entry_factory() if entry_factory else configured_entries(runtime)
        sync = SkillSync(directory, entries)
        stamps = []
        for name in sorted(sync.entries):
            path = sync._path(name)
            try:
                stat = path.stat()
                stamps.append([name, stat.st_mtime_ns, stat.st_size])
            except FileNotFoundError:
                stamps.append([name, None, None])
        return sync, input_hash([entries, stamps])

    @staticmethod
    def _local_maintenance_sources(sync):
        paths = set()
        prefix = 'references/framework/'
        for name, entry in sync.entries.items():
            receipt = sync._receipt(name)
            files = receipt.get('files')
            if receipt.get('state') != 'verified' or not isinstance(files, list) or not files:
                return None
            framework = entry.get('framework_root')
            root = Path(framework or entry['source_root'])
            for folder, children, _ in os.walk(entry['source_root'], followlinks=False):
                children[:] = [child for child in children if child.casefold() != '__pycache__']
                paths.add(Path(folder))
                if len(paths) > 4096:
                    return None
            for item in files:
                relative = item['path']
                if framework:
                    if relative == 'SKILL.md':
                        continue  # Generated wrapper; its sources are listed below.
                    if not relative.startswith(prefix):
                        return None
                    relative = relative.removeprefix(prefix)
                path = Path(relative)
                if not path.parts or path.is_absolute() or '..' in path.parts:
                    return None
                source = root / path
                paths.add(source)
                paths.update(parent for parent in source.parents if parent.is_relative_to(root))
        stamps = []
        for path in sorted(paths):
            stat = path.lstat()
            stamps.append([str(path), stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino])
        return input_hash(stamps)

    @staticmethod
    def _local_maintenance_wait_identity(run, receipt):
        return input_hash([run['run_id'], run['queue_key'], run['payload'],
                           [receipt[field] for field in ('status','reason','reconcile','updated')]])

    def _prepare_local_maintenance_recovery(self):
        """Read and fingerprint current local skills before the scheduler lock."""
        from .personal_memory import MemoryError as PersonalMemoryError, PersonalMemory
        from .skill_sync import SkillSyncError
        self._local_maintenance_probe_context.proof = None
        if self.conclusion_runtime is None:
            return
        try:
            with self.state.db() as db:
                run = db.execute("""SELECT r.* FROM system_task_runs r JOIN system_tasks t
                    ON t.active_run_id=r.run_id AND t.task_id=r.task_id
                    WHERE t.task_id=? AND r.status IN ('needs_attention','resume_pending')
                    AND t.status IN ('needs_attention','running')""",(TASK_ID,)).fetchone()
                check = db.execute('SELECT value FROM meta WHERE key=?',
                                   ('background-maintenance:local-check',)).fetchone()
            if not run:
                return
            receipt = self._queues[TASK_ID].receipt(run['queue_key'])
            if (not receipt or receipt['active'] or receipt['status'] != 'deferred'
                    or receipt['reason'] != _LOCAL_MAINTENANCE_WAIT or receipt['reconcile'] != 0
                    or run['receipt_updated'] != receipt['updated']):
                return
            payload = json.loads(run['payload'])
            if (not validate_system_run(self.state, dict(payload, _system_dispatch_key=run['queue_key']))
                    or self._control(payload['session']) != 'running'):
                return
            sync, inputs = self._local_maintenance_inputs()
            wait = self._local_maintenance_wait_identity(run, receipt)
            last_check = json.loads(check[0]) if check else {}
            if not isinstance(last_check, dict):
                return
            probe_key = input_hash([wait, inputs, last_check.get('skills'), last_check.get('memory')])
            now = time.monotonic()
            with self._local_maintenance_probe_lock:
                previous = self._local_maintenance_last_probe
                if previous and previous[0] == probe_key and previous[1] > now:
                    return
                self._local_maintenance_last_probe = (probe_key, now + max(self.interval_seconds, self.poll_seconds))
            sources = self._local_maintenance_sources(sync)
            rows = sync.local()['items']
            if {row['name'] for row in rows} != set(sync.entries) or any(row['status'] != 'verified_local' for row in rows):
                return
            memory = PersonalMemory(self.conclusion_runtime, actor='scheduler-local-maintenance-recovery', state=self.state)
            if (memory.pending() or not sources or self._local_maintenance_inputs()[1] != inputs
                    or self._local_maintenance_sources(sync) != sources):
                return
            files = []
            for row in rows:
                verified = sync._receipt(row['name'])
                if (verified.get('state') != 'verified' or verified.get('source_hash') != row['source_hash']
                        or not isinstance(row['catalog_id'], str) or not row['catalog_id']
                        or verified.get('catalog_id') != row['catalog_id']
                        or not isinstance(verified.get('remote_hash'), str)
                        or not re.fullmatch('[0-9a-f]{64}', verified['remote_hash'])):
                    return
                files.append([row['name'], row['source_hash'], row['catalog_id'], verified['remote_hash']])
            self._local_maintenance_probe_context.proof = (wait, inputs, sources, input_hash([sync.entries, sorted(files)]))
        except (LockBusy, OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, SkillSyncError, PersonalMemoryError):
            return

    def _local_maintenance_recovery_fingerprint(self, run, receipt):
        from .background_maintenance import Maintenance
        from .personal_memory import MemoryError as PersonalMemoryError, PersonalMemory
        from .skill_sync import SkillSyncError
        proof = getattr(self._local_maintenance_probe_context, 'proof', None)
        if (not proof or run['receipt_updated'] != receipt['updated']
                or proof[0] != self._local_maintenance_wait_identity(run, receipt)):
            return None
        try:
            sync, inputs = self._local_maintenance_inputs()
            if inputs != proof[1] or self._local_maintenance_sources(sync) != proof[2]:
                return None
            memory = PersonalMemory(self.conclusion_runtime, actor='scheduler-local-maintenance-recovery', state=self.state)
            if memory.pending():
                return None
            reader = Maintenance.__new__(Maintenance)
            reader.state = self.state
            if reader._unresolved_reason():
                return None
            return proof[3]
        except (LockBusy, OSError, sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, SkillSyncError, PersonalMemoryError):
            return None

    def _refresh_status_snapshot(self):
        try:
            with self.state.db() as db:
                registered = db.execute('SELECT * FROM system_tasks ORDER BY rowid').fetchall()
                display = self._observe_status(db, registered, self._status_snapshot)
        except (LockBusy, OSError, KeyError, ValueError, TypeError, sqlite3.Error):
            # Keep the last view, but mark it stale as soon as its refresh fails.
            self._status_refresh_failed = True
            return
        self._status_snapshot = display
        self._status_refresh_failed = False

    def _tick(self):
        with self.state.db() as db:
            registered = [dict(row) for row in db.execute('SELECT * FROM system_tasks ORDER BY rowid')]
        if not registered:
            self._service_state = 'unconfigured'
            return
        self._service_state = 'running'
        if self.conclusion_runtime is not None and any(task['task_id'] in _NATIVE_REVIEW_TASKS
                                                       for task in registered):
            try:
                ModelReview(self.conclusion_runtime, self.state).reconcile_native_receipts(
                    guard=lambda operation: operation == 'reconcile_read', limit=12)
            except (LockBusy, OSError, sqlite3.Error):
                # Only the bounded local audit pass is deferred.
                pass
        # Queues execute independently. A failure here affects only this definition.
        for task in registered:
            if task['task_id'] not in self._queues:
                continue
            try:
                self._tick_task(task)
            except LockBusy:
                # Shared read/write gates can be briefly occupied by another
                # task. Preserve the exact task/run receipt for the next scan.
                continue
            except Exception as exc:
                frames = [frame.name + ':' + str(frame.lineno)
                          for frame in traceback.extract_tb(exc.__traceback__)[-6:]]
                error = {'status': 'deferred', 'reason': 'scheduler_task_error',
                         'error_type': type(exc).__name__, 'error_frames': frames}
                if getattr(exc, 'knowledge_lock_owner_replace', False) is True:
                    error['error_context'] = 'knowledge_lock_owner_replace'
                try:
                    with self.state.db() as db:
                        previous = json.loads(task['last_result'] or '{}')
                        if (task['status'] == 'needs_attention' and isinstance(previous, dict)
                                and previous.get('reason') == 'scheduler_task_error'):
                            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
                                ('system-scheduler:recovery-error:' + task['task_id'], canonical(error)))
                        else:
                            db.execute("UPDATE system_tasks SET status='needs_attention',last_result=? "
                                'WHERE task_id=? AND active_run_id IS ? AND status=? AND last_result IS ?',
                                (canonical(error), task['task_id'], task['active_run_id'], task['status'], task['last_result']))
                except Exception as recording_error:
                    _LOG.warning('Scheduler task %s had %s and could not record it (%s)',
                                 task['task_id'], type(exc).__name__, type(recording_error).__name__)

    @staticmethod
    def _owner_publication_error(error):
        frames = error.get('error_frames')
        if error.get('error_type') != 'PermissionError':
            return False
        if error.get('error_context') == 'knowledge_lock_owner_replace':
            return True
        if not isinstance(frames, list) or not all(isinstance(frame, str)
                and re.fullmatch(r'(?:[A-Za-z_]+|<[A-Za-z_]+>):[0-9]+', frame) for frame in frames):
            return False
        names = [frame.partition(':')[0] for frame in frames]
        return (names == ['shared_database_lock', 'enter_context', '__enter__',
                          'writer_lock', '_publish_owner', 'unlink']
                or (names[-2:] == ['_publish_owner', 'replace']
                    and 'shared_database_lock' in names[:-2]))

    def _organization_policy(self, event_id):
        from .background_model import ReviewDeferred
        from .knowledge_organization import organization_policy
        try:
            policy = organization_policy(self.conclusion_runtime)
        except (ReviewDeferred, OSError, ValueError, TypeError, KeyError):
            return None
        return policy if policy['authorization_event_id'] == event_id else None

    def organization_libraries(self):
        with self.state.db() as db:
            task = db.execute("SELECT event_id FROM system_tasks WHERE task_id='knowledge-organization'").fetchone()
        if task is not None and self.conclusion_runtime is not None:
            policy = self._organization_policy(task['event_id'])
            if policy is not None:
                return policy['knowledge_base_ids']
        return None

    def _organization_wait(self, payload):
        policy = self._organization_policy(payload['event_id'])
        if policy is None:
            return 'organization_policy_unavailable'
        allowed = policy['knowledge_base_ids']
        requested = payload.get('task_options', {}).get('knowledge_base_ids', allowed)
        if (not isinstance(requested, list) or not requested
                or any(not isinstance(kb, str) or kb not in allowed for kb in requested)):
            return 'organization_scope_not_authorized'
        return None

    def _restore_completed_owner_publication(self, task, queue):
        """Restore only a stopped definition after an already completed cycle.

        This creates no retry of the prior handler. Older isolated attention
        receipts remain unchanged; an unowned in-flight run still blocks.
        The caller owns the scheduler gate, and both database projections are
        rechecked while their normal connection gates are held.
        """
        if task['status'] != 'needs_attention' or task['active_run_id'] is not None:
            return False
        try:
            error = json.loads(task['last_result'])
            if not isinstance(error,dict):
                return False
            if (error.get('status') != 'deferred' or error.get('reason') != 'scheduler_task_error'
                    or not self._owner_publication_error(error)
                    or type(task['next_run_at']) not in (int,float)
                    or not math.isfinite(task['next_run_at']) or task['next_run_at'] > self.state.clock()):
                return False
            definition = json.loads(task['event_payload'])
            if not isinstance(definition,dict):
                return False
            if self._control(definition['session']) != 'running':
                return False
            with shared_database_lock(queue.database.with_suffix('.access.lock'), timeout=1), self.state.db() as db:
                current = db.execute('SELECT * FROM system_tasks WHERE task_id=?',(task['task_id'],)).fetchone()
                if not current or dict(current) != task or self._control(definition['session']) != 'running':
                    return False
                authorization = db.execute('SELECT session,turn,kind FROM events WHERE id=?',(task['event_id'],)).fetchone()
                if (not authorization or authorization['kind'] != 'UserPromptSubmit'
                        or any(authorization[key] != definition.get(key) for key in ('session','turn','kind'))):
                    return False
                row = db.execute('SELECT * FROM system_task_runs WHERE task_id=? ORDER BY created DESC,rowid DESC LIMIT 1',
                                 (task['task_id'],)).fetchone()
                if not row or row['status'] != 'completed' or row['created'] != task['last_run_at']:
                    return False
                run = dict(row)
                result = json.loads(run['result'] or '{}')
                if (not isinstance(result,dict) or result.get('status') != 'completed'
                        or db.execute("SELECT 1 FROM system_task_runs WHERE task_id=? AND (status IN ('queued','running','resume_pending') OR (created>=? AND status<>'completed')) LIMIT 1",
                                      (task['task_id'],run['created'])).fetchone()):
                    return False
                payload = json.loads(run['payload'])
                if (not isinstance(payload,dict)
                        or any(payload.get(key) != definition.get(key) for key in ('event_id','session','turn','kind'))
                        or not validate_system_run(self.state,dict(payload,_system_dispatch_key=run['queue_key']))):
                    return False
                receipt = queue.receipt(run['queue_key'])
                if (not receipt or receipt['status'] != 'completed' or receipt.get('active') is not False
                        or receipt.get('reconcile') != 0 or type(receipt.get('updated')) not in (int,float)
                        or not math.isfinite(receipt['updated']) or receipt['updated'] < run['created']):
                    return False
                proof = {'schema_version':1,'task_id':task['task_id'],'run_id':run['run_id'],
                    'original_error':error,'last_run_at':task['last_run_at'],'next_run_at':task['next_run_at'],
                    'event_id':task['event_id'],'definition_sha256':input_hash(definition),
                    'run_result_sha256':input_hash(result),
                    'queue_receipt':receipt,'restored_at':self.state.clock(),
                    'action':'resume_periodic_definition_no_original_retry'}
                key = 'system-scheduler:owner-publication-recovery:' + input_hash(proof)
                changed = db.execute("UPDATE system_tasks SET status='ready' WHERE task_id=? AND status='needs_attention' AND active_run_id IS NULL AND last_result=? AND last_run_at=? AND next_run_at=?",
                    (task['task_id'],task['last_result'],task['last_run_at'],task['next_run_at'])).rowcount
                if changed != 1:
                    return False
                db.execute('INSERT INTO meta VALUES (?,?)',(key,canonical(proof)))
                return True
        except (ValueError,TypeError,KeyError):
            return False

    def _restore_maintenance_definition(self, task, queue, definition, now):
        """Resume scheduling after a known local probe failure; preserve original runs."""
        if (task['status'] != 'needs_attention' or task['active_run_id'] is not None
                or task['next_run_at'] is None or task['next_run_at'] > now):
            return False
        error = json.loads(task['last_result'] or '{}')
        if not isinstance(error, dict) or (error.get('status'), error.get('reason')) != ('deferred', 'scheduler_task_error'):
            return False
        raw_frames = error.get('error_frames')
        frames = [frame.split(':', 1)[0] for frame in raw_frames if isinstance(frame, str)] if isinstance(raw_frames, list) else []
        control_frames = [name for name in frames if name != '<listcomp>']
        probe_error = (error.get('error_type') in ('DatabaseError', 'OperationalError')
                       and ('sweep_maintenance_notifications' in frames
                            or control_frames[-3:] == ['_restore_completed_owner_publication', '_control', '_control']))
        if not probe_error and not self._owner_publication_error(error):
            return False
        with shared_database_lock(queue.database.with_suffix('.access.lock'), timeout=1), self.state.db() as db:
            current = db.execute('SELECT * FROM system_tasks WHERE task_id=?', (TASK_ID,)).fetchone()
            if not current or dict(current) != task or self._control(definition['session'], db=db) != 'running':
                return False
            authorization = db.execute('SELECT session,turn,kind FROM events WHERE id=?', (task['event_id'],)).fetchone()
            if (not authorization or authorization['kind'] != 'UserPromptSubmit'
                    or any(authorization[key] != definition.get(key) for key in ('session', 'turn', 'kind'))):
                return False
            if db.execute("SELECT 1 FROM system_task_runs WHERE task_id=? AND status NOT IN ('completed','needs_attention') LIMIT 1",
                          (TASK_ID,)).fetchone():
                return False
            last = db.execute('SELECT * FROM system_task_runs WHERE task_id=? ORDER BY created DESC,rowid DESC LIMIT 1',
                              (TASK_ID,)).fetchone()
            if last is None:
                if task['last_run_at'] is not None or not probe_error:
                    return False
            else:
                run = dict(last)
                payload = json.loads(run['payload'])
                marker = {'task_id': TASK_ID, 'run_id': run['run_id'], 'queue_key': run['queue_key']}
                if (run['created'] != task['last_run_at'] or payload.get('_system_run') != marker
                        or any(payload.get(key) != definition.get(key) for key in ('event_id', 'session', 'turn', 'kind'))):
                    return False
                receipt = queue.receipt(run['queue_key'])
                if not receipt or receipt['active']:
                    return False
                if run['status'] == 'completed':
                    if receipt['status'] != 'completed' or receipt['reconcile'] != 0:
                        return False
                else:
                    if (receipt['status'] not in ('deferred', 'blocked', 'failed') or receipt['updated'] != run['receipt_updated']
                            or not run['trigger']):
                        return False
                    previous = json.loads(run['trigger'])
                    if int((now + 28800) // 86400) <= previous['day']:
                        if not set(self._trigger(now)['items']) - set(previous['items']):
                            return False
            audit = {'schema_version': 1, 'task_id': TASK_ID, 'event_id': task['event_id'], 'original_error': error,
                     'prior_run_id': last['run_id'] if last else None, 'restored_at': now}
            db.execute("UPDATE system_tasks SET status='ready' WHERE task_id=?", (TASK_ID,))
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
                       ('system-scheduler:maintenance-definition-recovery:' + input_hash(audit), canonical(audit)))
        return True

    def _tick_task(self, task):
        task_id = task['task_id']
        queue = self._queues[task_id]
        payload = json.loads(task['event_payload'])
        event = self.state.get_event(task['event_id'])
        if not event or any(event[key] != payload[key] for key in ('session', 'turn', 'kind')):
            self._service_state = 'unavailable'
            return
        self._service_state = 'running'
        if self._control(payload['session']) != 'running':
            if task['active_run_id']:
                self._observe(task, self.state.clock(), completed_only=True)
            return
        if self._restore_completed_owner_publication(task,queue):
            task = dict(task,status='ready')
        if task_id == 'engineering-rsi' and task['active_run_id']:
            self._close_ended_rsi_analysis(task, queue)
        if task_id == 'knowledge-organization':
            try:
                self._close_ended_organization_analysis(task, queue)
            except (OSError, ValueError):
                # Historical receipt maintenance is independent of admitting
                # and observing this cycle. Its next scan can retry the read.
                pass
        if task_id == 'knowledge-health' and task['active_run_id']:
            from .knowledge_health import continue_read_only_after_owner_failure, release_failed_catalog_read
            if (release_failed_catalog_read(self.state, task, queue)
                    or continue_read_only_after_owner_failure(self.state, task, queue)
                    or self._close_ended_health_analysis(task, queue)):
                return
        if task_id == TASK_ID:
            self._close_ended_saved_analysis(queue)
            self._close_ended_maintenance_analysis()
            if queue.directory == self.state.directory / 'background':
                from .maintenance_notifications import sweep_maintenance_notifications
                sweep_maintenance_notifications(self.state, queue)
            if self._restore_maintenance_definition(task, queue, payload, self.state.clock()):
                task = dict(task, status='ready')
        now = self.state.clock()
        # Register a due main cycle before waking its shared queue. Its worker
        # would otherwise begin the same trigger calculation on another thread.
        if (task_id != TASK_ID or task['active_run_id'] or task['status'] == 'needs_attention'
                or task['next_run_at'] is None or task['next_run_at'] > now):
            queue.wake(retry=False)
        self._tick_registered_cycle(task, queue, payload, now)
        if task_id == TASK_ID:
            try:
                self._scan_original_receipts(now)
            except (LockBusy, OSError, sqlite3.Error):
                pass  # A historical queue probe must not withhold the current cycle.

    def _tick_registered_cycle(self, task, queue, payload, now):
        task_id = task['task_id']
        trigger = None
        if task['active_run_id']:
            if task_id == 'weknora-upgrade' and self._resume_upgrade_public_probe(task, queue, now):
                return
            if self._resume_ended_selection_original(task):
                return
            if self._resume_research_registrations(task):
                return
            if not self._observe(task, now):
                if self._resume_engineering_original(task):
                    return
                if self._resume_ended_selection_original(task):
                    return
                with self.state.db() as db:
                    prior = db.execute('SELECT status,trigger FROM system_task_runs WHERE run_id=?',
                                       (task['active_run_id'],)).fetchone()
                if task_id != TASK_ID or prior['status'] != 'needs_attention' or not prior['trigger']:
                    return
                previous = json.loads(prior['trigger'])
                if int((now + 28800) // 86400) <= previous['day']:
                    trigger = self._trigger(now)
                    if not set(trigger['items']) - set(previous['items']):
                        return
                # A new daily observation or newly saved public work warrants
                # one new maintenance cycle. The old ambiguous run and original
                # queue receipt remain unchanged and are never retried here.
                with self.state.db() as db:
                    db.execute("UPDATE system_tasks SET active_run_id=NULL,status='ready',next_run_at=? WHERE task_id=?",
                               (now, task_id))
            with self.state.db() as db:
                task = dict(db.execute('SELECT * FROM system_tasks WHERE task_id=?', (task_id,)).fetchone())
        if task['next_run_at'] is None or task['next_run_at'] > now:
            return
        with self.state.db() as db:
            marker = db.execute('SELECT value FROM meta WHERE key=?', (_REQUEST_PREFIX + task_id,)).fetchone()
        requested = json.loads(marker[0]) if marker else None
        manual_id = requested.get('_system_run_id') if requested is not None else None
        if task['status'] == 'needs_attention':
            error = json.loads(task['last_result'] or '{}')
            # The manual intent and corresponding run are swapped in one
            # transaction. An intact accepted marker proves this ID was never
            # promoted, even if an older scheduler stopped on a config read.
            if (task_id != 'knowledge-organization' or not manual_id
                    or error.get('reason') != 'scheduler_task_error'):
                return
        run_id = manual_id or ('system-run-' + uuid4().hex)
        # Pre-upgrade pending entries contain the options directly.
        payload = _run_payload(task_id, run_id, payload, requested['options'] if manual_id else requested)
        if (task_id == 'knowledge-organization' and self.conclusion_runtime is not None
                and (waiting := self._organization_wait(payload))):
            if manual_id and requested.get('waiting_for') != waiting:
                with self.state.db() as db:
                    db.execute('UPDATE meta SET value=? WHERE key=? AND value=?',
                               (canonical(dict(requested, waiting_for=waiting)), _REQUEST_PREFIX + task_id, marker[0]))
            return
        queue_key = payload['_system_run']['queue_key']
        encoded = canonical(payload)
        # Only knowledge maintenance consumes the retained-material trigger.
        # Independent queues must not run its full receipt proof before dispatch.
        if task_id == TASK_ID and trigger is None:
            trigger = self._trigger(now)
        if (task_id == TASK_ID and requested is None and task['last_result']
                and json.loads(task['last_result']).get('reason') == SCOPED_MAINTENANCE_COMPLETE):
            unchanged = False
            with self.state.db() as db:
                old = db.execute("SELECT trigger FROM system_task_runs WHERE task_id=? AND created=? "
                    "ORDER BY rowid DESC LIMIT 1", (TASK_ID, task['last_run_at'])).fetchone()
                previous = json.loads(old[0]) if old and old[0] else None
                if (previous and previous['day'] == trigger['day']
                        and not set(trigger['items']) - set(previous['items'])):
                    db.execute("UPDATE system_tasks SET next_run_at=? WHERE task_id=? AND active_run_id IS NULL",
                        (now + task['interval_seconds'], TASK_ID))
                    unchanged = True
            if unchanged:
                queue.wake(retry=False)
                return
        # Persist intent before enqueue. A crash in between can only re-enqueue
        # these exact bytes under this same never-reused key.
        with self.state.db() as db:
            if (task_id == TASK_ID or requested is not None) and self._control(payload['session'], db=db) != 'running':
                return
            db.execute('''INSERT INTO system_task_runs
                (run_id,task_id,queue_key,payload,status,created,updated,trigger) VALUES (?,?,?,?,?,?,?,?)''',
                (run_id, task_id, queue_key, encoded, 'accepted' if requested is not None else 'queued',
                 now, now, canonical(trigger) if trigger is not None else None))
            db.execute("UPDATE system_tasks SET active_run_id=?,status='running',last_run_at=?,next_run_at=? WHERE task_id=?",
                (run_id, now, now + task['interval_seconds'], task_id))
            db.execute('DELETE FROM meta WHERE key=?', (_REQUEST_PREFIX + task_id,))
        if requested is not None:
            self._dispatch_accepted_run(queue, payload)
        else:
            queue.enqueue(queue_key, payload)
            queue.wake(retry=False)

    def _dispatch_accepted_run(self, queue, payload):
        marker = payload['_system_run']
        key = marker['queue_key']
        try:
            if (marker['task_id'] == 'knowledge-organization' and self.conclusion_runtime is not None
                    and self._organization_wait(payload)):
                return
            if queue.enqueue(key, payload)['status'] == 'closed':
                return
            if queue.receipt(key) is not None:
                with self.state.db() as db:
                    db.execute("UPDATE system_task_runs SET status='queued',updated=? WHERE run_id=? AND status='accepted'",
                               (self.state.clock(), marker['run_id']))
            queue.wake(retry=False)
        except (RuntimeError, LockBusy, OSError, sqlite3.Error):
            pass  # Keep this exact run for the next dispatch or receipt read.

    def _close_ended_saved_analysis(self, queue):
        """Use the explicit standing policy to finish returned pure analyses."""
        with self.state.db() as db:
            row = db.execute("SELECT value FROM meta WHERE key='saved-conclusion:analysis-close-policy:v1'").fetchone()
        policy = json.loads(row[0]) if row else None
        if (not isinstance(policy, dict) or set(policy) != {'schema_version', 'enabled', 'authorization_event_id'}
                or policy.get('schema_version') != 1 or policy.get('enabled') is not True
                or not isinstance(policy.get('authorization_event_id'), str)):
            return
        from .saved_model_receipt_closure import recover_saved_analysis_waits
        recover_saved_analysis_waits(self.state, queue, policy['authorization_event_id'])

    def _close_ended_health_analysis(self, task, queue):
        """Finish the current task's wait, keeping the original failure receipts."""
        from .health_model_receipt_closure import recover_health_catalog_analysis_wait, health_catalog_closure_is_valid
        from .background_model import input_hash
        from .engineering_rsi import _running
        try:
            audit = recover_health_catalog_analysis_wait(self.state, queue, task['active_run_id'])
        except ReceiptClosureError:
            return False
        if not audit:
            return False
        proof = audit['proof']
        with self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            current = db.execute('SELECT * FROM system_tasks WHERE task_id=?', (task['task_id'],)).fetchone()
            run = db.execute('SELECT result,status FROM system_task_runs WHERE run_id=?', (task['active_run_id'],)).fetchone()
            raw = db.execute('SELECT value FROM meta WHERE key=?', (proof['receipt_key'],)).fetchone()
            if (not current or current['active_run_id'] != task['active_run_id'] or current['event_id'] != task['event_id']
                    or not run or run['status'] != 'needs_attention' or input_hash(json.loads(run['result'])) != proof['result_sha256']
                    or not raw or not _running(db, task['event_id'])
                    or not health_catalog_closure_is_valid(db, proof['receipt_key'], json.loads(raw[0]), now=self.state.clock())):
                return False
            result = {'status': 'completed', 'reason': 'health_analysis_ended_without_judgment',
                      'stage': '本轮筛选已结束，未形成退出判断；原回执与全部知识保留'}
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
                ('knowledge-health:analysis-projection:' + task['active_run_id'], canonical({
                    'audit_sha256': input_hash(audit), 'original_result_sha256': proof['result_sha256'],
                    'result': result, 'ended_at': self.state.clock()})))
            db.execute("UPDATE system_tasks SET active_run_id=NULL,status='ready',next_run_at=?,last_result=? WHERE task_id=?",
                (self.state.clock() + task['interval_seconds'], canonical(result), task['task_id']))
        return True

    def _close_ended_maintenance_analysis(self):
        with self.state.db() as db:
            row = db.execute("SELECT value FROM meta WHERE key='maintenance-analysis:close-policy:v1'").fetchone()
        policy = json.loads(row[0]) if row else None
        if (not isinstance(policy, dict) or set(policy) != {'schema_version', 'enabled', 'authorization_event_id'}
                or policy.get('schema_version') != 1 or policy.get('enabled') is not True
                or not isinstance(policy.get('authorization_event_id'), str)):
            return
        from .maintenance_analysis_closure import recover_maintenance_analysis_waits
        recover_maintenance_analysis_waits(self.state, policy['authorization_event_id'])

    def _close_ended_rsi_analysis(self, task, queue):
        """End returned exact analyses while independent RSI work continues."""
        if not task.get('active_run_id'):
            return
        from .rsi_model_receipt_closure import ORIGINAL_IDLE
        cursor_key='engineering-rsi:analysis-close-cursor:'+task['event_id']
        with self.state.db() as db:
            cursor=db.execute('SELECT value FROM meta WHERE key=?',(cursor_key,)).fetchone()
            after=json.loads(cursor[0]) if cursor else ''
            rows = db.execute("SELECT key,value FROM meta WHERE key>='background-model:' COLLATE BINARY "
                "AND key<'background-model;' COLLATE BINARY "
                "AND json_extract(value,'$.subject_kind')='rsi_candidate' "
                "AND json_extract(value,'$.owner.event_id')=? "
                "AND json_extract(value,'$.state') IN ('intent','unknown') "
                "AND NOT EXISTS (SELECT 1 FROM meta ended WHERE ended.key="
                "'engineering-rsi:analysis-ended:' || json_extract(meta.value,'$.input_sha256')) "
                "ORDER BY CASE WHEN key>? THEN 0 ELSE 1 END,key LIMIT 3",(task['event_id'],after)).fetchall()
        last=None
        for row in rows:
            receipt = json.loads(row['value'])
            try:
                close_rsi_analysis_wait(self.state, queue, key=row['key'],
                    expected_sha256=hashlib.sha256(canonical(receipt).encode('utf8')).hexdigest(),
                    run_id=task['active_run_id'],mode=ORIGINAL_IDLE)
            except LockBusy:
                return  # Actual lane is executing; retain all notifications for its next idle gap.
            except ReceiptClosureError:
                pass  # Ambiguous identity or downstream remains protected.
            last=row['key']
        if last is not None:
            with self.state.db() as db:
                db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(cursor_key,canonical(last)))

    def _close_ended_organization_analysis(self, task, queue):
        """End a returned exact pure analysis before notifying its idle queue."""
        runtime = self.conclusion_runtime
        if runtime is None:
            return
        from .organization_model_receipt_closure import (
            close_organization_analysis_wait, organization_analysis_closure_is_valid,
        )
        from .knowledge_organization import KnowledgeOrganization
        policy_path = runtime.work_root / 'config/knowledge-organization.json'
        if not policy_path.is_file() or policy_path.is_symlink():
            return
        policy = json.loads(policy_path.read_text(encoding='utf8'))
        if policy.get('authorization_event_id') != task['event_id'] or policy.get('enabled') is not True:
            return
        with self.state.db() as db:
            run = db.execute("SELECT run_id,payload,result FROM system_task_runs WHERE task_id='knowledge-organization' "
                "AND status='completed' AND json_extract(result,'$.reason')='organization_cycle_finished_with_holds' "
                "AND json_extract(payload,'$.event_id')=? ORDER BY updated DESC,run_id DESC LIMIT 1",
                (task['event_id'],)).fetchone()
            if not run:
                return
            payload = json.loads(run['payload'])
            kbs = sorted(set(payload.get('task_options', {}).get('knowledge_base_ids', policy['knowledge_base_ids'])))
            scope_key = 'knowledge-organization:scope:' + hashlib.sha256(canonical(kbs).encode()).hexdigest()[:24]
            scope_row = db.execute('SELECT value FROM meta WHERE key=?', (scope_key,)).fetchone()
            if not scope_row:
                return
            cycle_id = json.loads(scope_row[0])['cycle_id']
            cycle_key = 'knowledge-organization:cycle:' + cycle_id
            cycle_row = db.execute('SELECT value FROM meta WHERE key=?', (cycle_key,)).fetchone()
            cycle = json.loads(cycle_row[0]) if cycle_row else {}
            if cycle.get('state') != 'completed':
                return
            cursor_key = 'organization-model-closure:cursor:' + scope_key
            cursor_row = db.execute('SELECT value FROM meta WHERE key=?', (cursor_key,)).fetchone()
            cursor = json.loads(cursor_row[0]) if cursor_row else {}
            after = cursor.get('group_id', '') if cursor.get('cycle_id') == cycle_id else ''
            groups = sorted(cycle.get('groups', []), key=lambda group: group['id'])
            pending = []
            for group in [g for g in groups if g['id'] > after] + [g for g in groups if g['id'] <= after]:
                if group.get('state') != 'held' or group.get('reason') != 'model_request_not_verified_no_resend':
                    continue
                key = 'background-model:mimo-v2.6-pro:' + str(group.get('model_input'))
                saved = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
                if saved:
                    pending.append((group['id'], key, hashlib.sha256(saved[0].encode()).hexdigest()))
                if len(pending) == 3:
                    break
        closed = []
        for group_id, key, digest in pending:
            try:
                close_organization_analysis_wait(runtime, self.state, queue, key=key, expected_sha256=digest,
                    run_id=run['run_id'], cycle_id=cycle_id, group_id=group_id)
            except ReceiptClosureError:
                continue
            closed.append((key, digest))
        if pending:
            with self.state.db() as db:
                db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
                           (cursor_key, canonical({'cycle_id': cycle_id, 'group_id': pending[-1][0]})))
        if closed or any(group.get('state') == 'analysis_ended' for group in groups):
            # This is a current-cycle projection. Historical run and queue
            # receipts remain byte-identical to the handler's actual return.
            from .engineering_rsi import _running
            if json.loads(policy_path.read_text(encoding='utf8')) != policy:
                return
            with self.state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                current_scope = db.execute('SELECT value FROM meta WHERE key=?', (scope_key,)).fetchone()
                if (not current_scope or current_scope[0] != scope_row[0]
                        or not _running(db, task['event_id'])):
                    return
                row = db.execute('SELECT value FROM meta WHERE key=?', (cycle_key,)).fetchone()
                current_cycle = json.loads(row[0]) if row else {}
                if current_cycle.get('id') != cycle_id or current_cycle.get('state') != 'completed':
                    return
                result = KnowledgeOrganization._result(current_cycle)
                encoded = canonical(result)
                if encoded == task['last_result']:
                    return
                if not closed and task['last_result'] != run['result']:
                    prior = json.loads(task['last_result'] or '{}')
                    if (prior.get('reason') not in ('organization_cycle_finished_with_holds',
                                                     'organization_cycle_finished_without_judgment')
                            or [item['id'] for item in prior.get('items', [])]
                            != [item['id'] for item in result['items']]):
                        return
                for group in current_cycle.get('groups', []):
                    if group.get('state') != 'analysis_ended':
                        continue
                    key = 'background-model:mimo-v2.6-pro:' + str(group.get('model_input'))
                    saved = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
                    if (not saved or not organization_analysis_closure_is_valid(
                            db, key, json.loads(saved[0]), now=self.state.clock())):
                        return
                db.execute('UPDATE system_tasks SET last_result=? WHERE task_id=? AND event_id=? '
                    'AND active_run_id IS NULL AND last_result=?',
                    (encoded, task['task_id'], task['event_id'], task['last_result']))

    def _trigger(self, now):
        # Only stable identities/hashes are retained. Raw prompts, summary
        # bodies and evidence are neither scheduler payloads nor UI state.
        from .conclusion_contract import ready_inputs
        runtime = self.conclusion_runtime
        config = runtime.knowledge_config() if runtime else None
        from .background_model_receipts import ReadOnlyReceiptSnapshot
        from .saved_model_receipt_closure import saved_native_unknown
        with self.state.db() as connection:
            connection.execute('PRAGMA query_only=ON')
            if not connection.in_transaction:
                connection.execute('BEGIN')
            with ReadOnlyReceiptSnapshot(connection) as db:
                # Use the same pinned, query-only state for the eligibility
                # helpers. They keep their regular business checks and cannot
                # acquire a new gate per job or authorize a dispatch/write.
                snapshot = copy(self.state)
                snapshot.db = lambda: nullcontext(connection)
                items = ready_inputs(snapshot, config, runtime)
                items.append(_MAINTENANCE_TRIGGER_VERSION)
                if runtime is not None:
                    from types import SimpleNamespace
                    from .background_conclusions import local_disposition_hint
                    local = local_disposition_hint(SimpleNamespace(state=snapshot, runtime=runtime, payload={}))
                    if local:
                        items.append('local-disposition:' + local['fingerprint'])
                # Original material identities also drive a read-only retained scan.
                # A waiting/invalid public claim is activity, never ingestion permission.
                for row in db.execute("SELECT id,summary,evidence FROM jobs WHERE closed IS NULL"):
                    evidence = json.loads(row['evidence'])
                    # A local correction is wake activity even without public
                    # attestation. It grants no publication or model permission.
                    items.append('job-material:' + row['id'] + ':' + hashlib.sha256(
                        canonical([row['summary'], evidence]).encode()).hexdigest())
                    if any(isinstance(value, dict) and value.get('classification') == 'public_summary'
                           and value.get('complete') is True for value in evidence):
                        token = 'job:' + row['id'] + ':' + hashlib.sha256(canonical([row['summary'], evidence]).encode()).hexdigest()
                        if token not in items:
                            items.append(token)
                # An event-triggered scan can refresh the shared hold before
                # the scheduled run has published its own updated summary.
                pending_native_summary = set()
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_tasks'").fetchone():
                    latest = db.execute('SELECT last_result FROM system_tasks WHERE task_id=?', (TASK_ID,)).fetchone()
                    if latest and latest[0]:
                        pending_native_summary = {item['id'] for item in (json.loads(latest[0]).get('items') or ())
                            if isinstance(item, dict) and isinstance(item.get('id'), str)
                            and item.get('reason') == 'native_review_pending'}
                for row in db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%'"):
                    receipt = json.loads(row['value'])
                    if native_unknown := saved_native_unknown(db, row['key'], receipt, now=now):
                        job_id = (receipt.get('owner') or {}).get('job_id')
                        hold = db.json_meta('background-conclusions:retained:' + job_id) if job_id else None
                        waiting = job_id in pending_native_summary or (
                            isinstance(hold, dict) and hold.get('reason') == 'native_review_pending')
                        if waiting and db.execute('SELECT 1 FROM jobs WHERE id=? AND closed IS NULL', (job_id,)).fetchone():
                            items.append('saved-review-terminal:' + input_hash([row['key'], native_unknown]))
                    if (receipt.get('subject_kind') in ('saved_conclusion', 'public_conclusion')
                            and receipt.get('state') in ('completed', 'response_invalid', 'not_sent')
                            and receipt.get('native_queue_input_sha256') and receipt.get('request_id')
                            and (receipt.get('native_queue_run') is None or db.execute('SELECT 1 FROM meta WHERE key=?',
                                ('native-review-wait:' + receipt['request_id'],)).fetchone())
                            and db.execute('SELECT 1 FROM jobs WHERE id=? AND closed IS NULL',
                                ((receipt.get('owner') or {}).get('job_id'),)).fetchone()):
                        items.append('saved-review-ready:' + input_hash([row['key'], receipt]))
                    if legacy_closure_is_valid(db, row['key'], receipt, now=now):
                        items.append('model-closure:' + hashlib.sha256(
                            canonical([row['key'], receipt['closure']]).encode()).hexdigest())
                    elif is_ended_consumer(db, row['key'], receipt, now=now):
                        items.append('model-closure:' + hashlib.sha256(
                            canonical([row['key'], receipt]).encode()).hexdigest())
                registry = db.execute("SELECT value FROM meta WHERE key='published-units:registry'").fetchone()
                if registry:
                    for uid, unit in json.loads(registry[0]).get('rows', {}).items():
                        descriptor = unit.get('descriptor', {})
                        items.append('unit:' + uid + ':' + hashlib.sha256(canonical(
                            {key: descriptor.get(key) for key in ('revision', 'payload_sha256')}).encode()).hexdigest())
        return {'day': int((now + 28800) // 86400), 'items': sorted(items)}

    def _rsi_not_sent_recovery(self, payload):
        """A local ready hint alone cannot release a genuinely unknown receipt."""
        from .rsi_discovery import load_registry, _ready_local_preflight
        from .rsi_model import BINDING_PREFIX
        with self.state.db() as db:
            policy = json.loads((self.conclusion_runtime.work_root/'config/engineering-rsi.json').read_text(encoding='utf8'))
            approved = policy.get('discovery',{}).get('approved_signal_ids')
            rows = [row for identity,row in load_registry(db)['signals'].items()
                    if approved is None or identity in approved]
            unknown = [row for row in rows if row['state'] in {'triage_unknown', 'triage_intent'}
                       or row['state']=='pending' and row.get('reason')=='proposer_proven_not_sent']
            if not unknown:
                return False
            for row in unknown:
                if not _ready_local_preflight(db, row, payload['event_id']):
                    return False
                binding = db.execute('SELECT value FROM meta WHERE key=?',
                    (BINDING_PREFIX + row['context']['request_id'],)).fetchone()
                proof = json.loads(binding[0]) if binding else {}
                if proof.get('state') != 'not_sent' or proof.get('dispatch_prohibited') is not True:
                    return False
                receipt=db.execute('SELECT value FROM meta WHERE key=?',(proof.get('review_key'),)).fetchone()
                if receipt:
                    from .background_model import receipt_matches
                    value=json.loads(receipt[0])
                    slot=proof.get('logical_identity',{}).get('slot',proof.get('model'))
                    if (proof.get('schema_version')!=2 or value.get('schema_version')!=2 or value.get('state')!='not_sent'
                            or not receipt_matches(db,proof['review_key'],value,role='rsi_candidate',slot=slot,
                                digest=proof['input_sha256'],owner={'event_id':payload['event_id']},audit=proof)):
                        return False
        return True

    def _rsi_connection_recovery(self, payload):
        """Exact current approved grants; uncertainty remains on the original row."""
        from .rsi_discovery import load_registry, _ready_connection_retry
        runtime = self.conclusion_runtime
        if runtime is None:
            return None
        path = runtime.work_root/'config/engineering-rsi.json'
        if not path.is_file() or path.is_symlink():
            return None
        policy = json.loads(path.read_text(encoding='utf8'))
        if (policy.get('enabled') is not True or policy.get('discovery',{}).get('enabled') is not True
                or policy.get('authorizing_event_id') != payload.get('event_id')):
            return None
        event = self.state.get_event(payload['event_id'])
        if not event or any(payload.get(k) != event.get(v) for k,v in
                [('event_id','id'),('session','session'),('turn','turn'),('kind','kind')]):
            return None
        approved = policy['discovery'].get('approved_signal_ids')
        if approved is not None and (not isinstance(approved,list) or not 1<=len(approved)<=3
                or any(not isinstance(key,str) or not re.fullmatch(r'signal-[0-9a-f]{64}',key) for key in approved)
                or len(set(approved)) != len(approved)):
            return None
        with self.state.db() as db:
            ledger = load_registry(db)
            ready = []
            for identity,entry in ledger['signals'].items():
                if (approved is not None and identity not in approved
                        or any(row['signal_id'] == identity for row in ledger['candidates'].values())):
                    continue
                token = _ready_connection_retry(db,entry,payload['event_id'],self.state.clock())
                if token:
                    ready.append([identity,token])
                if len(ready)>=32:
                    break
        return hashlib.sha256(canonical([policy,ready]).encode()).hexdigest() if ready else None

    def _research_input_preflight(self, task, queue):
        """Claim at most one local input recovery on the original research lane.

        The scheduler only reads local identities. The helper's native reads
        own this lane, never the scheduler or state gate across HTTP.
        """
        if self._stop.is_set() or queue._drain_wait():
            return False
        with self._research_preflight_lock:
            if self._stop.is_set() or queue._closed:
                return False
            if self._research_preflight_thread and self._research_preflight_thread.is_alive():
                return True
            with self.state.db() as db:
                row=db.execute('SELECT r.*,t.active_run_id FROM system_task_runs r JOIN system_tasks t '
                    'ON t.task_id=r.task_id WHERE r.run_id=?',(task['active_run_id'],)).fetchone()
                if not row or row['active_run_id']!=row['run_id'] or row['status']!='needs_attention':
                    return False
                original=dict(row);payload=json.loads(row['payload'])
                saved=db.execute('SELECT value FROM meta WHERE key=?',('research-registration-recovery:'+row['run_id'],)).fetchone()
                intent=json.loads(saved[0]) if saved else {}
                entries=[]
                for admitted in intent.get('registrations',[]):
                    item=db.execute('SELECT value FROM meta WHERE key=?',('research-adoption:'+admitted['id'],)).fetchone()
                    entry=json.loads(item[0]) if item else {}
                    if (entry.get('state')=='registered' and 'retry_at' in entry
                            and not any(key in entry for key in ('execution','operation_id','input_preflight'))):
                        entries.append([admitted['id'],item[0]])
            if not entries:
                return False
            receipt=queue.receipt(original['queue_key'])
            dispatched=dict(payload,_system_dispatch_key=original['queue_key'])
            if (not receipt or receipt['active'] or receipt['status']!='deferred' or receipt['reconcile']!=1
                    or receipt['reason']!='continuation_stalled_requires_review'
                    or not validate_system_run(self.state,dispatched) or self._control(payload['session'])!='running'):
                return False
            key=(original['run_id'],hashlib.sha256(canonical([entries,intent,receipt]).encode()).hexdigest())
            if key in self._research_preflight_seen:
                return False
            def recover():
                from .background_tasks import _MaintenanceDraining
                from .research_runtime import recover_registration_input_preflights
                try:
                    with writer_lock(queue.directory/'background-tasks.lock'):
                        # Publish a short claim atomically with Drain. Activation
                        # then waits on this lane; its global claim gate is free.
                        with queue._claim_gate():
                            if self._stop.is_set() or queue._closed:
                                return
                            with self.state.db() as db:
                                fresh=db.execute('SELECT r.*,t.active_run_id FROM system_task_runs r '
                                    'JOIN system_tasks t ON t.task_id=r.task_id WHERE r.run_id=?',(original['run_id'],)).fetchone()
                            if (not fresh or dict(fresh)!=original or queue.receipt(original['queue_key'])!=receipt
                                    or not validate_system_run(self.state,dispatched)
                                    or self._control(payload['session'])!='running'):
                                return
                        recover_registration_input_preflights(self.conclusion_runtime,self.state,
                            run_id=original['run_id'],payload=payload)
                        with self._research_preflight_lock:
                            self._research_preflight_seen.add(key)
                except (LockBusy, _MaintenanceDraining):
                    return  # No claim: a later normal tick may try this lane.
                except Exception:
                    return  # Preserve the original registration/receipts for review.
            self._research_preflight_thread=threading.Thread(target=recover,name='research-input-preflight',daemon=True)
            self._research_preflight_thread.start()
        return True

    def _resume_upgrade_public_probe(self, task, queue, now):
        """Resume the exact failed release notification with a durable read-only policy."""
        from .weknora_upgrade_policy import ACTIVE, POLICY, READ_ONLY_RELEASE_PROBE

        with self.state.db() as db:
            row = db.execute('SELECT * FROM system_task_runs WHERE run_id=?', (task['active_run_id'],)).fetchone()
            if not row or row['task_id'] != 'weknora-upgrade' or row['status'] not in ('needs_attention','resume_pending'):
                return False
            run = dict(row)
            original = json.loads(run['result'] or '{}')
            if original != {'status':'deferred','reason':'network_unavailable','stage':'version_review'}:
                return False
            payload = json.loads(run['payload'])
            policy_row = db.execute('SELECT value FROM meta WHERE key=?', (POLICY,)).fetchone()
            policy = json.loads(policy_row[0]) if policy_row else {}
            if (policy.get('enabled') is not True or not isinstance(policy.get('id'),str)
                    or policy.get('authorization_event',{}).get('id') != task['event_id']
                    or db.execute('SELECT 1 FROM meta WHERE key=?', (ACTIVE+policy['id'],)).fetchone()):
                return False
            key = READ_ONLY_RELEASE_PROBE + task['event_id']
            saved = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        if saved:
            proof = json.loads(saved[0])
            if proof.get('run_id') != run['run_id'] or run['status'] != 'resume_pending':
                return False
        elif task['status'] != 'needs_attention' or not self._owner_publication_error(json.loads(task['last_result'] or '{}')):
            return False
        receipt = queue.receipt(run['queue_key'])
        if (not receipt or receipt['active'] or receipt['status'] != 'deferred'
                or receipt['reason'] != 'network_unavailable' or receipt['reconcile'] != 0
                or receipt['updated'] != run['receipt_updated']):
            return False
        dispatched = dict(payload, _system_dispatch_key=run['queue_key'])
        with shared_database_lock(self.state.path.with_suffix('.access.lock'), timeout=1):
            if not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running':
                return False
            def commit_intent():
                if saved:
                    return
                with self.state.db() as db:
                    current = db.execute('SELECT active_run_id,status,last_result FROM system_tasks WHERE task_id=?',
                                         (task['task_id'],)).fetchone()
                    if (not current or tuple(current) != (run['run_id'],task['status'],task['last_result'])
                            or self._control(payload['session'], db=db) != 'running'):
                        raise ValueError('original release probe changed')
                    proof = {'schema_version':1,'event_id':task['event_id'],'policy_id':policy['id'],
                             'run_id':run['run_id'],'queue_key':run['queue_key'],'original_result':original,
                             'original_receipt':receipt,'original_scheduler_error':json.loads(task['last_result'])}
                    digest = input_hash(proof)
                    db.execute('INSERT INTO meta VALUES (?,?)',(key,canonical(proof|{'proof_sha256':digest})))
                    db.execute("UPDATE system_task_runs SET status='resume_pending',gate_fingerprint=? WHERE run_id=?",
                               ('retry:' + digest, run['run_id']))
                    db.execute("UPDATE system_tasks SET status='running',next_run_at=? WHERE task_id=?",
                               (now + task['interval_seconds'], task['task_id']))
            return queue.retry_checked(run['queue_key'], expected_payload=payload, expected_receipt=receipt,
                                       commit_intent=commit_intent).get('status') == 'accepted'

    def _resume_research_registrations(self, task):
        """Let new independent registrations use the original stalled owner.

        The handler receives only these exact rows. Historical ambiguous work
        stays deferred; this is not a retry of its model or disposal request.
        """
        if task['task_id'] != 'research-disposition' or not task['active_run_id']:
            return False
        from .research_runtime import original_owner_publication_failure, unprocessed_registration_snapshot
        queue = self._queues[task['task_id']]
        if self._research_input_preflight(task, queue):
            return True  # Leave this run unchanged while its lane performs I/O.
        with shared_database_lock(self.state.path.with_suffix('.access.lock'), timeout=1):
            with self.state.db() as db:
                row = db.execute('SELECT r.*,t.active_run_id,t.status AS task_status FROM system_task_runs r '
                    'JOIN system_tasks t ON t.task_id=r.task_id WHERE r.run_id=?', (task['active_run_id'],)).fetchone()
            if not row or row['active_run_id'] != row['run_id'] or row['status'] not in {'needs_attention','resume_pending','running'}:
                return False
            run = dict(row); payload = json.loads(run['payload'])
            dispatched = dict(payload, _system_dispatch_key=run['queue_key'])
            if not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running':
                return False
            receipt = queue.receipt(run['queue_key'])
            origin = (receipt.get('status'),receipt.get('reason')) if receipt else ()
            if (not receipt or receipt['active'] or receipt['reconcile'] != 1
                    or origin not in {('deferred','continuation_stalled_requires_review'),('failed','handler_error')}):
                return False
            marker = 'research-registration-recovery:' + run['run_id']
            original_marker = 'research-original-handler-failure:' + run['run_id']
            with self.state.db() as db:
                saved = db.execute('SELECT value FROM meta WHERE key=?',(marker,)).fetchone()
                original_saved = db.execute('SELECT value FROM meta WHERE key=?',(original_marker,)).fetchone()
            previous = json.loads(saved[0]) if saved else None
            failed = origin == ('failed','handler_error')
            if run['status'] == 'running' and not (failed and previous):
                return False
            failed_owner = (previous.get('original_failure') if previous else
                            json.loads(original_saved[0]) if original_saved else None)
            if failed:
                evidence = original_owner_publication_failure(queue, run, receipt)
                if not evidence:
                    return False
                if failed_owner:
                    if failed_owner['handler'] != evidence:
                        return False
                else:
                    error = json.loads(task['last_result'] or '{}')
                    if (run['status'] != 'needs_attention' or not self._owner_publication_error(error)
                            or json.loads(run['result'] or '{}') != {'status':'failed','reason':'handler_error'}):
                        return False
                    failed_owner = {'handler':evidence,'scheduler':error}
                    # Correct the current display from the exact old queue
                    # report even when there is no independent new work yet.
                    with self.state.db() as db:
                        db.execute('BEGIN IMMEDIATE')
                        if self._control(payload['session'], db=db) != 'running':
                            return False
                        changed = db.execute("UPDATE system_tasks SET last_result=? WHERE task_id=? "
                            "AND status='needs_attention' AND active_run_id=? AND last_result=?",
                            (canonical({'status':'failed','reason':'research_original_handler_requires_review',
                                        'stage':'原研究处置轮仍待核'}),task['task_id'],run['run_id'],task['last_result']))
                        if changed.rowcount != 1:
                            return False
                        db.execute('INSERT INTO meta VALUES (?,?)',(original_marker,canonical(failed_owner)))
            cutoff = previous['cutoff'] if previous else receipt['updated']
            def snapshot(admitted=None):
                return unprocessed_registration_snapshot(self.state, after=cutoff, admitted=admitted,
                    original_handler_failed=bool(failed_owner))
            admitted = previous['registrations'] if previous else None
            if admitted is not None:
                known={item['id'] for item in admitted}
                admitted=admitted+[item for item in snapshot()
                                   if item['id'] not in known]
            registrations = snapshot(admitted)
            if not registrations and not failed_owner:
                cutoff=receipt['updated'];admitted=None
                registrations=snapshot()
            if not registrations:
                return False
            admitted = admitted or registrations
            intent = {'queue_key':run['queue_key'],'payload_sha256':hashlib.sha256(canonical(payload).encode()).hexdigest(),
                'queue_receipt':{key:receipt[key] for key in ('status','reason','updated','reconcile')},
                'cutoff':cutoff,'registrations':admitted,'remaining':registrations}
            if failed_owner:
                intent['original_failure'] = failed_owner
            pin = hashlib.sha256(canonical({key:value for key,value in intent.items() if key!='queue_receipt'}).encode()).hexdigest()
            if previous and previous.get('fingerprint') == pin and run['status'] != 'resume_pending' and not failed:
                return False
            def commit_intent():
                if (snapshot(admitted) != registrations
                        or not validate_system_run(self.state, dispatched)
                        or self._control(payload['session']) != 'running'):
                    raise ValueError('original research recovery evidence changed')
                with self.state.db() as db:
                    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(marker,canonical(intent | {'fingerprint':pin})))
                    db.execute("UPDATE system_task_runs SET status='resume_pending',updated=?,gate_fingerprint=? WHERE run_id=?",
                        (self.state.clock(),'research:'+pin,run['run_id']))
                    db.execute("UPDATE system_tasks SET status='running' WHERE task_id=?",(task['task_id'],))
            return queue.retry_checked(run['queue_key'], expected_payload=payload, expected_receipt=receipt,
                commit_intent=commit_intent, allow_research_registration_recovery=True).get('status') == 'accepted'

    def _resume_engineering_original(self, task):
        """One same-key CAS resume per local readiness fingerprint, persisted."""
        hint_for = self._recovery_hints.get(task['task_id'])
        if task['task_id'] != 'engineering-rsi' or not hint_for:
            return False
        queue = self._queues[task['task_id']]
        with self.state.db() as db:
            row = db.execute('''SELECT r.*,t.active_run_id,t.status AS task_status,t.event_id
                FROM system_task_runs r JOIN system_tasks t ON t.task_id=r.task_id
                WHERE r.run_id=?''', (task['active_run_id'],)).fetchone()
        if (not row or row['active_run_id'] != row['run_id'] or row['status'] != 'needs_attention'
                or row['task_status'] != 'needs_attention'):
            return False
        run = dict(row)
        payload = json.loads(run['payload'])
        dispatched = dict(payload, _system_dispatch_key=run['queue_key'])
        if not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running':
            return False
        hint = hint_for(dispatched)
        if (not isinstance(hint, dict) or set(hint) != {'fingerprint', 'reason'}
                or hint['reason'] not in {'rsi_local_recovery_ready', 'rsi_terminal_round_ready'}
                or not isinstance(hint['fingerprint'], str) or not re.fullmatch('[0-9a-f]{64}', hint['fingerprint'])):
            return False
        marker = 'engineering-rsi:system-recovery:' + run['run_id']
        with shared_database_lock(self.state.path.with_suffix('.access.lock'), timeout=1):
            if hint_for(dispatched) != hint:
                return False
            with self.state.db() as db:
                prior = db.execute('SELECT value FROM meta WHERE key=?', (marker,)).fetchone()
            if prior and json.loads(prior[0]).get('fingerprint') == hint['fingerprint']:
                return False
            receipt = queue.receipt(run['queue_key'])
            if not receipt or receipt['active'] or receipt['status'] not in {'blocked', 'deferred', 'failed'}:
                return False
            if (receipt['status'], receipt['reason'], receipt['reconcile']) == ('failed', 'handler_error', 1):
                return self._readback_failed_rsi_terminal(queue, run, dispatched, receipt, hint)
            not_sent_ready = hint['reason'] == 'rsi_local_recovery_ready' and self._rsi_not_sent_recovery(dispatched)
            connection_ready = self._rsi_connection_recovery(dispatched) if hint['reason'] == 'rsi_local_recovery_ready' else None
            def commit_intent():
                if (connection_ready and self._rsi_connection_recovery(dispatched) != connection_ready
                        or not_sent_ready and not self._rsi_not_sent_recovery(dispatched)
                        or hint_for(dispatched) != hint
                        or not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running'):
                    raise ValueError('original authorization unavailable')
                with self.state.db() as db:
                    current = db.execute('SELECT active_run_id,status FROM system_tasks WHERE task_id=?', (task['task_id'],)).fetchone()
                    if not current or current['active_run_id'] != run['run_id'] or current['status'] != 'needs_attention':
                        raise ValueError('original run changed')
                    intent = hint | {'queue_key': run['queue_key'],
                        'payload_sha256': hashlib.sha256(canonical(payload).encode()).hexdigest(),
                        'queue_receipt': {key: receipt[key] for key in ('status', 'reason', 'updated', 'reconcile')}}
                    if connection_ready:
                        intent['connection_retry_fingerprint'] = connection_ready
                    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (marker, canonical(intent)))
                    db.execute("UPDATE system_task_runs SET status='resume_pending',updated=?,gate_fingerprint=? WHERE run_id=?",
                               (self.state.clock(), 'rsi:' + hint['fingerprint'], run['run_id']))
                    db.execute("UPDATE system_tasks SET status='running' WHERE task_id=?", (task['task_id'],))
            result = queue.retry_checked(run['queue_key'], expected_payload=payload,
                                         expected_receipt=receipt, commit_intent=commit_intent,
                                         allow_rsi_receipt_recovery=hint['reason'] == 'rsi_local_recovery_ready',
                                         allow_rsi_terminal_recovery=hint['reason'] == 'rsi_terminal_round_ready',
                                         allow_rsi_not_sent_recovery=not_sent_ready,
                                         allow_rsi_connection_recovery=bool(connection_ready))
            return result.get('status') == 'accepted'

    def _readback_failed_rsi_terminal(self, queue, run, payload, receipt, hint):
        """Close an exact failed scheduler run from its authorized terminal evidence only."""
        from .background_tasks import _MaintenanceDraining
        from .rsi_discovery import PersistentRsiDiscovery

        failed = {'status': 'failed', 'reason': 'handler_error'}
        if (self.conclusion_runtime is None or hint['reason'] != 'rsi_terminal_round_ready'
                or run['attempts'] != 1 or run['receipt_updated'] != receipt['updated']
                or json.loads(run['result'] or '{}') != failed):
            return False
        key = run['queue_key']
        path = queue.directory / 'last-handler-error.json'
        with writer_lock(queue.directory / 'background-tasks.lock'):
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
                    return False
                diagnostic = json.loads(path.read_text(encoding='utf8'))
                frames = diagnostic['frames']
                at = datetime.fromisoformat(diagnostic['at'])
                if (at.tzinfo is None or not run['created'] <= at.timestamp() <= receipt['updated'] <= at.timestamp() + 1
                        or diagnostic['task_sha256'] != hashlib.sha256(key.encode('utf8')).hexdigest()
                        or [frame['file'] for frame in frames] != ['flow_state.py', 'contextlib.py',
                            'knowledge_lock.py', 'contextlib.py', 'contextlib.py', 'knowledge_lock.py',
                            'knowledge_lock.py', 'pathlib.py']
                        or [frame['function'] for frame in frames[:2]] != ['db', '__enter__']
                        or not self._owner_publication_error({'error_type': diagnostic['error_type'],
                            'error_frames': [f"{frame['function']}:{frame['line']}" for frame in frames[2:]]})):
                    return False
            except (OSError, ValueError, TypeError, KeyError, OverflowError):
                return False
            observed = PersistentRsiDiscovery(self.conclusion_runtime, self.state).recovery_hint(
                payload, terminal_readback=True)
            if (not observed or observed['fingerprint'] != hint['fingerprint']
                    or observed['result']['status'] != 'completed' or 'continuation' in observed['result']):
                return False
            try:
                with queue._connect() as queued, queue._condition, queue._claim_gate(), self.state.db() as db:
                    old = queued.execute('SELECT payload,created FROM background_tasks WHERE task_key=?', (key,)).fetchone()
                    if (queue._closed or not old or json.loads(old[0]) != json.loads(run['payload'])
                            or not run['created'] <= old[1] <= receipt['updated'] or queue.receipt(key) != receipt
                            or not validate_system_run(self.state, payload)
                            or self._control(payload['session'], db=db) != 'running'):
                        return False
                    current = db.execute("SELECT r.status,r.receipt_updated,t.status AS task_status,t.active_run_id "
                        "FROM system_task_runs r JOIN system_tasks t USING(task_id) WHERE r.run_id=?", (run['run_id'],)).fetchone()
                    if (not current or tuple(current) != ('needs_attention', receipt['updated'], 'needs_attention', run['run_id'])
                            or db.execute('SELECT 1 FROM meta WHERE key=?',
                                ('system-scheduler:result:' + run['run_id'],)).fetchone()):
                        return False
                    now = self.state.clock()
                    result = dict(observed['result'], recovery='original_terminal_readback')
                    proof = {'schema_version': 1, 'queue_key': key, 'payload_sha256': input_hash(json.loads(run['payload'])),
                        'original_receipt': receipt, 'original_diagnostic': diagnostic, 'terminal_result': result,
                        'fingerprint': observed['fingerprint'], 'observed_at': now}
                    db.execute('INSERT INTO meta VALUES (?,?)',
                        ('engineering-rsi:terminal-readback:' + run['run_id'], canonical(proof)))
                    db.execute("UPDATE system_task_runs SET status='completed',result=?,updated=? WHERE run_id=?",
                        (canonical(result), now, run['run_id']))
                    db.execute("UPDATE system_tasks SET status='ready',active_run_id=NULL,last_result=? WHERE task_id='engineering-rsi'",
                        (canonical(result),))
                    return True
            except _MaintenanceDraining:
                return False

    def _native_review_recovery_fingerprint(self, run, queue_receipt):
        from .model_bindings import BindingError, native_knowledge_binding, validate_receipt_execution
        scope = {'task_id': run['task_id'], 'run_id': run['run_id'], 'queue_key': run['queue_key']}
        expected = str(run['gate_fingerprint'])
        expected = (expected.removeprefix('native-review:')
                    if run['status'] == 'resume_pending' and expected.startswith('native-review:') else None)
        with self.state.db() as db:
            rows = db.execute("""SELECT key,value FROM meta WHERE key LIKE 'background-model:%'
                AND json_extract(value,'$.native_queue_run.run_id')=?
                AND json_extract(value,'$.state') IN ('completed','response_invalid')
                AND json_type(value,'$.native_queue_receipt_sha256')='text'
                AND json_extract(value,'$.created_at') BETWEEN ? AND ?
                AND EXISTS (SELECT 1 FROM meta AS pending
                            WHERE pending.key='native-review-wait:' || json_extract(meta.value,'$.request_id'))
                AND (? IS NULL OR json_extract(value,'$.native_queue_receipt_sha256')=?)
                ORDER BY COALESCE(json_extract(value,'$.completed_at'),json_extract(value,'$.failed_at')) DESC,key
                LIMIT 12""", (run['run_id'], run['created'], queue_receipt['updated'],
                              expected, expected)).fetchall()
            for row in rows:
                receipt = json.loads(row['value'])
                hashes = (receipt.get('native_queue_input_sha256'), receipt.get('native_queue_receipt_sha256'))
                if (receipt.get('native_queue_run') != scope or receipt.get('authorization') != 'existing_codex_account'
                        or not all(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) for value in hashes)
                        or receipt['state'] == 'completed' and receipt.get('result_sha256') != input_hash(receipt.get('result'))):
                    continue
                try:
                    wait = db.execute('SELECT value FROM meta WHERE key=?',
                                      ('native-review-wait:' + receipt['request_id'],)).fetchone()
                    if not wait or json.loads(wait[0]) != native_review_wait_identity(receipt):
                        continue
                    role = ('organization_catalog_recovery' if receipt.get('catalog_recovery') is not None
                            else receipt.get('subject_kind'))
                    owner = receipt.get('owner', {})
                    binding = validate_receipt_execution(db, row['key'], receipt, expected_role=role,
                        input_sha256=receipt.get('input_sha256'), expected_owner=owner)['binding']
                    if not native_knowledge_binding(binding):
                        continue
                    if isinstance(owner, dict) and 'job_id' in owner:
                        job = db.execute('SELECT event_id,session,turn,closed FROM jobs WHERE id=?',
                                         (owner['job_id'],)).fetchone()
                        if (not job or job['closed'] is not None
                                or any(job[name] != owner.get(name) for name in ('event_id', 'session', 'turn'))):
                            continue
                except (BindingError, KeyError, ValueError, TypeError):
                    continue
                return hashes[1]
        return None

    def _resume_ended_selection_original(self, task):
        """Resume an original global fence once after its exact local closure.

        True unknowns and pending native writes remain protected. An unchanged
        unclaimed notification can recover after restart without model replay.
        """
        task_id = task['task_id']
        if task_id != TASK_ID and (task_id not in _NATIVE_REVIEW_TASKS or self.conclusion_runtime is None):
            return False
        queue = self._queues[task_id]
        with self.state.db() as db:
            row = db.execute('''SELECT r.*,t.active_run_id,t.status AS task_status
                FROM system_task_runs r JOIN system_tasks t ON t.task_id=r.task_id
                WHERE r.run_id=?''', (task['active_run_id'],)).fetchone()
        if (not row or row['active_run_id'] != row['run_id']
                or row['status'] not in ('needs_attention', 'resume_pending')):
            return False
        run = dict(row)
        payload = json.loads(run['payload'])
        dispatched = dict(payload, _system_dispatch_key=run['queue_key'])
        with shared_database_lock(self.state.path.with_suffix('.access.lock'), timeout=1):
            if not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running':
                return False
            with shared_database_lock(queue.database.with_suffix('.access.lock'), timeout=0):
                receipt = queue.receipt(run['queue_key'])
            if not receipt or receipt['status'] != 'deferred':
                return False
            health_recovery = self._health_original_recovery(task_id, receipt)
            research_recovery = self._research_original_recovery(task_id, receipt)
            native_fingerprint = None
            if (self.conclusion_runtime is not None and receipt['reason'] in _NATIVE_REVIEW_WAIT
                    and (not receipt['reconcile'] or health_recovery or research_recovery)):
                native_fingerprint = self._native_review_recovery_fingerprint(run, receipt)
            local_maintenance = (task_id == TASK_ID and self.conclusion_runtime is not None
                                 and receipt['reason'] == _LOCAL_MAINTENANCE_WAIT and receipt['reconcile'] == 0)
            if (native_fingerprint is None and not local_maintenance and (task_id != TASK_ID or receipt['reconcile']
                    or receipt['reason'] not in ('model_request_unknown_no_resend', 'saved_conclusions_require_review'))):
                return False
            retained_scan = receipt['reason'] == 'saved_conclusions_require_review'
            if native_fingerprint:
                prefix = 'native-review:'
            elif local_maintenance:
                prefix = 'local-maintenance:'
            else:
                prefix = 'retained-scan:' if retained_scan else 'ended-selection:'
            marker = task_id + ':' + prefix.rstrip(':') + '-recovery:' + run['run_id']
            retained_gate = None
            if local_maintenance:
                with self.state.db() as db:
                    prior_retained = db.execute('SELECT value FROM meta WHERE key=?',
                        ('knowledge-maintenance:retained-scan-recovery:' + run['run_id'],)).fetchone()
                if prior_retained:
                    pin = json.loads(prior_retained[0]).get('fingerprint')
                    if not isinstance(pin, str) or not re.fullmatch('[0-9a-f]{64}', pin):
                        return False
                    # The retained-scan handler already owns this same run.
                    retained_gate = 'retained-scan:' + pin
            def recovery_proof():
                if native_fingerprint:
                    return self._native_review_recovery_fingerprint(run, receipt)
                if local_maintenance:
                    ready = self._local_maintenance_recovery_fingerprint(run, receipt)
                    if ready and retained_gate:
                        from .background_conclusions import retained_scan_plan
                        plan = retained_scan_plan(self.state, json.loads(run['trigger'] or '{}'))
                        if not plan or 'retained-scan:' + plan['fingerprint'] != retained_gate:
                            return None
                    return ready
                if not retained_scan:
                    from .background_model_receipts import ReadOnlyReceiptSnapshot
                    with self.state.db() as connection:
                        connection.execute('PRAGMA query_only=ON')
                        connection.execute('BEGIN')
                        with ReadOnlyReceiptSnapshot(connection) as db:
                            return ended_selection_recovery_fingerprint(db, now=self.state.clock(), blocked_at=receipt['updated'])
                from .background_conclusions import retained_scan_plan
                from .background_maintenance import Maintenance
                reader = Maintenance.__new__(Maintenance)
                reader.state = self.state
                if reader._unresolved_reason():
                    return None
                plan = retained_scan_plan(self.state, json.loads(run['trigger'] or '{}'))
                return plan['fingerprint'] if plan else None
            fingerprint = recovery_proof()
            with self.state.db() as db:
                saved = db.execute('SELECT value FROM meta WHERE key=?', (marker,)).fetchone()
            if fingerprint is None:
                return False
            dispatch_gate = retained_gate or prefix + fingerprint
            intent = {'fingerprint': fingerprint, 'queue_key': run['queue_key'],
                'payload_sha256': hashlib.sha256(canonical(payload).encode()).hexdigest(),
                'queue_receipt': {key: receipt[key] for key in ('status', 'reason', 'updated', 'reconcile')}}
            previous = json.loads(saved[0]) if saved else None
            history = list(previous.get('recovery_fingerprints', [])) if previous else []
            if (any(not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value) for value in history)
                    or len(history) > 64):
                return False
            if previous and previous.get('fingerprint') not in history:
                if not isinstance(previous.get('fingerprint'), str) or not re.fullmatch('[0-9a-f]{64}', previous['fingerprint']):
                    return False
                history.append(previous.get('fingerprint'))
            replay = (run['status'] == 'resume_pending' and previous
                and all(previous.get(field) == value for field, value in intent.items())
                and run['gate_fingerprint'] == dispatch_gate)
            if run['status'] == 'resume_pending' and not replay:
                return False
            if fingerprint in history and not replay:
                return False
            if fingerprint not in history:
                if len(history) >= 64:
                    return False
                history.append(fingerprint)
            intent['recovery_fingerprints'] = history
            if receipt['active']:
                return replay
            def commit_intent():
                if not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running':
                    raise ValueError('original authorization unavailable')
                with self.state.db() as db:
                    current = db.execute('''SELECT r.status,r.gate_fingerprint,t.active_run_id
                        FROM system_task_runs r JOIN system_tasks t ON t.task_id=r.task_id
                        WHERE r.run_id=?''', (run['run_id'],)).fetchone()
                    if (not current or current['active_run_id'] != run['run_id']
                            or current['status'] != run['status']
                            or current['gate_fingerprint'] != run['gate_fingerprint']
                            or recovery_proof() != fingerprint):
                        raise ValueError('original recovery evidence changed')
                    if not replay:
                        db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (marker, canonical(intent)))
                        db.execute("UPDATE system_task_runs SET status='resume_pending',updated=?,gate_fingerprint=? WHERE run_id=?",
                            (self.state.clock(), dispatch_gate, run['run_id']))
                        db.execute("UPDATE system_tasks SET status='running' WHERE task_id=?", (task_id,))
            with shared_database_lock(queue.database.with_suffix('.access.lock'), timeout=0):
                options = {}
                if native_fingerprint and health_recovery:
                    options['allow_health_receipt_recovery'] = True
                if native_fingerprint and research_recovery:
                    options['allow_research_registration_recovery'] = True
                result = queue.retry_checked(run['queue_key'], expected_payload=payload,
                    expected_receipt=receipt, commit_intent=commit_intent, **options)
            return result.get('status') == 'accepted'

    @staticmethod
    def _unknown(receipt):
        return (receipt['reconcile'] or receipt['reason'] in _UNKNOWN
                or any(word in receipt['reason'] for word in ('unknown', 'requires_review', 'not_verified')))

    def _policy_hold(self, receipt, previous_gate, session):
        """Local control changes permit one same-key check, never an unknown resend."""
        reason = receipt['reason']
        if self._unknown(receipt) or reason not in _CONTROL_BLOCKED | _BUDGET_BLOCKED or not session:
            return None
        with self.state.db() as db:
            controls = [db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
                for key in ('background-maintenance:control', 'background-maintenance:session:' + session)]
        values = [row[0] if row else None for row in controls]
        if reason in _BUDGET_BLOCKED:
            policy = self.state.directory / 'budget.json'
            try:
                # A digest is only a recheck signal; the handler still validates
                # current policy, actual gateway limits and its original receipt.
                if policy.is_symlink() or policy.stat().st_size > 65536:
                    raise ValueError()
                values.append(hashlib.sha256(policy.read_bytes()).hexdigest())
            except (OSError, ValueError):
                values.append(None)
        gate = hashlib.sha256(canonical(values).encode()).hexdigest()
        resumed = (self._control(session) == 'running' and
            (previous_gate is not None and previous_gate != gate
             or previous_gate is None and reason in _CONTROL_BLOCKED))
        return gate, resumed

    def _scan_original_receipts(self, now):
        # Historical deferred owners are resumed using their exact queue row,
        # never re-attributed to the system registration's session. A rotating
        # bounded cursor prevents old attention rows from starving later owners.
        from .retained_closure import recover_recent_plans
        dispatched = recover_recent_plans(self.state,self.queue)
        cursor_key = 'system-scheduler:queue-scan-cursor'
        deadline = time.monotonic() + 1
        with self.state.db() as db:
            cursor = db.execute('SELECT value FROM meta WHERE key=?', (cursor_key,)).fetchone()
        after = json.loads(cursor[0]) if cursor else ''
        rows = self.queue.retry_candidates(after_key=after, limit=8)
        protected_keys = [row['key'] for row in rows if row['key'].startswith('evt-') and self._unknown(row)]
        protected = {}
        if protected_keys:
            placeholders = ','.join('?' for _ in protected_keys)
            with self.state.db() as db:
                protected = {row['task_key']: row for row in db.execute(
                    f"SELECT task_key,receipt_updated,fingerprint FROM system_queue_receipts "
                    f"WHERE status='needs_attention' AND task_key IN ({placeholders})", protected_keys)}
        last_checked = None
        for receipt in rows:
            # Finish at a row boundary, always permitting at least one row.
            # Advancing only this tail preserves all unexamined candidates.
            if last_checked is not None and time.monotonic() >= deadline:
                break
            last_checked = receipt['key']
            if receipt['key'].startswith('system:'):
                continue
            observed = protected.get(receipt['key'])
            if (observed and observed['receipt_updated'] == receipt['updated']
                    and observed['fingerprint'] == canonical([receipt['status'], receipt['reason'], bool(receipt['reconcile'])])):
                continue  # Unchanged protected observation, never a dispatch decision.
            try:
                dispatched += self._scan_original_receipt(receipt, now, dispatched)
            except (LockBusy, OSError, sqlite3.Error):
                # No success is inferred. Revisit this exact receipt on the
                # next rotation without keeping later keys behind it.
                continue
        cursor_tail = last_checked or ''
        if cursor_tail != after:
            with self.state.db() as db:
                db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (cursor_key, canonical(cursor_tail)))

    def _scan_original_receipt(self, receipt, now, dispatched):
        current = self.queue.receipt(receipt['key'])
        if not current or current['active'] or current['status'] in ('pending','running','recovery','completed'):
            return 0
        receipt.update(current)
        if receipt['key'].startswith('backfill:'):
            from .retained_closure import recover_original_queue
            resumed = recover_original_queue(self.state,self.queue,receipt,
                allow_dispatch=dispatched < self.queue.batch_limit)
            if resumed is not None:
                return int(resumed == 'accepted')
        fingerprint = canonical([receipt['status'], receipt['reason'], bool(receipt['reconcile'])])
        hold = None
        if not self._unknown(receipt) and receipt['reason'] in _CONTROL_BLOCKED | _BUDGET_BLOCKED:
            with self.state.db() as db:
                old = db.execute('SELECT * FROM system_queue_receipts WHERE task_key=?', (receipt['key'],)).fetchone()
            hold = self._policy_hold(receipt, old['gate_fingerprint'] if old else None,
                                     self.queue.owner_session(receipt['key']))
        if hold:
            gate, resumed = hold
            if resumed and dispatched >= self.queue.batch_limit:
                # Do not consume another owner's control-change signal
                # before its bounded dispatch slot is available.
                return 0
            with self.state.db() as db:
                db.execute('''INSERT OR REPLACE INTO system_queue_receipts
                    (task_key,receipt_updated,fingerprint,attempts,retry_at,status,gate_fingerprint)
                    VALUES (?,?,?,?,?,?,?)''',
                    (receipt['key'], receipt['updated'], fingerprint, 0, None, 'waiting_control', gate))
            if resumed:
                self.queue.retry(receipt['key'])
            return int(resumed)
        with self.state.db() as db:
            old = db.execute('SELECT * FROM system_queue_receipts WHERE task_key=?', (receipt['key'],)).fetchone()
            if not old or old['receipt_updated'] != receipt['updated'] or old['fingerprint'] != fingerprint:
                attempts = old['attempts'] + 1 if old and old['fingerprint'] == fingerprint else 1
                attention = self._unknown(receipt) or attempts >= self.retry_limit
                db.execute('''INSERT OR REPLACE INTO system_queue_receipts
                    (task_key,receipt_updated,fingerprint,attempts,retry_at,status) VALUES (?,?,?,?,?,?)''',
                    (receipt['key'], receipt['updated'], fingerprint, attempts,
                     None if attention else now + min(300., 2. ** attempts),
                     'needs_attention' if attention else 'waiting_retry'))
                return 0
            if old['status'] == 'needs_attention' or old['retry_at'] > now or dispatched >= self.queue.batch_limit:
                return 0
        self.queue.retry(receipt['key'])
        return 1

    def _replay_engineering_notification(self, task, run, receipt):
        """Replay only an unchanged, demonstrably unclaimed local notification."""
        if (task['task_id'] != 'engineering-rsi' or run['status'] != 'resume_pending'
                or not str(run['gate_fingerprint']).startswith('rsi:')):
            return False
        hint_for = self._recovery_hints.get(task['task_id'])
        if hint_for is None or receipt is None:
            return False
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?',
                ('engineering-rsi:system-recovery:' + run['run_id'],)).fetchone()
        intent = json.loads(row[0]) if row else {}
        payload = json.loads(run['payload'])
        identity = {key: receipt.get(key) for key in ('status', 'reason', 'updated', 'reconcile')}
        if (intent.get('queue_key') != run['queue_key'] or intent.get('queue_receipt') != identity
                or intent.get('payload_sha256') != hashlib.sha256(canonical(payload).encode()).hexdigest()
                or run['gate_fingerprint'] != 'rsi:' + str(intent.get('fingerprint'))):
            return False  # Claim or execution changes the durable receipt identity.
        if receipt['active']:
            return True  # Already notified, but not claimed: retain resume_pending.
        dispatched = dict(payload, _system_dispatch_key=run['queue_key'])
        expected_hint = {key: intent[key] for key in ('fingerprint', 'reason')}
        if not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running':
            return True
        hint = hint_for(dispatched)
        if hint is None:
            return True  # Wait for local readiness without losing the notification proof.
        if hint != expected_hint:
            return False  # A new fingerprint can follow the ordinary stopped-run CAS.
        queue = self._queues[task['task_id']]
        with shared_database_lock(self.state.path.with_suffix('.access.lock'), timeout=1):
            if hint_for(dispatched) != expected_hint or self._control(payload['session']) != 'running':
                return True
            connection_ready = intent.get('connection_retry_fingerprint')
            if connection_ready and self._rsi_connection_recovery(dispatched) != connection_ready:
                return True
            def confirm_original():
                if (connection_ready and self._rsi_connection_recovery(dispatched) != connection_ready
                        or not validate_system_run(self.state, dispatched) or self._control(payload['session']) != 'running'):
                    raise ValueError('original authorization unavailable')
                with self.state.db() as db:
                    current = db.execute('''SELECT t.active_run_id,r.status,r.gate_fingerprint
                        FROM system_task_runs r JOIN system_tasks t ON t.task_id=r.task_id
                        WHERE r.run_id=?''', (run['run_id'],)).fetchone()
                if (not current or current['active_run_id'] != run['run_id'] or current['status'] != 'resume_pending'
                        or current['gate_fingerprint'] != run['gate_fingerprint'] or hint_for(dispatched) != expected_hint):
                    raise ValueError('original recovery intent changed')
            result = queue.retry_checked(run['queue_key'], expected_payload=payload,
                expected_receipt=receipt, commit_intent=confirm_original,
                allow_rsi_receipt_recovery=expected_hint['reason'] == 'rsi_local_recovery_ready',
                allow_rsi_terminal_recovery=expected_hint['reason'] == 'rsi_terminal_round_ready',
                allow_rsi_connection_recovery=bool(connection_ready))
            return result.get('status') == 'accepted'

    def _replay_research_initialization(self, task, run, receipt, now):
        "Restore a historical notification or let the original scheduler own its backoff."
        if task['task_id'] != 'research-disposition' or not receipt or receipt['reconcile'] != 1:
            return None
        from .research_runtime import (INITIALIZATION_RECOVERY, INITIALIZATION_RETRY, INITIALIZATION_PAUSED,
                                       initialization_intent_matches)
        historical = (receipt['status'],receipt['reason']) == ('failed','handler_error')
        retry = (receipt['status'],receipt['reason']) == ('deferred',INITIALIZATION_RETRY)
        pause = (receipt['status'],receipt['reason']) == ('deferred',INITIALIZATION_PAUSED)
        if not (historical or retry or pause):
            return None
        payload = json.loads(run['payload'])
        with shared_database_lock(self.state.path.with_suffix('.access.lock'), timeout=1):
            with self.state.db() as db:
                row = db.execute('SELECT value FROM meta WHERE key=?',
                                 (INITIALIZATION_RECOVERY + run['run_id'],)).fetchone()
                intent = json.loads(row[0]) if row else None
            if not intent or intent.get('state') != 'pending':
                return None
            snapshot = intent.get('receipt', {})
            if (set(snapshot) != {'status','reason','updated','reconcile'}
                    or not initialization_intent_matches(intent, run, snapshot)
                    or run['gate_fingerprint'] != self._retry_fingerprint(run['queue_key'],snapshot)
                    or historical and (run['status'] != 'resume_pending'
                                       or not initialization_intent_matches(intent, run, receipt))
                    or not historical and receipt['updated'] <= snapshot['updated']):
                return None
            if run['status'] == 'needs_attention' or receipt['active'] or self._control(payload['session']) != 'running':
                return 'handled'
            if retry:
                if run['receipt_updated'] != receipt['updated']:
                    return 'backoff'
                if run['status'] != 'resume_pending' and (run['retry_at'] is None or run['retry_at'] > now):
                    return 'handled'
            dispatched = dict(payload, _system_dispatch_key=run['queue_key'])
            def confirm():
                with self.state.db() as db:
                    current = db.execute("SELECT r.status,r.attempts,r.gate_fingerprint,t.active_run_id "
                                         "FROM system_task_runs r JOIN system_tasks t ON t.task_id=r.task_id "
                                         "WHERE r.run_id=?", (run['run_id'],)).fetchone()
                    if (not current or tuple(current) != (run['status'],run['attempts'],run['gate_fingerprint'],run['run_id'])
                            or self._control(payload['session'], db=db) != 'running'
                            or not validate_system_run(self.state, dispatched)):
                        raise ValueError('original initialization authorization changed')
                    if run['status'] != 'resume_pending':
                        db.execute("UPDATE system_task_runs SET status='resume_pending',retry_at=NULL WHERE run_id=?",
                                   (run['run_id'],))
            self._queues[task['task_id']].retry_checked(run['queue_key'], expected_payload=payload,
                expected_receipt=receipt, commit_intent=confirm, allow_research_initialization_recovery=True)
        return 'handled'

    def _observe(self, task, now, *, completed_only=False):
        task_id = task['task_id']
        queue = self._queues[task_id]
        with self.state.db() as db:
            run = dict(db.execute('SELECT * FROM system_task_runs WHERE run_id=?', (task['active_run_id'],)).fetchone())
        receipt = queue.receipt(run['queue_key'])
        research_initialization = None
        if completed_only:
            if not receipt or receipt['status'] != 'completed' or receipt['active']:
                return False
        else:
            if self._replay_engineering_notification(task, run, receipt):
                return False
            research_initialization = self._replay_research_initialization(task, run, receipt, now)
            if research_initialization == 'handled':
                return False
        if receipt is None:
            payload = json.loads(run['payload'])
            if run['status'] == 'accepted':
                self._dispatch_accepted_run(queue, payload)
            else:
                queue.enqueue(run['queue_key'], payload)
                queue.wake(retry=False)
            return False
        if (task_id == TASK_ID and not receipt['active'] and not receipt['reconcile']
                and receipt['status'] == 'deferred' and receipt['reason'] in (
                    'maintenance_completed', 'model_request_unknown_no_resend', 'saved_conclusions_require_review')):
            with self.state.db() as db:
                row = db.execute('SELECT value FROM meta WHERE key=?',
                    ('background-conclusions:page:' + run['run_id'],)).fetchone()
            page = json.loads(row[0]) if row else None
            payload = json.loads(run['payload'])
            if (page and page.get('continuable') is True and page.get('done') is False
                    and validate_system_run(self.state, dict(payload, _system_dispatch_key=run['queue_key']))
                    and self._control(payload['session']) == 'running'
                    and queue.restore_progress(run['queue_key'], payload=payload, expected=receipt,
                        hint={'scope': 'maintenance:' + input_hash(payload['session']), 'mode': 'progress',
                              'fingerprint': input_hash(page)})):
                return False
        if receipt['status'] == 'pending' and not receipt['active'] and not receipt['reconcile']:
            # Main maintenance shares the historical Hook queue. Notify this
            # existing pending owner directly instead of leaving it behind the
            # older backlog; no payload, receipt or reconcile flag is replaced.
            with shared_database_lock(self.state.path.with_suffix('.access.lock')):
                with self.state.db() as db:
                    current = db.execute('''SELECT r.payload,r.queue_key,r.status,t.event_id
                        FROM system_task_runs r JOIN system_tasks t ON t.task_id=r.task_id
                        WHERE r.run_id=? AND r.task_id=? AND t.active_run_id=r.run_id
                        AND t.status='running' ''', (run['run_id'],task_id)).fetchone()
                payload = json.loads(run['payload'])
                marker = {'task_id':task_id,'run_id':run['run_id'],'queue_key':run['queue_key']}
                event = self.state.get_event(payload.get('event_id'))
                if (current and current['status'] in ('queued','running')
                        and current['payload'] == run['payload'] and current['queue_key'] == run['queue_key']
                        and payload.get('_system_run') == marker
                        and event and event['id'] == current['event_id'] and event['kind'] == 'UserPromptSubmit'
                        and all(event[k] == payload.get(k) for k in ('session','turn','kind'))
                        and validate_system_run(self.state, dict(payload,_system_dispatch_key=run['queue_key']))
                        and self._control(payload['session']) == 'running'):
                    queue.retry(run['queue_key'])
        result = {'status': receipt['status'], 'reason': receipt['reason']}
        with self.state.db() as db:
            stored = db.execute('SELECT value FROM meta WHERE key=?', ('system-scheduler:result:' + run['run_id'],)).fetchone()
            if stored:
                detail = json.loads(stored[0])
                if isinstance(detail.get('stage'),str):
                    result['stage'] = detail['stage'][:100]
                if detail.get('display_reason') == 'rsi_local_result_pending':
                    result['display_reason'] = detail['display_reason']
                progress = detail.get('progress')
                if isinstance(progress, dict) and type(progress.get('completed')) is int and progress['completed'] >= 0 and (progress.get('total') is None or type(progress['total']) is int and progress['total'] >= progress['completed']):
                    result['progress'] = {k:progress.get(k) for k in ('completed','total')}
                if 'items' in detail:
                    result['items'] = detail['items']
                if task_id == 'knowledge-health' and 'health_summary' in detail:
                    result['health_summary'] = detail['health_summary']
            if task_id == TASK_ID and receipt['reason'] == SCOPED_MAINTENANCE_COMPLETE:
                scan = db.execute('SELECT value FROM meta WHERE key=?',
                    ('background-conclusions:scan:' + run['run_id'],)).fetchone()
                result['stage'] = '本轮扫描已结束，待复核事项保留原待办及回执'
                if scan:
                    result['items'] = json.loads(scan[0]).get('items', [])
            if receipt['status'] in ('pending', 'running', 'recovery') or receipt['active']:
                # An in-memory notification/lock-wait is not a durable claim. Keep
                # the persisted intent until the queue actually changes its row.
                if (run['status'] == 'resume_pending' and receipt['status'] == 'deferred'
                        and str(run['gate_fingerprint']).startswith('retry:')):
                    return False
                status = 'queued' if receipt['status'] == 'pending' else 'running'
                # Original recovery can resume without changing the run's status.
                # Publish its exact latest summary and clear only this task's old
                # failure projection, without touching receipts or retry history.
                encoded = canonical(result)
                db.execute('UPDATE system_task_runs SET status=?,result=?,updated=MAX(updated,?) '
                    "WHERE run_id=? AND (status!=? OR COALESCE(result,'')!=?)",
                    (status,encoded,now,run['run_id'],status,encoded))
                db.execute("UPDATE system_tasks SET status='running',last_result=? "
                    "WHERE task_id=? AND active_run_id=? AND (status!='running' OR COALESCE(last_result,'')!=?)",
                    (encoded,task_id,run['run_id'],encoded))
                return False
        if receipt['status'] == 'completed':
            with self.state.db() as db:
                db.execute("UPDATE system_task_runs SET status='completed',result=?,updated=? WHERE run_id=?",
                    (canonical(result), now, run['run_id']))
                db.execute("UPDATE system_tasks SET active_run_id=NULL,status='ready',last_result=? WHERE task_id=?",
                    (canonical(result), task_id))
            return True
        # A recovery-only result or ambiguous request never opens a new run.
        unknown = self._unknown(receipt) and research_initialization != 'backoff'
        if (run['status'] == 'resume_pending' and str(run['gate_fingerprint']).startswith('retry:')
                and research_initialization != 'backoff'):
            health_recovery = self._health_original_recovery(task_id, receipt)
            research_recovery = self._research_original_recovery(task_id, receipt)
            if ((not unknown or health_recovery or research_recovery) and receipt['status'] == 'deferred'
                    and (receipt['reason'] == 'saved_conclusions_deferred' or health_recovery or research_recovery)
                    and run['gate_fingerprint'] == self._retry_fingerprint(run['queue_key'],receipt)):
                # Replay only the unclaimed local notification, never a model
                # or native request, and only for this exact unchanged receipt.
                with shared_database_lock(self.state.path.with_suffix('.access.lock')):
                    queue.retry_checked(run['queue_key'],expected_payload=json.loads(run['payload']),
                                        expected_receipt=receipt,commit_intent=lambda:None,
                                        allow_health_receipt_recovery=health_recovery,
                                        allow_research_registration_recovery=research_recovery)
            else:
                with self.state.db() as db:
                    db.execute("UPDATE system_task_runs SET status='needs_attention',result=?,receipt_updated=?,retry_at=NULL,updated=? WHERE run_id=?",
                               (canonical(result),receipt['updated'],now,run['run_id']))
                    db.execute("UPDATE system_tasks SET status='needs_attention',last_result=? WHERE task_id=?",
                               (canonical(result),task_id))
            return False
        session = json.loads(run['payload'])['session']
        hold = self._policy_hold(receipt, run['gate_fingerprint'], session)
        if hold:
            gate, resumed = hold
            same_receipt = (run['receipt_updated'] == receipt['updated']
                and run['gate_fingerprint'] == gate and run['result'] == canonical(result))
            # Older runs could persist a running gate while still waiting for a
            # pause to clear. A persisted dispatch intent also survives a closed
            # queue or restart until this original receipt actually changes.
            old_pause = (run['status'] == 'waiting_control' and run['attempts'] == 0
                and receipt['reason'] == 'background_maintenance_paused')
            if (not resumed and same_receipt
                    and (old_pause or run['status'] == 'resume_pending')
                    and self._control(session) == 'running'):
                resumed = True
            attempts = (max(1, run['attempts']) if run['status'] == 'resume_pending'
                and run['receipt_updated'] != receipt['updated'] else run['attempts'])
            with self.state.db() as db:
                db.execute('''UPDATE system_task_runs SET status=?,attempts=?,receipt_updated=?,
                    retry_at=NULL,result=?,updated=?,gate_fingerprint=? WHERE run_id=?''',
                    ('resume_pending' if resumed else 'waiting_control', attempts,
                     receipt['updated'], canonical(result), now, gate, run['run_id']))
                db.execute('UPDATE system_tasks SET status=?,last_result=? WHERE task_id=?',
                    ('running' if resumed else 'paused' if receipt['reason'] in _CONTROL_BLOCKED else 'needs_attention',
                     canonical(result), task_id))
            if resumed:
                queue.retry(run['queue_key'])
            return False
        # Older consumers omitted coalesced waiters from receipt.active, so
        # their local wait could exhaust retries. Once that exact receipt
        # changes after scope release, classify its actual result afresh. This
        # does not reopen an ambiguous result or retry an unchanged local wait.
        released_scope = (run['status'] == 'needs_attention'
            and run['result'] == canonical({'status': 'deferred', 'reason': 'active_scope_owned'})
            and receipt['updated'] != run['receipt_updated']
            and receipt['reason'] != 'active_scope_owned')
        if run['status'] == 'needs_attention' and not released_scope:
            return False
        if receipt['updated'] != run['receipt_updated']:
            attempts = 1 if released_scope else run['attempts'] + 1
            attention = unknown or attempts >= self.retry_limit
            retry_at = None if attention else now + min(300., 2. ** attempts)
            with self.state.db() as db:
                db.execute('''UPDATE system_task_runs SET status=?,attempts=?,receipt_updated=?,retry_at=?,result=?,updated=?
                    WHERE run_id=?''', ('needs_attention' if attention else 'waiting_retry', attempts,
                    receipt['updated'], retry_at, canonical(result), now, run['run_id']))
                db.execute('UPDATE system_tasks SET status=?,last_result=? WHERE task_id=?',
                    ('needs_attention' if attention else 'running', canonical(result), task_id))
            return False
        if run['retry_at'] is not None and run['retry_at'] <= now:
            # Retry the original queue identity, never make a successor request.
            queue.retry(run['queue_key'])
        return False

    def status_runtime(self):
        alive = bool(self._thread and self._thread.is_alive() and not self._stop.is_set())
        return {'service_state': self._service_state if alive else 'stopped', 'worker_alive': alive,
                'bound_tasks': tuple(self._queues)}

    def _observe_status(self, db, rows, previous=None):
        """Capture display fields in the scheduler's current database gate."""
        observed = time.time()
        controls = {session: self._control(session, db=db)
                    for session in {json.loads(row['event_payload'])['session'] for row in rows}}

        def run_view(row):
            return {'id':row['run_id'], 'task_id':row['task_id'], 'status':row['status'],
                    'created_at':row['created'], 'updated_at':row['updated'],
                    'retry_at': row['retry_at'] if row['status'] == 'waiting_retry' else None,
                    'result':json.loads(row['result']) if row['result'] else None}

        active_ids = {row['active_run_id'] for row in rows if row['active_run_id']}
        active = {}
        for identity in active_ids:
            row = db.execute('''SELECT run_id,task_id,status,created,updated,result,retry_at
                FROM system_task_runs WHERE run_id=?''', (identity,)).fetchone()
            if row is not None:
                active[identity] = run_view(row)

        history_at = previous['runs_observed_at'] if previous else None
        newest_run_row = db.execute('SELECT max(rowid) FROM system_task_runs').fetchone()[0] or 0
        if history_at is not None and 0 <= observed - history_at < 15:
            # A just-finished run left the active set; refresh its historical
            # row even when the rest of the history still fits the cache window.
            recently_active = {task['active_run_id'] for task in previous['tasks'] if task.get('active_run_id')}
            refreshed = {row['run_id']: run_view(row) for row in db.execute(
                '''SELECT run_id,task_id,status,created,updated,result,retry_at
                   FROM system_task_runs WHERE rowid>? ORDER BY rowid DESC LIMIT 100''',
                (previous['_newest_run_row'],))}
            refreshed.update(active)
            for identity in recently_active - active_ids:
                row = db.execute('''SELECT run_id,task_id,status,created,updated,result,retry_at
                    FROM system_task_runs WHERE run_id=?''', (identity,)).fetchone()
                if row is not None:
                    refreshed[identity] = run_view(row)
            by_id = {run['id']: run for run in previous['runs']} | refreshed
            runs = sorted(by_id.values(), key=lambda run: run['created_at'], reverse=True)[:100]
        else:
            runs = [run_view(row) for row in db.execute('''SELECT run_id,task_id,status,created,updated,result,retry_at
                FROM system_task_runs ORDER BY created DESC LIMIT 100''')]
            history_at = observed

        tasks = []
        requests = dict(db.execute('SELECT key,value FROM meta WHERE key GLOB ?', (_REQUEST_PREFIX + '*',)))
        for row in sorted(rows, key=lambda task: task['task_id'] != TASK_ID):
            task_id = row['task_id']
            control = controls[json.loads(row['event_payload'])['session']]
            status = ('unconfigured' if task_id != TASK_ID and task_id not in self._queues else
                      'paused' if control != 'running' else row['status'])
            active_id = row['active_run_id']
            current_run = active.get(active_id)
            state = 'waiting' if status == 'ready' else status
            if status == 'running' and current_run and current_run['status'] in ('accepted', 'queued', 'waiting_retry', 'needs_attention'):
                state = current_run['status']
            pending = None
            if marker := requests.get(_REQUEST_PREFIX + task_id):
                request = json.loads(marker)
                if request_id := request.get('_system_run_id'):
                    scope = request['options'].get('scope')
                    pending = {'run_id': request_id, 'accepted_at': request['accepted_at'],
                               'scope': scope if scope in ('work', 'research') else None,
                               'status': 'accepted' if status == 'ready' else status}
                    if waiting := request.get('waiting_for'):
                        pending['waiting_for'] = waiting
            tasks.append({'id':task_id, 'name':row['name'], 'scope':'system',
                'state':state, 'status':status,
                'interval_seconds':row['interval_seconds'], 'last_run_at':row['last_run_at'],
                'next_run_at':None if status in ('paused','needs_attention','unconfigured') else row['next_run_at'],
                'last_result':json.loads(row['last_result']) if row['last_result'] else None,
                'authorizing_event_id':row['event_id'], 'retry_at':current_run['retry_at'] if current_run else None,
                'active_run_id':active_id, 'current_run':current_run, 'pending_request':pending})
        if not tasks:
            tasks.append({'id':TASK_ID, 'name':'知识维护', 'scope':'system', 'state':'paused',
                'status':'unconfigured', 'interval_seconds':self.interval_seconds, 'last_run_at':None,
                'next_run_at':None, 'last_result':None, 'authorizing_event_id':None, 'retry_at':None})
        return {'schema_version':1, 'service_state':'running' if rows else 'unconfigured',
                'observed_at':observed, 'runs_observed_at':history_at, '_newest_run_row':newest_run_row,
                'tasks':tasks, 'runs':runs}

    def status(self):
        alive = self.status_runtime()['worker_alive']
        # Workbench requests use the running scheduler's own projection. A
        # standalone status caller can still obtain its own locked read.
        if alive:
            value = self._status_snapshot
            if value is None:
                return {'schema_version':1, 'service_state':'unavailable', 'worker_alive':True,
                        'tasks':[], 'initializing':True, 'message':'正在等待调度服务首次发布状态'}
            stale = (self._status_refresh_failed or self._service_state == 'unavailable'
                     or not 0 <= time.time() - value['observed_at'] < 30)
            return {**value, 'worker_alive':True, 'stale':stale}
        try:
            with self.state.db() as db:
                db.execute('PRAGMA query_only=ON')
                db.execute('BEGIN')
                rows = db.execute('SELECT * FROM system_tasks ORDER BY rowid').fetchall()
                value = self._observe_status(db, rows)
            if value['service_state'] != 'unconfigured':
                value['service_state'] = 'unavailable' if self._service_state == 'unavailable' else 'stopped'
            return {**value, 'worker_alive':False}
        except Exception:
            return {'schema_version': 1, 'service_state': 'unavailable', 'worker_alive': alive, 'tasks': [],
                    'message': '系统调度状态暂不可用'}
