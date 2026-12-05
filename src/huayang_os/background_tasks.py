"""Small persistent queue consumed by one worker, with optional service scans.

Only minimal, already-authorized references belong in payloads. The caller is
responsible for excluding credentials, raw conversations and private material.
Handlers must reconcile original receipts when ``_background_recovery`` exists;
this queue cannot make an external write exactly-once.
"""
from __future__ import annotations

import json
import hashlib
import math
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3
import threading
import time
from uuid import uuid4
from typing import Callable

from .knowledge_lock import shared_database_lock, writer_lock
from .locking import LockBusy


_STATES = ('pending', 'running', 'recovery', 'completed', 'deferred', 'blocked', 'failed')
_RESULT_STATES = frozenset(('completed', 'deferred', 'blocked', 'failed'))
MAINTENANCE_QUEUES = frozenset(('knowledge-organization', 'engineering-rsi', 'knowledge-health', 'research-disposition', 'weknora-upgrade'))


class BackgroundPayloadTooLarge(ValueError):
    pass


def encode_background_payload(payload):
    if not isinstance(payload, dict) or any(k in payload for k in ('_background_recovery', '_background_continuation', '_system_dispatch_key')):
        raise ValueError('invalid background task payload')
    try:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
        size = len(encoded.encode('utf-8'))
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise ValueError('invalid background task payload') from None
    if size > 8192:
        raise BackgroundPayloadTooLarge('invalid background task payload')
    return encoded


class MaintenanceDrain:
    """A fixed, expiring local lease; it never edits user maintenance control."""
    def __init__(self, directory, *, clock=time.time):
        self.path = Path(directory).resolve() / 'activation-drain.json'
        self.lock = self.path.with_suffix('.lock')
        self.clock = clock

    def read(self):
        try:
            if self.path.is_symlink() or self.path.stat().st_size > 2048:
                return None
            value = json.loads(self.path.read_text(encoding='utf8'))
            if (set(value) != {'schema_version','task_id','token','created_at','expires_at'}
                    or value['schema_version'] != 1
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}', value['task_id'])
                    or not re.fullmatch(r'[a-f0-9]{32}', value['token'])
                    or any(type(value[key]) not in (int,float) or not math.isfinite(value[key]) for key in ('created_at','expires_at'))
                    or not 0 <= value['expires_at'] - value['created_at'] <= 180):
                return None
            return value
        except (OSError, ValueError, TypeError, KeyError):
            return None

    def active(self):
        value = self.read()
        return value if value and value['created_at'] <= self.clock() < value['expires_at'] else None

    def acquire(self, task_id, *, ttl=180):
        if (not isinstance(task_id,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}',task_id)
                or type(ttl) not in (int,float) or not math.isfinite(ttl) or not 0 < ttl <= 180):
            raise ValueError('invalid maintenance drain lease')
        from .cli_executor import save_json
        with writer_lock(self.lock):
            current = self.active()
            if current:
                if current['task_id'] != task_id:
                    raise LockBusy('Another framework activation is draining')
                return current  # Repeated activation does not prolong the lease.
            now = self.clock()
            value = {'schema_version':1,'task_id':task_id,'token':uuid4().hex,'created_at':now,'expires_at':now+ttl}
            save_json(self.path, value)
            return value

    def release(self, task_id, token=None):
        from .cli_executor import save_json
        with writer_lock(self.lock):
            current = self.read()
            if current and current['task_id'] == task_id and (token is None or current['token'] == token):
                save_json(self.path, dict(current, expires_at=current['created_at']))


class _MaintenanceDraining(Exception):
    pass


class BackgroundTasks:
    """A bounded event consumer with persistent key deduplication.

    ``enqueue`` persists but does not wake; ``wake`` only signals a daemon thread.
    Concurrent wake signals coalesce. Each wake cycle drains pending/recovery
    work in bounded batches, releasing the process lock between batches.
    Ordinary deferred, blocked and failed tasks retry at most once per wake
    cycle. Explicit owner-bound activity hints continue their original batch;
    transient local lock contention resumes the same wake or reads the original
    receipt with bounded backoff. Recovery takes priority and older retries
    cannot be starved by new tasks. Completed keys are never reused.
    ``close`` stops future claims without waiting for an in-flight handler, which
    may still finish its receipt. No remote I/O is performed by this module.
    """
    def __init__(self, directory, handler: Callable[[dict], dict], *, batch_limit=3):
        if not callable(handler) or type(batch_limit) is not int or not 1 <= batch_limit <= 100:
            raise ValueError('invalid background queue configuration')
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.database = self.directory / 'background-tasks.sqlite3'
        self.handler, self.batch_limit = handler, batch_limit
        self._condition = threading.Condition()
        self._enqueue_lock = threading.Lock()
        self._pending = False
        self._pending_retry = False
        self._closed = False
        self._running = False
        self._state = 'ready'
        # Only a handler's explicit, authoritative continuation opens an
        # activity lane. Ordinary deferred work retains once-per-event retry.
        self._continuations = {}
        self._continuation_stall_limit = 30 * 60
        self._continuation_progress_delay = .01
        self._continuation_native_delay = 1.0
        self._ordinary_batch_yield = .05
        self._continuation_attempts = 0
        self._coalesced = {}
        self._ready_keys = set()
        self._targeted_inflight = set()
        self._stalled_scopes = set()
        self._retry_key = None
        self._priority_last = False
        self._maintenance_sweep = None
        self._wake_coalescer = None
        self._wake_observer = None
        self._wake_coalescing_available = False
        self._wake_coalescing_day = lambda: int((time.time() + 28800) // 86400)
        self._activation_drain = None
        with self._connect() as db:
            # Host hooks and the Linux consumer share a bind mount. Rollback
            # journals avoid WAL shared-memory assumptions across the two OSes.
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('''CREATE TABLE IF NOT EXISTS background_tasks (
                task_key TEXT PRIMARY KEY, payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', reason TEXT NOT NULL DEFAULT '',
                reconcile INTEGER NOT NULL DEFAULT 0,
                created REAL NOT NULL, updated REAL NOT NULL)''')
        # Enqueue-only Hook instances do not create even an idle worker.
        self._thread = None

    def set_activation_drain(self, path):
        """Bind only this workbench's known knowledge/engineering queue scopes."""
        if self.directory.name == 'background':
            root = self.directory.parent
        elif self.directory.parent.name == 'system-queues' and self.directory.name in MAINTENANCE_QUEUES:
            root = self.directory.parent.parent
        else:
            raise ValueError('activation drain is restricted to framework maintenance queues')
        drain = MaintenanceDrain(root)
        if Path(path).resolve() != drain.path:
            raise ValueError('activation drain must use this maintenance root')
        self._activation_drain = drain

    def _drain_wait(self):
        lease = self._activation_drain.active() if self._activation_drain else None
        return max(0, lease['expires_at'] - time.time()) if lease else 0

    @contextmanager
    def _claim_gate(self):
        if self._activation_drain is None:
            yield
            return
        # Linearize the short claim with publication of the drain lease.
        with writer_lock(self._activation_drain.lock):
            if self._activation_drain.active():
                raise _MaintenanceDraining()
            yield

    def _preserve_drained_selection(self, continuation, retry_before):
        with self._condition:
            if continuation:
                if continuation.get('normal_retry') and continuation.get('key'):
                    self._ready_keys.add(continuation['key'])
            else:
                self._pending = True
                self._pending_retry |= retry_before > 0
            self._state = 'activation_draining'

    @contextmanager
    def _connect(self):
        # Connections are operation-local, never shared across caller threads.
        with shared_database_lock(self.database.with_suffix('.access.lock'), timeout=2):
            db = sqlite3.connect(self.database, timeout=.1)
            try:
                with db:
                    yield db
            finally:
                db.close()

    def enqueue(self, key: str, payload: dict) -> dict:
        if not isinstance(key, str) or not key.strip() or len(key.encode('utf-8')) > 256:
            raise ValueError('invalid background task key')
        encoded = encode_background_payload(payload)
        with self._condition:
            if self._closed:
                return {'status': 'closed', 'duplicate': False}
        try:
            with self._enqueue_lock, self._connect() as db:
                now = time.time()
                inserted = db.execute('''INSERT OR IGNORE INTO background_tasks
                    (task_key, payload, created, updated) VALUES (?, ?, ?, ?)''',
                    (key, encoded, now, now)).rowcount
                status = db.execute('SELECT status FROM background_tasks WHERE task_key=?', (key,)).fetchone()[0]
            return {'status': 'queued' if inserted else status, 'duplicate': not bool(inserted)}
        except (sqlite3.Error, LockBusy):
            raise RuntimeError('background queue unavailable') from None

    def _consumer_exited_locked(self):
        return self._thread is not None and not self._thread.is_alive()

    def _ensure_consumer_locked(self):
        """Start this queue's only consumer while holding the condition."""
        if self._thread is not None:
            if not self._consumer_exited_locked():
                return
            # Also scan pending and abandoned claims after a targeted wake.
            # Keep the existing retry permission for deferred rows unchanged.
            self._pending = True
        # Keep queued notifications and continuations. A claimed row is
        # recovered from its durable state by the next batch.
        self._targeted_inflight.intersection_update(self._ready_keys)
        self._running = False
        self._state = 'ready'
        self._thread = threading.Thread(target=self._work, name='knowledge-background', daemon=True)
        self._thread.start()

    def wake(self, *, retry=True) -> dict:
        with self._condition:
            if self._closed:
                return {'status': 'closed'}
            self._pending = True
            self._pending_retry |= bool(retry)
            self._stalled_scopes.clear()
            self._ensure_consumer_locked()
            self._condition.notify()
        return {'status': 'accepted'}

    def receipt(self, key):
        """Minimal local receipt; no task payload or upstream material leaves here."""
        with self._connect() as db:
            row = db.execute('SELECT status,reason,updated,reconcile FROM background_tasks WHERE task_key=?', (key,)).fetchone()
        if row is None:
            return None
        with self._condition:
            active = (any(lane['key'] == key for lane in self._continuations.values())
                      or any(key in keys for keys in self._coalesced.values())
                      or key in self._ready_keys or key in self._targeted_inflight)
        return dict(zip(('status', 'reason', 'updated', 'reconcile'), row), active=active)

    def retry_candidates(self, *, after_key='', limit=32):
        """Bounded historical notifications; system rounds have their own recovery."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('invalid retry scan limit')
        with self._connect() as db:
            rows = db.execute('''SELECT task_key,status,reason,updated,reconcile FROM background_tasks
                WHERE status IN ('deferred','blocked','failed') AND task_key > ? AND task_key NOT GLOB 'system:*'
                ORDER BY task_key LIMIT ?''', (after_key, limit)).fetchall()
        return [dict(zip(('key','status','reason','updated','reconcile'), row)) for row in rows]

    def owner_session(self, key):
        """Read only an original owner's public identity for its control gate."""
        with self._connect() as db:
            row = db.execute('SELECT payload FROM background_tasks WHERE task_key=?', (key,)).fetchone()
        if row:
            session = json.loads(row[0]).get('session')
            if isinstance(session, str) and 0 < len(session) <= 200:
                return session
        return None

    def retry(self, key):
        """Resume one existing durable identity; handlers still reconcile uncertainty."""
        receipt = self.receipt(key)
        if not receipt:
            return {'status': 'missing'}
        if receipt['status'] in ('running', 'completed'):
            return {'status': receipt['status']}
        with self._condition:
            if receipt['active'] and (key not in self._ready_keys or not self._consumer_exited_locked()):
                return {'status': receipt['status']}
            if self._closed:
                return {'status': 'closed'}
            self._notify_retry(key)
        return {'status': 'accepted'}

    def _notify_retry(self, key):
        """Caller holds the condition; reuse this instance's one consumer."""
        self._ready_keys.add(key)
        self._targeted_inflight.add(key)
        self._ensure_consumer_locked()
        self._condition.notify()

    def retry_checked(self, key, *, expected_payload, expected_receipt, commit_intent,
                      allow_rsi_receipt_recovery=False, allow_rsi_terminal_recovery=False,
                      allow_health_receipt_recovery=False, allow_rsi_not_sent_recovery=False,
                      allow_research_registration_recovery=False, allow_rsi_connection_recovery=False,
                      allow_research_initialization_recovery=False):
        """Check one stopped receipt atomically with its local notification.

        The caller acquires its state gate first. Lock order is state gate,
        queue database gate, then condition, matching the consumer's claim.
        commit_intent is a local durable write; it must not perform external I/O.
        """
        with self._connect() as db:
            row = db.execute('SELECT payload,status,reason,updated,reconcile FROM background_tasks WHERE task_key=?',
                             (key,)).fetchone()
            with self._condition:
                if self._closed:
                    return {'status':'closed'}
                active = (any(lane['key'] == key for lane in self._continuations.values())
                    or any(key in keys for keys in self._coalesced.values())
                    or key in self._ready_keys or key in self._targeted_inflight)
                rsi_ready = (allow_rsi_receipt_recovery is True and row and row[1] == 'blocked'
                             and row[2] == 'rsi_original_receipt_unknown' and not row[4])
                terminal_ready = (allow_rsi_terminal_recovery is True and row and row[1] == 'blocked'
                                  and row[2] in {'no_new_rsi_input', 'rsi_signals_progressed',
                                                 'rsi_original_receipt_unknown'} and not row[4])
                original = json.loads(row[0]) if row else None
                marker = original.get('_system_run', {}) if isinstance(original, dict) else {}
                health_ready = (allow_health_receipt_recovery is True and row
                    and self.directory.name == 'knowledge-health' and self.directory.parent.name == 'system-queues'
                    and row[1] == 'deferred'
                    and row[2] in ('health_recovery_pending', 'continuation_stalled_requires_review') and row[4] == 1
                    and isinstance(marker, dict) and set(marker) == {'task_id','run_id','queue_key'}
                    and marker.get('task_id') == 'knowledge-health' and marker.get('queue_key') == key
                    and isinstance(marker.get('run_id'), str) and re.fullmatch(r'system-run-[0-9a-f]{32}', marker['run_id'])
                    and key == 'system:' + marker['run_id'])
                rsi_stalled_ready = (allow_rsi_receipt_recovery is True and row
                    and self.directory.name == 'engineering-rsi' and self.directory.parent.name == 'system-queues'
                    and row[1] == 'deferred' and row[2] == 'continuation_stalled_requires_review' and row[4] == 1
                    and isinstance(marker, dict) and set(marker) == {'task_id','run_id','queue_key'}
                    and marker.get('task_id') == 'engineering-rsi' and marker.get('queue_key') == key
                    and isinstance(marker.get('run_id'), str) and re.fullmatch(r'system-run-[0-9a-f]{32}', marker['run_id'])
                    and key == 'system:' + marker['run_id'])
                rsi_not_sent_ready = (allow_rsi_not_sent_recovery is True and row
                    and self.directory.name == 'engineering-rsi' and self.directory.parent.name == 'system-queues'
                    and row[1] == 'blocked' and row[2] in {'rsi_original_receipt_unknown','no_new_rsi_input'} and row[4] == 1
                    and marker.get('task_id') == 'engineering-rsi' and marker.get('queue_key') == key
                    and key == 'system:' + str(marker.get('run_id')))
                rsi_connection_ready = (allow_rsi_connection_recovery is True and row
                    and self.directory.name == 'engineering-rsi' and self.directory.parent.name == 'system-queues'
                    and row[1:3] == ('blocked','rsi_original_receipt_unknown') and row[4] == 1
                    and isinstance(marker,dict) and set(marker) == {'task_id','run_id','queue_key'}
                    and marker.get('task_id') == 'engineering-rsi' and marker.get('queue_key') == key
                    and isinstance(marker.get('run_id'),str) and re.fullmatch(r'system-run-[0-9a-f]{32}',marker['run_id'])
                    and key == 'system:' + marker['run_id'])
                research_ready = (allow_research_registration_recovery is True and row
                    and self.directory.name == 'research-disposition' and self.directory.parent.name == 'system-queues'
                    and row[1:3] in {('deferred', 'continuation_stalled_requires_review'), ('failed','handler_error')} and row[4] == 1
                    and marker.get('task_id') == 'research-disposition' and marker.get('queue_key') == key
                    and key == 'system:' + str(marker.get('run_id')))
                research_initialization = (allow_research_initialization_recovery is True and row
                    and self.directory.name == 'research-disposition' and self.directory.parent.name == 'system-queues'
                    and row[1:3] in {('failed','handler_error'), ('deferred','research_initialization_retry'),
                                     ('deferred','background_maintenance_paused')} and row[4] == 1
                    and isinstance(marker,dict) and set(marker) == {'task_id','run_id','queue_key'}
                    and marker.get('task_id') == 'research-disposition' and marker.get('queue_key') == key
                    and isinstance(marker.get('run_id'),str) and re.fullmatch(r'system-run-[0-9a-f]{32}',marker['run_id'])
                    and key == 'system:' + marker['run_id'])
                # An unclaimed notification can survive its consumer. Restoring
                # it still requires the same receipt, input and authorization.
                blocked_by_active = active and (key not in self._ready_keys or not self._consumer_exited_locked())
                # Never clear reconcile: the original health/RSI handler must see
                # _background_recovery and preserve its unknown native requests.
                if (not row or blocked_by_active
                        or row[1] != 'deferred' and not (rsi_ready or terminal_ready or rsi_not_sent_ready
                                                          or rsi_connection_ready or research_ready or research_initialization)
                        or row[4] and not (health_ready or rsi_stalled_ready or rsi_not_sent_ready
                                           or rsi_connection_ready or research_ready or research_initialization)
                        or list(row[1:]) != [expected_receipt.get(k) for k in ('status','reason','updated','reconcile')]
                        or original != expected_payload):
                    return {'status':'changed'}
                commit_intent()
                self._notify_retry(key)
                return {'status':'accepted'}

    def status(self) -> dict:
        counts = dict.fromkeys(_STATES, 0)
        last_reason, last_finished_at = '', None
        coalesced = coalesced_pending = 0
        coalescing_checked = None
        with self._condition:
            running, closed, state = self._running, self._closed, self._state
            if self._consumer_exited_locked():
                running = False
                if not closed:
                    state = 'unavailable'
            active = len(self._continuations)
            attempts = self._continuation_attempts
            activity = ('native_wait' if any(lane['mode'] == 'native_wait' for lane in self._continuations.values())
                        else 'progress' if active else 'idle')
        try:
            with self._connect() as db:
                for status, count in db.execute('SELECT status, COUNT(*) FROM background_tasks GROUP BY status'):
                    if status in counts:
                        counts[status] = count
                if self._wake_coalescing_available and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='maintenance_wake_coalescing'").fetchone():
                    parked = db.execute('''SELECT count(*),coalesce(sum(b.status='pending'),0),max(p.observed_at)
                        FROM maintenance_wake_coalescing p JOIN background_tasks b USING(task_key)
                        JOIN maintenance_wake_context c ON c.singleton=1 AND c.acknowledged=1 AND c.epoch=p.epoch
                        WHERE p.day=? AND b.payload=p.payload AND b.status=p.status AND b.reason=p.reason
                        AND b.reconcile=p.reconcile AND b.created=p.created AND b.updated=p.updated''',
                        (self._wake_coalescing_day(),)).fetchone()
                    coalesced, coalesced_pending, coalescing_checked = parked
                latest = db.execute('''SELECT reason, updated FROM background_tasks
                    WHERE reason != '' AND status IN ('completed','deferred','blocked','failed')
                    ORDER BY updated DESC LIMIT 1''').fetchone()
                if latest:
                    last_reason = latest[0] if re.fullmatch(r'[a-z][a-z0-9_]{0,79}', latest[0]) else 'detail_redacted'
                    last_finished_at = datetime.fromtimestamp(latest[1], timezone.utc).isoformat()
        except (sqlite3.Error, LockBusy):
            state = 'unavailable'
        return {'counts': counts, 'worker_running': running, 'closed': closed, 'state': state,
                'last_reason': last_reason, 'last_finished_at': last_finished_at,
                'active_continuations': active, 'continuation_state': activity,
                'wake_coalesced': coalesced, 'wake_coalescing_checked_at': coalescing_checked,
                'pending_dispatch': max(0, counts['pending'] - coalesced_pending),
                'continuation_attempts': attempts}

    def _record_handler_error(self, key, error):
        """Keep one bounded diagnostic, without messages, locals or user paths."""
        frames, traceback = [], error.__traceback__
        while traceback is not None:
            code = traceback.tb_frame.f_code
            filename = Path(code.co_filename).name
            function = code.co_name
            if re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', filename) and re.fullmatch(r'[A-Za-z0-9_<>]{1,100}', function):
                frames.append({'file': filename, 'function': function, 'line': traceback.tb_lineno})
            traceback = traceback.tb_next
        kind = type(error).__name__
        value = {'at': datetime.now(timezone.utc).isoformat(),
                 'task_sha256': hashlib.sha256(key.encode('utf8')).hexdigest(),
                 'error_type': kind if re.fullmatch(r'[A-Za-z0-9_]{1,80}', kind) else 'Exception',
                 'frames': frames[-8:]}
        target = self.directory / 'last-handler-error.json'
        temporary = target.with_name(target.name + '.' + uuid4().hex + '.tmp')
        try:
            temporary.write_text(json.dumps(value, separators=(',', ':')), encoding='utf8')
            temporary.replace(target)
        except OSError:
            # A diagnostic failure must not change the durable receipt state.
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def close(self):
        with self._condition:
            self._closed = True
            self._pending = False
            self._maintenance_sweep = None
            self._continuations.clear()
            self._coalesced.clear()
            self._ready_keys.clear()
            self._targeted_inflight.clear()
            self._condition.notify()

    def restore_progress(self, key, *, payload, expected, hint):
        """Restore a saved progress lane without changing the original queue row."""
        try:
            with writer_lock(self.directory / 'background-tasks.lock'):
                receipt = self.receipt(key)
                if receipt != expected or receipt['active'] or receipt['status'] != 'deferred' or receipt['reconcile']:
                    return False
                with self._connect() as db:
                    row = db.execute('SELECT payload FROM background_tasks WHERE task_key=?', (key,)).fetchone()
                if not row or json.loads(row[0]) != payload:
                    return False
                with self._condition:
                    if self._drain_wait() or not self._schedule(key, {'status': 'deferred', 'continuation': hint}):
                        return False
                    self._ensure_consumer_locked()
                    self._condition.notify()
                    return True
        except LockBusy:
            return False

    def _offer_maintenance_sweep(self, sweep):
        with self._condition:
            if self._running and not self._closed and not self._drain_wait():
                self._maintenance_sweep = sweep

    def _run_maintenance_sweep(self):
        with self._condition:
            now = time.monotonic()
            if (self._maintenance_sweep is None or self._closed or self._ready_keys or self._drain_wait()
                    or any(lane['due'] <= now and not lane.get('wake_retry')
                           for lane in self._continuations.values())):
                return False
            sweep, self._maintenance_sweep = self._maintenance_sweep, None
        try:
            closed = sweep()
        except Exception:
            # The periodic scheduler owns sweep retries. A failed local
            # handoff must never clear the queue's active work lanes.
            return False
        if not closed:
            return False
        with self._condition:
            if self._closed:
                return False
            if self._maintenance_sweep is None:
                self._maintenance_sweep = sweep
        return True

    def _work(self):
        # A targeted retry can interrupt consecutive pages. Retain that
        # page progress when the interrupted ordinary wake resumes.
        sweep_progress = False
        while True:
            with self._condition:
                continuation = None
                retry_deferred = True
                while not self._closed:
                    drain_wait = self._drain_wait()
                    if drain_wait:
                        self._state = 'activation_draining'
                        self._running = False
                        # Release/expiry and persisted events are observed by
                        # the existing worker; no timer or discarded wake.
                        self._condition.wait(min(.25, drain_wait))
                        continue
                    if self._ready_keys:
                        key = self._ready_keys.pop()
                        self._targeted_inflight.add(key)
                        continuation = {'key': key, 'normal_retry': True}
                        break
                    if self._pending:
                        self._pending = False
                        retry_deferred = self._pending_retry
                        self._pending_retry = False
                        break
                    now = time.monotonic()
                    expired = [lane for lane in self._continuations.values()
                               if now - lane['progress_at'] >= self._continuation_stall_limit and lane['due'] <= now]
                    if expired:
                        continuation = dict(expired[0], expired=True)
                        break
                    if not self._continuations:
                        self._running = False
                        self._condition.wait()
                        continue
                    lane = min(self._continuations.values(), key=lambda item: item['due'])
                    self._running = True
                    if lane['due'] > now:
                        # Existing worker condition, not a timer/global poll.
                        # close and new natural events interrupt this wait.
                        expiry = lane['progress_at'] + self._continuation_stall_limit
                        if expiry <= now:
                            expiry = lane['due']
                        self._condition.wait(max(0, min(lane['due'], expiry) - now))
                        continue
                    continuation = dict(lane)
                    break
                if self._closed:
                    self._running = False
                    return
                self._running = True
            # Retried items receive an updated timestamp at or after this
            # boundary, so they cannot be selected again in this wake cycle.
            retry_before = (continuation or {}).get('retry_before', time.time() if retry_deferred else 0)
            self._retry_key = None
            ordinary_processed = None
            try:
                while True:
                    with self._condition:
                        if self._closed:
                            return
                    if continuation and continuation.get('expired'):
                        if continuation.get('wake_retry'):
                            self._expire_wake(continuation)
                        else:
                            try:
                                with writer_lock(self.directory / 'background-tasks.lock'):
                                    self._expire(continuation)
                            except (LockBusy, sqlite3.Error):
                                # An unavailable audit gate cannot prolong an
                                # expired activity. Preserve the durable row and
                                # reconcile flag; a later event can recover them.
                                with self._condition:
                                    self._stalled_scopes.add(continuation['scope'])
                                    self._release_scope(continuation['scope'])
                                    self._state = 'continuation_stalled_requires_review'
                        processed = 0
                    elif continuation or not sweep_progress:
                        with writer_lock(self.directory / 'background-tasks.lock'):
                            selection = None if (continuation or {}).get('wake_retry') else continuation
                            processed = self._batch(retry_before=retry_before, continuation=selection)
                        if not continuation:
                            ordinary_processed = processed
                    if continuation and continuation.get('wake_retry') and not continuation.get('expired'):
                        with self._condition:
                            lane = self._continuations.get(continuation['scope'])
                            if lane and processed:
                                lane.update(progress_at=time.monotonic(), due=time.monotonic()+self._continuation_progress_delay,
                                            delay=self._continuation_progress_delay)
                            elif lane:
                                self._release_scope(continuation['scope'])
                    if not (continuation or {}).get('expired'):
                        self._state = 'ready'
                    if not continuation:
                        # A positive page earns another pass through the same
                        # lock-free fairness window before the next batch.
                        sweep_progress = self._run_maintenance_sweep()
                    if continuation or (ordinary_processed == 0 and not sweep_progress):
                        break
                    with self._condition:
                        # All batch locks are released here. Give local readers
                        # a bounded opportunity before draining another ordinary
                        # batch, retaining this wake's original retry boundary.
                        deadline = time.monotonic() + self._ordinary_batch_yield
                        while not self._closed and not self._ready_keys:
                            now = time.monotonic()
                            if (now >= deadline or self._drain_wait()
                                    or any(not lane.get('wake_retry')
                                           for lane in self._continuations.values())):
                                break
                            # Natural wake notifications must not collapse the
                            # fairness window. An existing active lane retains
                            # its original coalescing and due-time scheduling;
                            # only unowned historical draining waits here.
                            self._condition.wait(deadline - now)
                        if self._closed:
                            return
                        if self._ready_keys:
                            # Give a targeted key the next safe batch without
                            # abandoning the ordinary wake's remaining work.
                            self._pending = True
                            self._pending_retry |= retry_deferred
                            break
                    # Active work gets a turn between ordinary queue batches,
                    # rather than waiting behind all historical events.
                    with self._condition:
                        due = [lane for lane in self._continuations.values()
                               if lane['due'] <= time.monotonic() and not lane.get('wake_retry')]
                        active = dict(min(due, key=lambda lane: lane['due'])) if due else None
                    if active:
                        with writer_lock(self.directory / 'background-tasks.lock'):
                            self._batch(retry_before=retry_before, continuation=active)
            except LockBusy:
                self._state = 'consumer_busy'
                with self._condition:
                    key = self._retry_key or (continuation or {}).get('key')
                    if key and not any(lane['key'] == key for lane in self._continuations.values()):
                        # A local contention is not proof of not_sent. Retry the
                        # durable queue row; running rows first become recovery
                        # and the handler must perform a read-only original check.
                        now = time.monotonic()
                        scope = 'queue_retry:' + hashlib.sha256(key.encode('utf8')).hexdigest()
                        self._continuations[scope] = dict(key=key, scope=scope, normal_retry=True,
                            mode='native_wait', fingerprint='lock_reconcile', progress_at=now,
                            delay=self._continuation_native_delay, due=now+self._continuation_native_delay)
                    if (key is None or continuation is None) and 'queue_wake' not in self._continuations:
                        now = time.monotonic()
                        self._continuations['queue_wake'] = dict(key=None, scope='queue_wake', wake_retry=True,
                            normal_retry=True, retry_before=retry_before, mode='native_wait', fingerprint='wake_lock_reconcile',
                            progress_at=now, delay=self._continuation_native_delay, due=now+self._continuation_native_delay)
                    for lane in self._continuations.values():
                        lane['delay'] = min(30.0, max(self._continuation_native_delay, lane['delay'] * 2))
                        lane['due'] = time.monotonic() + lane['delay']
            except Exception:
                # Preserve task state and never expose paths/upstream details.
                self._state = 'unavailable'
                self._continuations.clear()
            finally:
                with self._condition:
                    if continuation:
                        self._targeted_inflight.discard(continuation.get('key'))
                    self._running = bool(self._continuations or self._ready_keys)

    def _release_scope(self, scope):
        self._continuations.pop(scope, None)
        self._ready_keys.update(self._coalesced.pop(scope, set()))

    def _expire(self, lane):
        # Queue audit only; the native proposal retains its original state.
        with self._connect() as db:
            db.execute("UPDATE background_tasks SET reason='continuation_stalled_requires_review', updated=?, "
                       "reconcile=CASE WHEN status IN ('running','recovery') THEN 1 ELSE reconcile END, status='deferred' "
                       "WHERE task_key=? AND status IN ('deferred','recovery','running')", (time.time(), lane['key']))
        with self._condition:
            self._stalled_scopes.add(lane['scope'])
            self._release_scope(lane['scope'])

    def _expire_wake(self, lane):
        # Keep pending/failed/recovery and their reconcile flags intact. This
        # is audit of an unclaimed wake, not proof any native write was unsent.
        try:
            with self._connect() as db:
                db.execute("UPDATE background_tasks SET reason='continuation_stalled_requires_review' "
                           "WHERE status IN ('pending','recovery') OR "
                           "(status IN ('deferred','blocked','failed') AND updated < ?)", (lane['retry_before'],))
        except (LockBusy, sqlite3.Error):
            pass  # Durable original work survives even if audit cannot acquire its gate.
        with self._condition:
            self._release_scope(lane['scope'])
            self._state = 'continuation_stalled_requires_review'

    def _schedule(self, key, result, *, recovery=False):
        """Coalesce old events into one original owner per activity scope."""
        with self._condition:
            hint = result.get('continuation') if isinstance(result, dict) else None
            valid = (not self._closed and not recovery and isinstance(result, dict) and result.get('status') == 'deferred'
                     and isinstance(hint, dict) and set(hint) == {'scope', 'mode', 'fingerprint'}
                     and hint['mode'] in ('progress', 'native_wait')
                     and all(isinstance(hint[k], str) and 0 < len(hint[k]) <= 256 for k in ('scope', 'fingerprint')))
            valid = valid and hint['scope'] not in self._stalled_scopes
            if not valid:
                for scope in [s for s, lane in self._continuations.items() if lane['key'] == key]:
                    self._release_scope(scope)
                return False
            lane = self._continuations.get(hint['scope'])
            if lane and lane['key'] != key:
                return False
            for scope in [s for s, active in self._continuations.items() if active['key'] == key and s != hint['scope']]:
                self._release_scope(scope)
            now = time.monotonic()
            changed = not lane or lane['fingerprint'] != hint['fingerprint']
            progress_at = now if changed else lane['progress_at']
            if now - progress_at >= self._continuation_stall_limit:
                lane['due'] = now  # Persist timeout outside the Condition.
                return False
            base = self._continuation_progress_delay if hint['mode'] == 'progress' else self._continuation_native_delay
            delay = base if changed else min(30.0, max(base, lane['delay'] * 2))
            self._continuations[hint['scope']] = dict(hint, key=key, due=now + delay,
                                                     delay=delay, progress_at=progress_at)
            return True

    def _batch(self, *, retry_before, continuation=None):
        if self._drain_wait():
            self._preserve_drained_selection(continuation, retry_before)
            return 0
        # The provider only reads its local coordinator. Never nest its state
        # lock under a queue DB connection, nor invent a missing queue row.
        priorities = {}
        provider = getattr(self.handler, 'priority_event_keys', None)
        if not continuation and callable(provider):
            supplied = provider()
            if isinstance(supplied, list) and len(supplied) <= 32:
                for item in supplied:
                    if (isinstance(item, dict) and set(item) == {'key','event_id','session','turn','kind'}
                            and all(isinstance(value, str) and value and len(value.encode('utf8')) <= 256 for value in item.values())
                            and item['kind'] == 'UserPromptSubmit'
                            and item['key'] in (item['event_id'], 'backfill:' + item['event_id'])):
                        priorities[item['key']] = {key:value for key,value in item.items() if key != 'key'}
        wake_plan = None
        if not continuation and callable(self._wake_coalescer):
            try:
                wake_plan = self._wake_coalescer(retry_before, set(priorities))
            except (LockBusy, sqlite3.Error, OSError, ValueError, KeyError, TypeError):
                wake_plan = None
            self._wake_coalescing_available = bool(wake_plan and wake_plan.get('usable'))
            if wake_plan is not None and wake_plan.get('paused'):
                return 0
        # Only the process lock owner may recover running tasks; a constructor
        # or status request must never relabel another live worker's task.
        with self._connect() as db:
            db.execute("UPDATE background_tasks SET status='recovery', reconcile=1, reason='receipt_pending' WHERE status='running'")
            if continuation:
                eligible = ("('pending','deferred','blocked','failed','recovery')" if continuation.get('normal_retry')
                            else "('deferred','recovery')")
                tasks = db.execute("SELECT task_key FROM background_tasks WHERE task_key=? AND status IN " + eligible,
                                   (continuation['key'],)).fetchall()
                if not tasks:
                    with self._condition:
                        if continuation.get('scope'):
                            self._release_scope(continuation['scope'])
            else:
                selection = ''
                selection_args = ()
                if wake_plan is not None and wake_plan.get('candidate_keys') is not None:
                    keys = wake_plan['candidate_keys']
                    # Recovery, system/backfill and proven priority owners are
                    # independent of ordinary wake paging, even behind a full
                    # page of parked notifications.
                    selection = " AND (status IN ('recovery','blocked','failed') OR reconcile<>0 OR task_key NOT GLOB 'evt-*' OR task_key IN (SELECT value FROM json_each(?)))"
                    selection_args = (json.dumps(sorted(set(keys) | set(priorities))),)
                ordinary = db.execute('''SELECT task_key,status FROM background_tasks
                WHERE (status IN ('pending','recovery')
                   OR (status IN ('deferred','blocked','failed') AND updated < ?))''' + selection + '''
                ORDER BY CASE WHEN status='recovery' THEN 0 ELSE 1 END,
                         updated, task_key LIMIT ?''', (retry_before, *selection_args, self.batch_limit + len(priorities))).fetchall()
                preferred = []
                if priorities and not self._priority_last:
                    placeholders = ','.join('?' for _ in priorities)
                    rows = db.execute("SELECT task_key,payload FROM background_tasks WHERE task_key IN (" + placeholders + ") "
                        "AND (status IN ('pending','recovery') OR (status IN ('deferred','blocked','failed') AND updated<?)) "
                        "ORDER BY updated,task_key", (*priorities, retry_before)).fetchall()
                    for key, encoded in rows:
                        try:
                            payload = json.loads(encoded)
                            if isinstance(payload, dict) and all(payload.get(field) == value for field,value in priorities[key].items()):
                                preferred.append(key)
                        except (ValueError, TypeError):
                            continue
                work_preferred = []
                if wake_plan and wake_plan.get('preferred_keys'):
                    rows = db.execute("SELECT task_key,payload FROM background_tasks "
                        "WHERE task_key IN (SELECT value FROM json_each(?)) "
                        "AND (status IN ('pending','recovery') OR (status IN ('deferred','blocked','failed') AND updated<?)) "
                        "ORDER BY updated,task_key", (json.dumps(wake_plan['preferred_keys']),retry_before)).fetchall()
                    for key, encoded in rows:
                        try:
                            material = json.loads(encoded)
                            if material.get('event_id') == key and material.get('kind') == 'UserPromptSubmit':
                                work_preferred.append(key)
                        except (ValueError, TypeError, AttributeError):
                            continue
                independent = [(key, status) for key, status in ordinary if status == 'recovery']
                if callable(self._wake_coalescer):
                    independent = db.execute("SELECT task_key,status FROM background_tasks WHERE "
                        "(status IN ('pending','recovery') OR (status IN ('deferred','blocked','failed') AND updated<?)) "
                        "AND (status IN ('recovery','blocked','failed') OR reconcile<>0 OR task_key NOT GLOB 'evt-*') "
                        "ORDER BY CASE WHEN status='recovery' THEN 0 ELSE 1 END,updated,task_key LIMIT ?",
                        (retry_before,self.batch_limit)).fetchall()
                selected = [key for key,status in independent if status == 'recovery'][:self.batch_limit]
                chosen = next((key for key in preferred if key not in selected), None)
                if chosen is None:
                    chosen = next((key for key,status in independent if key not in selected),None)
                if chosen is None:
                    chosen = next((key for key in work_preferred if key not in selected),None)
                prioritized = chosen is not None and len(selected) < self.batch_limit
                if prioritized:
                    selected.append(chosen)
                if chosen not in work_preferred:
                    selected.extend(key for key,status in ordinary if key not in selected)
                tasks = [(key,) for key in selected[:self.batch_limit]]
                self._priority_last = prioritized and chosen in preferred
        processed = 0
        observed_wake = False
        for (key,) in tasks:
            self._retry_key = key
            # This short guard makes close linearize before the next claim.
            # Acquire the potentially contended database gate before taking
            # the condition, so wake/close never wait for its two-second bound.
            with self._connect() as db:
                with self._condition:
                    if self._closed:
                        return processed
                    try:
                        with self._claim_gate():
                            row = db.execute('SELECT payload, reconcile FROM background_tasks WHERE task_key=?', (key,)).fetchone()
                            db.execute("UPDATE background_tasks SET status='running', updated=? WHERE task_key=?", (time.time(), key))
                    except _MaintenanceDraining:
                        self._preserve_drained_selection(continuation, retry_before)
                        return processed
            try:
                payload = json.loads(row[0])
                if '_system_run' in payload:
                    payload['_system_dispatch_key'] = key
                if row[1]:
                    payload['_background_recovery'] = {'key': key, 'previous_status': 'running', 'action': 'reconcile'}
                elif continuation and not continuation.get('normal_retry'):
                    payload['_background_continuation'] = {k: continuation[k] for k in ('key', 'scope', 'mode')}
                    self._continuation_attempts += 1
                scope_for = getattr(self.handler, 'continuation_scope', None)
                scope = (scope_for(payload) if callable(scope_for) and not row[1]
                         and (not continuation or continuation.get('normal_retry')) else None)
                with self._condition:
                    owner = self._continuations.get(scope)
                    coalesced = owner is not None and owner['key'] != key
                    if coalesced:
                        self._coalesced.setdefault(scope, set()).add(key)
                result = ({'status': 'deferred', 'reason': 'active_scope_owned'} if coalesced else self.handler(payload))
                if (not isinstance(result, dict) or not isinstance(result.get('status'), str)
                        or result['status'] not in _RESULT_STATES):
                    status, reason = 'blocked', 'invalid_handler_result'
                else:
                    status = result['status']
                    # Persist short reason codes, never arbitrary tracebacks or
                    # descriptive upstream messages containing secret values.
                    value = result.get('reason', '')
                    reason = value if isinstance(value, str) and re.fullmatch(r'[a-z][a-z0-9_]{0,79}', value) else ''
            except LockBusy:
                raise
            except Exception as error:
                status, reason = 'failed', 'handler_error'
                self._record_handler_error(key, error)
                result = None
            record_wake = (not observed_wake and wake_plan and wake_plan.get('observe')
                           and callable(self._wake_observer) and not row[1] and not continuation
                           and isinstance(result, dict) and not coalesced)
            wake_result_saved = False
            with self._connect() as db:
                finished_at = max(time.time(), retry_before)
                db.execute('''UPDATE background_tasks SET status=?, reason=?, updated=?,
                    reconcile=CASE WHEN ? IN ('handler_error','invalid_handler_result') THEN 1 ELSE reconcile END
                    WHERE task_key=?''', (status, reason, finished_at, reason, key))
                if record_wake:
                    from .maintenance_notifications import record_maintenance_wake_result
                    wake_result_saved = record_maintenance_wake_result(
                        db, wake_plan, key, payload, row[0], status, reason, finished_at)
            resumed_recovery = (isinstance(result, dict) and result.get('recovery_continuation') is True)
            scheduled = self._schedule(key, result or {}, recovery=bool(row[1]) and not resumed_recovery)
            if row[1] and scheduled:
                with self._connect() as db:
                    db.execute('UPDATE background_tasks SET reconcile=0 WHERE task_key=?', (key,))
            if record_wake:
                try:
                    observed_wake = bool(self._wake_observer(wake_plan, payload, result))
                except Exception:
                    # Real result and continuation are already durable. The
                    # optional observation cannot block their recovery.
                    pass
            self._retry_key = None
            processed += 1
            if observed_wake or wake_result_saved:
                break  # Recheck the shared observation before another costly scan.
            if not continuation and self._continuations:
                # Leave unclaimed rows durable; the active lane receives its
                # fair turn before another possibly expensive event handler.
                break
        return processed
