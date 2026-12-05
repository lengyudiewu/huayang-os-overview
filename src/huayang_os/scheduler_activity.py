"""Read-only business activity and daily observation projection.

Only already registered public units and minimal unresolved model receipts are
listed. Hook events and ordinary conversation jobs are not business tasks.
"""
from datetime import datetime, timedelta, timezone
from collections import OrderedDict
import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
import threading
import time

from huayang_os.flow_state import redact
from .background_status import MODEL_RECEIPT_PENDING, _model_provider_status, model_receipt_id, model_receipt_state
from .background_model_receipts import ReadOnlyReceiptSnapshot
from huayang_os.knowledge_lock import shared_database_lock
from huayang_os.published_units import PROJECT, _record_id
from .display_snapshot import MAX_ROWS, MAX_BYTES, DisplaySnapshotLimit, display_snapshot, readonly_display_source
from .locking import LockBusy


_BJ = timezone(timedelta(hours=8))
_STATES = ('queued', 'running', 'waiting', 'completed', 'needs_attention', 'paused')
_RANK = {'running': 0, 'needs_attention': 1, 'waiting': 2, 'queued': 3, 'paused': 4, 'completed': 5}
_STOPPED = frozenset(('paused', 'cancelled', 'disabled', 'stopped'))
_MODEL_UNCERTAIN = MODEL_RECEIPT_PENDING | {'response_invalid'}
_MODEL_TASKS = {
    'saved_conclusion': ('已保存结论整理', '已保存结论'),
    'public_conclusion': ('公开结论整理', '知识维护'),
    'knowledge_organization': ('知识整理', '知识中心'),
    'organization_catalog': ('知识目录整理', '知识中心'),
    'knowledge_retirement_catalog': ('知识健康检查', '知识中心'),
    'research_absorption': ('研究成果吸收', '研究参考'),
    'rsi_candidate': ('工程改进候选分析', '工程改进'),
    'weknora_upgrade_assessment': ('知识服务升级评估', '维护调度'),
}
_MODEL_STAGES = {
    'intent': '请求已登记，等待核对原响应',
    'unknown': '原响应尚未确认',
    'response_received': '已收到原响应，等待核验',
    'completed': '原响应已确认',
    'not_sent': '已确认未发送',
    'response_invalid': '响应无有效结果',
    'closed': '原回执已处置',
    'ended_analysis': '原分析已结束',
    'ended_invalid': '原响应无有效结果，已结束核对',
}


def _object(value):
    value = json.loads(value)
    if not isinstance(value, dict):
        raise ValueError('invalid projection object')
    return value


def _timestamp(value):
    return value if type(value) in (int, float) and math.isfinite(value) and value >= 0 else None


def _safe_id(value):
    return (isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}', value)
            and redact(value) == value)


def _name(value, fallback):
    if (isinstance(value, str) and value.strip() and len(value) <= 200 and redact(value) == value
            and not any(ord(c) < 32 for c in value)
            and not re.search(r'(?:[A-Za-z]:[\\/]|file://|/(?:app|home|Users|var|mnt)/|-----BEGIN)', value)):
        return value.strip()
    return fallback


def _paused(control):
    return isinstance(control, dict) and (control.get('enabled') is False or control.get('paused') is True
        or control.get('cancelled') is True or control.get('status') in _STOPPED)


def _load_related(db, table, identifiers):
    result = {}
    identifiers = sorted(identifiers)
    fields = ('id,session,stage,current_proposal,created,updated,closed' if table == 'jobs'
              else 'id,job_id,state,manifest,created,updated')
    for start in range(0, len(identifiers), 400):
        keys = identifiers[start:start + 400]
        for row in db.execute('SELECT ' + fields + ' FROM ' + table + ' WHERE id IN (' + ','.join('?' for _ in keys) + ')', keys):
            result[row['id']] = dict(row)
    return result


def _unit(row, uid, jobs, proposals, controls, paused):
    descriptor = row['descriptor']
    if (not isinstance(descriptor, dict) or descriptor.get('unit_id') != uid
            or type(descriptor.get('revision')) is not int or descriptor['revision'] < 1
            or not isinstance(descriptor.get('payload_sha256'), str)
            or not re.fullmatch('[0-9a-f]{64}', descriptor['payload_sha256'])
            or type(row.get('pending')) is not bool):
        raise ValueError('invalid current unit')
    fallback = uid if _safe_id(uid) else '成果'
    prepared, binding = row.get('prepared') or {}, row.get('binding') or {}
    job = jobs.get(prepared.get('job_id'))
    matches = (bool(binding.get('document_id')) and binding.get('revision') == descriptor['revision']
               and binding.get('payload_sha256') == descriptor['payload_sha256'])
    pid = job.get('current_proposal') if job else binding.get('proposal_id') if matches else None
    proposal = proposals.get(pid)
    related = bool(proposal and (not job or proposal['job_id'] == job['id']))
    title = None
    if related:
        try:
            manifest = json.loads(proposal['manifest']) if proposal.get('manifest') else None
        except (ValueError, TypeError):
            manifest = None
        records = manifest.get('records', []) if isinstance(manifest, dict) else []
        related = (isinstance(records, list) and len(records) == 1 and isinstance(records[0], dict)
                   and records[0].get('project') == PROJECT and records[0].get('record_id') == _record_id(uid))
        if related:
            title = records[0].get('title')
    current = (not row['pending'] and descriptor.get('state') == 'active' and matches
               and related and proposal['state'] == 'verified'
               and binding.get('proposal_id') == proposal['id'])
    state, stage = 'queued', '等待接收'
    pstate = proposal['state'] if related else None
    if current:
        state, stage = 'completed', '已入库'
    elif descriptor.get('state') != 'active' or row.get('blocked'):
        state, stage = 'needs_attention', '成果状态待核'
    elif prepared and not job:
        state, stage = 'needs_attention', '原任务待核'
    elif pid and not related:
        state, stage = 'needs_attention', '提案回执待核'
    elif pstate in ('submit_intent', 'submission_unknown'):
        state, stage = 'needs_attention', '提交回执待确认'
    elif pstate == 'submitted':
        state, stage = 'waiting', '原生解析'
    elif pstate == 'tags_pending':
        state, stage = 'running', '同步标签'
    elif pstate == 'verified':
        state, stage = 'waiting', '确认入库'
    elif pstate in ('ambiguous', 'cancelled', 'obsolete') or job and job.get('closed') is not None:
        state, stage = 'needs_attention', '原任务待核'
    elif pstate in ('proposal', 'not_sent'):
        state, stage = 'queued', '等待提交'
    elif prepared:
        state, stage = 'queued', '准备接收'
    session = job.get('session') if job else prepared.get('session')
    owner_paused = _paused(controls.get('background-maintenance:session:' + session)) if isinstance(session, str) else False
    if not current and (paused or owner_paused):
        state, stage = 'paused', '已暂停'
    times = [v.get('updated') for v in (job, proposal) if v]
    updated = max((v for v in (_timestamp(v) for v in times) if v is not None), default=None)
    jid = prepared.get('job_id')
    identity = jid if _safe_id(jid) else 'unit:' + (uid if _safe_id(uid) else hashlib.sha256(uid.encode()).hexdigest())
    return {'id': identity, 'name': _name(title, fallback), 'category': '成果入库', 'source': '成果库',
            'state': state, 'stage': stage, 'progress': {'completed': int(current), 'total': 1},
            'started_at': _timestamp(job.get('created')) if job else None, 'updated_at': updated}


def _check(meta, scheduler, now, remaining, paused):
    feed = meta.get('feed-checks:research-results', {})
    success, lease = feed.get('success') or {}, feed.get('lease') or {}
    checked_at, checked_day = _timestamp(success.get('checked_at')), success.get('checked_day')
    if (checked_at is None or not isinstance(checked_day, str)
            or checked_day != datetime.fromtimestamp(checked_at, _BJ).date().isoformat()):
        checked_at, checked_day = None, None
    current = datetime.fromtimestamp(now, _BJ)
    next_check = None
    if paused:
        state = 'paused'
    elif scheduler.get('service_state') == 'stopped' or scheduler.get('worker_alive') is False:
        state = 'stopped'
    elif scheduler.get('service_state') != 'running':
        state = 'unavailable'
    elif _timestamp(lease.get('expires_at')) is not None and lease['expires_at'] > now:
        state, next_check = 'checking', now
    elif checked_day == current.date().isoformat():
        state = 'checked'
        next_check = datetime.combine(current.date() + timedelta(days=1), datetime.min.time(), _BJ).timestamp()
    else:
        state, next_check = 'due', now
    return {'state': state, 'source': '成果库', 'checked_at': checked_at, 'checked_day': checked_day,
            'next_check_at': next_check, 'remaining': remaining}


def valid_model_receipt_selector(value):
    return value == 'all' or (isinstance(value, str) and re.fullmatch(r'model:[a-f0-9]{64}', value) is not None)


def _model_receipt_times(receipt):
    times = [_timestamp(receipt.get(name)) for name in ('completed_at', 'failed_at', 'received_at', 'created_at')]
    return times[-1], max((value for value in times if value is not None), default=None)


def _model_receipt_row(db, identity, receipt, state):
    name, source = _MODEL_TASKS.get(receipt.get('subject_kind'), ('模型调用回执', '知识维护'))
    owner = receipt.get('owner')
    owner = owner if isinstance(owner, dict) else {}
    event_id, job_id = owner.get('event_id'), owner.get('job_id')
    event_id = event_id if isinstance(event_id, str) and re.fullmatch(r'evt-[a-f0-9]{32}', event_id) else None
    job_id = job_id if isinstance(job_id, str) and re.fullmatch(r'job-[a-f0-9]{32}', job_id) else None
    session = owner.get('session')
    if job_id and (not isinstance(session, str) or not db.execute(
            'SELECT 1 FROM jobs WHERE id=? AND session=?', (job_id, session)).fetchone()):
        job_id = None
    started, updated = _model_receipt_times(receipt)
    return {'id': identity, 'name': name, 'source': source, 'state': state,
            'stage': _MODEL_STAGES[state], 'started_at': started, 'updated_at': updated,
            'job_id': job_id, 'event_id': event_id}


def _native_execution_note(receipt, queue):
    if queue is None or receipt.get('authorization') != 'existing_codex_account':
        return None
    request_id = receipt.get('request_id')
    digest = receipt.get('native_queue_input_sha256')
    if (not isinstance(request_id, str) or not re.fullmatch(r'background-[a-f0-9]{32}', request_id)
            or not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest)):
        return None
    try:
        original = queue.poll(request_id, digest)
    except (KeyError, LockBusy, OSError, TypeError, ValueError, sqlite3.Error):
        return None
    if (isinstance(original, dict) and original.get('request_id') == request_id
            and original.get('input_sha256') == digest and original.get('state') == 'unknown'
            and original.get('reason') == 'native_knowledge_cli_turn_failed'):
        return '本机 CLI 本轮未成功，未取得可确认的模型回复。后台会继续核对这次请求。'
    return None


class WorkbenchSchedulerReads:
    """Reuse bounded successful public projections in the authorized owner UI."""

    def __init__(self):
        self._values = OrderedDict()
        self._lock = threading.Lock()
        self._activity_inflight = None
        self._activity_failure = None

    def publish(self, key, value):
        with self._lock:
            if key in self._values and self._values[key][1]['observed_at'] > value['observed_at']:
                return
            self._values[key] = (time.monotonic(), value)
            self._values.move_to_end(key)
            if len(self._values) > 24:
                self._values.popitem(last=False)

    def read(self, key, load, available):
        with self._lock:
            published, snapshot = self._values.get(key, (None, None))
        if snapshot and time.monotonic() - published < 3 and 0 <= time.time() - snapshot['observed_at'] <= 120:
            return snapshot
        started = time.time()
        value = load()
        if available(value):
            value = {'observed_at': started, **value}
            self.publish(key, value)
            return value
        with self._lock:
            _, snapshot = self._values.get(key, (None, None))
        if snapshot and 0 <= time.time() - snapshot['observed_at'] <= 120:
            return {**snapshot, 'stale': True}
        return value

    def activity(self, key, load):
        """A single display read across pages and browser requests."""
        with self._lock:
            published, previous = self._values.get(key, (None, None))
            monotonic_now = time.monotonic()
            age = time.time() - previous['observed_at'] if previous else None
            if previous is not None and 0 <= age < 30 and 0 <= monotonic_now - published < 10:
                return previous
            retry_after = None
            if self._activity_inflight is None:
                last = self._activity_failure
                remaining = 5 - (monotonic_now - last[1]) if last and last[0] == key else 0
                if remaining > 0:
                    retry_after = math.ceil(remaining * 1000)
                else:
                    self._activity_inflight = key
                    worker = threading.Thread(target=self._read_activity, args=(key, load),
                                              name='workbench-activity-display', daemon=True)
                    try:
                        worker.start()
                    except RuntimeError:
                        self._activity_inflight = None
            refreshing = self._activity_inflight is not None
        state = {'refreshing':refreshing}
        if retry_after is not None:
            state['retry_after_ms'] = retry_after
        if previous is not None and 0 <= age <= 120:
            return {**previous, 'stale':True, **state}
        return {'schema_version':1, 'available':False, **state}

    def _read_activity(self, key, load):
        available = False
        try:
            value = load()
            if value.get('available') is True:
                self.publish(key, value)
                available = True
        except Exception:
            pass  # Treat a failed display read as unknown without logging source details.
        finally:
            with self._lock:
                self._activity_inflight = None
                if not available:
                    self._activity_failure = (key, time.monotonic())


def public_receipt_list(db, rows, observed, *, offset=0):
    selected = [(model_receipt_id(key), receipt, state) for key, receipt, state in rows]
    selected.sort(key=lambda row: (-(_model_receipt_times(row[1])[1] or 0), row[0]))
    items = [_model_receipt_row(db, *row) for row in selected[offset:offset + 20]]
    return {'schema_version': 1, 'available': True, 'items': items, 'total': len(selected),
            'offset': offset, 'has_more': offset + 20 < len(selected), 'observed_at': observed}


def _matching_model_receipts(db, selector):
    prefix = "key>='background-model:' COLLATE BINARY AND key<'background-model;' COLLATE BINARY"
    bounded_value = 'CASE WHEN length(CAST(value AS BLOB))<=? THEN value END'
    if selector != 'all':
        key = next((row[0] for row in db.execute('SELECT key FROM meta WHERE '+prefix)
                    if model_receipt_id(row[0]) == selector), None)
        return db.execute('SELECT key,'+bounded_value+' FROM meta WHERE key=?', (MAX_BYTES, key))
    # The list considers only pending states. Include malformed rows so a read
    # error cannot hide a potentially pending receipt or masquerade as zero.
    states = sorted(MODEL_RECEIPT_PENDING)
    return db.execute('SELECT key,'+bounded_value+' FROM meta WHERE '+prefix+'''
        AND CASE WHEN length(CAST(value AS BLOB))>? THEN 1
                 WHEN json_valid(value) THEN json_type(value)!='object'
                   OR json_type(value,'$.state') IN ('object','array')
                   OR json_extract(value,'$.state') IN (?,?,?) ELSE 1 END LIMIT ?''',
        (MAX_BYTES, MAX_BYTES, *states, MAX_ROWS+1))


def read_model_receipts(background, selector, *, offset=0, now=None, native_queue=None):
    if (not valid_model_receipt_selector(selector) or type(offset) is not int or not 0 <= offset <= 1000000
            or selector != 'all' and offset):
        raise ValueError('invalid model receipt selector')
    observed = time.time() if now is None else now
    unavailable = {'schema_version': 1, 'available': False}
    try:
        if background is None or _timestamp(observed) is None:
            return unavailable
        path = Path(background.directory).parent / 'state.sqlite3'
        if not path.is_file():
            return unavailable
        selected, total_bytes = [], 0
        # One bounded wait can cross an ongoing full display capture. The
        # actual shared read is limited to matching original receipts.
        with readonly_display_source(path, lock=shared_database_lock, timeout=4) as db, ReadOnlyReceiptSnapshot(db) as receipt_db:
            for index, (key, encoded) in enumerate(_matching_model_receipts(db, selector)):
                total_bytes += len(encoded.encode('utf-8')) if isinstance(encoded, str) else 0
                if index >= MAX_ROWS or total_bytes > MAX_BYTES:
                    raise DisplaySnapshotLimit('model_receipt_display_limit_exceeded')
                receipt = _object(encoded)
                state = model_receipt_state(receipt_db, key, receipt, now=observed)
                if selector != 'all' or state in MODEL_RECEIPT_PENDING:
                    selected.append((key, receipt, state))
            value = public_receipt_list(db, selected, time.time() if now is None else observed, offset=offset)
            items = value['items']
        # Read only the original request after releasing the knowledge database gate.
        if selector != 'all' and items and items[0]['state'] in ('intent', 'unknown'):
            note = _native_execution_note(selected[0][1], native_queue)
            if note is not None:
                items[0]['execution_note'] = note
        return value
    except Exception:
        return unavailable


def read_scheduler_activity(background, scheduler_status, *, offset=0, limit=20, now=None):
    """Read one consistent local snapshot without constructing a worker/state."""
    if type(offset) is not int or not 0 <= offset <= 1000000 or type(limit) is not int or limit != 20:
        raise ValueError('invalid activity pagination')
    observed = time.time() if now is None else now
    unavailable = {'schema_version': 1, 'available': False, 'observed_at': observed}
    try:
        if background is None or not isinstance(scheduler_status, dict) or _timestamp(observed) is None:
            return unavailable
        directory = Path(background.directory).parent
        path = directory / 'state.sqlite3'
        if not path.is_file():
            return unavailable
        with display_snapshot(path, lock=shared_database_lock) as db:
            if now is None:
                # A completed SQLite capture is the observation, even if
                # acquiring the gate or projecting rows took longer.
                observed = getattr(db, 'observed_at', observed)
            raw = dict(db.execute("SELECT key,value FROM meta WHERE key IN "
                "('published-units:registry','feed-checks:research-results','background-maintenance:control') "
                "OR key LIKE 'background-model:%' OR key LIKE 'background-maintenance:session:%'"))
            meta = {key: _object(value) for key, value in raw.items()}
            registry = meta.get('published-units:registry')
            if not registry or not isinstance(registry.get('rows'), dict) or len(registry['rows']) > 2000:
                return unavailable
            rows = registry['rows']
            job_ids = {row['prepared']['job_id'] for row in rows.values() if row.get('prepared')}
            jobs = _load_related(db, 'jobs', job_ids)
            proposal_ids = {row['binding']['proposal_id'] for row in rows.values()
                            if row.get('binding') and row['binding'].get('proposal_id')}
            proposal_ids.update(j['current_proposal'] for j in jobs.values() if j.get('current_proposal'))
            proposals = _load_related(db, 'proposals', proposal_ids)
            global_control = meta.get('background-maintenance:control')
            paused = global_control is None or _paused(global_control)
            bound = set(scheduler_status.get('bound_tasks', ())) | {'knowledge-maintenance'}
            for task_id, payload in db.execute('SELECT task_id,event_payload FROM system_tasks'):
                if task_id in bound:
                    session = _object(payload).get('session')
                    paused |= isinstance(session, str) and _paused(meta.get('background-maintenance:session:' + session))
            paused |= any(task.get('status') == 'paused' for task in scheduler_status.get('tasks', []))
            items = [_unit(row, uid, jobs, proposals, meta, paused) for uid, row in rows.items()]
            remaining = sum(row['descriptor']['state'] == 'active' and item['state'] != 'completed'
                            for row, item in zip(rows.values(), items))
            with ReadOnlyReceiptSnapshot(db) as receipt_db:
                model_provider = _model_provider_status(receipt_db, raw, directory, now=observed)
                for key, receipt in meta.items():
                    if not key.startswith('background-model:') or receipt.get('state') not in _MODEL_UNCERTAIN:
                        continue
                    if model_receipt_state(receipt_db, key, receipt, now=observed) not in _MODEL_UNCERTAIN:
                        continue
                    started, updated = _model_receipt_times(receipt)
                    items.append({'id': model_receipt_id(key),
                        'name': '模型调用回执', 'category': '模型回执', 'source': '会话知识整理',
                        'state': 'needs_attention', 'stage': '响应待核实', 'progress': None,
                        'started_at': started, 'updated_at': updated})
            check = _check(meta, scheduler_status, observed, paused=paused, remaining=remaining)
        if len({item['id'] for item in items}) != len(items):
            return unavailable
        items.sort(key=lambda x: (_RANK[x['state']], -(x['updated_at'] or 0), x['id']))
        counts = {state: sum(item['state'] == state for item in items) for state in _STATES}
        return {'schema_version': 1, 'available': True, 'observed_at': observed, 'check': check, 'model_provider': model_provider,
                'items': items[offset:offset + limit], 'total': len(items), 'offset': offset, 'limit': limit,
                'has_more': offset + limit < len(items), 'counts': counts}
    except Exception:
        return unavailable
