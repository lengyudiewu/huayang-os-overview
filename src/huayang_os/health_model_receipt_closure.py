"""Close a stopped retirement-catalog consumer without resolving its transport."""

import json
import re

from .background_model import MODEL, ReviewDeferred, execution_fields, input_hash, review_key
from .background_model_receipts import (
    ReceiptClosureError, _hash as _digest, _read_receipt_meta as _meta, _timestamp as _time,
    connection_fallback_plan, connection_retry_plan,
)
from .engineering_rsi import _running
from .flow_state import canonical
from .knowledge_lock import writer_lock


ROLE = 'knowledge_retirement_catalog'
REASON = 'health_retirement_selection_transport_unknown_ended'
PREFIX = 'knowledge-health:selection:'
_RETURN_PREFIX = 'knowledge-health:selection-return:'
_TRANSPORT_REASON = 'model_request_not_verified_no_resend'
_ERROR = 'health_catalog_analysis_closure_evidence_invalid'


def _require(condition):
    if not condition:
        raise ReceiptClosureError(_ERROR)


def _identity(db, key, receipt):
    owner = receipt['owner']
    _require(receipt.get('schema_version') == 2 and receipt.get('state') == 'unknown'
        and receipt.get('subject_kind') == ROLE and receipt.get('authorization') == 'current_flow_budget'
        and receipt.get('reason') == _TRANSPORT_REASON and receipt.get('error_code') == 'model_transport_unverified'
        and not {'received_at', 'response_id', 'result', 'result_sha256', 'completed_at'} & receipt.keys()
        and _time(receipt.get('created_at')) and _digest(receipt.get('input_sha256'))
        and isinstance(receipt.get('request_id'), str)
        and re.fullmatch(r'background-[A-Za-z0-9_.:-]+', receipt['request_id'])
        and set(owner) == {'event_id'} and re.fullmatch(r'evt-[a-f0-9]{32}', owner['event_id']))
    return execution_fields(db, key, receipt, role=ROLE, slot=MODEL, digest=receipt['input_sha256'], owner=owner)


def _staged(state, key):
    path = state.directory / 'model-responses' / (input_hash(key) + '.json')
    return path.exists() or path.is_symlink()


def _run(db, run_id, owner):
    _require(isinstance(run_id, str) and re.fullmatch(r'system-run-[a-f0-9]{32}', run_id))
    run = db.execute('''SELECT r.*,t.event_id,t.active_run_id FROM system_task_runs r JOIN system_tasks t
        ON r.task_id=t.task_id WHERE r.run_id=? AND r.task_id='knowledge-health' ''', (run_id,)).fetchone()
    _require(run and run['event_id'] == owner and run['active_run_id'] == run_id
        and run['queue_key'] == 'system:' + run_id and _time(run['created']))
    payload = json.loads(run['payload'])
    event = db.execute('SELECT session,turn,kind,created FROM events WHERE id=?', (owner,)).fetchone()
    _require(payload.get('event_id') == owner and payload.get('_system_run') == {
        'task_id': 'knowledge-health', 'run_id': run_id, 'queue_key': run['queue_key']}
        and event and event['kind'] == 'UserPromptSubmit' and _time(event['created'])
        and event['created'] <= run['created'] and all(payload.get(name) == event[name] for name in ('session', 'turn', 'kind')))
    return run, payload


def _original_rows(db, owner, started, stopped, *, role=ROLE):
    return db.execute('''SELECT key,value FROM meta WHERE key>='background-model:' COLLATE BINARY
        AND key<'background-model;' COLLATE BINARY
        AND json_extract(value,'$.subject_kind')=? AND json_extract(value,'$.owner.event_id')=?
        AND json_extract(value,'$.created_at') BETWEEN ? AND ? LIMIT 2''',
        (role, owner, started, stopped)).fetchall()


def _return_key(receipt):
    return _RETURN_PREFIX + input_hash([receipt['input_sha256'], receipt['request_id']])


def record_health_catalog_return(state, subject, payload):
    """Bind a real returned selection before its system queue persists the result."""
    marker = payload.get('_system_run', {})
    if marker.get('task_id') != 'knowledge-health' or payload.get('_background_recovery'):
        return False
    key = review_key(input_hash(subject), MODEL)
    try:
        with state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            receipt = _meta(db, key)
            if not receipt or receipt.get('schema_version') != 2:
                return False
            _identity(db, key, receipt)
            owner = receipt['owner']['event_id']
            run, original = _run(db, marker['run_id'], owner)
            _require(subject['owner'] == receipt['owner'] and isinstance(subject['catalog'], list) and subject['catalog']
                and payload.get('_system_dispatch_key') == run['queue_key'] and _running(db, owner)
                and run['status'] in ('queued', 'running', 'resume_pending')
                and original == {name: value for name, value in payload.items()
                    if name not in ('_system_dispatch_key', '_background_continuation')})
            checked = state.clock()
            _require(_time(checked) and run['created'] <= receipt['created_at'] <= checked)
            value = {'run_id': run['run_id'], 'receipt_sha256': input_hash(receipt),
                'catalog_sha256': input_hash(subject['catalog']), 'returned_at': checked}
            previous = _meta(db, _return_key(receipt))
            if previous is None:
                db.execute('INSERT INTO meta VALUES (?,?)', (_return_key(receipt), canonical(value)))
            else:
                _require(all(previous[name] == value[name] for name in ('run_id', 'receipt_sha256', 'catalog_sha256')))
        return True
    except (ValueError, TypeError, KeyError, AttributeError, ReviewDeferred):
        return False


def _historical_return(receipt, result):
    gateway = receipt.get('gateway_http_error', {})
    return (gateway.get('http_status') == 403 and gateway.get('litellm_call_id') == receipt['request_id']
        and result.get('stage') == '健康检查待恢复'
        and any(item.get('status') == 'skipped' and item.get('reason') == 'health_retirement_outside_durable_channel'
            for item in result.get('items', []))
        and not any(item.get('status') == 'selection_ended' or item.get('action')
            for item in result.get('items', [])))


def _no_retry_or_disposal(db, key, receipt, run_id, stopped, now):
    _require(not connection_retry_plan(db, key, receipt, now=now)
        and not connection_fallback_plan(db, key, receipt, now=now))
    if receipt.get('connection_error'):
        exhausted = connection_retry_plan(db, key, receipt, now=now, _allow_exhausted=True)
        _require(exhausted and exhausted['attempt'] == 4)
    _require(not _original_rows(db, receipt['owner']['event_id'], receipt['created_at'], stopped,
        role='knowledge_retirement'))
    for token in (receipt['input_sha256'], receipt['request_id'], receipt['execution_binding']['id'], run_id):
        _require(not db.execute('SELECT 1 FROM proposals WHERE instr(manifest,?)>0 OR instr(result,?)>0 LIMIT 1',
            (token, token)).fetchone())
        _require(not db.execute("SELECT 1 FROM meta WHERE (key LIKE 'research-disposition:%' "
            "OR key LIKE 'knowledge-health:review:%' OR key LIKE 'source-upload:%') AND instr(value,?)>0 LIMIT 1",
            (token,)).fetchone())


def health_catalog_closure_is_valid(db, key, receipt, *, now):
    """Verify a durable ended-wait audit without requiring the queue to stay stopped."""
    try:
        audit = _meta(db, PREFIX + receipt['input_sha256'])
        if not audit or audit.get('state') != 'ended_unknown_analysis':
            return False
        proof = audit['proof']
        _require(set(audit) == {'state', 'outcome', 'disposition', 'replay_policy', 'ended_at', 'proof', 'proof_sha256'}
            and set(proof) == {'run_id', 'receipt_key', 'receipt_sha256', 'model_input', 'execution', 'catalog_sha256',
                'original_payload_sha256', 'queue_receipt_sha256', 'result_sha256', 'queue_ended_at', 'authorization_event_id'}
            and audit['outcome'] == 'unknown' and audit['disposition'] == 'no_judgment_no_disposal'
            and audit['replay_policy'] == 'no_resend' and audit['proof_sha256'] == input_hash(proof)
            and proof['receipt_key'] == key and proof['model_input'] == receipt['input_sha256']
            and proof['receipt_sha256'] == input_hash(receipt) and proof['execution'] == _identity(db, key, receipt)
            and re.fullmatch(r'system-run-[a-f0-9]{32}', proof['run_id'])
            and re.fullmatch(r'evt-[a-f0-9]{32}', proof['authorization_event_id'])
            and all(_digest(proof[name]) for name in ('original_payload_sha256', 'queue_receipt_sha256', 'result_sha256'))
            and (_digest(proof['catalog_sha256']) or proof['catalog_sha256'] is None
                and receipt.get('gateway_http_error', {}).get('http_status') == 403
                and receipt['gateway_http_error'].get('litellm_call_id') == receipt['request_id'])
            and all(_time(value) for value in (proof['queue_ended_at'], audit['ended_at'], now))
            and receipt['created_at'] <= proof['queue_ended_at'] <= audit['ended_at'] <= now)
        return True
    except (ValueError, TypeError, KeyError, AttributeError, ReviewDeferred):
        return False


def health_catalog_wait_ended(db, state, subject):
    key = review_key(input_hash(subject), MODEL)
    receipt = _meta(db, key)
    return bool(receipt and health_catalog_closure_is_valid(db, key, receipt, now=state.clock())
        and not _staged(state, key))


def close_health_catalog_analysis_wait(state, queue, *, key, expected_sha256, run_id, authorization_event_id=None):
    """Finish only an exact stopped queue after its original consumer returned."""
    try:
        _require(_digest(expected_sha256) and queue.directory == state.directory / 'system-queues/knowledge-health')
        queue_key = 'system:' + run_id
        with writer_lock(queue.directory / 'background-tasks.lock'), writer_lock(state.directory / 'knowledge-health.lock'):
            observed = queue.receipt(queue_key)
            _require(observed and not observed['active'] and not queue._closed
                and observed['status'] == 'deferred' and observed['reason'] == _TRANSPORT_REASON
                and type(observed['reconcile']) is int and observed['reconcile'] == 0 and _time(observed['updated']))
            with queue._connect() as qdb:
                queued = qdb.execute('SELECT payload,created FROM background_tasks WHERE task_key=?', (queue_key,)).fetchone()
            _require(queued and _time(queued[1]))
            queued_payload, stopped = json.loads(queued[0]), observed['updated']
            with state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                receipt = _meta(db, key)
                _require(receipt and input_hash(receipt) == expected_sha256 and not _staged(state, key))
                execution = _identity(db, key, receipt)
                owner = receipt['owner']['event_id']
                authorization = authorization_event_id or owner
                _require(_running(db, owner) and _running(db, authorization))
                state.ensure_writable()
                now = state.clock()
                audit_key = PREFIX + receipt['input_sha256']
                previous = _meta(db, audit_key)
                if previous is not None:
                    _require(health_catalog_closure_is_valid(db, key, receipt, now=now)
                        and previous['proof']['run_id'] == run_id)
                    return previous
                run, original = _run(db, run_id, owner)
                result = json.loads(run['result'])
                handler_result = _meta(db, 'system-scheduler:result:' + run_id)
                _require(run['status'] == 'needs_attention' and run['receipt_updated'] == stopped
                    and queued_payload == original and _time(run['updated']) and _time(now)
                    and run['created'] <= queued[1] <= receipt['created_at'] <= stopped <= run['updated'] <= now
                    and result.get('status') == 'deferred' and result.get('reason') == _TRANSPORT_REASON
                    and handler_result and all(handler_result.get(name) == result.get(name)
                        for name in ('status', 'reason', 'stage', 'progress', 'items')))
                candidates = _original_rows(db, owner, queued[1], stopped)
                _require(len(candidates) == 1 and candidates[0]['key'] == key)
                returned = _meta(db, _return_key(receipt))
                if returned is None:
                    _require(_historical_return(receipt, result))
                else:
                    _require(set(returned) == {'run_id', 'receipt_sha256', 'catalog_sha256', 'returned_at'}
                        and returned['run_id'] == run_id and returned['receipt_sha256'] == expected_sha256
                        and _digest(returned['catalog_sha256']) and _time(returned['returned_at'])
                        and receipt['created_at'] <= returned['returned_at'] <= stopped)
                _no_retry_or_disposal(db, key, receipt, run_id, stopped, now)
                proof = {'run_id': run_id, 'receipt_key': key, 'receipt_sha256': expected_sha256,
                    'model_input': receipt['input_sha256'], 'execution': execution,
                    'catalog_sha256': returned['catalog_sha256'] if returned else None,
                    'original_payload_sha256': input_hash(original), 'queue_receipt_sha256': input_hash(observed),
                    'result_sha256': input_hash(result), 'queue_ended_at': stopped, 'authorization_event_id': authorization}
                audit = {'state': 'ended_unknown_analysis', 'outcome': 'unknown', 'disposition': 'no_judgment_no_disposal',
                    'replay_policy': 'no_resend', 'ended_at': now, 'proof': proof, 'proof_sha256': input_hash(proof)}
                with queue._condition:
                    _require(not queue._closed and queue_key not in queue._ready_keys
                        and queue_key not in queue._targeted_inflight
                        and not any(lane['key'] == queue_key for lane in queue._continuations.values())
                        and not any(queue_key in keys for keys in queue._coalesced.values()))
                    db.execute('INSERT INTO meta VALUES (?,?)', (audit_key, canonical(audit)))
                    _require(health_catalog_closure_is_valid(db, key, receipt, now=now))
                return audit
    except (ValueError, TypeError, KeyError, AttributeError, ReviewDeferred):
        raise ReceiptClosureError(_ERROR) from None


def recover_health_catalog_analysis_wait(state, queue, run_id):
    """Try the unique catalog receipt within this active stopped health run."""
    with state.db() as db:
        run = db.execute('''SELECT r.created,r.receipt_updated,t.event_id FROM system_task_runs r JOIN system_tasks t
            ON r.task_id=t.task_id WHERE r.task_id='knowledge-health' AND r.status='needs_attention'
            AND r.run_id=t.active_run_id AND r.run_id=? AND json_extract(r.result,'$.reason')=?''',
            (run_id, _TRANSPORT_REASON)).fetchone()
        if not run or not _time(run['receipt_updated']):
            return None
        rows = _original_rows(db, run['event_id'], run['created'], run['receipt_updated'])
        if len(rows) != 1:
            return None
        row = rows[0]
    return close_health_catalog_analysis_wait(state, queue, key=row['key'], expected_sha256=input_hash(json.loads(row['value'])),
        run_id=run_id)
