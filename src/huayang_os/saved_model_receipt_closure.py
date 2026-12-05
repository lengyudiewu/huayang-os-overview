"""End the wait on a stopped saved-conclusion analysis, preserving transport evidence."""

import json
import re

from .background_model import MODEL, ReviewDeferred, execution_fields, input_hash, review_key
from .background_model_receipts import (
    ReceiptClosureError, _hash as _digest, _read_receipt_meta as _meta, _timestamp as _time,
)
from .flow_state import canonical
from .knowledge_lock import writer_lock
from .locking import LockBusy


PREFIX = 'saved-conclusion:analysis-ended:'
POLICY_KEY = 'saved-conclusion:analysis-close-policy:v1'
_SCAN_PREFIX = 'background-conclusions:scan:'
_CURSOR_PREFIX = 'saved-conclusion:analysis-recovery-cursor:'
_RETURN_PREFIX = 'saved-conclusion:analysis-return:'
NATIVE_UNKNOWN_PREFIX = 'saved-conclusion:native-unknown:'
_ERROR = 'saved_analysis_closure_evidence_invalid'
_STOPPED_REASONS = {'model_request_unknown_no_resend', 'model_request_not_verified_no_resend',
    'saved_conclusions_require_review'}
_EVENT_FIELDS = ('id', 'session', 'turn', 'kind', 'created')


def _require(condition):
    if not condition:
        raise ReceiptClosureError(_ERROR)


def _unknown_identity(receipt):
    _require(receipt.get('schema_version') == 2 and receipt.get('state') == 'unknown'
        and receipt.get('subject_kind') == 'saved_conclusion'
        and receipt.get('authorization') == 'current_flow_budget'
        and receipt.get('reason') == 'model_request_not_verified_no_resend'
        and receipt.get('error_code') == 'model_transport_unverified'
        and not {'received_at', 'response_id', 'result', 'result_sha256', 'completed_at'} & receipt.keys()
        and isinstance(receipt.get('request_id'), str)
        and re.fullmatch(r'background-[A-Za-z0-9_.:-]+', receipt['request_id'])
        and _time(receipt.get('created_at')) and _digest(receipt.get('input_sha256')))


def _identity(db, key, receipt):
    _unknown_identity(receipt)
    owner = receipt['owner']
    _require(set(owner) == {'job_id', 'event_id', 'session', 'turn'}
        and all(isinstance(value, str) and value for value in owner.values())
        and re.fullmatch(r'evt-[a-f0-9]{32}', owner['event_id'])
        and owner['job_id'] == 'job-' + owner['event_id'].removeprefix('evt-'))
    return execution_fields(db, key, receipt, role='saved_conclusion', slot=MODEL,
        digest=receipt['input_sha256'], owner=owner)


def _lifecycles(lifecycle, *, sent_at, authorized_at, ended_at):
    if lifecycle is None:
        return
    _require(isinstance(lifecycle, dict) and set(lifecycle) == {'workbench', 'gateway'})
    for observed in lifecycle.values():
        _require(set(observed) == {'container_id', 'started_at', 'observed_at', 'verified'}
            and _digest(observed['container_id']) and observed['verified'] is True
            and _time(observed['started_at']) and _time(observed['observed_at'])
            and sent_at < observed['started_at'] <= observed['observed_at'] <= ended_at
            and authorized_at <= observed['observed_at'])
    _require(lifecycle['workbench']['container_id'] != lifecycle['gateway']['container_id'])


def _event(db, event_id):
    row = db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?', (event_id,)).fetchone()
    _require(row and row['kind'] == 'UserPromptSubmit' and row['session'] and row['turn'] and _time(row['created']))
    return {name: row[name] for name in _EVENT_FIELDS}


def _stopped_queue(db, snapshot, receipt, *, lifecycle):
    owner, payload, queue_key = receipt['owner'], snapshot['payload'], snapshot['key']
    _require(snapshot['status'] == 'deferred' and snapshot['reason'] in _STOPPED_REASONS
        and type(snapshot['reconcile']) is int and snapshot['reconcile'] == 0
        and _time(snapshot['created']) and _time(snapshot['updated'])
        and snapshot['created'] <= receipt['created_at'] <= snapshot['updated'])
    dispatch_id = payload.get('event_id')
    _require(isinstance(dispatch_id, str) and re.fullmatch(r'evt-[a-f0-9]{32}', dispatch_id))
    event = db.execute('SELECT session,turn,kind,created FROM events WHERE id=?', (dispatch_id,)).fetchone()
    if event is None:
        # Historical SessionStart events can be pruned while the worker's
        # original queue and exact failed analysis receipt are retained.
        _require(lifecycle is not None and queue_key == dispatch_id
            and set(payload) == {'id', 'event_id', 'kind', 'session', 'turn'}
            and payload['id'] == dispatch_id and payload['kind'] == 'SessionStart'
            and isinstance(payload['session'], str) and payload['session'] and payload['turn'] == '')
    else:
        _require(all(event[name] == payload.get(name) for name in ('session', 'turn', 'kind'))
            and _time(event['created']) and event['created'] <= snapshot['created'])
    if '_system_run' in payload:
        marker = payload['_system_run']
        run_id = marker.get('run_id')
        _require(isinstance(run_id, str) and re.fullmatch(r'system-run-[a-f0-9]{32}', run_id)
            and marker == {'run_id': run_id, 'task_id': 'knowledge-maintenance', 'queue_key': queue_key}
            and queue_key == 'system:' + run_id)
        run = db.execute('SELECT task_id,queue_key,payload,created FROM system_task_runs WHERE run_id=?', (run_id,)).fetchone()
        _require(run and run['task_id'] == 'knowledge-maintenance' and run['queue_key'] == queue_key
            and json.loads(run['payload']) == payload and _time(run['created']) and run['created'] <= receipt['created_at'])
        scan_id = run_id
    else:
        _require(queue_key in (dispatch_id, 'backfill:' + dispatch_id))
        scan_id = dispatch_id
    scan = _saved_return(db, receipt)
    if scan is not None:
        _require(scan['scan_id'] == scan_id)
    else:
        scan = _meta(db, _SCAN_PREFIX + scan_id)
        _require(scan)
        items = [item for item in scan['items'] if item.get('id') == owner['job_id']]
        _require(len(items) == 1 and items[0].get('status') == 'retained'
            and items[0].get('reason') == 'model_request_not_verified_no_resend')
    _require(_time(scan.get('checked_at')) and receipt['created_at'] <= scan['checked_at'] <= snapshot['updated'])
    return {'dispatch_event_id': dispatch_id, 'dispatch_event_present': event is not None,
        'scan_sha256': input_hash(scan), 'scan_checked_at': scan['checked_at']}


def _job_proof(db, state, receipt, execution):
    from .background_conclusions import _approved_evidence, _saved_subject
    from .turn_completion import ended_turn_sql

    owner = receipt['owner']
    job = db.execute('SELECT * FROM jobs WHERE id=?', (owner['job_id'],)).fetchone()
    _require(job and job['stage'] == 'awaiting_analysis' and job['closed'] is None
        and job['current_proposal'] is None and all(job[name] == owner[name] for name in ('event_id', 'session', 'turn')))
    event = _event(db, owner['event_id'])
    event_state = db.execute('SELECT state FROM events WHERE id=?', (owner['event_id'],)).fetchone()[0]
    _require(all(event[name] == owner[name] for name in ('session', 'turn'))
        and event_state == 'work'
        and event['created'] <= receipt['created_at']
        and db.execute('SELECT ' + ended_turn_sql('?', '?'), (owner['session'], owner['turn'])).fetchone()[0])
    job = dict(job)
    job['evidence'] = json.loads(job['evidence'])
    subject = _saved_subject(job, _approved_evidence(state, job))
    _require(input_hash(subject) == receipt['input_sha256'])
    _require(not db.execute('SELECT 1 FROM proposals WHERE job_id=? LIMIT 1', (job['id'],)).fetchone()
        and _meta(db, 'background-conclusion:' + job['id']) is None)
    _require(not db.execute("SELECT 1 FROM meta WHERE key LIKE 'background-model:%' "
        "AND json_extract(value,'$.subject_kind')='public_conclusion' AND "
        "(json_extract(value,'$.owner.job_id')=? OR json_extract(value,'$.owner.event_id')=?) LIMIT 1",
        (job['id'], owner['event_id'])).fetchone())
    for token in (job['id'], receipt['request_id'], receipt['input_sha256'], execution['execution_binding']['id']):
        _require(not db.execute('SELECT 1 FROM proposals WHERE instr(manifest,?)>0 OR instr(result,?)>0 LIMIT 1',
            (token, token)).fetchone())
        _require(not db.execute("SELECT 1 FROM meta WHERE key LIKE 'source-upload:%' AND instr(value,?)>0 LIMIT 1",
            (token,)).fetchone())
    return {'owner_event': event, 'summary_sha256': input_hash(job['summary']),
        'evidence_sha256': input_hash(job['evidence'])}


def saved_analysis_closure_is_valid(db, key, receipt, *, now):
    """Recheck the durable audit without requiring the original job to stay open."""
    try:
        audit = _meta(db, PREFIX + receipt['input_sha256'])
        if audit is None:
            return False
        if audit.get('state') == 'ended_route_diagnostic':
            _validate_route_diagnostic_audit(db, key, receipt, audit, now=now)
            return True
        proof = audit['proof']
        queue = proof['queue']
        authorized = proof['authorization_event']
        event = proof['job']['owner_event']
        owner = receipt['owner']
        _require(set(audit) == {'state', 'disposition', 'outcome', 'replay_policy', 'proof', 'proof_sha256', 'ended_at'}
            and set(proof) == {'schema_version', 'receipt_key', 'receipt_sha256', 'execution', 'job', 'queue',
                'authorization_event', 'lifecycle'}
            and proof['schema_version'] == 1 and proof['receipt_key'] == key
            and audit['state'] == 'ended_unknown_analysis' and audit['disposition'] == 'no_judgment_no_disposal'
            and audit['outcome'] == 'unknown' and audit['replay_policy'] == 'no_resend'
            and audit['proof_sha256'] == input_hash(proof) and proof['receipt_sha256'] == input_hash(receipt)
            and proof['execution'] == _identity(db, key, receipt)
            and set(proof['job']) == {'owner_event', 'summary_sha256', 'evidence_sha256'}
            and all(_digest(proof['job'][name]) for name in ('summary_sha256', 'evidence_sha256'))
            and all(set(value) == set(_EVENT_FIELDS) and value['kind'] == 'UserPromptSubmit' for value in (authorized, event))
            and event['id'] == owner['event_id'] and all(event[name] == owner[name] for name in ('session', 'turn'))
            and set(queue) == {'key', 'status', 'reason', 'created', 'updated', 'reconcile', 'payload_sha256',
                'dispatch_event_id', 'dispatch_event_present', 'scan_sha256', 'scan_checked_at'}
            and queue['status'] == 'deferred' and queue['reason'] in _STOPPED_REASONS and queue['reconcile'] == 0
            and _digest(queue['payload_sha256']) and _digest(queue['scan_sha256'])
            and re.fullmatch(r'evt-[a-f0-9]{32}', queue['dispatch_event_id'])
            and (queue['key'] in (queue['dispatch_event_id'], 'backfill:' + queue['dispatch_event_id'])
                or re.fullmatch(r'system:system-run-[a-f0-9]{32}', queue['key']))
            and type(queue['dispatch_event_present']) is bool
            and (queue['dispatch_event_present'] or proof['lifecycle'] is not None and queue['key'] == queue['dispatch_event_id'])
            and all(_time(value) for value in (event['created'], authorized['created'], queue['created'], queue['updated'],
                queue['scan_checked_at'], audit['ended_at'], now))
            and authorized['created'] <= audit['ended_at'] <= now
            and event['created'] <= receipt['created_at']
            and queue['created'] <= receipt['created_at'] <= queue['scan_checked_at'] <= queue['updated'] <= audit['ended_at'])
        _lifecycles(proof['lifecycle'], sent_at=receipt['created_at'], authorized_at=authorized['created'],
            ended_at=audit['ended_at'])
        return True
    except (ValueError, TypeError, KeyError, AttributeError, ReviewDeferred):
        return False


def _staged_response(state, key):
    path = state.directory / 'model-responses' / (input_hash(key) + '.json')
    return path.exists() or path.is_symlink()


def _route_diagnostic_subject(event_id, diagnostic_id):
    stamp = re.fullmatch(r'knowledge-route-verification-([0-9]{4})([0-9]{2})([0-9]{2})-v1', diagnostic_id)
    _require(stamp and re.fullmatch(r'evt-[a-f0-9]{32}', event_id))
    day = '-'.join(stamp.groups())
    return {'kind': 'saved_conclusion', 'event_id': event_id, 'diagnostic_id': diagnostic_id, 'evidence': [],
        'summary': f'This is a temporary connection diagnostic for the current knowledge-backlog repair on {day}. '
            'It contains no reusable fact, research result, procedure or personal information. No knowledge record should be created.'}


def _route_diagnostic_execution(db, key, receipt, event_id):
    _unknown_identity(receipt)
    owner = {'event_id': event_id}
    error = receipt.get('gateway_http_error', {})
    _require(('owner' not in receipt or receipt['owner'] == owner) and not receipt.get('connection_error')
        and type(error.get('http_status')) is int and error['http_status'] == 429
        and error.get('litellm_call_id') == receipt['request_id'])
    return execution_fields(db, key, receipt, role='saved_conclusion', slot=MODEL,
        digest=receipt['input_sha256'], owner=owner)


def _validate_route_diagnostic_audit(db, key, receipt, audit, *, now):
    proof = audit['proof']
    event, process, gateway = (proof[name] for name in ('authorization_event', 'process_return', 'gateway_failure'))
    subject = _route_diagnostic_subject(event['id'], proof['diagnostic_id'])
    _require(set(audit) == {'state', 'disposition', 'outcome', 'replay_policy', 'proof', 'proof_sha256', 'ended_at'}
        and set(proof) == {'schema_version', 'receipt_key', 'receipt_sha256', 'execution', 'diagnostic_id',
            'authorization_event', 'process_return', 'gateway_failure'}
        and type(proof['schema_version']) is int and proof['schema_version'] == 1
        and audit['state'] == 'ended_route_diagnostic' and audit['disposition'] == 'no_judgment_no_disposal'
        and audit['outcome'] == 'unknown' and audit['replay_policy'] == 'no_resend'
        and audit['proof_sha256'] == input_hash(proof) and proof['receipt_sha256'] == input_hash(receipt)
        and proof['receipt_key'] == key and input_hash(subject) == receipt['input_sha256']
        and proof['execution'] == _route_diagnostic_execution(db, key, receipt, event['id'])
        and set(event) == set(_EVENT_FIELDS) and event['kind'] == 'UserPromptSubmit' and event['session'] and event['turn']
        and set(process) == {'script_sha256', 'exit_code', 'observed_at', 'output'}
        and _digest(process['script_sha256']) and type(process['exit_code']) is int and process['exit_code'] == 0
        and process['output'] == {'role': 'saved_conclusion', 'error_type': 'ReviewDeferred',
            'reason': 'model_request_not_verified_no_resend'}
        and set(gateway) == {'request_id', 'status', 'http_status', 'classification', 'observed_at'}
        and gateway['request_id'] == receipt['request_id'] and gateway['status'] == 'failure'
        and type(gateway['http_status']) is int and gateway['http_status'] == 429
        and gateway['classification'] == 'quota_exhausted'
        and all(_time(value) for value in (event['created'], process['observed_at'], gateway['observed_at'], audit['ended_at'], now))
        and event['created'] <= receipt['created_at'] <= min(process['observed_at'], gateway['observed_at'])
        and max(process['observed_at'], gateway['observed_at']) <= audit['ended_at'] <= now)


def close_route_diagnostic_wait(state, *, subject, expected_sha256, process_return, gateway_failure):
    """Record the exact returned, quota-rejected one-off route diagnostic.

    The caller provides verified process and gateway observations. This is an
    explicit local maintenance action, independent of the saved-job scanner.
    """
    from .background_model_receipts import connection_retry_plan, connection_fallback_plan
    from .engineering_rsi import _running

    try:
        event_id, diagnostic_id = subject['event_id'], subject['diagnostic_id']
        _require(_digest(expected_sha256) and subject == _route_diagnostic_subject(event_id, diagnostic_id))
        digest = input_hash(subject)
        key = review_key(digest, MODEL)
        with state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            _require(_running(db, event_id) and not _staged_response(state, key))
            state.ensure_writable()
            event = _event(db, event_id)
            receipt = _meta(db, key)
            _require(receipt and input_hash(receipt) == expected_sha256)
            execution = _route_diagnostic_execution(db, key, receipt, event_id)
            now = state.clock()
            proof = {'schema_version': 1, 'receipt_key': key, 'receipt_sha256': expected_sha256,
                'execution': execution, 'diagnostic_id': diagnostic_id, 'authorization_event': event,
                'process_return': json.loads(canonical(process_return)), 'gateway_failure': json.loads(canonical(gateway_failure))}
            audit = {'state': 'ended_route_diagnostic', 'disposition': 'no_judgment_no_disposal', 'outcome': 'unknown',
                'replay_policy': 'no_resend', 'proof': proof, 'proof_sha256': input_hash(proof), 'ended_at': now}
            _validate_route_diagnostic_audit(db, key, receipt, audit, now=now)
            audit_key = PREFIX + digest
            previous = _meta(db, audit_key)
            if previous is not None:
                _validate_route_diagnostic_audit(db, key, receipt, previous, now=now)
                _require(previous['proof'] == proof)
                return previous
            _require(not connection_retry_plan(db, key, receipt, now=now)
                and not connection_fallback_plan(db, key, receipt, now=now))
            for token in (diagnostic_id, digest, receipt['request_id'], execution['execution_binding']['id']):
                _require(not db.execute('SELECT 1 FROM jobs WHERE instr(summary,?)>0 OR instr(evidence,?)>0 LIMIT 1',
                    (token, token)).fetchone())
                _require(not db.execute('SELECT 1 FROM proposals WHERE instr(manifest,?)>0 OR instr(result,?)>0 LIMIT 1',
                    (token, token)).fetchone())
                _require(not db.execute("SELECT 1 FROM meta WHERE (key LIKE 'source-upload:%' "
                    "OR key LIKE 'background-conclusion:%' OR key LIKE 'knowledge-lifecycle:%') "
                    "AND instr(value,?)>0 LIMIT 1", (token,)).fetchone())
            db.execute('INSERT INTO meta VALUES (?,?)', (audit_key, canonical(audit)))
            return audit
    except (ValueError, TypeError, KeyError, AttributeError, ReviewDeferred):
        raise ReceiptClosureError(_ERROR) from None


def saved_analysis_ended_for_subject(state, subject):
    """Look up only this exact input; leave a staged original to its consumer."""
    digest = input_hash(subject)
    key = review_key(digest, MODEL)
    with state.db() as db:
        if _meta(db, PREFIX + digest) is None or _staged_response(state, key):
            return False
        receipt = _meta(db, key)
        return bool(receipt and saved_analysis_closure_is_valid(db, key, receipt, now=state.clock()))


def _return_key(receipt):
    return _RETURN_PREFIX + input_hash([receipt['input_sha256'], receipt['request_id']])


def _saved_return(db, receipt):
    saved = _meta(db, _return_key(receipt))
    if saved is not None:
        _require(set(saved) == {'receipt_sha256', 'job_id', 'scan_id', 'checked_at'}
            and saved['receipt_sha256'] == input_hash(receipt) and saved['job_id'] == receipt['owner']['job_id']
            and isinstance(saved['scan_id'], str) and _time(saved['checked_at'])
            and receipt['created_at'] <= saved['checked_at'])
    return saved


def observe_saved_native_unknown(state, key, original, result):
    """Retain the host's terminal proof alongside the unchanged Flow intent."""
    if (original.get('subject_kind') != 'saved_conclusion' or original.get('state') != 'intent'
            or result.get('state') != 'unknown' or not _digest(result.get('receipt_sha256'))
            or result.get('request_id') != original['request_id']
            or result.get('input_sha256') != original['native_queue_input_sha256']):
        return
    value = {'receipt_key': key, 'input_sha256': result['input_sha256'],
             'execution_binding': original['execution_binding'], 'original_sha256': input_hash(original),
             'native_receipt_sha256': result['receipt_sha256'], 'observed_at': state.clock()}
    with state.db() as db:
        db.execute('INSERT OR IGNORE INTO meta SELECT ?,? FROM meta WHERE key=? AND value=?',
            (NATIVE_UNKNOWN_PREFIX + original['request_id'], canonical(value), key, canonical(original)))


def saved_native_unknown(db, key, original, *, now):
    """Read the terminal observation bound to this exact unchanged native intent."""
    request_id = original.get('request_id')
    binding = original.get('execution_binding')
    if (original.get('schema_version') != 2 or original.get('subject_kind') != 'saved_conclusion'
            or original.get('state') != 'intent' or original.get('authorization') != 'existing_codex_account'
            or not isinstance(request_id, str) or not request_id
            or not _digest(original.get('native_queue_input_sha256')) or not _time(original.get('created_at'))
            or not isinstance(binding, dict) or not _digest(binding.get('sha256'))):
        return None
    try:
        proof = _meta(db, NATIVE_UNKNOWN_PREFIX + request_id)
    except ValueError:
        return None
    if (isinstance(proof, dict) and proof.get('receipt_key') == key
            and proof.get('input_sha256') == original['native_queue_input_sha256']
            and proof.get('execution_binding') == binding and proof.get('original_sha256') == input_hash(original)
            and _digest(proof.get('native_receipt_sha256')) and _time(proof.get('observed_at'))
            and original['created_at'] <= proof['observed_at'] <= now):
        return proof['native_receipt_sha256']
    return None


def record_saved_analysis_return(state, subject, payload):
    """Freeze the exact failed return before later pages can replace the scan."""
    scan_id = payload.get('_system_run', {}).get('run_id') or payload.get('event_id')
    if not isinstance(scan_id, str) or not re.fullmatch(r'(?:evt|system-run)-[a-f0-9]{32}', scan_id):
        return
    key = review_key(input_hash(subject), MODEL)
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        receipt = _meta(db, key)
        if not receipt or receipt.get('schema_version') != 2 or receipt.get('owner') != subject['owner']:
            return
        try:
            _identity(db, key, receipt)
        except (ReceiptClosureError, ReviewDeferred, TypeError, KeyError):
            return
        checked = state.clock()
        if not _time(checked) or checked < receipt['created_at'] or _saved_return(db, receipt) is not None:
            return
        value = {'receipt_sha256': input_hash(receipt), 'job_id': receipt['owner']['job_id'],
            'scan_id': scan_id, 'checked_at': checked}
        db.execute('INSERT INTO meta VALUES (?,?)', (_return_key(receipt), canonical(value)))


def _policy_enabled(db, event_id):
    policy = _meta(db, POLICY_KEY)
    return (isinstance(policy, dict) and set(policy) == {'schema_version', 'enabled', 'authorization_event_id'}
        and type(policy['schema_version']) is int and policy['schema_version'] == 1
        and policy['enabled'] is True and policy['authorization_event_id'] == event_id)


def close_saved_analysis_wait(state, queue, *, key, expected_sha256, queue_key, authorization_event_id, lifecycle=None,
                             _automatic=False):
    """Record an exact stopped analysis under the real queue worker exclusion lock.

    The trusted maintenance caller may attach verified current container lifecycle observations.
    There are no model, native knowledge, or queue dispatch calls here.
    """
    from .engineering_rsi import _running

    try:
        _require(_digest(expected_sha256) and queue.directory == state.directory / 'background')
        with writer_lock(queue.directory / 'background-tasks.lock'):
            observed = queue.receipt(queue_key)
            _require(observed and not observed['active'] and not queue._closed)
            with queue._connect() as qdb:
                queued = qdb.execute('SELECT payload,created,status,reason,updated,reconcile FROM background_tasks WHERE task_key=?',
                    (queue_key,)).fetchone()
            _require(queued)
            fields = ('status', 'reason', 'updated', 'reconcile')
            _require(queued[2:] == tuple(observed[name] for name in fields))
            snapshot = dict(observed, key=queue_key, payload=json.loads(queued[0]), created=queued[1])
            snapshot.pop('active')
            with state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                receipt = _meta(db, key)
                _require(receipt and input_hash(receipt) == expected_sha256)
                execution = _identity(db, key, receipt)
                _require(_running(db, authorization_event_id) and _running(db, receipt['owner']['event_id']))
                _require(not _automatic or _policy_enabled(db, authorization_event_id))
                authorization = _event(db, authorization_event_id)
                now = state.clock()
                _require(_time(now) and authorization['created'] <= now and snapshot['updated'] <= now)
                lifecycle = json.loads(canonical(lifecycle))
                _lifecycles(lifecycle, sent_at=receipt['created_at'], authorized_at=authorization['created'], ended_at=now)
                audit_key = PREFIX + receipt['input_sha256']
                previous = _meta(db, audit_key)
                if previous is not None:
                    _require(saved_analysis_closure_is_valid(db, key, receipt, now=now)
                        and previous['proof']['authorization_event']['id'] == authorization_event_id
                        and previous['proof']['queue']['key'] == queue_key)
                    return previous
                stopped = _stopped_queue(db, snapshot, receipt, lifecycle=lifecycle)
                _require(not _staged_response(state, key))
                job = _job_proof(db, state, receipt, execution)
                queue_proof = {name: snapshot[name] for name in (*fields, 'key', 'created')}
                queue_proof['payload_sha256'] = input_hash(snapshot['payload'])
                queue_proof.update(stopped)
                proof = {'schema_version': 1, 'receipt_key': key, 'receipt_sha256': expected_sha256,
                    'execution': execution, 'job': job, 'queue': queue_proof,
                    'authorization_event': authorization, 'lifecycle': lifecycle}
                audit = {'state': 'ended_unknown_analysis', 'disposition': 'no_judgment_no_disposal',
                    'outcome': 'unknown', 'replay_policy': 'no_resend', 'proof': proof,
                    'proof_sha256': input_hash(proof), 'ended_at': now}
                with queue._condition:
                    _require(not queue._closed and queue_key not in queue._ready_keys
                        and queue_key not in queue._targeted_inflight
                        and not any(lane['key'] == queue_key for lane in queue._continuations.values())
                        and not any(queue_key in keys for keys in queue._coalesced.values()))
                    db.execute('INSERT INTO meta VALUES (?,?)', (audit_key, canonical(audit)))
                    _require(saved_analysis_closure_is_valid(db, key, receipt, now=now))
                return audit
    except (ValueError, TypeError, KeyError, AttributeError, ReviewDeferred):
        raise ReceiptClosureError(_ERROR) from None


def _original_scan(db, receipt):
    saved = _saved_return(db, receipt)
    if saved is not None:
        return saved['scan_id'], saved['checked_at']
    rows = db.execute('''SELECT scan.key,json_extract(scan.value,'$.checked_at') AS checked
        FROM meta AS scan JOIN json_each(scan.value,'$.items') AS item
        WHERE scan.key>=? COLLATE BINARY AND scan.key<? COLLATE BINARY
        AND checked>=? AND json_extract(item.value,'$.id')=?
        AND json_extract(item.value,'$.status')='retained'
        AND json_extract(item.value,'$.reason')='model_request_not_verified_no_resend' LIMIT 2''',
        (_SCAN_PREFIX, 'background-conclusions:scan;', receipt['created_at'], receipt['owner']['job_id'])).fetchall()
    if len(rows) != 1 or not _time(rows[0]['checked']):
        return None
    return rows[0]['key'].removeprefix(_SCAN_PREFIX), rows[0]['checked']


def _original_queue_key(queue, scan, receipt):
    owner, checked = scan
    if re.fullmatch(r'system-run-[a-f0-9]{32}', owner):
        keys = ('system:' + owner,)
    elif re.fullmatch(r'evt-[a-f0-9]{32}', owner):
        keys = (owner, 'backfill:' + owner)
    else:
        return None
    with queue._connect() as db:
        matching = []
        for key in keys:
            row = db.execute('SELECT status,reason,reconcile,created,updated FROM background_tasks WHERE task_key=?',
                (key,)).fetchone()
            if (row and row[0] == 'deferred' and row[1] in _STOPPED_REASONS and row[2] == 0
                    and _time(row[3]) and _time(row[4]) and row[3] <= receipt['created_at'] <= checked <= row[4]):
                matching.append(key)
    return matching[0] if len(matching) == 1 else None


def recover_saved_analysis_waits(state, queue, event_id):
    """Examine at most three original analyses per tick under a real policy event."""
    from .engineering_rsi import _running

    if not isinstance(event_id, str) or not re.fullmatch(r'evt-[a-f0-9]{32}', event_id):
        return 0
    cursor_key = _CURSOR_PREFIX + event_id
    with state.db() as db:
        if not _running(db, event_id) or not _policy_enabled(db, event_id):
            return 0
        after = _meta(db, cursor_key) or 'background-model:'
        if not isinstance(after, str) or not after.startswith('background-model:'):
            return 0
        candidates = '''SELECT m.key,m.value FROM meta AS m
            WHERE m.key>=? COLLATE BINARY AND m.key<? COLLATE BINARY AND m.key>? COLLATE BINARY
            AND json_extract(m.value,'$.subject_kind')='saved_conclusion'
            AND json_extract(m.value,'$.schema_version')=2 AND json_extract(m.value,'$.state')='unknown'
            AND NOT EXISTS (SELECT 1 FROM meta AS a WHERE a.key=?||json_extract(m.value,'$.input_sha256'))
            ORDER BY m.key LIMIT ?'''
        rows = db.execute(candidates, ('background-model:', 'background-model;', after, PREFIX, 3)).fetchall()
        if len(rows) < 3 and after != 'background-model:':
            rows.extend(db.execute(candidates, ('background-model:', after + '\0', 'background-model:',
                PREFIX, 3 - len(rows))).fetchall())
        if rows:
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (cursor_key, canonical(rows[-1]['key'])))
    closed = 0
    for row in rows:
        try:
            receipt = json.loads(row['value'])
            with state.db() as db:
                _identity(db, row['key'], receipt)
                scan = _original_scan(db, receipt)
            queue_key = _original_queue_key(queue, scan, receipt) if scan else None
            if queue_key:
                close_saved_analysis_wait(state, queue, key=row['key'], expected_sha256=input_hash(receipt),
                    queue_key=queue_key, authorization_event_id=event_id, _automatic=True)
                closed += 1
        except (LockBusy, ReceiptClosureError, ReviewDeferred, KeyError, TypeError):
            continue
    return closed
