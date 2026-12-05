"""End a stopped pure RSI analysis consumer without resolving its model outcome.

The transport receipt is immutable. No model, native write, CLI request or retry
is issued here. Call only from the resident maintenance path outside the RSI lane.
"""
import hashlib
import json
import math
import re
from contextlib import nullcontext

from .flow_state import canonical, read_json_meta as _meta
from .knowledge_lock import writer_lock

PREFIX = 'engineering-rsi:analysis-ended:'
REGISTRY = 'engineering-rsi:discovery:v1'
REASON = 'original_analysis_ended_no_judgment_no_candidate'
ORIGINAL_IDLE = 'original_analysis_idle_v1'


def _require(value):
    if not value:
        from .background_model_receipts import ReceiptClosureError
        raise ReceiptClosureError('rsi_analysis_closure_evidence_invalid')


def _sha(value):
    return hashlib.sha256(value.encode('utf8')).hexdigest()


def _hash(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def _time(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _execution(db, key, receipt):
    from .background_model import execution_fields, ReviewDeferred
    try:
        return execution_fields(db, key, receipt, role='rsi_candidate', slot='mimo-v2.6-flash',
            digest=receipt.get('input_sha256'), owner=receipt.get('owner'))
    except (ValueError, TypeError, KeyError, ReviewDeferred):
        _require(False)


def _identity(key, receipt, db=None):
    from .background_model import MODEL, review_key
    if receipt.get('schema_version') == 2:
        _execution(db, key, receipt)
        receipt = {k:v for k,v in receipt.items() if k not in
            ('schema_version','actual_model','logical_identity','execution_binding','reported_model')}
        receipt['model'] = 'mimo-v2.6-flash'
    required = {'state','model','input_sha256','created_at','authorization','request_id','subject_kind','owner'}
    _require(isinstance(receipt, dict) and required <= receipt.keys()
        and set(receipt) <= required | {'reason','error_code'}
        and receipt['state'] in ('intent','unknown') and receipt['model'] == MODEL
        and receipt['subject_kind'] == 'rsi_candidate' and _hash(receipt['input_sha256'])
        and key == review_key(receipt['input_sha256'], MODEL)
        and receipt['authorization'] == 'current_flow_budget' and _time(receipt['created_at'])
        and isinstance(receipt['request_id'], str)
        and re.fullmatch(r'background-[A-Za-z0-9_.:-]+', receipt['request_id'])
        and isinstance(receipt['owner'], dict) and set(receipt['owner']) == {'event_id'}
        and isinstance(receipt['owner']['event_id'], str)
        and re.fullmatch(r'evt-[a-f0-9]{32}', receipt['owner']['event_id']))


def _no_dispatch(db, candidate_signal_ids, signal_id, context, receipt):
    _require(signal_id not in candidate_signal_ids)
    tokens = (signal_id, context['request_id'], receipt['request_id'])
    requests = _meta(db, 'engineering-rsi:requests') or {}
    _require(isinstance(requests, dict) and not any(token in canonical(requests) for token in tokens))
    # These exact request/signal identities must never have reached an external
    # write pipeline. Unrelated native unknowns remain protected by their gates.
    for token in tokens:
        proposal_contains = getattr(db, 'proposal_contains', None)
        _require(not (proposal_contains(token) if callable(proposal_contains) else
            db.execute('SELECT 1 FROM proposals WHERE instr(manifest,?)>0 OR instr(result,?)>0 LIMIT 1',
                (token, token)).fetchone()))
        # Keep the old LIKE case aliases, but inspect unrelated keys through
        # the covering index rather than scanning all large meta values.
        source_contains = getattr(db, 'source_upload_contains', None)
        _require(not (source_contains(token) if callable(source_contains) else
            db.execute("""SELECT 1 FROM meta WHERE key IN (
            SELECT key FROM meta WHERE key>='source-upload:' COLLATE BINARY
                AND key<'source-upload;' COLLATE BINARY
            UNION ALL SELECT key FROM meta WHERE key LIKE 'source-upload:%'
                AND NOT (key>='source-upload:' COLLATE BINARY AND key<'source-upload;' COLLATE BINARY)
            ) AND instr(value,?)>0 LIMIT 1""",
            (token,)).fetchone()))


def _signal(db, key, receipt, *, ended=False):
    from .background_model import input_hash
    from .rsi_model import BINDING_PREFIX, admitted_context, original_subject
    project = getattr(db, 'json_meta_text_rows', None)
    if callable(project):
        signals = project(REGISTRY, 'signals', 'context', 'request_id')
    else:
        registry = _meta(db, REGISTRY)
        _require(isinstance(registry, dict) and isinstance(registry.get('signals'), dict))
        signals = ((sid, entry['context'].get('request_id') if isinstance(entry.get('context'), dict) else None)
                   for sid, entry in registry['signals'].items())
    matches = []
    for sid, request_id in signals:
        if not isinstance(request_id, str):
            continue
        binding_key = BINDING_PREFIX + request_id
        binding = _meta(db, binding_key)
        if binding and binding.get('review_key') == key:
            matches.append((sid, binding_key, binding))
    _require(len(matches) == 1)
    sid, binding_key, binding = matches[0]
    entry = db.json_meta(REGISTRY, 'signals', sid) if callable(project) else registry['signals'][sid]
    context = entry['context']
    raw = original_subject(context, receipt['owner']['event_id'])
    admitted = original_subject(admitted_context(context), receipt['owner']['event_id'])
    _require(context.get('signal') == entry.get('signal') and isinstance(entry.get('signal'), dict)
        and not any(entry.get(k) for k in ('candidate_id','task_id','execution_phase','request_id'))
        and binding.get('state') == 'prepared' and binding.get('model') == receipt['model']
        and (receipt.get('schema_version') != 2 or binding.get('execution_binding') == receipt.get('execution_binding')
             and binding.get('logical_identity') == receipt.get('logical_identity'))
        and binding.get('input_sha256') == receipt['input_sha256'] == input_hash(admitted)
        and binding.get('raw_context_sha256') == input_hash(raw['candidate']))
    if ended:
        _require(entry.get('state') == 'deferred' and entry.get('reason') == REASON)
    else:
        _require(entry.get('state') == 'triage_unknown'
            and entry.get('reason') == 'original_proposer_receipt_requires_reconciliation')
    if callable(project):
        candidate_signal_ids = (value for _, value in project(REGISTRY, 'candidates', 'signal_id'))
    else:
        _require(isinstance(registry.get('candidates'), dict))
        candidate_signal_ids = (row.get('signal_id') for row in registry['candidates'].values())
    _no_dispatch(db, candidate_signal_ids, sid, context, receipt)
    return sid, entry, context, binding_key, binding


def _prove_rsi_analysis_wait(db, key, receipt, *, run_id, queue_receipt, now):
    """Pure proof from an original stopped queue row; caller verifies lane idle."""
    _identity(key, receipt, db)
    _require(_time(now))
    sid, entry, context, binding_key, binding = _signal(db, key, receipt)
    event = db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',
        (receipt['owner']['event_id'],)).fetchone()
    _require(event and event['kind'] == 'UserPromptSubmit' and event['session'] and event['turn'])
    from .engineering_rsi import _running
    _require(_running(db, event['id']))
    run = db.execute('SELECT * FROM system_task_runs WHERE run_id=?', (run_id,)).fetchone()
    _require(run and run['task_id'] == 'engineering-rsi' and run['status'] == 'needs_attention')
    payload = json.loads(run['payload']); result = json.loads(run['result'])
    marker = payload.get('_system_run', {})
    _require(all(payload.get(k) == event[v] for k,v in
        [('event_id','id'),('session','session'),('turn','turn'),('kind','kind')])
        and marker.get('run_id') == run_id and marker.get('task_id') == 'engineering-rsi'
        and marker.get('queue_key') == run['queue_key'] == 'system:'+run_id
        and result.get('status') == 'blocked' and result.get('reason') == 'rsi_original_receipt_unknown'
        and queue_receipt['key'] == run['queue_key'] and queue_receipt['payload'] == payload
        and queue_receipt['status'] == 'blocked' and queue_receipt['reason'] == 'rsi_original_receipt_unknown'
        and queue_receipt['reconcile'] == 0
        and all(_time(v) for v in (event['created'], run['created'], entry.get('created'),
            receipt['created_at'], queue_receipt['updated'], run['updated']))
        and event['created'] <= run['created'] <= entry['created'] <= receipt['created_at']
            <= queue_receipt['updated'] <= run['updated'] <= now)
    return {'schema_version': 1, 'receipt_key': key, 'receipt_sha256': _sha(canonical(receipt)),
        'request_id': receipt['request_id'], 'input_sha256': receipt['input_sha256'],
        'owner_event_id': event['id'], 'signal_id': sid, 'context_sha256': _sha(canonical(context)),
        'binding_key': binding_key, 'binding_sha256': _sha(canonical(binding)),
        'run_id': run_id, 'run_payload_sha256': _sha(canonical(payload)), 'queue_key': run['queue_key'],
        'queue_receipt_sha256': _sha(canonical(queue_receipt)),
        'queue_ended_at': queue_receipt['updated'], 'run_ended_at': run['updated'],
        **({'execution':_execution(db,key,receipt)} if receipt.get('schema_version') == 2 else {})}


def _returned_queue(snapshot):
    return (type(snapshot.get('reconcile')) is int and snapshot['reconcile'] in (0,1)
        and (snapshot.get('status'),snapshot.get('reason')) in {
            ('failed','handler_error'),('blocked','rsi_original_receipt_unknown'),
            ('deferred','rsi_signals_progressed'),('deferred','rsi_source_scan_progressed'),
            ('deferred','rsi_original_receipt_unknown')})


def _prove_original_analysis_idle(db, key, receipt, *, run_id, queue_receipt, now):
    """Exact returned analysis; its enclosing run and independent work may continue."""
    _identity(key,receipt,db)
    sid,entry,context,binding_key,binding = _signal(db,key,receipt)
    event=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',
        (receipt['owner']['event_id'],)).fetchone()
    from .engineering_rsi import _running
    _require(event and event['kind']=='UserPromptSubmit' and event['session'] and event['turn']
        and _running(db,event['id']))
    run=db.execute('SELECT * FROM system_task_runs WHERE run_id=?',(run_id,)).fetchone()
    _require(run and run['task_id']=='engineering-rsi'
        and run['status'] in ('queued','running','waiting_retry','needs_attention','resume_pending'))
    payload=json.loads(run['payload']); marker=payload.get('_system_run',{})
    _require(all(payload.get(k)==event[v] for k,v in
        [('event_id','id'),('session','session'),('turn','turn'),('kind','kind')])
        and marker=={'run_id':run_id,'task_id':'engineering-rsi','queue_key':run['queue_key']}
        and run['queue_key']==queue_receipt.get('key')=='system:'+run_id
        and queue_receipt.get('payload')==payload and _returned_queue(queue_receipt)
        and all(_time(v) for v in (now,event['created'],run['created'],entry.get('created'),
                                  receipt['created_at'],queue_receipt.get('updated')))
        and event['created']<=run['created']<=receipt['created_at']<=queue_receipt['updated']<=now
        and event['created']<=entry['created']<=receipt['created_at'])
    return {'schema_version':2,'proof_mode':ORIGINAL_IDLE,
        'receipt_key':key,'receipt_sha256':_sha(canonical(receipt)),
        'request_id':receipt['request_id'],'input_sha256':receipt['input_sha256'],
        'owner_event_id':event['id'],'signal_id':sid,'context_sha256':_sha(canonical(context)),
        'binding_key':binding_key,'binding_sha256':_sha(canonical(binding)),
        'run_id':run_id,'run_payload_sha256':_sha(canonical(payload)),'queue_key':run['queue_key'],
        'queue_receipt_sha256':_sha(canonical(queue_receipt)),
        'queue_snapshot':{k:queue_receipt[k] for k in ('status','reason','updated','reconcile')},
        'queue_observed_at':now,'analysis_ended_at':now,
        **({'execution':_execution(db,key,receipt)} if receipt.get('schema_version') == 2 else {})}


def _original_analysis_closure_valid(db,key,receipt,audit,*,now):
    proof=audit['proof']
    execution=_execution(db,key,receipt)
    extra={'execution'} if execution else set()
    _require((not execution or proof.get('execution') == execution) and set(proof)=={'schema_version','proof_mode','receipt_key','receipt_sha256',
        'request_id','input_sha256','owner_event_id','signal_id','context_sha256','binding_key','binding_sha256',
        'run_id','run_payload_sha256','queue_key','queue_receipt_sha256','queue_snapshot',
        'queue_observed_at','analysis_ended_at'} | extra
        and type(proof['schema_version']) is int and proof['schema_version']==2
        and proof['proof_mode']==ORIGINAL_IDLE
        and all(_hash(proof[k]) for k in ('receipt_sha256','input_sha256','context_sha256',
            'binding_sha256','run_payload_sha256','queue_receipt_sha256'))
        and audit['state']=='ended_unknown_analysis' and audit['disposition']=='no_judgment_no_candidate'
        and audit['outcome']=='unknown' and audit['replay_policy']=='no_resend'
        and audit['proof_sha256']==_sha(canonical(proof))
        and proof['receipt_key']==key and proof['receipt_sha256']==_sha(canonical(receipt))
        and proof['input_sha256']==receipt['input_sha256'] and proof['request_id']==receipt['request_id']
        and proof['owner_event_id']==receipt['owner']['event_id'])
    snapshot=proof['queue_snapshot']
    _require(isinstance(snapshot,dict) and set(snapshot)=={'status','reason','updated','reconcile'}
        and _returned_queue(snapshot)
        and all(_time(v) for v in (snapshot['updated'],proof['queue_observed_at'],proof['analysis_ended_at'],audit['ended_at'],now))
        and receipt['created_at']<=snapshot['updated']<=proof['queue_observed_at']
            <=proof['analysis_ended_at']<=audit['ended_at']<=now)
    sid,entry,context,binding_key,binding=_signal(db,key,receipt,ended=True)
    _require(sid==proof['signal_id'] and binding_key==proof['binding_key']
        and _sha(canonical(context))==proof['context_sha256']
        and _sha(canonical(binding))==proof['binding_sha256']
        and entry.get('analysis_closure')==audit['proof_sha256'])
    run=db.execute('SELECT task_id,queue_key,payload FROM system_task_runs WHERE run_id=?',
        (proof['run_id'],)).fetchone()
    _require(run and run['task_id']=='engineering-rsi' and run['queue_key']==proof['queue_key']=='system:'+proof['run_id']
        and _sha(canonical(json.loads(run['payload'])))==proof['run_payload_sha256']
        and _sha(canonical(dict(snapshot,key=proof['queue_key'],payload=json.loads(run['payload']))))
            ==proof['queue_receipt_sha256'])
    return True


def rsi_analysis_closure_is_valid(db, key, receipt, *, now):
    """A consumer ended, not a successful model result or a permission to resend."""
    from .background_model_receipts import ReceiptClosureError
    try:
        _identity(key, receipt, db)
        audit = _meta(db, PREFIX+receipt['input_sha256'])
        _require(isinstance(audit, dict) and set(audit) == {
            'state','disposition','outcome','replay_policy','proof','proof_sha256','ended_at'})
        proof = audit['proof']
        execution = _execution(db,key,receipt)
        extra = {'execution'} if execution else set()
        _require(not execution or proof.get('execution') == execution)
        if isinstance(proof,dict) and proof.get('schema_version')==2:
            return _original_analysis_closure_valid(db,key,receipt,audit,now=now)
        _require(isinstance(proof, dict) and set(proof) == {'schema_version','receipt_key','receipt_sha256',
            'request_id','input_sha256','owner_event_id','signal_id','context_sha256','binding_key','binding_sha256',
            'run_id','run_payload_sha256','queue_key','queue_receipt_sha256','queue_ended_at','run_ended_at'} | extra
            and type(proof['schema_version']) is int and proof['schema_version'] == 1
            and all(_hash(proof[k]) for k in ('receipt_sha256','input_sha256','context_sha256',
                'binding_sha256','run_payload_sha256','queue_receipt_sha256'))
            and all(_time(proof[k]) for k in ('queue_ended_at','run_ended_at')))
        _require(audit['state'] == 'ended_unknown_analysis' and audit['disposition'] == 'no_judgment_no_candidate'
            and audit['outcome'] == 'unknown' and audit['replay_policy'] == 'no_resend'
            and audit['proof_sha256'] == _sha(canonical(proof))
            and proof['receipt_key'] == key and proof['receipt_sha256'] == _sha(canonical(receipt))
            and proof['input_sha256'] == receipt['input_sha256'] and proof['request_id'] == receipt['request_id']
            and proof['owner_event_id'] == receipt['owner']['event_id']
            and _time(now) and _time(audit['ended_at'])
            and receipt['created_at'] <= proof['queue_ended_at'] <= proof['run_ended_at'] <= audit['ended_at'] <= now)
        sid, entry, context, binding_key, binding = _signal(db, key, receipt, ended=True)
        _require(sid == proof['signal_id'] and binding_key == proof['binding_key']
            and _sha(canonical(context)) == proof['context_sha256']
            and _sha(canonical(binding)) == proof['binding_sha256']
            and entry.get('analysis_closure') == audit['proof_sha256'])
        run = db.execute('SELECT task_id,queue_key,payload FROM system_task_runs WHERE run_id=?',
            (proof['run_id'],)).fetchone()
        _require(run and run['task_id'] == 'engineering-rsi'
            and run['queue_key'] == proof['queue_key'] == 'system:'+proof['run_id']
            and _sha(canonical(json.loads(run['payload']))) == proof['run_payload_sha256'])
        return True
    except (ReceiptClosureError, TypeError, ValueError, KeyError, AttributeError):
        return False


def _close_rsi_analysis_wait(state, queue, *, key, expected_sha256, run_id, mode=None):
    """Resident-only exact CAS, using the original queue worker exclusion lock.

    Lane exclusion prevents execution while queue DB is closed before opening
    the state transaction. No cross-database or condition/state lock nesting.
    """
    _require(mode in (None,ORIGINAL_IDLE) and _hash(expected_sha256)
        and queue.directory == state.directory/'system-queues/engineering-rsi')
    with writer_lock(queue.directory/'background-tasks.lock'), \
         (writer_lock(state.directory/'rsi-discovery.lock') if mode==ORIGINAL_IDLE else nullcontext()):
        queue_key = 'system:'+run_id
        with queue._condition:
            active = (queue_key in queue._ready_keys or queue_key in queue._targeted_inflight
                or any(r['key'] == queue_key for r in queue._continuations.values())
                or any(queue_key in values for values in queue._coalesced.values()))
            _require(not queue._closed and (mode==ORIGINAL_IDLE or not active))
        with queue._connect() as qdb:
            row = qdb.execute('SELECT payload,status,reason,updated,reconcile FROM background_tasks WHERE task_key=?',
                (queue_key,)).fetchone()
            _require(row is not None)
            snapshot = dict(zip(('payload','status','reason','updated','reconcile'),row))
            snapshot.update(key=queue_key, payload=json.loads(snapshot['payload']))
        with state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            saved = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            _require(saved and _sha(saved[0]) == expected_sha256)
            receipt = json.loads(saved[0]); _identity(key, receipt, db)
            from .engineering_rsi import _running
            _require(_running(db,receipt['owner']['event_id']))
            prior = _meta(db, PREFIX+receipt['input_sha256'])
            if prior:
                _require(rsi_analysis_closure_is_valid(db,key,receipt,now=state.clock())
                    and prior['proof']['run_id'] == run_id)
                return prior
            proof = (_prove_original_analysis_idle(db,key,receipt,run_id=run_id,queue_receipt=snapshot,now=state.clock())
                     if mode==ORIGINAL_IDLE else
                     prove_rsi_analysis_wait(db,key,receipt,run_id=run_id,queue_receipt=snapshot,now=state.clock()))
            audit = {'state':'ended_unknown_analysis','disposition':'no_judgment_no_candidate',
                'outcome':'unknown','replay_policy':'no_resend','proof':proof,
                'proof_sha256':_sha(canonical(proof)),'ended_at':state.clock()}
            raw_registry = db.execute('SELECT value FROM meta WHERE key=?', (REGISTRY,)).fetchone()[0]
            registry = json.loads(raw_registry)
            entry = registry['signals'][proof['signal_id']]
            entry.update(state='deferred',reason=REASON,analysis_closure=audit['proof_sha256'])
            _require(db.execute('UPDATE meta SET value=? WHERE key=? AND value=?',
                (canonical(registry),REGISTRY,raw_registry)).rowcount == 1)
            db.execute('INSERT INTO meta VALUES (?,?)', (PREFIX+receipt['input_sha256'],canonical(audit)))
            _require(rsi_analysis_closure_is_valid(db,key,receipt,now=state.clock()))
            return audit


def prove_rsi_analysis_wait(db, key, receipt, *, run_id, queue_receipt, now):
    """Pure exact proof; invalid evidence raises ReceiptClosureError."""
    from .background_model_receipts import ReceiptClosureError
    try:
        return _prove_rsi_analysis_wait(db,key,receipt,run_id=run_id,queue_receipt=queue_receipt,now=now)
    except (TypeError,ValueError,KeyError,AttributeError):
        raise ReceiptClosureError('rsi_analysis_closure_evidence_invalid') from None


def close_rsi_analysis_wait(state, queue, *, key, expected_sha256, run_id, mode=None):
    """Resident-only closure; invalid evidence raises ReceiptClosureError.

    LockBusy and database operational failures remain distinguishable and must
    defer, never be interpreted as closure or a model result.
    """
    from .background_model_receipts import ReceiptClosureError
    try:
        return _close_rsi_analysis_wait(state,queue,key=key,expected_sha256=expected_sha256,run_id=run_id,mode=mode)
    except (TypeError,ValueError,KeyError,AttributeError):
        raise ReceiptClosureError('rsi_analysis_closure_evidence_invalid') from None
