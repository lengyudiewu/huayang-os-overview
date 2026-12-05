"""End one stopped organization analysis without changing its unknown receipt.

The original run and queue must have returned under their real exclusion locks.
This explicit maintenance entry performs only local proof and audit writes.
"""
import hashlib
import json
import math
import re

from .flow_state import canonical
from .knowledge_lock import writer_lock

PREFIX = 'knowledge-organization:analysis-ended:'
REASON = 'original_organization_analysis_ended_no_judgment'


def _require(value):
    if not value:
        from .background_model_receipts import ReceiptClosureError
        raise ReceiptClosureError('organization_analysis_closure_evidence_invalid')


def _sha(value):
    return hashlib.sha256(value.encode('utf8')).hexdigest()


def _hash(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def _time(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _meta(db, key):
    row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return json.loads(row[0]) if row else None


def _execution(db, key, receipt):
    from .background_model import execution_fields, ReviewDeferred
    try:
        return execution_fields(db, key, receipt, role='knowledge_organization', slot='mimo-v2.6-pro',
            digest=receipt.get('input_sha256'), owner=receipt.get('owner'))
    except (ValueError, TypeError, KeyError, ReviewDeferred):
        _require(False)


def _identity(key, receipt, db=None):
    if receipt.get('schema_version') == 2:
        _execution(db, key, receipt)
        receipt = {k:v for k,v in receipt.items() if k not in
            ('schema_version','actual_model','logical_identity','execution_binding','reported_model')}
        receipt['model'] = 'mimo-v2.6-pro'
    required = {'state','model','input_sha256','created_at','authorization','request_id','subject_kind','reason','error_code'}
    _require(isinstance(receipt, dict) and set(receipt) == required
        and receipt['state'] == 'unknown' and receipt['model'] == 'mimo-v2.6-pro'
        and receipt['subject_kind'] == 'knowledge_organization'
        and receipt['authorization'] == 'current_flow_budget'
        and receipt['reason'] == 'model_request_not_verified_no_resend'
        and receipt['error_code'] == 'model_transport_unverified'
        and _hash(receipt['input_sha256']) and _time(receipt['created_at'])
        and key == 'background-model:mimo-v2.6-pro:' + receipt['input_sha256']
        and isinstance(receipt['request_id'], str)
        and re.fullmatch('background-[A-Za-z0-9_.:-]+', receipt['request_id']))


def _group(cycle, group_id, receipt, *, ended=False):
    matches = [group for group in cycle['groups'] if group.get('model_input') == receipt['input_sha256']]
    _require(len(matches) == 1 and matches[0]['id'] == group_id)
    group = matches[0]
    _require(group.get('resume_state') == 'selected' and 2 <= len(group['ids']) <= 4
        and len(set(group['ids'])) == len(group['ids']) and set(group['originals']) == set(group['ids'])
        and not any(group.get(name) for name in
                    ('actions','operations','target_receipt','target_id','absorbed_ids','conclusion')))
    if ended:
        _require(group['state'] == 'analysis_ended' and group['reason'] == REASON)
    else:
        _require(group['state'] == 'held' and group['reason'] == 'model_request_not_verified_no_resend')
    frozen = {name: group[name] for name in ('id','ids','model_input','originals','resume_state')}
    return group, _sha(canonical(frozen))


def _no_downstream(db, group, receipt):
    _require(not db.execute("SELECT 1 FROM meta WHERE key >= 'knowledge-lifecycle:' "
        "AND key < 'knowledge-lifecycle;' AND json_extract(value,'$.group_id')=? LIMIT 1",
        (group['id'],)).fetchone())
    for token in (group['id'], receipt['input_sha256'], receipt['request_id']):
        _require(not db.execute('SELECT 1 FROM proposals WHERE instr(manifest,?)>0 OR instr(result,?)>0 LIMIT 1',
            (token, token)).fetchone())
        _require(not db.execute("SELECT 1 FROM meta WHERE key >= 'source-upload:' AND key < 'source-upload;' "
            "AND instr(value,?)>0 LIMIT 1", (token,)).fetchone())


def _current_originals(db, group, kbs):
    for doc, frozen in group['originals'].items():
        _require(set(frozen) == {'document_id','knowledge_base_id','version','content_hash'}
            and frozen['document_id'] == doc and frozen['knowledge_base_id'] in kbs
            and isinstance(frozen['version'], str) and bool(frozen['version']) and _hash(frozen['content_hash']))
        rows = db.execute('SELECT kb,document,status,version,content_hash FROM identities WHERE document=?', (doc,)).fetchall()
        _require(len(rows) == 1 and rows[0]['status'] == 'reference'
            and all(rows[0][field] == frozen[source] for field, source in
                (('document','document_id'),('kb','knowledge_base_id'),('version','version'),('content_hash','content_hash'))))


def _prove(db, key, receipt, *, cycle_id, group_id, run_id, snapshot, policy, config, now):
    from .engineering_rsi import _running
    _identity(key, receipt, db)
    cycle = _meta(db, 'knowledge-organization:cycle:' + cycle_id)
    _require(cycle and cycle['id'] == cycle_id and cycle['state'] == 'completed')
    group, frozen_sha = _group(cycle, group_id, receipt)
    allowed, kbs = policy.get('knowledge_base_ids'), cycle['knowledge_base_ids']
    _require(policy.get('schema_version') == 1 and policy.get('enabled') is True
        and policy.get('model') == 'mimo-v2.6-pro' and isinstance(allowed, list) and isinstance(kbs, list)
        and kbs == sorted(set(kbs)) and bool(kbs) and set(kbs) <= set(allowed) <= set(config['knowledge_base_ids'])
        and not set(kbs) & set(config.get('source_knowledge_base_ids', []))
        and not set(kbs) & set(config.get('profile_knowledge_base_ids', [])))
    scope = _meta(db, 'knowledge-organization:scope:' + _sha(canonical(kbs))[:24])
    _require(scope and scope['cycle_id'] == cycle_id and scope.get('completed_catalog_hash') == cycle['catalog_hash'])
    event = db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',
        (policy['authorization_event_id'],)).fetchone()
    _require(event and _running(db,event['id']))
    run = db.execute('SELECT * FROM system_task_runs WHERE run_id=?', (run_id,)).fetchone()
    _require(run and run['task_id'] == 'knowledge-organization' and run['status'] == 'completed')
    payload, result = json.loads(run['payload']), json.loads(run['result'])
    marker = payload.get('_system_run', {})
    items = [item for item in result.get('items', []) if item.get('id') == group_id]
    _require(all(payload.get(k) == event[v] for k,v in
        [('event_id','id'),('session','session'),('turn','turn'),('kind','kind')])
        and payload.get('task_options', {}).get('knowledge_base_ids', allowed) == kbs
        and marker == {'run_id':run_id,'task_id':'knowledge-organization','queue_key':'system:'+run_id}
        and run['queue_key'] == snapshot['key'] == 'system:'+run_id
        and result.get('status') == 'completed' and result.get('reason') == 'organization_cycle_finished_with_holds'
        and len(items) == 1 and items[0].get('status') == 'held'
        and items[0].get('reason') == 'model_request_not_verified_no_resend'
        and snapshot['payload'] == payload and snapshot['status'] == 'completed'
        and snapshot['reason'] == 'organization_cycle_finished_with_holds' and snapshot['reconcile'] == 0
        and all(_time(v) for v in (event['created'], run['created'], receipt['created_at'],snapshot['updated'],run['updated'],now))
        and event['created'] <= run['created'] <= receipt['created_at'] <= snapshot['updated'] <= run['updated'] <= now)
    _current_originals(db, group, kbs)
    _no_downstream(db, group, receipt)
    return {'schema_version':1,'receipt_key':key,'receipt_sha256':_sha(canonical(receipt)),
        'request_id':receipt['request_id'],'input_sha256':receipt['input_sha256'],'cycle_id':cycle_id,
        'group_id':group_id,'frozen_group_sha256':frozen_sha,'owner_event_id':event['id'],
        'policy_sha256':_sha(canonical(policy)),'knowledge_base_ids':kbs,'run_id':run_id,
        'run_payload_sha256':_sha(canonical(payload)),'run_result_sha256':_sha(canonical(result)),
        'queue_key':run['queue_key'],'queue_receipt_sha256':_sha(canonical(snapshot)),
        'queue_ended_at':snapshot['updated'],'run_ended_at':run['updated'],
        **({'execution':_execution(db,key,receipt)} if receipt.get('schema_version') == 2 else {})}


def organization_analysis_closure_is_valid(db, key, receipt, *, now):
    """Recognize an exact ended consumer, never a semantic result or replay."""
    from .background_model_receipts import ReceiptClosureError
    try:
        _identity(key, receipt, db)
        audit = _meta(db, PREFIX + receipt['input_sha256'])
        _require(isinstance(audit, dict) and set(audit) ==
            {'state','disposition','outcome','replay_policy','proof','proof_sha256','ended_at'})
        proof = audit['proof']
        execution = _execution(db,key,receipt)
        extra = {'execution'} if execution else set()
        _require((not execution or proof.get('execution') == execution) and set(proof) == {'schema_version','receipt_key','receipt_sha256','request_id','input_sha256',
            'cycle_id','group_id','frozen_group_sha256','owner_event_id','policy_sha256','knowledge_base_ids',
            'run_id','run_payload_sha256','run_result_sha256','queue_key','queue_receipt_sha256','queue_ended_at','run_ended_at'} | extra
            and proof['schema_version'] == 1 and audit['state'] == 'ended_unknown_analysis'
            and audit['disposition'] == 'no_judgment_no_disposal' and audit['outcome'] == 'unknown'
            and audit['replay_policy'] == 'no_resend' and audit['proof_sha256'] == _sha(canonical(proof))
            and proof['receipt_key'] == key and proof['receipt_sha256'] == _sha(canonical(receipt))
            and proof['request_id'] == receipt['request_id'] and proof['input_sha256'] == receipt['input_sha256']
            and all(_hash(proof[k]) for k in ('receipt_sha256','input_sha256','frozen_group_sha256',
                'policy_sha256','run_payload_sha256','run_result_sha256','queue_receipt_sha256'))
            and all(_time(v) for v in (receipt['created_at'],proof['queue_ended_at'],proof['run_ended_at'],audit['ended_at'],now))
            and receipt['created_at'] <= proof['queue_ended_at'] <= proof['run_ended_at'] <= audit['ended_at'] <= now)
        cycle = _meta(db,'knowledge-organization:cycle:'+proof['cycle_id'])
        group, frozen_sha = _group(cycle, proof['group_id'], receipt, ended=True)
        _require(frozen_sha == proof['frozen_group_sha256'] and cycle['knowledge_base_ids'] == proof['knowledge_base_ids']
            and group.get('analysis_closure') == audit['proof_sha256'])
        _no_downstream(db,group,receipt)
        run = db.execute('SELECT task_id,queue_key,payload,result,status FROM system_task_runs WHERE run_id=?',
            (proof['run_id'],)).fetchone()
        _require(run and run['task_id'] == 'knowledge-organization' and run['status'] == 'completed'
            and run['queue_key'] == proof['queue_key'] == 'system:'+proof['run_id']
            and _sha(canonical(json.loads(run['payload']))) == proof['run_payload_sha256']
            and _sha(canonical(json.loads(run['result']))) == proof['run_result_sha256'])
        return True
    except (ReceiptClosureError, TypeError, ValueError, KeyError, AttributeError):
        return False


def close_organization_analysis_wait(runtime, state, queue, *, key, expected_sha256, run_id, cycle_id, group_id):
    """Explicit exact CAS under the real queue-worker and organization locks.

    There is no caller-provided idle flag. This never calls a model or native API,
    changes the transport receipt, or rewrites the original run/queue outcome.
    """
    from .background_model_receipts import ReceiptClosureError
    try:
        _require(_hash(expected_sha256) and queue.directory == state.directory/'system-queues/knowledge-organization')
        path = runtime.work_root/'config/knowledge-organization.json'
        _require(path.is_file() and not path.is_symlink())
        policy = json.loads(path.read_text(encoding='utf8'))
        config = runtime.knowledge_config()
        with writer_lock(queue.directory/'background-tasks.lock'), writer_lock(state.directory/'knowledge-organization.lock'):
            with queue._condition:
                _require(not queue._closed and not queue._running and not queue._pending
                    and not queue._ready_keys and not queue._targeted_inflight
                    and not queue._continuations and not queue._coalesced)
            queue_key = 'system:'+run_id
            with queue._connect() as qdb:
                row = qdb.execute('SELECT payload,status,reason,updated,reconcile FROM background_tasks WHERE task_key=?',
                                  (queue_key,)).fetchone()
                _require(row is not None)
                snapshot = dict(zip(('payload','status','reason','updated','reconcile'),row))
                snapshot.update(key=queue_key,payload=json.loads(snapshot['payload']))
            _require(json.loads(path.read_text(encoding='utf8')) == policy)
            with state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                saved = db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
                _require(saved and _sha(saved[0]) == expected_sha256)
                receipt = json.loads(saved[0]); _identity(key,receipt,db)
                prior = _meta(db,PREFIX+receipt['input_sha256'])
                if prior:
                    _require(organization_analysis_closure_is_valid(db,key,receipt,now=state.clock())
                        and prior['proof']['run_id'] == run_id and prior['proof']['cycle_id'] == cycle_id
                        and prior['proof']['group_id'] == group_id)
                    return prior
                proof = _prove(db,key,receipt,cycle_id=cycle_id,group_id=group_id,run_id=run_id,
                    snapshot=snapshot,policy=policy,config=config,now=state.clock())
                audit = {'state':'ended_unknown_analysis','disposition':'no_judgment_no_disposal',
                    'outcome':'unknown','replay_policy':'no_resend','proof':proof,
                    'proof_sha256':_sha(canonical(proof)),'ended_at':state.clock()}
                cycle_key = 'knowledge-organization:cycle:'+cycle_id
                raw = db.execute('SELECT value FROM meta WHERE key=?',(cycle_key,)).fetchone()[0]
                cycle = json.loads(raw)
                group, _ = _group(cycle,group_id,receipt)
                group.update(state='analysis_ended',reason=REASON,analysis_closure=audit['proof_sha256'])
                _require(db.execute('UPDATE meta SET value=? WHERE key=? AND value=?',
                    (canonical(cycle),cycle_key,raw)).rowcount == 1)
                db.execute('INSERT INTO meta VALUES(?,?)',(PREFIX+receipt['input_sha256'],canonical(audit)))
                _require(organization_analysis_closure_is_valid(db,key,receipt,now=state.clock()))
                return audit
    except (TypeError,ValueError,KeyError,AttributeError):
        raise ReceiptClosureError('organization_analysis_closure_evidence_invalid') from None
