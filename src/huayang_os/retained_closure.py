"""Explicit reviewed saved-record disposition in the existing resident queue.

This module never reads conversations, arbitrary paths, or resumes engineering.
Publication receives a selected short record and, when needed, an inline reviewed
source excerpt. Original job summaries/evidence are only compared, never exported.
"""
from copy import deepcopy
import hashlib
import json
import re
from .flow_state import FlowError, canonical, redact, UNCERTAIN, fingerprint
from .flow import KnowledgeFlow
from .background_model import ReviewDeferred, input_hash
from .knowledge import KnowledgeError
from .records import RecordStore, validate_manifest, render_record
from .locking import LockBusy
from .knowledge_lock import writer_lock

PREFIX = 'retained-closure:'


def _notify(state, event):
    """Repair only a missing durable notification, never reset an existing task."""
    from .background_tasks import BackgroundTasks
    payload={k:event[k] for k in ('id','session','turn','kind')} | {'event_id':event['id']}
    key='backfill:'+event['id']
    queue=BackgroundTasks(state.directory/'background',lambda _: {'status':'deferred'})
    try:
        with queue._connect() as db:
            row=db.execute('SELECT payload FROM background_tasks WHERE task_key=?',(key,)).fetchone()
        if row and json.loads(row[0])!=payload:raise FlowError('原处置队列身份不一致；不覆盖原任务')
        return queue.enqueue(key,payload)
    finally:queue.close()


def _get(state, key):
    with state.db() as db:
        row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return json.loads(row[0]) if row else None


def _put(state, key, value):
    with state.db() as db:
        db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (key, canonical(value)))


def _event(state, event_id):
    event = state.get_event(event_id)
    if not event or event['kind'] != 'UserPromptSubmit' or not event['session'] or not event['turn']:
        raise FlowError('处置须绑定真实用户授权事件')
    return {k:event[k] for k in ('id','session','turn','kind')}


def _control(state, sessions):
    snapshot = {}
    for key in ['background-maintenance:control'] + ['background-maintenance:session:' + s for s in sorted(sessions)]:
        with state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        snapshot[key] = row[0] if row else None
        value = json.loads(row[0]) if row else None
        if key.endswith(':control') and (not value or value.get('enabled') is not True):
            raise ReviewDeferred('background_maintenance_not_enabled')
        if value and (value.get('enabled') is False or value.get('paused') is True or value.get('cancelled') is True
                      or value.get('status') in ('paused','cancelled','disabled','stopped')):
            raise ReviewDeferred('background_maintenance_paused')
    return snapshot


def _snapshot(state, identifier, excluded):
    # Check membership before loading summary/evidence of an excluded session.
    with state.db() as db:
        origin = db.execute('SELECT session FROM jobs WHERE id=?', (identifier,)).fetchone()
        if not origin or origin['session'] in excluded:
            raise FlowError('排除人物或未授权记录')
        row = db.execute('SELECT * FROM jobs WHERE id=?', (identifier,)).fetchone()
    return dict(row)


def _hashes(row):
    return {'summary_utf8':hashlib.sha256(row['summary'].encode('utf8')).hexdigest(),
            'evidence_json_utf8':hashlib.sha256(row['evidence'].encode('utf8')).hexdigest()}


def _validate_publication(value):
    if (not isinstance(value, dict) or set(value) - {'manifest','query','decision','expected_version',
            'reviewed_catalog','read_originals','excerpt','source_kb'}
            or not {'manifest','query','decision','reviewed_catalog','read_originals'} <= value.keys()):
        raise FlowError('知识处置缺少已审阅的有限发表输入')
    kb, records = validate_manifest(value['manifest'])
    if (len(records) != 1 or records[0]['status'] != 'reference' or value['decision'] not in ('create','update')
            or not isinstance(value['query'], str) or not 1 <= len(value['query']) <= 300
            or len(render_record(records[0]).encode('utf8')) > 16384
            or redact(canonical(value)) != canonical(value)
            or not isinstance(value['reviewed_catalog'], list) or len(value['reviewed_catalog']) > 2000
            or not isinstance(value['read_originals'], list) or len(value['read_originals']) > 40
            or value['decision'] == 'update' and not value.get('expected_version')):
        raise FlowError('知识处置须为有限已审参考结论，不能提交旧记录原文或候选')
    if 'excerpt' in value:
        excerpt = value['excerpt']
        if (not isinstance(excerpt, dict) or set(excerpt) != {'text','sha256','original_refs'}
                or not isinstance(excerpt['text'], str) or not 1 <= len(excerpt['text'].encode('utf8')) <= 16384
                or hashlib.sha256(excerpt['text'].encode('utf8')).hexdigest() != excerpt['sha256']
                or not isinstance(excerpt['original_refs'], list) or not 1 <= len(excerpt['original_refs']) <= 10
                or not value.get('source_kb')):
            raise FlowError('来源只接受已审脱敏短节选及其原载体引用，不接受任意路径')
    return kb, records[0]


def prepare(state, *, event_id, excluded_sessions, items):
    event = _event(state, event_id)
    requested = input_hash({'event_id':event_id,'excluded_sessions':excluded_sessions,'items':items})
    registered = _get(state,PREFIX+'plan:'+event_id)
    if registered:
        if registered.get('request_sha256') != requested:
            raise FlowError('原授权处置计划已登记；不覆盖原回执')
        if registered.get('spec',{}).get('event')!=event or input_hash(registered['spec'])!=registered.get('plan_id'):
            raise FlowError('原处置计划身份不一致')
        enrolled=_notify(state,event)
        observed=status(state,event_id=event_id)
        if enrolled['status']=='completed' and observed['status']!='completed':
            observed.update(status='needs_attention',reason='retained_original_queue_completed_before_plan')
        return observed | {'queue':enrolled,'observation':'existing_original_plan'}
    if (not isinstance(excluded_sessions, list) or not excluded_sessions or len(excluded_sessions) > 32
            or any(not isinstance(s,str) or not s for s in excluded_sessions)
            or not isinstance(items,list) or not 1 <= len(items) <= 100):
        raise FlowError('处置须有明确排除范围和有限原记录白名单')
    normalized, seen = [], set()
    for item in items:
        if (not isinstance(item,dict) or set(item) - {'job_id','source_sha256','action','reason','publication','carrier_refs'}
                or not {'job_id','source_sha256','action','reason'} <= item.keys()
                or item['job_id'] in seen or item['action'] not in ('no_capture','retain','reference')
                or not isinstance(item['reason'],str) or not 1 <= len(item['reason'].encode('utf8')) <= 2048
                or redact(canonical(item)) != canonical(item)):
            raise FlowError('已审处置字段、理由或白名单无效')
        seen.add(item['job_id'])
        row = _snapshot(state,item['job_id'],excluded_sessions)
        if row['closed'] is not None or row['stage'] in UNCERTAIN or _hashes(row) != item['source_sha256']:
            raise FlowError('原记录已关闭、变化或含未知提交；未登记')
        _control(state,{event['session'],row['session']})
        with state.db() as db:
            pending = db.execute("SELECT 1 FROM proposals WHERE job_id=? AND state IN ('submit_intent','submission_unknown','submitted','tags_pending') LIMIT 1",(row['id'],)).fetchone()
        if pending:raise FlowError('原记录含未知提案，不能重新处置')
        if item['action']=='reference':_validate_publication(item.get('publication'))
        elif 'publication' in item:raise FlowError('本地决定不接受发表输入')
        normalized.append(deepcopy(item) | {'session':row['session'],'original_stage':row['stage'],
            'original_proposal':row['current_proposal']})
    spec = {'event':event,'excluded_sessions':sorted(set(excluded_sessions)),'items':normalized}
    identity = input_hash(spec)
    key = PREFIX+'plan:'+event_id
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        old = db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        if old:
            plan = json.loads(old[0])
            if plan['plan_id'] != identity:raise FlowError('原授权处置计划已登记；不覆盖原回执')
        else:
            plan = {'plan_id':identity,'request_sha256':requested,'spec':spec,'created_at':state.clock(),'results':{},'sources':[]}
            db.execute('INSERT INTO meta VALUES (?,?)',(key,canonical(plan)))
    enrolled=_notify(state,event)
    observed=status(state,event_id=event_id)
    if enrolled['status']=='completed' and observed['status']!='completed':
        observed.update(status='needs_attention',reason='retained_original_queue_completed_before_plan')
    return observed | {'queue':enrolled,'observation':'registered_for_resident_consumer'}


def status(state, *, event_id):
    plan = _get(state,PREFIX+'plan:'+event_id)
    if not plan:return {'status':'not_registered','event_id':event_id}
    rows = [dict(job_id=i['job_id'],action=i['action'],**plan['results'].get(i['job_id'],{'status':'pending'}))
            for i in plan['spec']['items']]
    return {'event_id':event_id,'plan_id':plan['plan_id'],'status':'completed' if all(r['status']=='completed' for r in rows)
            else 'needs_attention' if any(r['status']=='blocked' for r in rows) else 'pending',
            'items':rows,'sources':plan['sources'],'processed':sum(r['status']=='completed' for r in rows),'total':len(rows)}


def _match(state, plan, item, progress):
    event = _event(state,plan['spec']['event']['id'])
    if event != plan['spec']['event']:raise ReviewDeferred('retained_authorization_changed')
    row = _snapshot(state,item['job_id'],plan['spec']['excluded_sessions'])
    _control(state,{event['session'],row['session']})
    if row['session'] != item['session'] or _hashes(row) != item['source_sha256']:
        raise ReviewDeferred('retained_original_material_changed')
    pid = progress.get('proposal_id',item['original_proposal'])
    if row['current_proposal'] != pid:raise ReviewDeferred('retained_original_proposal_changed')
    return row


def _recover_proposal(state, plan, item, progress):
    """A crash after propose cannot discard its exact original proposal ID."""
    if progress.get('proposal_id') or item['action']!='reference':return
    row=_snapshot(state,item['job_id'],plan['spec']['excluded_sessions'])
    if row['current_proposal']==item['original_proposal']:return
    with state.db() as db:
        proposal=db.execute('SELECT * FROM proposals WHERE id=?',(row['current_proposal'],)).fetchone()
    if not proposal:return
    publication=item['publication'];manifest=deepcopy(publication['manifest'])
    if 'excerpt' in publication:
        receipt=_get(state,'source-upload:'+publication['source_kb']+':'+publication['excerpt']['sha256'])
        if not receipt or receipt.get('state')!='verified':return
        manifest['records'][0]['source_documents']=[receipt['source_document']]
    if (proposal['job_id']==item['job_id'] and proposal['decision']==publication['decision']
            and proposal['reason']==item['reason']+'；已审处置 '+plan['plan_id']
            and json.loads(proposal['manifest'])==manifest and _hashes(row)==item['source_sha256']):
        progress['proposal_id']=proposal['id']
        _put(state,PREFIX+'item:'+plan['plan_id']+':'+item['job_id'],progress)


def _rsi_model_isolation(state,plan,item,key,receipt):
    """Prove one older code-triage input has no dependency on this fixed reference.

    No model result, usage, success, or no-send attestation is manufactured.
    The original RSI owner and its request are never advanced here.
    """
    from .background_model import MODEL,review_key
    from .rsi_model import BINDING_PREFIX,original_subject,admitted_context
    try:
        owner=receipt.get('owner');digest=receipt.get('input_sha256');created=receipt.get('created_at')
        if (item['action']!='reference' or receipt.get('state') not in ('intent','unknown')
                or receipt.get('subject_kind')!='rsi_candidate' or receipt.get('model')!=MODEL
                or not isinstance(owner,dict) or set(owner)!={'event_id'}
                or owner['event_id']==plan['spec']['event']['id']
                or not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest)
                or key!=review_key(digest,MODEL) or receipt.get('response_id') or receipt.get('received_at')
                or not re.fullmatch(r'background-[A-Za-z0-9_.:-]+',receipt.get('request_id',''))
                or type(created) not in (int,float) or not 0<created<=plan['created_at']):return None
        original_event=_event(state,owner['event_id'])
        if original_event['turn']==plan['spec']['event']['turn']:return None
        registry=_get(state,'engineering-rsi:discovery:v1') or {}
        matches=[]
        for sid,entry in registry.get('signals',{}).items():
            context=entry.get('context')
            if entry.get('state') not in ('triage_intent','triage_unknown') or not isinstance(context,dict):continue
            binding=_get(state,BINDING_PREFIX+str(context.get('request_id','')))
            if not binding or binding.get('review_key')!=key:continue
            raw=original_subject(context,owner['event_id'])
            admitted=original_subject(admitted_context(context),owner['event_id'])
            signal=context.get('signal',{});reference=signal.get('content_reference',{})
            document=reference.get('document_id')
            if (binding.get('state')!='prepared' or binding.get('model')!=MODEL
                    or binding.get('input_sha256')!=digest or input_hash(admitted)!=digest
                    or binding.get('raw_context_sha256')!=input_hash(raw['candidate'])
                    or signal.get('kind')!='finalized_research' or not isinstance(document,str) or not document
                    or signal.get('source_key')!=document
                    or entry.get('signal',{}).get('content_reference',{}).get('document_id')!=document
                    or document in canonical(item['publication'])):return None
            matches.append([sid,input_hash(binding),digest,document,input_hash(receipt)])
        return input_hash(matches[0]) if len(matches)==1 else None
    except (KeyError,TypeError,ValueError,FlowError):return None


def _reference_model_gate(state,plan,item):
    from .background_model import ended_invalid_selection
    from .background_model_receipts import legacy_closure_is_valid, is_ended_consumer
    isolated=[]
    with state.db() as db:
        for row in db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%' ORDER BY key"):
            receipt=json.loads(row['value'])
            if (receipt.get('state') in ('completed','not_sent')
                    or legacy_closure_is_valid(db,row['key'],receipt,now=state.clock())
                    or is_ended_consumer(db,row['key'],receipt,now=state.clock())
                    or ended_invalid_selection(db,row['key'],receipt,now=state.clock())):continue
            proof=_rsi_model_isolation(state,plan,item,row['key'],receipt)
            if proof is None:return 'model_request_unknown_no_resend',None
            isolated.append([row['key'],proof])
    return None,input_hash(isolated)


def _retry_gate(m, plan, item):
    keys=['background-maintenance:control']+['background-maintenance:session:'+s
        for s in sorted({plan['spec']['event']['session'],item['session']})]
    receipts=[]
    if item['action']=='reference':
        with m.state.db() as db:
            receipts=[list(r) for r in db.execute("SELECT id,state,updated FROM proposals WHERE state IN ('submit_intent','submission_unknown','submitted','tags_pending') ORDER BY id")]
            receipts += [[r['key'],input_hash(json.loads(r['value']))] for r in db.execute("SELECT key,value FROM meta WHERE key LIKE 'source-upload:%' ORDER BY key")]
    model_gate=_reference_model_gate(m.state,plan,item) if item['action']=='reference' else None
    return input_hash([[_get(m.state,k) for k in keys],['reviewed_rsi_reference_mapped_budget_v2',model_gate],receipts])


def recover_original_queue(state,queue,receipt,*,allow_dispatch=True):
    """Resident scheduler only: resume a changed finite plan using its original CAS."""
    from types import SimpleNamespace
    key=receipt['key'];event_id=key.removeprefix('backfill:')
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        saved=db.execute('SELECT value FROM meta WHERE key=?',(PREFIX+'plan:'+event_id,)).fetchone()
        if not saved:return None
        if not allow_dispatch:return 'waiting_capacity'
        plan=json.loads(saved[0])
        if input_hash(plan['spec'])!=plan['plan_id']:return 'changed'
        event=_event(state,event_id)
        if event!=plan['spec']['event']:return 'changed'
        try:_control(state,{event['session']})
        except ReviewDeferred:return 'paused'
        ready=[]
        for item in plan['spec']['items']:
            previous=plan['results'].get(item['job_id'],{})
            if previous.get('status')!='blocked':continue
            try:
                progress=_get(state,PREFIX+'item:'+plan['plan_id']+':'+item['job_id']) or {}
                _match(state,plan,item,progress)
                gate=_retry_gate(SimpleNamespace(state=state),plan,item)
                if previous.get('gate_fingerprint')!=gate and (item['action']!='reference'
                        or _reference_model_gate(state,plan,item)[0] is None):ready.append([item['job_id'],gate])
            except (FlowError,ReviewDeferred):continue
        if not ready:return 'unchanged'
        payload={k:event[k] for k in ('id','session','turn','kind')} | {'event_id':event_id}
        expected={k:receipt[k] for k in ('status','reason','updated','reconcile')}
        stamp={'gate':input_hash(ready),'queue_receipt':expected,'payload_sha256':input_hash(payload)}
        intent_key=PREFIX+'queue-recovery:'+plan['plan_id']
        old=db.execute('SELECT value FROM meta WHERE key=?',(intent_key,)).fetchone()
        previous=json.loads(old[0]) if old else {}
        if previous.get('gate')==stamp['gate'] and previous!=stamp:return 'already_checked'
        def commit_intent():
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(intent_key,canonical(stamp)))
        return queue.retry_checked(key,expected_payload=payload,expected_receipt=expected,
            commit_intent=commit_intent)['status']


def recover_recent_plans(state,queue):
    """At most three unfinished finite plans; retain the historical queue cursor."""
    with state.db() as db:
        rows=db.execute("""SELECT value FROM meta AS plan
            WHERE key LIKE 'retained-closure:plan:%'
            AND json_array_length(value,'$.spec.items') >
                (SELECT COUNT(*) FROM json_each(plan.value,'$.results') AS result
                 WHERE json_extract(result.value,'$.status')='completed')
            ORDER BY json_extract(value,'$.created_at') DESC,key LIMIT 3""").fetchall()
    dispatched=0
    for row in rows:
        if dispatched>=queue.batch_limit:break
        try:
            plan=json.loads(row[0]);key='backfill:'+plan['spec']['event']['id']
            receipt=queue.receipt(key)
            if not receipt or receipt['active'] or receipt['status'] not in ('deferred','blocked','failed'):continue
            resumed=recover_original_queue(state,queue,dict(receipt,key=key))
            dispatched+=resumed=='accepted'
        except (FlowError,ReviewDeferred,LockBusy,ValueError,KeyError):continue
    return dispatched


class _ReviewedFlow(KnowledgeFlow):
    """Finite-plan proof adapter; ordinary Flow and published-unit rules stay intact."""
    def __init__(self,state,client,plan,item,progress):
        super().__init__(state,client,pipeline_limit=3)
        self.plan,self.item,self.progress=plan,item,progress

    def _bound(self,item,proposal=None):
        durable=_get(self.state,PREFIX+'plan:'+self.plan['spec']['event']['id'])
        if (not durable or durable.get('spec')!=self.plan['spec']
                or input_hash(durable['spec'])!=self.plan['plan_id']):
            raise FlowError('有限处置计划已变化')
        progress={'proposal_id':proposal['id']} if proposal else self.progress if item is self.item else {}
        if item is self.item:
            row=_match(self.state,self.plan,item,progress)
        else:
            # A foreign paused owner retains its request; no action is taken on
            # it. Read-only identity proof must not require its write permission.
            if _event(self.state,self.plan['spec']['event']['id'])!=self.plan['spec']['event']:
                raise FlowError('原有限授权事件已变化')
            row=_snapshot(self.state,item['job_id'],self.plan['spec']['excluded_sessions'])
            if (row['session']!=item['session'] or _hashes(row)!=item['source_sha256']
                    or row['current_proposal']!=progress.get('proposal_id',item['original_proposal'])):
                raise FlowError('外项原材料或身份已变化，不能证明独立')
        if row['closed'] is not None and not (item is self.item and proposal is None
                and row['stage']=='verified' and row['current_proposal']==self.progress.get('proposal_id')):
            raise FlowError('有限处置原记录已关闭')
        publication=item['publication'];kb,record=_validate_publication(publication)
        if proposal:
            manifest=deepcopy(publication['manifest'])
            if 'excerpt' in publication:
                receipt=_get(self.state,'source-upload:'+publication['source_kb']+':'+publication['excerpt']['sha256'])
                if not receipt or receipt.get('state')!='verified':raise FlowError('原提案来源未核实')
                manifest['records'][0]['source_documents']=[receipt['source_document']]
            actual=proposal['manifest'] if isinstance(proposal['manifest'],dict) else json.loads(proposal['manifest'])
            if (proposal['job_id']!=item['job_id'] or actual!=manifest
                    or proposal['decision']!=publication['decision']
                    or proposal['expected_version']!=publication.get('expected_version')
                    or proposal['reason']!=item['reason']+'；已审处置 '+self.plan['plan_id']
                    or row['stage']!=proposal['state']):raise FlowError('原提案不属于精确已审输入')
            record=manifest['records'][0]
        return kb,record

    def _target(self,db,item,proposal=None):
        kb,record=self._bound(item,proposal)
        identity=self.records._key(record['project'],record['record_id'])
        registered=db.execute('SELECT * FROM identities WHERE identity=?',(identity,)).fetchone()
        if registered and registered['kb']!=kb:raise FlowError('稳定身份属于其他库')
        did=registered['document'] if registered else None
        if item['publication']['decision']=='update' and (not did or not any(
                r['document_id']==did and r['version']==item['publication']['expected_version']
                for r in item['publication']['read_originals'])):raise FlowError('更新须核原文档身份与版本')
        # The shared pipeline needs the reviewed body to compare ordinary
        # identities and dependencies; the exact plan binding was checked above.
        return {'kb':kb,'identity':identity,'document_id':did,'record':record}

    def _prepared_target(self,db,manifest,job_id,decision,expected_version):
        item=next((i for i in self.plan['spec']['items'] if i['job_id']==job_id and i['action']=='reference'),None)
        if not item:return None
        return self._target(db,item)

    def _trusted_pipeline_proposal(self,db,p):
        item=next((i for i in self.plan['spec']['items'] if i['job_id']==p['job_id'] and i['action']=='reference'),None)
        if not item:return None
        kb,record=self._bound(item,p)
        target=self._target(db,item,p)
        reserved=db.execute('SELECT * FROM identities WHERE identity=?',(target['identity'],)).fetchone()
        if not reserved or reserved['kb']!=kb or reserved['status'] not in ('reserved','verified'):
            raise FlowError('未明提案缺少原稳定身份保留')
        return kb,record,target['document_id']

    def _dependencies(self,item,target):
        record=item['publication']['manifest']['records'][0]
        dependencies={target['identity'],record['record_id'],*record.get('supersedes',[]),
            *([target['document_id']] if target['document_id'] else []),
            *(r['document_id'] for r in record.get('source_documents',[])),
            *(r['document_id'] for r in item['publication']['read_originals'])}
        publication=item['publication']
        if 'excerpt' in publication:
            receipt=_get(self.state,'source-upload:'+publication['source_kb']+':'+publication['excerpt']['sha256'])
            if receipt and receipt.get('document_id'):dependencies.add(receipt['document_id'])
            dependencies.add('excerpt:'+publication['excerpt']['sha256'])
        return dependencies

    def _sources_and_dependencies(self,db):
        target=self._target(db,self.item)
        dependencies=self._dependencies(self.item,target)
        pending=db.execute("SELECT * FROM proposals WHERE state IN ('submit_intent','submission_unknown','submitted','tags_pending')")
        for p in pending:
            if p['id']==self.progress.get('proposal_id'):continue
            item=next((i for i in self.plan['spec']['items'] if i['job_id']==p['job_id'] and i['action']=='reference'),None)
            if not item:raise FlowError('外部未明提案不能证明独立')
            other=self._target(db,item,p)
            if dependencies & self._dependencies(item,other):raise FlowError('未明提案存在身份或文档依赖')
        sources=db.execute("SELECT key,value FROM meta WHERE key LIKE 'source-upload:%'")
        for source in sources:
            receipt=json.loads(source['value'])
            if receipt.get('state') not in ('submission_unknown','submitted','submit_intent'):continue
            item=next((i for i in self.plan['spec']['items'] if i['job_id']==receipt.get('job_id') and i['action']=='reference'),None)
            if not item or 'excerpt' not in item['publication']:raise FlowError('外部未明来源不能证明独立')
            other=self._target(db,item)
            publication=item['publication'];excerpt=publication['excerpt'];sha=excerpt['sha256']
            path=self.state.directory/'retained-closure-sources'/self.plan['plan_id']/(sha+'.txt')
            if (source['key']!='source-upload:'+publication['source_kb']+':'+sha
                    or receipt.get('kb')!=publication['source_kb'] or receipt.get('sha256')!=sha
                    or receipt.get('bytes')!=len(excerpt['text'].encode('utf8'))
                    or receipt.get('title')!=sha+'.txt' or receipt.get('filename')!='来源-'+sha+'-'+sha[:12]+'.txt'
                    or path.is_symlink() or path.read_bytes()!=excerpt['text'].encode('utf8')):
                raise FlowError('未明来源不是本计划精确节选回执')
            if item['job_id']!=self.item['job_id'] and (dependencies & self._dependencies(item,other)
                    or receipt.get('document_id') in dependencies
                    or self.item['publication'].get('excerpt',{}).get('sha256')==sha):
                raise FlowError('未明来源存在身份或明确来源依赖')

    def _pipeline_status_locked(self,candidate=None,*,target=None,connection=None,native_snapshot=None):
        # Base Flow still verifies each original identity/journal/body/receipt and capacity.
        from contextlib import nullcontext
        with nullcontext(connection) if connection is not None else self.state.db() as db:
            self._sources_and_dependencies(db)
            target=self._target(db,self.item)
            return super()._pipeline_status_locked(candidate,target=target,connection=db,native_snapshot=native_snapshot)

    def _admit_pipeline(self,status,target):
        # discover's public signature has no reviewed-plan target argument;
        # the preceding status check already bound this adapter's exact target.
        super()._admit_pipeline(status,target or self.item['publication']['manifest'])

    def guard_foreign(self):
        with self.state.db() as db:
            self._sources_and_dependencies(db)
            # Transport calls also occur AFTER this item's submit_intent but
            # BEFORE its journal is created. Validate only foreign receipts
            # here; Flow's locked pre-commit check validates the full pipeline.
            journal=self.records._load()['records'];seen=set();documents=set()
            pending=db.execute("SELECT * FROM proposals WHERE state IN ('submit_intent','submission_unknown','submitted','tags_pending') AND id<>?",(self.progress.get('proposal_id',''),))
            for p in pending:
                kb,record,did=self._trusted_pipeline_proposal(db,p)
                identity=self.records._key(record['project'],record['record_id'])
                entry=journal.get(identity);receipt=json.loads(p['result'] or '{}')
                if (p['state']!='submission_unknown' or identity in seen or not entry
                        or receipt.get('error') or receipt.get('tag_intent')
                        or entry.get('state') not in ('unknown','submitted')
                        or entry.get('knowledge_base_id')!=kb or entry.get('project')!=record['project']
                        or entry.get('record_id')!=record['record_id'] or entry.get('operation')!=p['decision']
                        or entry.get('request_hash')!=fingerprint(render_record(record))
                        or receipt.get('document_id') not in (None,entry.get('knowledge_id'))
                        or p['decision']=='update' and (not did or entry.get('knowledge_id')!=did)
                        or entry.get('knowledge_id') is not None and (not isinstance(entry['knowledge_id'],str)
                            or not entry['knowledge_id'] or entry['knowledge_id'] in documents)):
                    raise FlowError('未明提交缺少完整原回执隔离证明')
                seen.add(identity)
                if entry.get('knowledge_id'):documents.add(entry['knowledge_id'])


def _reference(m, plan, item, progress, *, recovery_only):
    from .background_maintenance import _install_transport_guard
    from .native_records import NativeRecordClient
    from .flow import KnowledgeFlow
    from .flow_budget import check_budget
    from .gateway import request_json
    from .background_conclusions import _guard_ambiguities
    publication = item['publication'];kb, record = _validate_publication(publication)
    def guard(operation):
        _match(m.state,plan,item,progress)
        custom=getattr(m.runtime,'background_guard',None)
        if custom and custom(m.payload,operation) is False:raise ReviewDeferred('background_maintenance_paused')
        if operation != 'reconcile_read':
            # Keep model uncertainty protected; permit only this original native intent.
            fence,_proof = _reference_model_gate(m.state,plan,item)
            if fence:raise ReviewDeferred(fence)
            flow.guard_foreign()
            if operation=='native_write':
                check_budget(m.runtime,request=getattr(m.runtime,'request_json',request_json))
                _guard_ambiguities(m.state,kb,record)
        m.state.ensure_writable()
    factory = getattr(m.runtime,'native_record_client',None)
    client = factory() if factory else NativeRecordClient.from_runtime(m.runtime,actor='reviewed-retained-closure')
    flow = _ReviewedFlow(m.state,_install_transport_guard(client,guard),plan,item,progress)
    guard('native_read')
    if progress.get('proposal_id'):
        proposal = flow._proposal(progress['proposal_id'])
        if proposal['job_id'] != item['job_id']:raise ReviewDeferred('retained_proposal_identity_invalid')
        if proposal['state']=='proposal':
            if recovery_only:return {'status':'pending','reason':'retained_original_unsent_proposal_ready'}
            result = flow.commit(proposal['id'],allow_model_cost=True)
        else:result = flow.reconcile(proposal['id'])
    else:
        if recovery_only:return {'status':'pending','reason':'retained_original_pending'}
        manifest = deepcopy(publication['manifest'])
        if 'excerpt' in publication:
            excerpt = publication['excerpt'];directory = m.state.directory/'retained-closure-sources'/plan['plan_id']
            directory.mkdir(parents=True,exist_ok=True);path=directory/(excerpt['sha256']+'.txt')
            if path.is_symlink():raise ReviewDeferred('retained_source_path_invalid')
            raw=excerpt['text'].encode('utf8')
            if path.exists() and path.read_bytes()!=raw:raise ReviewDeferred('retained_source_bytes_changed')
            if not path.exists():path.write_bytes(raw)
            if str(path) not in plan['sources']:plan['sources'].append(str(path))
            archived=flow.archive_source(job_id=item['job_id'],kb=publication['source_kb'],path=str(path),
                expected_sha256=excerpt['sha256'],reviewed=True,allow_model_cost=True)
            if archived['state']!='verified':
                return {'status':'waiting_native',
                        'reason':'retained_original_source_'+archived['state']}
            manifest['records'][0]['source_documents']=[archived['source_document']]
        discovery=flow.discover(kb,publication['query'])
        expected={r['id']:r for r in publication['reviewed_catalog']}
        # Only already verified publications from this exact reviewed plan may extend its catalogue.
        for result in plan['results'].values():
            if result.get('status')=='completed' and result.get('native_catalog') and result.get('knowledge_base_id')==kb:
                expected[result['native_catalog']['id']]=result['native_catalog']
        if discovery['catalog']!=sorted(expected.values(),key=lambda r:r['id']):
            raise ReviewDeferred('retained_reviewed_catalog_changed')
        for original in publication['read_originals']:
            actual=flow.client.read_original(original['document_id'])
            if actual['updated_at']!=original['version'] or actual['sha256']!=original['sha256']:
                raise ReviewDeferred('retained_reviewed_original_changed')
        guard('native_read')
        proposal=flow.propose(item['job_id'],discovery['id'],manifest,decision=publication['decision'],
            reason=item['reason']+'；已审处置 '+plan['plan_id'],reviewed_ids=[r['id'] for r in discovery['catalog']],
            expected_version=publication.get('expected_version'))
        progress['proposal_id']=proposal['id']
        _put(m.state,PREFIX+'item:'+plan['plan_id']+':'+item['job_id'],progress)
        result=flow.commit(proposal['id'],allow_model_cost=True)
    if result['state']=='tags_pending':result=flow.sync_tags(result['id'])
    if result['state']!='verified':
        return {'status':'waiting_native',
                'reason':'retained_original_submission_'+result['state'],'proposal_id':result['id']}
    original=flow.client.read_original(result['document_id'])
    final=flow._proposal(result['id'])
    if original['content']!=render_record(final['manifest']['records'][0]):raise ReviewDeferred('retained_readback_changed')
    return {'status':'completed','reason':'retained_reference_verified','proposal_id':result['id'],
            'knowledge_base_id':kb,
            'document_id':result['document_id'],'title':original['title'],'content_sha256':original['sha256'],
            'native_catalog':{'id':result['document_id'],'updated_at':original['updated_at'],'title':original['title']}}


def consume(m, *, recovery_only=False):
    key=PREFIX+'plan:'+m.payload['event_id']
    with writer_lock(m.state.directory/'retained-closure.lock'):
        plan=_get(m.state,key)
        if not plan or input_hash(plan['spec'])!=plan['plan_id']:raise ReviewDeferred('retained_plan_identity_invalid')
        if plan['spec']['event']!={k:m.payload['event_id'] if k=='id' else m.payload[k] for k in ('id','session','turn','kind')}:
            raise ReviewDeferred('retained_event_identity_mismatch')
        attempted=0
        for item in plan['spec']['items']:
            previous=plan['results'].get(item['job_id'],{})
            if previous.get('status')=='completed':continue
            if previous.get('status')=='blocked' and previous.get('gate_fingerprint')==_retry_gate(m,plan,item):continue
            if attempted==3:break
            attempted+=1
            receipt_key=PREFIX+'item:'+plan['plan_id']+':'+item['job_id']
            progress=_get(m.state,receipt_key) or {}
            try:
                m.state.ensure_writable()
                custom=getattr(m.runtime,'background_guard',None)
                if custom and custom(m.payload,'job_write') is False:raise ReviewDeferred('background_maintenance_paused')
                _recover_proposal(m.state,plan,item,progress)
                row=_match(m.state,plan,item,progress)
                if item['action']=='retain':
                    if row['closed'] is not None:raise ReviewDeferred('retained_original_already_closed')
                    result={'status':'completed','reason':item['reason'],'disposition':'retained_original'}
                elif item['action']=='no_capture':
                    if row['closed'] is not None:
                        if not (progress.get('finish_intent') and row['stage']=='no_capture' and row['reason']==item['reason']):
                            raise ReviewDeferred('retained_original_already_closed')
                    elif recovery_only:
                        result={'status':'pending','reason':'retained_original_pending'}
                        plan['results'][item['job_id']]=result;continue
                    else:
                        progress['finish_intent']=True;_put(m.state,receipt_key,progress)
                        controls=_control(m.state,{plan['spec']['event']['session'],item['session']})
                        m.state.finish(item['job_id'],'no_capture',reason=item['reason'],expected={
                            **item['source_sha256'],'stage':item['original_stage'],'current_proposal':item['original_proposal'],
                            'controls':controls})
                    result={'status':'completed','reason':item['reason'],'disposition':'no_capture_original_preserved'}
                else:
                    if row['closed'] is not None and not progress.get('proposal_id'):
                        raise ReviewDeferred('retained_original_already_closed')
                    result=_reference(m,plan,item,progress,recovery_only=recovery_only)
                plan['results'][item['job_id']]=result
            except LockBusy:raise
            except Exception as exc:
                reason=str(exc) if isinstance(exc,ReviewDeferred) else 'retained_item_requires_review'
                plan['results'][item['job_id']]={'status':'blocked','reason':reason,'disposition':'original_preserved',
                    'gate_fingerprint':_retry_gate(m,plan,item)}
            _put(m.state,key,plan)
        _put(m.state,key,plan)
        pending=[r for i in plan['spec']['items'] if (r:=plan['results'].get(i['job_id'],{})).get('status') not in ('completed','blocked')]
        blocked=any(r.get('status')=='blocked' for r in plan['results'].values())
        paused=blocked and all(r.get('reason')=='background_maintenance_paused'
            for r in plan['results'].values() if r.get('status')=='blocked')
        result={'status':'deferred' if pending or blocked else 'completed','reason':'retained_records_require_review' if blocked else
                'retained_records_continuing' if pending else 'retained_records_completed',
                'processed':sum(r.get('status')=='completed' for r in plan['results'].values()),'total':len(plan['spec']['items']),
                'items':[{'id':i['job_id'],**plan['results'].get(i['job_id'],{})} for i in plan['spec']['items']]}
        if paused:result['reason']='background_maintenance_paused'
        if pending:result['continuation']={'scope':'maintenance:'+input_hash(m.payload['session']),
            'mode':'native_wait' if any(r.get('status')=='waiting_native' for r in pending) else 'progress',
            'fingerprint':input_hash(plan['results'])}
        if pending and recovery_only:result['recovery_continuation']=True
        return result
