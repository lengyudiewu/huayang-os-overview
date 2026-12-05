"""Local consumption binding over one saved job; no second text corpus or queue."""
import json
import time

from .flow_state import FlowError, canonical, fingerprint, redact
from .background_model import ReviewDeferred
from .turn_completion import ready_turn

PREFIX = 'conclusion-consumption:'
FEEDBACK = {
    'public_conclusion_complete_attestation_required':'仅在已明确允许公开时提交classification=public_summary、complete=true的结论依据；否则保留本地或明确no_capture。',
    'public_conclusion_complete_summary_required':'保存当前完整短结论及公开来源引用；不读取整段聊天。',
    'public_conclusion_public_source_required':'补公开来源地址或已有来源库ID；本地路径/私人原件不能充当公开授权。',
    'public_conclusion_target_ambiguous':'明确当前allowed正式库ID；唯一且allowed的default_search可作工作库默认。',
    'public_conclusion_material_changed':'先整合当前反馈为一份短结论，再在同次note/settle中明确公开属性，并传当前material_sha256作expected_material。',
    'original_turn_not_stopped':'等待原回合真实Stop或同会话下一真实回合；不要补造结束事件、按时间猜测或继续原会话工程。',
    'public_conclusion_origin_identity_incomplete':'补核原真实session/turn身份；保留待办，不猜回合结束。',
    'public_conclusion_skill_receipt_required':'提供当前已核技能名称、catalog_id和source_hash；后台仅沿真实已验证回执关闭知识候选。',
    'public_conclusion_skill_receipt_not_current':'技能当前指纹/原生核读回执未匹配，保留待办；不冒充已落载体。',
}



def material_fingerprint(job):
    evidence = json.loads(job['evidence']) if isinstance(job['evidence'], str) else job['evidence']
    return fingerprint(canonical([job['summary'], evidence]))


def has_linked_correction(db, job_id):
    prefix = 'job-correction:' + job_id + ':'
    return bool(db.execute('SELECT 1 FROM meta WHERE key>=? AND key<? LIMIT 1',
                           (prefix,prefix+'\uffff')).fetchone())


def _public(job):
    from .background_conclusions import _public_evidence
    return _public_evidence(job)


def target(evidence, config):
    allowed = config.get('knowledge_base_ids', [])
    explicit = {row['knowledge_base_id'] for row in evidence if 'knowledge_base_id' in row}
    if not isinstance(allowed, list) or not allowed or any(not isinstance(x, str) or not x for x in allowed):
        raise FlowError('public_conclusion_target_not_configured')
    if len(explicit) > 1 or explicit and not explicit <= set(allowed):
        raise FlowError('public_conclusion_target_ambiguous')
    if explicit:
        return next(iter(explicit))
    defaults = config.get('default_search_knowledge_base_ids', [])
    if isinstance(defaults, list) and len(defaults) == 1 and defaults[0] in allowed:
        return defaults[0]
    if len(set(allowed)) == 1:
        return allowed[0]
    raise FlowError('public_conclusion_target_ambiguous')


def local_request_pending(db, job_id):
    """Own or unassignable ordinary analysis stays protected; unrelated RSI does not."""
    from .saved_model_receipt_closure import saved_analysis_closure_is_valid

    rows = db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%' "
        "AND json_extract(value,'$.state') NOT IN ('completed','not_sent') "
        "AND (json_extract(value,'$.owner.job_id')=? OR "
        "(json_extract(value,'$.subject_kind') IN ('saved_conclusion','public_conclusion') "
        "AND json_extract(value,'$.owner.job_id') IS NULL))", (job_id,))
    now = time.time()
    for key, value in rows:
        receipt = json.loads(value)
        if (receipt.get('subject_kind') != 'saved_conclusion'
                or not saved_analysis_closure_is_valid(db, key, receipt, now=now)):
            return True
    return False


def bind(db, job, *, consumption, selected, config=None):
    """Called inside the same SQLite transaction that saved current material."""
    if consumption is not None and (not isinstance(consumption, dict)
            or set(consumption) - {'decision','reason','receipt'}
            or consumption.get('decision') not in ('public','no_capture','skill_saved')):
        raise FlowError('消费决定须为明确public/no_capture/skill_saved')
    if consumption is None:
        try:
            _public({'summary':job['summary'], 'evidence':selected})
        except (ValueError, ReviewDeferred):
            db.execute('DELETE FROM meta WHERE key=?', (PREFIX+job['id'],))
            return
        consumption = {'decision':'public'}
    decision = consumption['decision']
    binding = {'event_id':job['event_id'], 'material_sha256':material_fingerprint(job), 'decision':decision}
    if decision == 'public':
        approved = selected
        # Invalid explicit claims stay local and return their precise missing field.
        try:
            _public({'summary':job['summary'], 'evidence':approved})
            approved = [dict(row) for row in approved]
            if config is not None:
                try:
                    kb = target(approved, config)
                except FlowError:
                    pass  # Report current route below; configuration may later be corrected.
                else:
                    approved = [row | {'knowledge_base_id':kb} for row in approved]
        except (ValueError, ReviewDeferred) as exc:
            binding['reason'] = str(exc)
        evidence = json.loads(job['evidence']) if isinstance(job['evidence'], str) else job['evidence']
        binding['evidence_indices'] = [evidence.index(row) for row in selected]
        # Route is metadata, not a rewrite of original source/feedback bytes.
        if approved and isinstance(approved[0],dict) and 'knowledge_base_id' in approved[0]:
            binding['knowledge_base_id'] = approved[0]['knowledge_base_id']
    else:
        reason = consumption.get('reason')
        if not isinstance(reason, str) or not reason.strip() or len(reason.encode('utf8')) > 2048:
            raise FlowError('本地载体决定需要明确的短理由')
        if redact(reason)!=reason:raise FlowError('载体理由含未脱敏内容，未登记消费决定')
        binding['reason'] = reason
        if decision == 'skill_saved':
            receipt = consumption.get('receipt')
            if (not isinstance(receipt, dict) or set(receipt) != {'name','catalog_id','source_hash'}
                    or any(not isinstance(x,str) or not x for x in receipt.values())):
                raise FlowError('技能载体需要名称、原生目录ID及当前指纹回执')
            binding['receipt'] = receipt
    db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
               (PREFIX+job['id'],canonical(binding)))


def consumption_input(state, job, config=None, runtime=None):
    """Read selected public references only, or a local carrier decision/reason."""
    result = {'decision':None, 'status':'local_only', 'reason':'', 'material_sha256':material_fingerprint(job)}
    with state.db() as db:
        row = db.execute('SELECT value FROM meta WHERE key=?', (PREFIX+job['id'],)).fetchone()
        linked_correction = has_linked_correction(db,job['id'])
    binding = json.loads(row[0]) if row else None
    if binding:
        if binding.get('event_id') != job['event_id'] or binding.get('material_sha256') != result['material_sha256']:
            return result | {'reason':'public_conclusion_material_changed'}
        decision = binding.get('decision')
        if decision in ('no_capture','skill_saved'):
            reason = binding.get('reason')
            if not isinstance(reason,str) or not reason.strip():
                return result | {'reason':'public_conclusion_binding_invalid'}
            if decision == 'skill_saved':
                if runtime is None:
                    return result | {'reason':'public_conclusion_skill_receipt_required'}
                from .skill_sync import local_status
                receipt = binding.get('receipt', {})
                if not any(row.get('status') == 'verified_local' and all(row.get(k)==v for k,v in receipt.items())
                           for row in local_status(runtime).get('items', []) if receipt):
                    return result | {'reason':'public_conclusion_skill_receipt_not_current'}
            return result | {'decision':decision, 'status':'local_ready', 'reason':reason}
        if decision != 'public' or binding.get('reason'):
            return result | {'reason':binding.get('reason','public_conclusion_binding_invalid')}
        indices = binding.get('evidence_indices')
        if (not isinstance(indices,list) or not indices or any(type(i) is not int or i<0 or i>=len(job['evidence']) for i in indices)):
            return result | {'reason':'public_conclusion_binding_invalid'}
        evidence = [dict(job['evidence'][i]) for i in indices]
        if binding.get('knowledge_base_id'):
            evidence = [row | {'knowledge_base_id':binding['knowledge_base_id']} for row in evidence]
    else:
        evidence = job['evidence']
    if linked_correction:
        return result | {'reason':'public_conclusion_material_changed'}
    try:
        _public({'summary':job['summary'],'evidence':evidence})
        if config is not None:
            kb=target(evidence,config)
            evidence=[row | {'knowledge_base_id':kb} for row in evidence]
    except (ValueError, ReviewDeferred) as exc:
        return result | {'reason':str(exc)}
    return result | {'decision':'public','status':'public_ready','evidence':evidence}


def saving_feedback(state, job, config=None, runtime=None):
    selected=consumption_input(state,job,config,runtime)
    result={key:val for key,val in selected.items() if key!='evidence'}
    event=state.get_event(job.get('event_id')) if job.get('event_id') else None
    if not event or event['state']!='work' or event['session']!=job['session'] or event['turn']!=job['turn']:
        return result | {'status':'local_only','reason':'public_conclusion_origin_not_ready'}
    if event['kind'] != 'UserPromptSubmit':
        if result['status'] != 'local_ready':
            return result | {'status':'local_only','reason':'public_conclusion_origin_not_ready'}
        # An explicit disposition over the exact startup material is final for
        # this one local job. A turnless SessionStart contributes no end witness.
        local_start = (event['kind'] == 'SessionStart' and event['turn'] == ''
                       and bool(event['session']) and result['decision'] == 'no_capture')
        if not local_start and not ready_turn(state,job['session'],job['turn']):
            return result | {'status':'waiting','reason':'original_turn_not_stopped'}
    if selected['decision']=='public':
        if not job.get('session') or not job.get('turn'):
            result.update(status='waiting',reason='public_conclusion_origin_identity_incomplete')
        else:
            if not ready_turn(state,job['session'],job['turn']):
                result.update(status='waiting',reason='original_turn_not_stopped')
    if result['reason'] in FEEDBACK:result['next_step']=FEEDBACK[result['reason']]
    return result


def ready_inputs(state, config, runtime=None):
    """Local scheduler fingerprints; ordinary consumer retains its own bounded paging."""
    with state.db() as db:
        ids=[row[0] for row in db.execute("SELECT id FROM jobs WHERE closed IS NULL AND summary<>'' ORDER BY created,id")]
    items=[]
    for identifier in ids:
        job=state.get_job(identifier)
        if not job:continue
        selected=saving_feedback(state,job,config,runtime)
        if selected['status'] in ('public_ready','local_ready'):
            items.append('job:'+identifier+':'+material_fingerprint(job))
            selected_input=consumption_input(state,job,config,runtime)
            items.append('consumption:'+identifier+':'+fingerprint(canonical(selected_input)))
    return sorted(items)
