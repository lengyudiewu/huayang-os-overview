"""Local user policy and immutable application-to-host upgrade handoff."""
from pathlib import Path
import hashlib,json,re,time
from .flow_state import canonical
from .knowledge_lock import writer_lock
from .weknora_releases import no_links,atomic_json,validate_frozen

POLICY='weknora-auto-upgrade:policy:v1'
REQUEST='weknora-auto-upgrade:request:'
ACTIVE='weknora-auto-upgrade:active:'
READ_ONLY_RELEASE_PROBE='weknora-upgrade:read-only-release-probe:'
TASK_ID='weknora-upgrade'

class UpgradeDeferred(RuntimeError):
    pass

def require(value,code):
    if not value:raise UpgradeDeferred(code)

def sha(value):return hashlib.sha256(canonical(value).encode('utf8')).hexdigest()

def directory(runtime):return no_links(runtime.work_root/'maintenance/auto-upgrade')

def _event(db,event_id):
    row=db.execute('SELECT id,session,turn,kind,created FROM events WHERE id=?',(event_id,)).fetchone()
    require(row and row['kind']=='UserPromptSubmit','upgrade_authorization_event_invalid')
    return dict(row)

def authorize(runtime,state,event_id):
    from .engineering_rsi import _running
    with state.db() as db:
        event=_event(db,event_id)
        require(_running(db,event_id),'upgrade_maintenance_paused')
        old=db.execute('SELECT value FROM meta WHERE key=?',(POLICY,)).fetchone()
        if old:
            policy=json.loads(old[0])
            require(policy.get('authorization_event')==event,'upgrade_policy_already_authorized')
            return policy
        policy={'schema_version':1,'id':'upgrade-policy-'+sha(event)[:24],
            'authorization_event':event,'created_at':state.clock(),'enabled':True,
            'instance_origin':runtime.url('frontend'),'interval_seconds':86400,
            'assessment_max_age_seconds':86400,'automatic_execution':True,
            'conditions':{'official_stable_only':True,'no_relevant_severe_regression':True,
                'compatible_adapter_required':True,'restorable_backup_required':True,
                'isolated_checks_required':True,'capacity_and_idle_required':True,
                'no_snapshot_rollback_after_write_intent':True}}
        config=no_links(runtime.work_root/'config/weknora-upgrade.json')
        if config.is_file():
            policy['adapter_config_ref']={'path':'config/weknora-upgrade.json',
                'sha256':hashlib.sha256(config.read_bytes()).hexdigest()}
        db.execute('INSERT INTO meta VALUES (?,?)',(POLICY,canonical(policy)))
    return policy

def load_policy(runtime,state):
    from .engineering_rsi import _running
    with state.db() as db:
        row=db.execute('SELECT value FROM meta WHERE key=?',(POLICY,)).fetchone()
        require(row is not None,'upgrade_policy_not_configured')
        policy=json.loads(row[0]);event=policy.get('authorization_event',{})
        require(policy.get('schema_version')==1 and policy.get('enabled') is True
            and policy.get('automatic_execution') is True and policy.get('instance_origin')==runtime.url('frontend')
            and event==_event(db,event.get('id')),'upgrade_policy_identity_invalid')
        require(_running(db,event['id']),'upgrade_maintenance_paused')
    return policy

def _document(runtime,relative,expected):
    require(isinstance(relative,str) and len(relative)<400 and '\\' not in relative
        and not Path(relative).is_absolute() and '..' not in Path(relative).parts,'upgrade_reference_path_invalid')
    path=no_links(runtime.work_root/relative)
    require(runtime.work_root.resolve() in path.resolve().parents and path.is_file()
        and path.stat().st_size<=4*1024*1024,'upgrade_reference_unavailable')
    raw=path.read_bytes();require(hashlib.sha256(raw).hexdigest()==expected,'upgrade_reference_changed')
    return json.loads(raw)

def _immutable(path,value):
    raw=canonical(value).encode('utf8')+b'\n'
    if path.exists():require(path.read_bytes()==raw,'upgrade_immutable_reference_changed')
    else:atomic_json(path,value)
    return hashlib.sha256(raw).hexdigest()

def remember_assessment(runtime,state,assessment):
    policy=load_policy(runtime,state)
    if assessment.get('decision')=='recommend':
        from .weknora_upgrade_review import load_recommendation
        require(load_recommendation(state,assessment.get('fingerprint'))==assessment,
            'upgrade_assessment_original_receipt_changed')
    require(isinstance(assessment.get('version'),str),'upgrade_assessment_version_missing')
    value={k:assessment.get(k) for k in ('fingerprint','version','decision','evidence_checked_at')}
    with state.db() as db:
        db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',
            ('weknora-auto-upgrade:latest:'+assessment['version'],canonical(value)))
    return value

def publish(runtime,state,assessment,target):
    policy=load_policy(runtime,state)
    from .weknora_upgrade_review import load_recommendation
    trusted=load_recommendation(state,assessment.get('fingerprint'))
    require(trusted==assessment,'upgrade_assessment_original_receipt_changed')
    require(assessment.get('decision')=='recommend' and assessment.get('evidence_complete') is True
        and not assessment.get('unresolved_severe_regressions'),'upgrade_feedback_not_ready')
    require(type(assessment.get('evidence_checked_at')) in (int,float)
        and 0<=state.clock()-assessment['evidence_checked_at']<=policy['assessment_max_age_seconds'],'upgrade_assessment_stale')
    validate_frozen(target)
    require(not target['target'].get('prerelease'),'upgrade_prerelease_forbidden')
    require(assessment.get('version')==target['target']['release'],'upgrade_assessment_target_mismatch')
    remember_assessment(runtime,state,assessment)
    base=directory(runtime);fingerprint=assessment['fingerprint']
    require(isinstance(fingerprint,str) and re.fullmatch('[0-9a-f]{64}',fingerprint),'upgrade_assessment_identity_invalid')
    assessment_path=base/'assessments'/(fingerprint+'.json')
    target_hash=sha(target);target_path=base/'targets'/(target_hash+'.json')
    snapshot={key:value for key,value in assessment.items() if key!='evidence_checked_at'}
    ah=_immutable(assessment_path,snapshot);th=_immutable(target_path,target)
    identity=sha([sha(policy),fingerprint,th])[:32]
    request={'schema_version':1,'id':identity,'policy_ref':{'id':policy['id'],'sha256':sha(policy)},
        'assessment_ref':{'id':fingerprint,'sha256':ah},
        'target_ref':{'path':target_path.relative_to(runtime.work_root).as_posix(),'sha256':th},
        'event_id':policy['authorization_event']['id'],'created_at':state.clock()}
    with writer_lock(base/'publish.lock'):
        with state.db() as db:
            old=db.execute('SELECT value FROM meta WHERE key=?',(REQUEST+identity,)).fetchone()
            active=db.execute('SELECT value FROM meta WHERE key=?',(ACTIVE+policy['id'],)).fetchone()
            require(not active or json.loads(active[0])['id']==identity,'upgrade_original_request_still_active')
            if old:request=json.loads(old[0])['request']
            else:db.execute('INSERT INTO meta VALUES (?,?)',(REQUEST+identity,canonical({'request':request,'sha256':sha(request)})))
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(ACTIVE+policy['id'],canonical({'id':identity})))
        path=base/'requests'/(identity+'.json');_immutable(path,request)
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        checksum=no_links(path.with_suffix('.sha256'))
        if checksum.exists():require(checksum.read_text().strip()==digest,'upgrade_request_transport_changed')
        else:checksum.write_text(digest,encoding='ascii')
    return request

def validate_request(runtime,state,request):
    policy=load_policy(runtime,state)
    require(isinstance(request,dict) and set(request)=={'schema_version','id','policy_ref','assessment_ref','target_ref','event_id','created_at'}
        and request['schema_version']==1 and isinstance(request['id'],str)
        and re.fullmatch('[0-9a-f]{32}',request['id']),'upgrade_request_invalid')
    require(request['policy_ref']=={'id':policy['id'],'sha256':sha(policy)}
        and request['event_id']==policy['authorization_event']['id'],'upgrade_request_authority_changed')
    with state.db() as db:
        row=db.execute('SELECT value FROM meta WHERE key=?',(REQUEST+request['id'],)).fetchone()
        require(row is not None,'upgrade_request_not_published')
        recorded=json.loads(row[0])
        require(recorded=={'request':request,'sha256':sha(request)},'upgrade_request_original_identity_changed')
        require(not db.execute('SELECT 1 FROM meta WHERE key=?',
            ('weknora-auto-upgrade:revoked:'+request['id'],)).fetchone(),'upgrade_request_superseded')
    ar=request['assessment_ref'];tr=request['target_ref']
    require(isinstance(ar,dict) and set(ar)=={'id','sha256'} and re.fullmatch('[0-9a-f]{64}',str(ar['id']))
        and isinstance(tr,dict) and set(tr)=={'path','sha256'},'upgrade_reference_identity_invalid')
    assessment=_document(runtime,'maintenance/auto-upgrade/assessments/'+ar['id']+'.json',ar['sha256'])
    from .weknora_upgrade_review import load_recommendation
    current=load_recommendation(state,ar['id'])
    # Fresh observation can advance without rerunning or mutating the original
    # semantic decision. It may never change any of the frozen recommendation.
    require({k:v for k,v in current.items() if k!='evidence_checked_at'}==
        {k:v for k,v in assessment.items() if k!='evidence_checked_at'},'upgrade_assessment_original_receipt_changed')
    target=_document(runtime,tr['path'],tr['sha256']);validate_frozen(target)
    require(assessment.get('fingerprint')==ar['id'] and assessment.get('decision')=='recommend'
        and assessment.get('evidence_complete') is True and not assessment.get('unresolved_severe_regressions')
        and not target['target'].get('prerelease'),'upgrade_feedback_gate_changed')
    require(assessment.get('version')==target['target']['release'],'upgrade_assessment_target_mismatch')
    receipt=directory(runtime)/'receipts'/(request['id']+'.json')
    status=json.loads(receipt.read_text(encoding='utf8')) if receipt.is_file() else {}
    if not status.get('operations'):
        with state.db() as db:
            row=db.execute('SELECT value FROM meta WHERE key=?',
                ('weknora-auto-upgrade:latest:'+assessment['version'],)).fetchone()
        latest=json.loads(row[0]) if row else {}
        require(latest.get('fingerprint')==assessment['fingerprint'] and latest.get('decision')=='recommend'
            and type(latest.get('evidence_checked_at')) in (int,float)
            and 0<=state.clock()-latest['evidence_checked_at']<=policy['assessment_max_age_seconds'],
            'upgrade_current_feedback_not_ready')
    adapter={}
    if policy.get('adapter_config_ref'):
        ref=policy['adapter_config_ref'];config=_document(runtime,ref['path'],ref['sha256'])
        require(config.get('schema_version')==1 and isinstance(config.get('contract_adapter'),dict),
            'upgrade_adapter_configuration_invalid')
        adapter=config['contract_adapter']
    with state.db() as db:
        row=db.execute('SELECT value FROM meta WHERE key=?',('weknora-auto-upgrade:adapter:'+target['manifest_sha256'],)).fetchone()
    if row:adapter=adapter|json.loads(row[0])
    if adapter:policy=policy|{'contract_adapter':adapter}
    return {'policy':policy,'assessment':assessment,'target':target,'request':request}

def revoke_preflight(runtime,state,identity):
    """Retire only a known unsent/waiting request; never revoke an unknown action."""
    from .locking import file_lock
    from .weknora_maintenance import pid_alive
    base=directory(runtime)
    with file_lock(base/'launch.lock'),file_lock(base/'execute.lock'):
        path=base/'receipts'/(identity+'.json')
        old=json.loads(path.read_text(encoding='utf8')) if path.exists() else {'status':'queued'}
        require(old.get('status') in ('queued','waiting') and not old.get('operations')
            and not (old.get('launch',{}).get('pid') and pid_alive(old['launch']['pid'])),
            'upgrade_original_execution_not_safe_to_replace')
        policy=load_policy(runtime,state)
        with state.db() as db:
            require(db.execute('SELECT 1 FROM meta WHERE key=?',(REQUEST+identity,)).fetchone(),
                'upgrade_request_not_published')
            db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)',
                ('weknora-auto-upgrade:revoked:'+identity,canonical({'reason':'updated_release_feedback','at':state.clock()})))
            db.execute('DELETE FROM meta WHERE key=? AND value=?',
                (ACTIVE+policy['id'],canonical({'id':identity})))
        atomic_json(path,old|{'status':'cancelled','code':'updated_release_feedback','at':state.clock()})
