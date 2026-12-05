"""Wire disposal into existing native, skill and framework execution owners."""
import json
import math
import os
import re
from datetime import datetime
from pathlib import Path

from .cli_executor import digest, real_path
from .flow import KnowledgeFlow, metadata
from .flow_state import FlowError, canonical, fingerprint
from .native_records import NativeRecordClient
from .native_user import NativeUserClient, NativeUserError
from .research_disposition import ResearchDisposition
from .research_cleanup import NativeResearchCleanup
from .research_targets import TrustedTargets, ReadOnlyCliReceipts, TargetNoLongerEffective
from .skill_sync import SkillSync, configured_entries
from .knowledge_lock import writer_lock, shared_database_lock

ADOPTIONS = 'research-adoption:'
INITIALIZATION_RECOVERY = 'research-initialization-recovery:'
INITIALIZATION_REVIEW = 'research_initialization_requires_review'
INITIALIZATION_RETRY = 'research_initialization_retry'
INITIALIZATION_PAUSED = 'background_maintenance_paused'
BUSINESS_RECEIPT_REVIEW = 'research_business_receipt_requires_review'


def _failed_handler_evidence(queue, run, receipt):
    if (run['task_id'] != 'research-disposition' or run['attempts'] != 1
            or run['queue_key'] != 'system:' + run['run_id']
            or not receipt or receipt['active']
            or (receipt['status'], receipt['reason'], receipt['reconcile']) != ('failed', 'handler_error', 1)
            or run['receipt_updated'] != receipt['updated']):
        return None
    path = queue.directory / 'last-handler-error.json'
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
            return None
        diagnostic = json.loads(path.read_text(encoding='utf8'))
        frames = [(frame['file'], frame['function'], frame['line']) for frame in diagnostic['frames'][-6:]]
        failed = datetime.fromisoformat(diagnostic['at'])
        if failed.tzinfo is None:
            return None
        failed_at = failed.timestamp()
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        return None
    if (diagnostic.get('task_sha256') != fingerprint(run['queue_key'])
            or not isinstance(diagnostic.get('error_type'),str)
            or not run['created'] <= failed_at <= receipt['updated'] <= failed_at + 1):
        return None
    return {'queue_key':run['queue_key'], 'payload_sha256':fingerprint(run['payload']),
            'receipt':{key:receipt[key] for key in ('status','reason','updated','reconcile')},
            'failure':{'at':diagnostic['at'], 'task_sha256':diagnostic['task_sha256'],
                       'error_type':diagnostic['error_type'], 'frames':frames}}


def legacy_initialization_evidence(queue, run, receipt):
    """Accept only the original constructor diagnostic before research dispatch."""
    if run['status'] != 'needs_attention':
        return None
    evidence = _failed_handler_evidence(queue, run, receipt)
    expected = [('system_scheduler.py','run',169), ('research_runtime.py','run',826),
        ('research_runtime.py','build_disposition',471), ('research_runtime.py','targets_for',409),
        ('background_runtime.py','native_user_client',64), ('native_user.py','__init__',69)]
    return evidence if (evidence and evidence['failure']['error_type'] == 'NativeUserError'
                        and evidence['failure']['frames'] == expected) else None


def original_owner_publication_failure(queue, run, receipt):
    """Identify the failed run without mistaking this database stack for a pre-send boundary."""
    evidence = _failed_handler_evidence(queue, run, receipt)
    if evidence:
        from .system_scheduler import SystemScheduler
        info = evidence['failure']
        expected_files = ('knowledge_lock.py','contextlib.py','contextlib.py','knowledge_lock.py',
                          'knowledge_lock.py','pathlib.py')
        if tuple(file for file, _, _ in info['frames']) == expected_files and SystemScheduler._owner_publication_error({'error_type':info['error_type'],
                'error_frames':[f'{name}:{line}' for _, name, line in info['frames']]}):
            return json.loads(canonical(evidence))  # Stable shape across scheduler restarts.
    return None


def initialization_intent_matches(intent, run, receipt):
    return bool(isinstance(intent, dict) and intent.get('state') in {'pending','admitted'}
                and intent.get('queue_key') == run['queue_key']
                and intent.get('payload_sha256') == fingerprint(run['payload'])
                and intent.get('receipt') == {key:receipt[key] for key in ('status','reason','updated','reconcile')})


def _initialization_intent(db, run_id, payload):
    marker = INITIALIZATION_RECOVERY + run_id
    row = db.execute('SELECT value FROM meta WHERE key=?', (marker,)).fetchone()
    if not row:
        return None
    intent = json.loads(row[0])
    run = db.execute('''SELECT r.queue_key,r.payload,r.status,r.gate_fingerprint,t.active_run_id
        FROM system_task_runs r JOIN system_tasks t ON t.task_id=r.task_id
        WHERE r.run_id=? AND r.task_id='research-disposition' ''', (run_id,)).fetchone()
    original = {key:value for key,value in payload.items()
                if key not in ('_background_recovery','_background_continuation','_system_dispatch_key')}
    receipt = intent.get('receipt', {})
    from .system_scheduler import SystemScheduler
    if (not run or run['active_run_id'] != run_id or run['status'] not in {'resume_pending','running'}
            or run['payload'] != canonical(original)
            or set(receipt) != {'status','reason','updated','reconcile'}
            or run['gate_fingerprint'] != SystemScheduler._retry_fingerprint(run['queue_key'], receipt)
            or not initialization_intent_matches(intent, run, receipt)):
        raise FlowError('research_initialization_evidence_changed')
    return (marker, intent)


def end_invalid_absorption(state, subject):
    """Close one received unusable judgment, never an unknown transport.

    The model owner's original receipt remains immutable. This exact consumer
    receipt proves that no judgment or disposal came from that received result.
    """
    if not isinstance(subject,dict) or subject.get('kind')!='research_absorption':
        return None
    from .background_model import input_hash, model_for, review_key, execution_fields, receipt_matches
    model=model_for(subject);digest=input_hash(subject);key=review_key(digest,model)
    end_key='research-absorption:ended:'+digest
    owner=subject.get('owner')
    with state.db() as db:
        row=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        receipt=json.loads(row[0]) if row else {}
        received,failed,now=receipt.get('received_at'),receipt.get('failed_at'),state.clock()
        public_id=lambda value: isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}',value)
        if (receipt.get('state')!='response_invalid'
                or receipt.get('input_sha256')!=digest
                or receipt.get('subject_kind')!='research_absorption'
                or receipt.get('reason')!='model_response_invalid_no_resend'
                or receipt.get('error_code')!='model_review_invalid_or_hash_mismatch'
                or not isinstance(owner,dict) or set(owner)!={'event_id'} or receipt.get('owner')!=owner
                or not public_id(owner['event_id']) or not public_id(receipt.get('request_id'))
                or not public_id(receipt.get('response_id'))
                or any(type(value) not in (int,float) or not math.isfinite(value) for value in (received,failed,now))
                or not 0<received<=failed<=now):
            return None
        if not receipt_matches(db,key,receipt,role='research_absorption',slot=model,digest=digest,owner=owner):
            return None
        execution=execution_fields(db,key,receipt,role='research_absorption',slot=model,digest=digest,owner=owner)
        old=db.execute('SELECT value FROM meta WHERE key=?',(end_key,)).fetchone()
        if old:
            from .background_model import ended_invalid_selection
            return json.loads(old[0]) if ended_invalid_selection(db,key,receipt,now=now) else None
        ended={'state':'ended_received_invalid','disposition':'no_judgment_no_disposal',
            'receipt_key':key,'model_input':digest,'request_id':receipt['request_id'],
            'response_id':receipt['response_id'],'subject_kind':'research_absorption',
            'owner':owner,'received_at':received,'ended_at':now,
            **({'execution':execution} if execution else {})}
        db.execute('INSERT INTO meta VALUES (?,?)',(end_key,canonical(ended)))
        return ended


class ResearchAdoptions:
    """Agent registers an existing target; the model still judges absorption.

    Only identities and owner-verified snapshots survive. Registration performs
    no native mutation and grants neither retirement nor source deletion.
    """
    def __init__(self, disposition):
        self.disposition, self.state = disposition, disposition.state

    def register(self, document_id, *, version, content_hash, target, event_id):
        from .engineering_rsi import _running
        d = self.disposition
        with writer_lock(self.state.directory / 'research-adoptions.lock'):
            self.state.ensure_writable()
            with self.state.db() as db:
                if not _running(db, event_id):
                    raise FlowError('采用目标登记须有真实授权事件且后台未暂停')
            receipt = d.targets.resolve(target)
            if receipt['kind'] == 'code':
                target = target | {'task_id':receipt['version'], 'content_hash':receipt['content_hash']}
            identity = fingerprint(canonical([document_id, version, content_hash, target, receipt]))[:32]
            key = ADOPTIONS + identity
            with self.state.db() as db:
                old = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            if old:
                return json.loads(old[0])
            original = d.flow.client.read_original(document_id)
            if (original['knowledge_base_id'] not in d.runtime_config['research_knowledge_base_ids']
                    or original['updated_at'] != version or fingerprint(original['content']) != content_hash
                    or not d.flow.resolve(document_id)['reference_eligible']):
                raise FlowError('登记须绑定当前研究参考的精确版本与指纹')
            value = {'id':identity, 'state':'registered', 'event_id':event_id,
                     'document_id':document_id, 'version':version, 'content_hash':content_hash,
                     'target':target, 'target_receipt':receipt, 'created_at':self.state.clock()}
            with self.state.db() as db:
                if db.execute('SELECT COUNT(*) FROM meta WHERE key LIKE ?', (ADOPTIONS+'%',)).fetchone()[0] >= 2000:
                    raise FlowError('采用目标登记超出有界容量')
                db.execute('INSERT INTO meta VALUES (?,?)', (key, canonical(value)))
            return value

    def pending(self, limit=3):
        if type(limit) is not int or not 1 <= limit <= 3:
            raise FlowError('采用目标登记批次须为1到3项')
        with self.state.db() as db:
            rows = [json.loads(row[0]) for row in db.execute(
                'SELECT value FROM meta WHERE key LIKE ? ORDER BY key', (ADOPTIONS+'%',))]
            cursor = db.execute("SELECT value FROM meta WHERE key='research-adoption-cursor'").fetchone()
        rows = [row for row in rows if row['state'] == 'registered' and row.get('retry_at',0) <= self.state.clock()]
        after = cursor[0] if cursor else ''
        return ([row for row in rows if row['id'] > after] + [row for row in rows if row['id'] <= after])[:limit]

    def save(self, row):
        with self.state.db() as db:
            db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (ADOPTIONS+row['id'], canonical(row)))
            db.execute("INSERT OR REPLACE INTO meta VALUES ('research-adoption-cursor',?)", (row['id'],))


def target_content(disposition, target):
    """Read current text from its owning subsystem, never a model-given path."""
    receipt = disposition.targets.resolve(target)
    if target['kind'] == 'code':
        root = disposition.targets.repository_roots[target['target_id']]
        raw = real_path(Path(root)/target['path']).read_bytes()
        if digest(raw) != receipt['content_hash']:
            raise FlowError('代码目标当前内容与采用回执不同')
    elif target['kind'] in ('skill', 'agents'):
        package = disposition.targets.skill_sync._package(target['name'])
        if package['source_hash'] != receipt['content_hash']:
            raise TargetNoLongerEffective('target_revision_changed')
        from .research_input import skill_material
        text, coverage = skill_material(package)
        raw = text.encode('utf8')
    elif target['kind'] == 'knowledge':
        original = disposition.flow.client.read_original(target['document_id'])
        raw = original['content'].encode('utf8')
        if fingerprint(original['content']) != receipt['content_hash']:
            raise FlowError('知识目标当前正文与采用回执不同')
    else:
        raise FlowError('采用目标类型尚未支持完整内容审阅')
    if len(raw) > 262144:
        raise FlowError('采用目标超出完整内容审阅上限，不能截断后退出')
    result = {'target':target, 'receipt':receipt, 'content':raw.decode('utf8')}
    if target['kind'] in ('skill', 'agents'):
        result['coverage'] = coverage
    return result


def registration_subject(entry, current, option):
    return {'kind':'research_absorption','owner':{'event_id':entry['event_id']},
        'candidate_id':'registered-'+entry['id'],
        'research':{'document_id':entry['document_id'],'version':current['version'],
            'content_hash':current['content_hash'],'record':current['metadata'],'content':current['content']},
        'effective_targets':[option]}


def _registration_binding(row):
    return fingerprint(canonical({key:row.get(key) for key in
        ('id','event_id','created_at','document_id','version','content_hash','target','target_receipt')}))


def _registration_request_relation(key,value,entry,input_hashes):
    """Use exact frozen inputs first; an event can own independent requests."""
    if not isinstance(value,dict):
        return 'ambiguous'
    identity=value.get('request_identity',{})
    if not isinstance(identity,dict):
        return 'ambiguous'
    owner=value.get('owner',identity.get('owner'))
    hashes={item for item in (value.get('input_sha256'),
        key.rsplit(':',1)[-1] if key.startswith('background-model:') else None)
        if isinstance(item,str) and re.fullmatch('[a-f0-9]{64}',item)}
    if hashes.intersection(input_hashes):
        return 'same'
    candidate_ids=[value.get('candidate_id'),identity.get('candidate_id')]
    registrations=[value.get('registration_id'),identity.get('registration_id')]
    if isinstance(owner,dict):
        candidate_ids.append(owner.get('candidate_id'));registrations.append(owner.get('registration_id'))
    candidate_ids={item for item in candidate_ids if isinstance(item,str) and item}
    registrations={item for item in registrations if isinstance(item,str) and item}
    if 'registered-'+entry['id'] in candidate_ids or entry['id'] in registrations:
        return 'same'
    if candidate_ids or registrations:
        return 'independent'
    role=value.get('subject_kind',value.get('role'))
    if role is not None and role!='research_absorption':
        return 'independent'
    # Once both legacy and current input identities are reconstructed, another
    # valid input hash is a different request even under the same User event.
    if input_hashes and hashes:
        return 'independent'
    if isinstance(owner,dict) and owner.get('event_id')!=entry['event_id']:
        return 'independent'
    return 'ambiguous'


def _input_preflight_clear(db, entry, *, input_hashes):
    """Refuse this registration's intent, without gating independent work."""
    for key,raw in db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%' "
            "OR key LIKE 'execution-binding:%' OR key LIKE 'model-binding:%' OR key LIKE 'research-disposition:%'"):
        value=json.loads(raw)
        if key.startswith('research-disposition:'):
            if not isinstance(value,dict) or value.get('document_id')==entry['document_id']:
                return False
        elif _registration_request_relation(key,value,entry,input_hashes)!='independent':
            return False
    return True


def _legacy_registration_input_hash(disposition,entry,current,subject):
    from .background_model import input_hash
    proof=entry.get('input_preflight',{})
    if proof.get('legacy_input_sha256'):
        return proof['legacy_input_sha256']
    if entry['target']['kind'] not in ('skill','agents'):
        return input_hash(subject)
    package=disposition.targets.skill_sync._package(entry['target']['name'])
    if package['source_hash']!=entry['target_receipt']['content_hash']:
        raise TargetNoLongerEffective('target_revision_changed')
    legacy='\n\n'.join('## '+name+'\n'+value.decode('utf8')
        for name,value in sorted(package['files'].items()))
    return input_hash(registration_subject(entry,current,
        {'target':entry['target'],'receipt':entry['target_receipt'],'content':legacy}))


def _registration_input_compatible(state,entry,subject,*,legacy_input_hash=None):
    """Selection never turns an old ambiguous input into a fresh request."""
    from .background_model import input_hash
    digest=input_hash(subject)
    proof=entry.get('input_preflight')
    if proof and (proof.get('new_input_sha256')!=digest
            or proof.get('registration_binding_sha256')!=_registration_binding(entry)):
        return False
    legacy_input_hash=legacy_input_hash or (proof or {}).get('legacy_input_sha256')
    # Without the old identity, a different same-owner absorption input remains
    # ambiguous. Runtime callers reconstruct it from the same frozen package.
    hashes={digest,legacy_input_hash} if legacy_input_hash else set()
    with state.db() as db:
        for key,raw in db.execute("SELECT key,value FROM meta WHERE key LIKE 'background-model:%' "
                "OR key LIKE 'execution-binding:%' OR key LIKE 'model-binding:%'"):
            value=json.loads(raw)
            relation=_registration_request_relation(key,value,entry,hashes)
            if relation=='ambiguous':
                return False
            if relation=='same':
                if value.get('input_sha256')!=digest:
                    return False
    return True


def recover_registration_input_preflights(runtime,state,*,run_id,payload):
    """Migrate only a proven legacy local refusal along its original registration.

    Reads/builds happen outside DB locks; a short final transaction rechecks the
    exact stopped run, marker, registration and absence of dispatch evidence.
    Missing receipts alone never authorize this recovery.
    """
    from .engineering_rsi import _running
    from .background_model import MAX_INPUT_BYTES, input_hash
    from .background_input import input_is_safe
    marker='research-registration-recovery:'+run_id
    with state.db() as db:
        run=db.execute('SELECT r.*,t.active_run_id FROM system_task_runs r JOIN system_tasks t '
            'ON t.task_id=r.task_id WHERE r.run_id=?',(run_id,)).fetchone()
        saved=db.execute('SELECT value FROM meta WHERE key=?',(marker,)).fetchone()
        if (not run or run['task_id']!='research-disposition' or run['active_run_id']!=run_id
                or run['status'] not in {'needs_attention','resume_pending'} or not saved
                or json.loads(run['payload'])!=payload):
            return False
        run_pin=dict(run); marker_raw=saved[0]; intent=json.loads(marker_raw)
        result=json.loads(run['result'] or '{}')
        if result.get('reason')!='continuation_stalled_requires_review':
            return False
        unsigned={key:value for key,value in intent.items() if key not in {'fingerprint','queue_receipt'}}
        if (intent.get('fingerprint')!=fingerprint(canonical(unsigned))
                or intent.get('payload_sha256')!=fingerprint(canonical(payload))
                or intent.get('queue_key')!=run['queue_key']):
            return False
        candidates=[]
        for admitted in intent.get('registrations',[]):
            found=db.execute('SELECT value FROM meta WHERE key=?',(ADOPTIONS+admitted['id'],)).fetchone()
            if not found:
                continue
            entry=json.loads(found[0])
            if (entry.get('state')!='registered' or 'retry_at' not in entry
                    or any(key in entry for key in ('execution','operation_id','input_preflight'))
                    or entry.get('target',{}).get('kind') not in {'skill','agents'}
                    or not any(item.get('id')==entry['id'] and item.get('status')=='deferred'
                        and item.get('reason')=='absorption_receipt_requires_review' for item in result.get('items',[]))
                    or _registration_binding(entry)!=admitted.get('binding_sha256')
                    or fingerprint(canonical({key:value for key,value in entry.items() if key!='retry_at'}))!=admitted.get('sha256')
                    or not _running(db,entry.get('event_id'))):
                continue
            candidates.append((entry,found[0]))
    if not candidates:
        return False
    disposition=build_disposition(runtime,state)
    changed=False
    for entry,entry_raw in candidates[:3]:
        try:
            receipt=disposition.targets.resolve(entry['target'])
            package=disposition.targets.skill_sync._package(entry['target']['name'])
            if receipt!=entry['target_receipt'] or package['source_hash']!=receipt['content_hash']:
                continue
            # Exact legacy algorithm and its first, unconditional gate. This
            # failed before constructing a model subject or entering ModelReview.
            legacy='\n\n'.join('## '+name+'\n'+value.decode('utf8')
                for name,value in sorted(package['files'].items())).encode('utf8')
            if len(legacy)<=262144:
                continue
            current=disposition.flow.resolve(entry['document_id'])
            if (not current['reference_eligible'] or current['version']!=entry['version']
                    or current['content_hash']!=entry['content_hash']):
                continue
            option=target_content(disposition,entry['target'])
            if option['receipt']!=receipt:
                continue
            subject=registration_subject(entry,current,option)
            if len(canonical(subject).encode('utf8'))>MAX_INPUT_BYTES or not input_is_safe(subject):
                continue
            old_input=input_hash(registration_subject(entry,current,
                {'target':entry['target'],'receipt':receipt,'content':legacy.decode('utf8')}))
            proof={'state':'not_sent','kind':'research_input_preflight','dispatch_prohibited':True,
                'reason':'legacy_complete_target_exceeds_bound','legacy_gate':'target_content_bytes_v1',
                'legacy_source_sha256':'22f6e396cd0f212443ce4cf133e5a043fcf6c5343dd4e198a58234efc79086fc',
                'legacy_target_sha256':digest(legacy),'legacy_input_sha256':old_input,
                'legacy_target_bytes':len(legacy),'legacy_limit':262144,
                'original_retry_at':entry['retry_at'],'registration_binding_sha256':_registration_binding(entry),
                'target_receipt':receipt,'research_content_hash':entry['content_hash'],
                'new_input_sha256':input_hash(subject),'run_id':run_id,'recorded_at':state.clock()}
            updated=dict(entry,input_preflight=proof);updated.pop('retry_at')
            with state.db() as db:
                fresh=db.execute('SELECT r.*,t.active_run_id FROM system_task_runs r JOIN system_tasks t '
                    'ON t.task_id=r.task_id WHERE r.run_id=?',(run_id,)).fetchone()
                current_marker=db.execute('SELECT value FROM meta WHERE key=?',(marker,)).fetchone()
                current_entry=db.execute('SELECT value FROM meta WHERE key=?',(ADOPTIONS+entry['id'],)).fetchone()
                if (not fresh or dict(fresh)!=run_pin or not current_marker or current_marker[0]!=marker_raw
                        or not current_entry or current_entry[0]!=entry_raw
                        or not _running(db,entry['event_id']) or not _input_preflight_clear(db,entry,
                            input_hashes=(old_input,proof['new_input_sha256']))):
                    continue
                state.ensure_writable()
                db.execute('UPDATE meta SET value=? WHERE key=?',(canonical(updated),ADOPTIONS+entry['id']))
            changed=True
        except (FlowError,ValueError,KeyError,TypeError,UnicodeError):
            continue
    return changed


def settings(runtime):
    path=real_path(runtime.work_root/'config/knowledge-disposition.json')
    value=json.loads(path.read_text(encoding='utf8'))
    if (set(value)!={'schema_version','enabled','authorizing_event_id','research_knowledge_base_ids',
                     'source_knowledge_base_ids','repository_projections','disposal_root','max_per_run'}
            or value['schema_version']!=1 or value['enabled'] is not True
            or type(value['max_per_run']) is not int or not 1<=value['max_per_run']<=3):
        raise FlowError('Research disposition policy is unavailable')
    if (not isinstance(value['disposal_root'],dict) or set(value['disposal_root'])!={'windows','container'}
            or not all(isinstance(v,str) and v for v in value['disposal_root'].values())):
        raise FlowError('Research disposal projection is incomplete')
    return value


def agents_target_paths(runtime, entries):
    """Bind only the configured global backup to the real current user entry.

    A backup cannot verify itself. Container callers must supply the explicit
    read-only global projection; a project AGENTS file is a different owner.
    Missing or stale backups leave this target unavailable, without blocking
    independent code, skill or knowledge targets.
    """
    name = 'huayang-global-rules'
    entry = next((row for row in entries if row['name'] == name), None)
    if entry is None:
        return {}
    from .cli_cleanup import plain
    from pathlib import PureWindowsPath
    try:
        snapshot_path = plain(Path(entry['source_root']) / 'references/snapshot.json')
        if not snapshot_path.is_file() or snapshot_path.stat().st_size > 262144:
            return {}
        snapshot = json.loads(snapshot_path.read_text(encoding='utf8'))
        source = snapshot.get('source_path')
        if (snapshot.get('schema_version') != 1 or snapshot.get('rule_id') != 'global/global-rules-backup'
                or snapshot.get('skill') != name or not isinstance(source, str)
                or not (Path(source).is_absolute() or PureWindowsPath(source).is_absolute())
                or PureWindowsPath(source).name != 'AGENTS.md'):
            return {}
        projection = getattr(runtime, 'knowledge_agents_paths', None)
        if callable(projection):
            paths = projection()
            active = plain(paths[name])
        else:
            entry_path = Path(os.environ.get('CODEX_HOME', Path.home() / '.codex')) / 'AGENTS.md'
            from .global_agents import linked_global_agents
            active = linked_global_agents(entry_path) if entry_path.is_symlink() else plain(entry_path)
            if plain(source) != active:
                return {}
        if not active.is_file():
            return {}
        return {name: active}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def targets_for(runtime,flow,config):
    native=(runtime.native_user_client('research-target-receipts') if hasattr(runtime,'native_user_client')
            else NativeUserClient(runtime,actor='research-target-receipts'))
    entries=configured_entries(runtime)
    skills=SkillSync(runtime.work_root/'skill-sync',entries,client=native)
    projections=config['repository_projections']
    if set(projections)!={'framework'}:
        raise FlowError('Only this framework has a disposal target projection')
    queue=ReadOnlyCliReceipts(runtime.work_root/'cli-worker',projections)
    return TrustedTargets(flow,skill_sync=skills,queue=queue,agents_paths=agents_target_paths(runtime,entries),
        repository_roots={'framework':real_path(runtime.root)}),queue,skills,native


def attach_targets(runtime,flow):
    config=settings(runtime)
    flow.absorption_targets=targets_for(runtime,flow,config)[0]
    return flow


class ExternalDependencies:
    """Current owned skills, non-Flow CLI tasks and in-flight organization.

    Closed queue receipts and historical audits are not live dependencies.
    No persona stores or raw chat transcripts are opened.
    """
    def __init__(self,state,queue,skills):
        self.state,self.queue,self.skills=state,queue,skills

    def __call__(self,source,operation):
        identities=(source['document_id'],operation['document_id'])
        results=[]
        for name in self.skills.entries:
            package=self.skills._package(name)
            if any(any(identity.encode() in raw for identity in identities) for raw in package['files'].values()):
                results.append({'kind':'active_skill','id':name})
        for row in self.queue.active(limit=500):
            if row['phase'] in ('effective','rejected','failed','cancelled','conflict','unsupported_route'):
                continue
            task=row
            if any(identity in canonical(task['spec'])+canonical(task['details']) for identity in identities):
                results.append({'kind':'active_cli_task','id':row['id']})
        with self.state.db() as db:
            rows=list(db.execute("SELECT key,value FROM meta WHERE key LIKE 'knowledge-organization:%'"))
        for row in rows:
            value=json.loads(row['value'])
            if row['key'].endswith(':cursor') or not isinstance(value,dict):
                continue
            if value.get('state',value.get('status')) in ('completed','verified','skipped','no_change','keep_separate'):
                continue
            if any(identity in row['value'] for identity in identities):
                results.append({'kind':'organization_receipt','id':row['key']})
        return results


def build_disposition(runtime,state,*,flow=None):
    config=settings(runtime)
    client=(runtime.native_record_client() if hasattr(runtime,'native_record_client') else
            NativeRecordClient.from_runtime(runtime,actor='research-disposition'))
    flow=flow or KnowledgeFlow(state,client)
    client=flow.client
    if (set(config['research_knowledge_base_ids']) != set(client.research_kb_ids)
            or set(config['source_knowledge_base_ids']) != set(client.source_kb_ids)):
        raise FlowError('Research disposal scope changed')
    targets,queue,skills,native=targets_for(runtime,flow,config)
    # The user approved disposal of fully absorbed PUBLIC research copies only.
    # A prepared exact intent supplies its versioned source set; a model cannot
    # introduce a source identifier or filesystem path into this allowlist.
    sources={}
    with state.db() as db:
        for row in db.execute("SELECT value FROM meta WHERE key LIKE 'research-disposition:%'"):
            value=json.loads(row[0])
            for source in value.get('sources',[]):
                if source['knowledge_base_id'] in client.source_kb_ids:
                    sources[source['document_id']]=source
    cleanup=NativeResearchCleanup(flow,native,authorized_sources=list(sources.values()),
        disposal_root=config['disposal_root']['windows' if os.name=='nt' else 'container'])
    result=ResearchDisposition(flow,targets=targets,
        dependency_probe=ExternalDependencies(state,queue,skills),cleanup=cleanup)
    result.runtime_config=config
    return result


def allow_absorbed_sources(disposition,original_record):
    """Grant exact referenced copies only after caller proves full absorption."""
    from .source_archive import source_documents,verify_sources
    sources=source_documents(original_record.get('source_documents',[]))
    for source in sources:
        if source['knowledge_base_id'] not in disposition.flow.client.source_kb_ids or not source.get('version'):
            raise FlowError('Disposable copy has no scoped current version')
    verify_sources(disposition.flow.client,sources,disposition.runtime_config['research_knowledge_base_ids'][0])
    for source in sources:
        disposition.cleanup.authorized_sources[source['document_id']]=source
    return sources


def effective_candidate(disposition,candidate):
    """Bind one registry candidate to its actual original effective CLI task."""
    task=disposition.targets.queue.load(candidate['task_id'])
    details,spec=task['details'],task['spec']
    if (task['id']!=candidate['task_id'] or task['phase']!='effective'
            or details.get('activation_verified') is not True or details.get('checked') is not True
            or details.get('reviewed') is not True or spec.get('target_id')!='framework'
            or spec.get('rsi_candidate',{}).get('candidate_id')!=candidate['id']):
        raise FlowError('研究吸收原CLI候选尚未核实实际生效')
    adopted=details.get('adoption',{}).get('files',{})
    versions=candidate.get('adopted_versions',{})
    if not isinstance(adopted,dict) or not isinstance(versions,dict) or not versions or set(adopted)!=set(versions):
        raise FlowError('研究吸收候选与原任务采用文件范围不符')
    checked={}
    for path,value in versions.items():
        current=adopted[path]
        expected=value.get('after') if isinstance(value,dict) else value
        actual=current.get('after') if isinstance(current,dict) else current
        if (path not in spec['allowed_paths'] or path not in candidate['allowed_paths']
                or not isinstance(expected,str) or not re.fullmatch('[a-f0-9]{64}',expected) or expected!=actual):
            raise FlowError('研究吸收候选的原采用指纹改变')
        checked[path]=expected
    return checked


def _registration_not_sent_retry(db, entry, now):
    """Pure local proof for one bounded retry of an exact schema2 refusal."""
    from .background_model import QUALITY_MODEL, review_key, receipt_matches
    from .engineering_rsi import _running
    proof=entry.get('input_preflight',{})
    digest=proof.get('new_input_sha256');run_id=proof.get('run_id')
    if (entry.get('state')!='registered' or not isinstance(digest,str) or not re.fullmatch('[a-f0-9]{64}',digest)
            or proof.get('registration_binding_sha256')!=_registration_binding(entry)
            or not isinstance(run_id,str) or not _running(db,entry.get('event_id'))):
        return None
    run=db.execute('SELECT r.payload,r.queue_key,r.status,t.active_run_id FROM system_task_runs r '
        'JOIN system_tasks t ON t.task_id=r.task_id WHERE r.run_id=? AND r.task_id=?',
        (run_id,'research-disposition')).fetchone()
    saved=db.execute('SELECT value FROM meta WHERE key=?',('research-registration-recovery:'+run_id,)).fetchone()
    if not run or run['active_run_id']!=run_id or not saved or run['status'] not in {'needs_attention','resume_pending','queued','running'}:
        return None
    intent=json.loads(saved[0]);unsigned={key:value for key,value in intent.items() if key not in {'fingerprint','queue_receipt'}}
    if (intent.get('fingerprint')!=fingerprint(canonical(unsigned))
            or intent.get('queue_key')!=run['queue_key'] or intent.get('payload_sha256')!=fingerprint(run['payload'])
            or not any(row.get('id')==entry['id'] and row.get('binding_sha256')==_registration_binding(entry)
                       for row in intent.get('registrations',[]))):
        return None
    key=review_key(digest,QUALITY_MODEL)
    row=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
    receipt=json.loads(row[0]) if row else {}
    if (receipt.get('schema_version')!=2 or receipt.get('state')!='not_sent'
            or receipt.get('subject_kind')!='research_absorption' or receipt.get('owner')!={'event_id':entry['event_id']}
            or not isinstance(receipt.get('request_id'),str)
            or any(field in receipt for field in ('response_id','received_at','usage','result','result_sha256','completed_at','failed_at'))
            or not receipt_matches(db,key,receipt,role='research_absorption',slot=QUALITY_MODEL,
                digest=digest,owner={'event_id':entry['event_id']},audit=entry.get('execution'))):
        return None
    history=entry.get('not_sent_recovery',{})
    identity={'run_id':run_id,'review_key':key,'input_sha256':digest,'execution_binding':receipt['execution_binding']}
    if history and any(history.get(field)!=value for field,value in identity.items()):
        return None
    attempts=history.get('attempts',0);tokens=history.get('tokens',[])
    if (type(attempts) is not int or not 0<=attempts<3 or not isinstance(tokens,list) or len(tokens)!=attempts
            or any(not isinstance(value,str) or not re.fullmatch('[a-f0-9]{64}',value) for value in tokens)):
        return None
    refused=receipt.get('not_sent_at',receipt.get('created_at'))
    last=history.get('last_claimed_at',refused)
    if any(type(value) not in (int,float) or not math.isfinite(value) or not 0<value<=now for value in (refused,last,now)):
        return None
    ready_at=max(refused,last)+(5,30,120)[attempts]
    wait=entry.get('local_preflight_wait_until',0)
    if type(wait) not in (int,float) or not math.isfinite(wait) or wait<0:
        return None
    ready_at=max(ready_at,wait)
    if now<ready_at:
        return None
    token=fingerprint(canonical([identity,receipt['request_id'],refused,attempts+1]))
    return {**identity,'attempt':attempts+1,'token':token,'ready_at':ready_at}


def _claim_registration_not_sent_retry(state, entry, digest):
    """Reserve before review on this same row; never edit the model receipt."""
    from .background_model import QUALITY_MODEL, review_key
    key=review_key(digest,QUALITY_MODEL)
    with state.db() as db:
        row=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        if not row or json.loads(row[0]).get('state')!='not_sent':
            return entry  # Existing sent results retain ModelReview's stricter path.
        current=db.execute('SELECT value FROM meta WHERE key=?',(ADOPTIONS+entry['id'],)).fetchone()
        retry=_registration_not_sent_retry(db,entry,state.clock())
        if (not current or json.loads(current[0])!=entry or not retry or retry['input_sha256']!=digest):
            raise FlowError('original_absorption_not_sent_retry_unavailable')
        history={key:value for key,value in retry.items() if key in ('run_id','review_key','input_sha256','execution_binding')}
        history.update(reservation_receipt_sha256=fingerprint(row[0]),
            reservation_request_id=json.loads(row[0]).get('request_id'),
            reservation_preflight_sha256=fingerprint(canonical(entry.get('input_preflight'))),
            attempts=retry['attempt'],last_claimed_at=state.clock(),
            tokens=entry.get('not_sent_recovery',{}).get('tokens',[])+[retry['token']])
        entry={**entry,'not_sent_recovery':history}
        state.ensure_writable()
        db.execute('UPDATE meta SET value=? WHERE key=?',(canonical(entry),ADOPTIONS+entry['id']))
        return entry


def _release_registration_local_wait(state, before, reserved, error, *, _legacy_claim=None):
    """Release only this claimed local preflight, after proving no new intent."""
    from .background_model import ModelPreflightBusy, QUALITY_MODEL
    claim=_legacy_claim or reserved.get('not_sent_recovery',{})
    if (not isinstance(error,ModelPreflightBusy) or error.stage not in {'budget_read','budget_check','model_write'}
            or error.review_key!=claim.get('review_key') or error.input_sha256!=claim.get('input_sha256')
            or error.model!=QUALITY_MODEL or before.get('id')!=reserved.get('id')
            or _registration_binding(before)!=_registration_binding(reserved)
            or fingerprint(canonical(before.get('input_preflight')))!=claim.get('reservation_preflight_sha256')
            or before.get('input_preflight')!=reserved.get('input_preflight')):
        return None
    previous=before.get('not_sent_recovery',{})
    if (claim.get('attempts')!=previous.get('attempts',0)+1
            or claim.get('tokens',[])[:-1]!=previous.get('tokens',[]) or not claim.get('tokens')):
        return None
    with state.db() as db:
        current=db.execute('SELECT value FROM meta WHERE key=?',(ADOPTIONS+reserved['id'],)).fetchone()
        receipt=db.execute('SELECT value FROM meta WHERE key=?',(claim['review_key'],)).fetchone()
        if (not current or json.loads(current[0])!=reserved or not receipt
                or fingerprint(receipt[0])!=claim.get('reservation_receipt_sha256')
                or json.loads(receipt[0]).get('request_id')!=claim.get('reservation_request_id')
                or not _registration_not_sent_retry(db,before,state.clock())):
            return None
        restored={**before,'retry_at':state.clock()+5,'local_preflight_wait_until':state.clock()+5,
            'last_local_wait_release':{'token':claim['tokens'][-1],'at':state.clock(),
                'review_key':claim['review_key'],'receipt_sha256':claim['reservation_receipt_sha256']}}
        state.ensure_writable()
        db.execute('UPDATE meta SET value=? WHERE key=?',(canonical(restored),ADOPTIONS+reserved['id']))
        return restored


def recover_confirmed_registration_local_wait(state, *, registration_id, run_id, token, claimed_at,
        request_id, review_key, execution_binding):
    # The one-off bridge must never race an in-flight owner on this lane.
    with writer_lock(state.directory/'system-queues/research-disposition/background-tasks.lock'):
        return _recover_confirmed_registration_local_wait(state,registration_id=registration_id,run_id=run_id,
            token=token,claimed_at=claimed_at,request_id=request_id,review_key=review_key,execution_binding=execution_binding)


def _recover_confirmed_registration_local_wait(state, *, registration_id, run_id, token, claimed_at,
        request_id, review_key, execution_binding):
    """One exact legacy reservation, supported by its original local diagnostic.

    This maintenance entry does not dispatch, alter a model receipt or reset
    previous retries. Explicit expected identities prevent repairing neighbors.
    """
    from .background_model import ModelPreflightBusy, QUALITY_MODEL
    diagnostic=json.loads((state.directory/'last-model-preflight-error.json').read_text(encoding='utf8'))
    with state.db() as db:
        found=db.execute('SELECT value FROM meta WHERE key=?',(ADOPTIONS+registration_id,)).fetchone()
        row=db.execute('SELECT value FROM meta WHERE key=?',(review_key,)).fetchone()
        entry=json.loads(found[0]) if found else {};receipt=json.loads(row[0]) if row else {}
    claim=entry.get('not_sent_recovery',{});at=diagnostic.get('at')
    frames=diagnostic.get('frames',[])
    if (claim.get('run_id')!=run_id or claim.get('review_key')!=review_key or claim.get('execution_binding')!=execution_binding
            or claim.get('last_claimed_at')!=claimed_at or claim.get('attempts')!=3
            or len(claim.get('tokens',[]))!=3 or claim['tokens'][-1]!=token
            or receipt.get('request_id')!=request_id or receipt.get('execution_binding')!=execution_binding
            or diagnostic.get('error_type')!='LockBusy' or diagnostic.get('stage')!='model_write'
            or diagnostic.get('input_sha256')!=claim.get('input_sha256') or diagnostic.get('model')!=QUALITY_MODEL
            or type(at) not in (int,float) or not claimed_at<=at<=min(state.clock(),claimed_at+10)
            or not all(any(frame.get('file')==file and frame.get('function')==function for frame in frames)
                for file,function in [('background_model.py','review'),('research_runtime.py','entry_guard'),('knowledge_lock.py','shared_database_lock')])):
        return None
    # Reconstruct only the preceding count/token list. Retain the known last
    # timestamp conservatively; never invent an earlier attempt's time.
    previous={key:value for key,value in claim.items() if not key.startswith('reservation_')}
    previous.update(attempts=2,tokens=claim['tokens'][:-1])
    before={**entry,'not_sent_recovery':previous}
    synthetic_claim={**claim,'reservation_receipt_sha256':fingerprint(row[0]),'reservation_request_id':request_id,
        'reservation_preflight_sha256':fingerprint(canonical(entry.get('input_preflight')))}
    # The shared CAS must still compare the real old row, without first writing
    # a fabricated reservation. Its extra evidence exists only in this call.
    return _release_registration_local_wait(state,before,entry,
        ModelPreflightBusy(stage='model_write',digest=claim['input_sha256'],model=QUALITY_MODEL),
        _legacy_claim=synthetic_claim)


def recover_unchanged_registration_reservation(state, *, registration_id, run_id, token, claimed_at,
        execution_binding, receipt_key, receipt_sha256, request_id, input_preflight_sha256):
    """Release one stopped reservation with persisted no-new-intent evidence.

    ModelReview persists intent before sender entry. An unchanged exact typed
    not_sent receipt proves that this reservation did not reach that boundary;
    it does not identify the old exception or erase any previous history.
    """
    from .background_tasks import BackgroundTasks
    lane=state.directory/'system-queues/research-disposition'
    if not (lane/'background-tasks.sqlite3').is_file():
        return None
    with writer_lock(lane/'background-tasks.lock'):
        with state.db() as db:
            run=db.execute('SELECT r.queue_key,r.status,t.active_run_id,t.status AS task_status FROM system_task_runs r '
                'JOIN system_tasks t ON t.task_id=r.task_id WHERE r.run_id=? AND r.task_id=?',
                (run_id,'research-disposition')).fetchone()
            if (not run or run['active_run_id']!=run_id or run['status']!='needs_attention'
                    or run['task_status']!='needs_attention'):
                return None
            queue=BackgroundTasks.__new__(BackgroundTasks);queue.database=lane/'background-tasks.sqlite3'
            with queue._connect() as qdb:
                qdb.execute('PRAGMA query_only=ON')
                stopped=qdb.execute('SELECT status,reason,reconcile FROM background_tasks WHERE task_key=?',(run['queue_key'],)).fetchone()
            if stopped!=('deferred','continuation_stalled_requires_review',1):
                return None
            stored=db.execute('SELECT value FROM meta WHERE key=?',(ADOPTIONS+registration_id,)).fetchone()
            model=db.execute('SELECT value FROM meta WHERE key=?',(receipt_key,)).fetchone()
            entry=json.loads(stored[0]) if stored else {};claim=entry.get('not_sent_recovery',{})
            receipt=json.loads(model[0]) if model else {}
            if (claim.get('run_id')!=run_id or claim.get('review_key')!=receipt_key
                    or claim.get('execution_binding')!=execution_binding or claim.get('last_claimed_at')!=claimed_at
                    or claim.get('attempts')!=3 or len(claim.get('tokens',[]))!=3 or claim['tokens'][-1]!=token
                    or claim.get('reservation_receipt_sha256')!=receipt_sha256
                    or claim.get('reservation_request_id')!=request_id
                    or claim.get('reservation_preflight_sha256')!=input_preflight_sha256
                    or fingerprint(canonical(entry.get('input_preflight')))!=input_preflight_sha256
                    or not model or fingerprint(model[0])!=receipt_sha256
                    or receipt.get('request_id')!=request_id or receipt.get('execution_binding')!=execution_binding
                    or receipt.get('state')!='not_sent'):
                return None
            previous={key:value for key,value in claim.items() if not key.startswith('reservation_')}
            previous.update(attempts=2,tokens=claim['tokens'][:-1])
            restored={**entry,'not_sent_recovery':previous}
            # This reuses the exact owner/run/marker/role/input and cryptographic
            # execution-binding proof; unknown/received/changed payloads fail.
            if not _registration_not_sent_retry(db,restored,state.clock()):
                return None
            restored.update(retry_at=state.clock()+5,local_preflight_wait_until=state.clock()+5,
                local_reservation_recovery={'at':state.clock(),'run_id':run_id,'token':token,
                    'claimed_at':claimed_at,'receipt_key':receipt_key,'receipt_sha256':receipt_sha256,
                    'request_id':request_id,'input_preflight_sha256':input_preflight_sha256,
                    'execution_binding':execution_binding,'reason':'unchanged_not_sent_no_new_intent',
                    'prior_exception':'unrecorded','previous_attempts':3,'restored_attempts':2})
            state.ensure_writable()
            changed=db.execute('UPDATE meta SET value=? WHERE key=? AND value=?',
                (canonical(restored),ADOPTIONS+registration_id,stored[0])).rowcount
            return restored if changed==1 else None


def _registration_error_diagnostic(error, now):
    """Only class identity and known local codes; never external raw text."""
    from .background_model import ReviewDeferred
    kind=type(error).__name__
    value={'at':now,'error_type':kind if re.fullmatch('[A-Za-z0-9_]{1,80}',kind) else 'Exception'}
    local_codes={'original_absorption_not_sent_retry_unavailable','original_absorption_input_requires_review',
        'background_maintenance_paused','original_model_execution_invalid','model_input_exceeds_bound',
        'model_input_requires_redaction','model_analysis_ended_no_judgment_no_resend','model_request_closed_no_resend',
        'model_request_unknown_no_resend','model_response_invalid_no_resend','model_request_already_claimed',
        'budget_or_token_plan_unavailable','approved_model_route_preflight_unavailable','model_binding_not_sent'}
    if isinstance(error,(FlowError,ReviewDeferred)) and str(error) in local_codes:
        value['local_code']=str(error)
    return value


def unprocessed_registration_snapshot(state, *, after, admitted=None, original_handler_failed=False):
    """Only registrations created after the stopped receipt can be independent.

    No attempted rows, unknown model receipts, or old disposal operations are
    selected. A crash after a send changes the queue receipt time, excluding
    that registration on the next recovery rather than guessing not-sent.
    """
    from .engineering_rsi import _running
    rows = []
    allowed={row['id']:row for row in admitted} if admitted is not None else None
    with state.db() as db:
        older_documents = set()
        if original_handler_failed:
            # A new registration for the same original document cannot bypass
            # an earlier unknown judgment or disposition simply by changing ID.
            older_documents = {row[0] for row in db.execute(
                "SELECT json_extract(value,'$.document_id') FROM meta WHERE "
                "(key LIKE 'research-adoption:%' AND json_extract(value,'$.created_at')<=?) "
                "OR key LIKE 'research-disposition:%'", (after,))}
        for item in db.execute('SELECT value FROM meta WHERE key LIKE ? ORDER BY key',(ADOPTIONS+'%',)):
            row = json.loads(item[0])
            binding={key:row.get(key) for key in ('id','event_id','created_at','document_id','version','content_hash','target','target_receipt')}
            stable=fingerprint(canonical(binding))
            if allowed is not None and (row.get('id') not in allowed or allowed[row['id']].get('binding_sha256')!=stable):
                continue
            if (row.get('state') == 'registered' and type(row.get('created_at')) in (int,float)
                    and row['created_at'] > after and 'retry_at' not in row and 'execution' not in row
                    and row.get('document_id') not in older_documents
                    and _running(db,row.get('event_id'))):
                rows.append({'id':row['id'],'sha256':fingerprint(canonical(row)),'binding_sha256':stable})
            elif (allowed is not None and row.get('state')=='registered'
                    and (retry:=_registration_not_sent_retry(db,row,state.clock()))):
                rows.append({'id':row['id'],'sha256':fingerprint(canonical(row)),'binding_sha256':stable,
                    'not_sent_retry_token':retry['token'],'not_sent_retry_attempt':retry['attempt']})
            elif (allowed is not None and row.get('state')=='absorbed' and isinstance(row.get('operation_id'),str)
                    and _running(db,row.get('event_id'))):
                operation=db.execute('SELECT value FROM meta WHERE key=?',('research-disposition:'+row['operation_id'],)).fetchone()
                value=json.loads(operation[0]) if operation else None
                if value and value.get('state')!='completed' and value.get('event_id')==row['event_id'] and value.get('document_id')==row['document_id']:
                    rows.append({'id':row['id'],'sha256':fingerprint(canonical(row)),'binding_sha256':stable,
                        'operation_id':row['operation_id'],'operation_sha256':fingerprint(canonical(value))})
    return rows


class ResearchMaintenance:
    def __init__(self,runtime,state,*,reviewer=None):
        self.runtime,self.state,self.reviewer=runtime,state,reviewer

    def run(self,payload):
        from .system_scheduler import validate_system_run,report_system_progress
        from .engineering_rsi import _running
        from .background_model import ModelReview, ModelPreflightBusy
        from .rsi_discovery import load_registry
        from .rsi_discovery import PersistentRsiDiscovery
        if not validate_system_run(self.state,payload):
            return {'status':'blocked','reason':'system_run_identity_mismatch'}
        config=settings(self.runtime)
        receipts_only = False
        def guard(operation):
            # Only the local control read waits; external I/O stays outside.
            with shared_database_lock(self.state.path.with_suffix('.access.lock'),timeout=20):
                with self.state.db() as db:
                    if (not _running(db,config['authorizing_event_id'])
                            or initialization is not None and not _running(db,payload['event_id'])):
                        raise FlowError('background_maintenance_paused')
            if receipts_only and operation in ('model_write', 'model_send',
                    'connection_retry_dispatch', 'connection_fallback_dispatch'):
                from .background_model import ReviewDeferred
                raise ReviewDeferred('original_run_recovery_receipts_only')
            if operation == 'native_write':
                from .flow_budget import check_budget
                check_budget(self.runtime)
        recovery = payload.get('_background_recovery')
        initialization = None
        if recovery is not None:
            run_id = payload['_system_run']['run_id']
            if (not isinstance(recovery, dict) or recovery.get('action') != 'reconcile'
                    or recovery.get('key') != payload['_system_run']['queue_key']):
                return {'status':'blocked','reason':'system_run_identity_mismatch'}
            with self.state.db() as db:
                initialization = _initialization_intent(db, run_id, payload)
            if initialization is not None and initialization[1]['state'] == 'admitted':
                return {'status':'blocked','reason':BUSINESS_RECEIPT_REVIEW,
                        'stage':'研究处置已进入业务阶段，待核原回执'}
        try:
            guard('read')
        except FlowError as error:
            if str(error) != 'background_maintenance_paused':
                raise
            return {'status':'deferred','reason':'background_maintenance_paused'}
        # The engineering run may have ended before its host activation did.
        # Refresh only original receipts; never rediscover or dispatch work.
        PersistentRsiDiscovery(self.runtime,self.state).refresh_receipts()
        try:
            disposition=build_disposition(self.runtime,self.state)
        except NativeUserError as error:
            transient = (error.category in {'local_database_busy','network_error','timeout'}
                         or error.status in {502,503,504})
            if transient and (recovery is None or initialization is not None):
                return {'status':'deferred','reason':INITIALIZATION_RETRY,
                        'stage':'研究处置初始化等待恢复'}
            return {'status':'blocked','reason':INITIALIZATION_REVIEW,
                    'stage':'研究处置初始化需核对'}
        model=self.reviewer or ModelReview(self.runtime,self.state)
        if isinstance(model, ModelReview):
            model.native_run_scope = payload.get('_system_run')
        with self.state.db() as db:
            registry=load_registry(db)
        items=[]
        adoptions=ResearchAdoptions(disposition)
        selected = None
        if recovery is not None and initialization is None:
            with self.state.db() as db:
                row=db.execute('SELECT value FROM meta WHERE key=?',('research-registration-recovery:'+run_id,)).fetchone()
                run=db.execute('SELECT gate_fingerprint,status FROM system_task_runs WHERE run_id=?',(run_id,)).fetchone()
            # Database contention or a process interruption also sets the queue
            # recovery bit. It is not a new-registration recovery intent. Read
            # the original owners' receipts, with all model dispatch prohibited.
            receipts_only = not row
        if recovery is not None and initialization is None and not receipts_only:
            intent=json.loads(row[0]) if row else {}
            pin=intent.get('fingerprint')
            unsigned={key:value for key,value in intent.items() if key!='fingerprint'}
            original={key:value for key,value in payload.items()
                if key not in ('_background_recovery','_background_continuation','_system_dispatch_key')}
            if (not run or run['gate_fingerprint'] != 'research:'+str(pin) or run['status'] not in {'queued','running','resume_pending'}
                    or not isinstance(pin,str) or fingerprint(canonical({key:value for key,value in unsigned.items() if key!='queue_receipt'})) != pin
                    or intent.get('queue_key') != recovery.get('key')
                    or intent.get('payload_sha256') != fingerprint(canonical(original))):
                return {'status':'deferred','reason':'continuation_stalled_requires_review'}
            snapshots=unprocessed_registration_snapshot(self.state,after=intent['cutoff'],admitted=intent['registrations'],
                original_handler_failed=isinstance(intent.get('original_failure'),dict))
            selected={row['id']:row['sha256'] for row in snapshots[:config['max_per_run']] if row in intent.get('remaining',[])}
        pending=adoptions.pending(config['max_per_run'])
        if selected is not None:
            # Cursor fairness must not hide a newly authorized independent row.
            with self.state.db() as db:
                pending=[json.loads(row[0]) for identity in selected
                    for row in db.execute('SELECT value FROM meta WHERE key=?',(ADOPTIONS+identity,))]
            pending=[row for row in pending if fingerprint(canonical(row))==selected[row['id']]]
        if initialization is not None:
            marker, intent = initialization
            # A crash during preparation can safely restart. Beyond this
            # checkpoint the original business result needs its own proof.
            with self.state.db() as db:
                if not (_running(db, config['authorizing_event_id']) and _running(db, payload['event_id'])):
                    return {'status':'deferred','reason':INITIALIZATION_PAUSED}
                if _initialization_intent(db, run_id, payload) != initialization:
                    raise FlowError('research_initialization_evidence_changed')
                db.execute('UPDATE meta SET value=? WHERE key=?',
                           (canonical(intent | {'state':'admitted','admitted_at':self.state.clock()}), marker))
        for entry in pending:
            subject=None
            reservation_before=None
            def entry_guard(operation):
                guard(operation)
                with shared_database_lock(self.state.path.with_suffix('.access.lock'),timeout=20):
                    with self.state.db() as db:
                        if not _running(db,entry['event_id']):
                            raise FlowError('background_maintenance_paused')
            try:
                if selected is not None and entry.get('state')=='absorbed':
                    result=disposition.advance(entry['operation_id'],guard=entry_guard)
                    items.append({'id':entry['id'],'status':result['state'],'operation_id':entry['operation_id']})
                    continue
                entry_guard('native_read')
                info=disposition.flow.client.document_info(entry['document_id'])
                current=disposition.flow.resolve(entry['document_id'])
                if (not current['reference_eligible'] or current['version']!=entry['version']
                        or current['content_hash']!=entry['content_hash']
                        or info['knowledge_base_id'] not in config['research_knowledge_base_ids']):
                    entry.update(state='obsolete')
                else:
                    option=target_content(disposition,entry['target'])
                    if option['receipt']!=entry['target_receipt']:
                        raise TargetNoLongerEffective('target_revision_changed')
                    subject=registration_subject(entry,current,option)
                    legacy_input_hash=_legacy_registration_input_hash(disposition,entry,current,subject)
                    if not _registration_input_compatible(self.state,entry,subject,legacy_input_hash=legacy_input_hash):
                        raise FlowError('original_absorption_input_requires_review')
                    from .background_model import input_hash
                    reservation_before=entry
                    if not receipts_only:
                        entry=_claim_registration_not_sent_retry(self.state,entry,input_hash(subject))
                    decision=model.review(subject,guard=entry_guard)
                    from .background_model import review_execution
                    execution=review_execution(self.state,subject)
                    if execution:
                        entry['execution']=execution
                    row=decision.get('record',{})
                    if (decision.get('decision')!='accept' or set(row)!={'action','target_index','reason','evidence',
                            'conditions_preserved','independent_value'} or row['action'] not in ('keep','absorb')):
                        raise FlowError('Invalid absorption judgment')
                    if row['action']=='absorb':
                        if type(row['target_index']) is not int or row['target_index']!=0:
                            raise FlowError('Absorption target not offered')
                        entry_guard('target_read')
                        if disposition.targets.resolve(entry['target'])!=entry['target_receipt']:
                            raise TargetNoLongerEffective('target_revision_changed')
                        evaluation={'outcome':'absorbed','evaluator':{'kind':'model','id':'registered-'+entry['id'],
                            **({'actual_model':execution['actual_model'],'execution':execution} if execution else {})},
                            'reason':row['reason'],'evidence':row['evidence'],
                            'conditions_preserved':row['conditions_preserved'],'independent_value':row['independent_value']}
                        sources=allow_absorbed_sources(disposition,current['metadata'])
                        entry_guard('prepare')
                        prepared=disposition.prepare(entry['document_id'],event_id=entry['event_id'],
                            evaluation_record=evaluation,target=entry['target'],disposable_sources=sources)
                        entry.update(state='absorbed',operation_id=prepared['id'])
                        if selected is not None:
                            # Persist the exact operation before any external exit.
                            adoptions.save(entry)
                            result=disposition.advance(prepared['id'],guard=entry_guard)
                            items.append({'id':entry['id'],'status':result['state'],'operation_id':prepared['id']})
                    else:
                        entry.update(state='keep',reason=row['reason'])
                items.append({'id':entry['id'],'status':entry['state']})
            except ModelPreflightBusy as busy:
                restored=(_release_registration_local_wait(self.state,reservation_before,entry,busy)
                    if reservation_before is not None else None)
                if restored is not None:
                    entry=restored
                    items.append({'id':entry['id'],'status':'deferred','reason':'local_model_preflight_wait'})
                else:
                    entry['retry_at']=self.state.clock()+1800
                    items.append({'id':entry['id'],'status':'deferred','reason':'absorption_receipt_requires_review'})
            except TargetNoLongerEffective as changed:
                entry.update(state='retained',reason=str(changed))
                items.append({'id':entry['id'],'status':'retained','reason':str(changed)})
            except Exception as error:
                entry['last_error']=_registration_error_diagnostic(error,self.state.clock())
                ended=end_invalid_absorption(self.state,subject)
                if ended:
                    entry.update(state='no_judgment',reason='received_model_result_invalid',receipt_key=ended['receipt_key'])
                    entry.pop('retry_at',None)
                    items.append({'id':entry['id'],'status':'no_judgment','reason':'received_model_result_invalid'})
                else:
                    entry['retry_at']=self.state.clock()+1800
                    items.append({'id':entry['id'],'status':'deferred','reason':'absorption_receipt_requires_review'})
            adoptions.save(entry)
        if selected is not None:
            # New work is consumed, but the old unresolved owner stays visible.
            return {'status':'deferred','reason':'continuation_stalled_requires_review',
                    'stage':'new_registered_work_processed_old_receipt_retained','items':items}
        with self.state.db() as db:
            cursor=db.execute("SELECT value FROM meta WHERE key='research-absorption-cursor'").fetchone()
        after=cursor[0] if cursor else ''
        candidates=sorted(registry['candidates'].values(),key=lambda c:c['id'])
        candidates=[c for c in candidates if c['id']>after]+[c for c in candidates if c['id']<=after]
        for candidate in candidates:
            if len(items)>=config['max_per_run']:
                break
            if candidate['state']!='effective' or not candidate.get('task_id'):
                continue
            signal=registry['signals'][candidate['signal_id']]['signal']
            if signal['kind']!='finalized_research':
                continue
            key='research-absorption-review:'+candidate['id']
            with self.state.db() as db:
                old=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
            if old:
                previous=json.loads(old[0])
                if previous.get('action') in ('keep','absorbed','obsolete','retained','no_judgment') or previous.get('retry_at',0)>self.state.clock():
                    continue
            subject=None
            try:
                guard('native_read')
                adopted=effective_candidate(disposition,candidate)
                info=disposition.flow.client.document_info(signal['source_key'])
                current=disposition.flow.resolve(signal['source_key'])
                if (not current['reference_eligible'] or current['content_hash']!=signal['version']
                        or info['knowledge_base_id'] not in config['research_knowledge_base_ids']):
                    with self.state.db() as db:
                        db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,canonical({'action':'obsolete'})))
                    continue
                options=[]
                for path,expected_hash in adopted.items():
                    if not path.startswith('src/'):
                        continue
                    target={'kind':'code','target_id':'framework','path':path,
                            'task_id':candidate['task_id'],'content_hash':expected_hash}
                    receipt=disposition.targets.resolve(target)
                    raw=real_path(Path(self.runtime.root)/path).read_bytes()
                    if (receipt.get('version')!=candidate['task_id'] or receipt.get('content_hash')!=expected_hash
                            or digest(raw)!=expected_hash):
                        raise TargetNoLongerEffective('target_revision_changed')
                    if len(raw)>131072:
                        continue
                    text=raw.decode('utf8')
                    options.append({'target':target,'receipt':receipt,'content':text})
                if not options:
                    continue
                subject={'kind':'research_absorption','owner':{'event_id':config['authorizing_event_id']},
                    'candidate_id':candidate['id'],'research':{'document_id':signal['source_key'],
                    'version':current['version'],'content_hash':current['content_hash'],'record':current['metadata'],
                    'content':current['content']},
                    'effective_targets':options}
                decision=model.review(subject,guard=guard)
                from .background_model import review_execution
                execution=review_execution(self.state,subject)
                row=decision.get('record',{})
                if (decision.get('decision')!='accept' or set(row)!={'action','target_index','reason','evidence',
                        'conditions_preserved','independent_value'} or row['action'] not in ('keep','absorb')):
                    raise FlowError('Invalid absorption judgment')
                if row['action']=='absorb':
                    index=row['target_index']
                    if type(index) is not int or not 0<=index<len(options):
                        raise FlowError('Absorption target not offered')
                    guard('target_read')
                    if (effective_candidate(disposition,candidate)!=adopted
                            or disposition.targets.resolve(options[index]['target'])!=options[index]['receipt']):
                        raise TargetNoLongerEffective('target_revision_changed')
                    evaluation={'outcome':'absorbed','evaluator':{'kind':'model','id':candidate['id'],
                        **({'actual_model':execution['actual_model'],'execution':execution} if execution else {})},
                        'reason':row['reason'],'evidence':row['evidence'],
                        'conditions_preserved':row['conditions_preserved'],'independent_value':row['independent_value']}
                    guard('source_read')
                    sources=allow_absorbed_sources(disposition,current['metadata'])
                    guard('prepare')
                    prepared=disposition.prepare(signal['source_key'],event_id=config['authorizing_event_id'],
                        evaluation_record=evaluation,target=options[index]['target'],disposable_sources=sources)
                    result={'action':'absorbed','operation_id':prepared['id']}
                else:
                    result={'action':'keep','reason':row['reason']}
                if execution:
                    result['execution']=execution
                with self.state.db() as db:
                    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,canonical(result)))
                items.append({'id':candidate['id'],'status':result['action']})
            except TargetNoLongerEffective as changed:
                items.append({'id':candidate['id'],'status':'retained','reason':str(changed)})
                with self.state.db() as db:
                    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,canonical({
                        'action':'retained','reason':str(changed),'task_id':candidate['task_id']})))
            except Exception:
                ended=end_invalid_absorption(self.state,subject)
                result=({'action':'no_judgment','reason':'received_model_result_invalid','receipt_key':ended['receipt_key']}
                        if ended else {'action':'deferred','retry_at':self.state.clock()+1800})
                items.append({'id':candidate['id'],'status':result['action'],
                    'reason':'received_model_result_invalid' if ended else 'absorption_receipt_requires_review'})
                with self.state.db() as db:
                    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,canonical(result)))
            finally:
                with self.state.db() as db:
                    db.execute("INSERT OR REPLACE INTO meta VALUES ('research-absorption-cursor',?)",(candidate['id'],))
        guard('advance')
        advanced=disposition.run_batch(guard=guard,limit=config['max_per_run'])
        items.extend({'id':r['id'],'status':r['state'],'reason':r.get('reason','')} for r in advanced)
        pending=disposition.pending(config['max_per_run'])
        report_system_progress(self.state,payload,stage='处理中' if pending else '本轮完成',
            completed=sum(i['status']=='completed' for i in items),total=len(items))
        return {'status':'completed','stage':'bounded_round_complete','items':items,
                'reason':'research_disposition_round_complete'}
