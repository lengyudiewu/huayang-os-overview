"""One bounded feedback lane inside the existing host CLI service."""
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import threading
import time
from datetime import datetime,timezone,timedelta

from . import hook_inbox
from .background_tasks import MaintenanceDrain
from .cli_executor import real_path,digest,save_json,QueueAdmissionNotSent,QueueAdmissionConfigChanged
from .cli_worker import MaintenancePaused,WorkerStopRequested
from .engineering_rsi import _running
from .feedback_fallback import FeedbackFallback
from .feedback_cli import FeedbackCLI,classifier_config
from .feedback_validation import prepare,metadata,blocks
from .flow_state import FlowState,fingerprint,canonical
from .knowledge_lock import writer_lock
from .locking import LockBusy
from .skill_packages import build_package
from .skill_sync import SkillSync,configured_entries
from .native_user import NativeUserClient,NativeWriteNotSent

# Match the workbench runtime stamp's source projection, without replacing its
# separate process receipt. Include the shared CLI diagnostic classifier.
_HOST_SOURCE = Path(__file__).resolve().parent
_HOST_RUNTIME = {'schema_version':1, 'component':'feedback-host', 'pid':os.getpid(),
    'started_at':time.time(), 'source_sha256':{
        'src/huayang_os/'+name:digest((_HOST_SOURCE/name).read_bytes())
        for name in ('feedback_host.py','feedback_fallback.py','feedback_cli.py','hook_inbox.py','knowledge_lock.py','cli_diagnostics.py')}}
_DRAIN_RESULTS = {'busy','idle','processed'}
_DRAIN_ITEM_STATES = {'recorded','conflict','waiting_database','waiting_session','waiting_receipt','needs_review'}
_ERROR_TYPE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,79}')


def _error_types(items):
    codes = (row.get('error_type') for row in items)
    return list(dict.fromkeys(code for code in codes if isinstance(code, str) and _ERROR_TYPE.fullmatch(code)))[:3]


class FeedbackNativeClient(NativeUserClient):
    """Private transport instance; guard again after native identity reads."""
    def __init__(self,runtime,*,guard,credential_id='weknora-owner'):
        self.feedback_guard=guard
        super().__init__(runtime,actor='feedback-reviewed-skill-adoption',credential_id=credential_id)

    def _send(self,path,*,mutation=False,**kwargs):
        try:self.feedback_guard()
        except (MaintenancePaused,WorkerStopRequested):
            if mutation:raise NativeWriteNotSent('Feedback native mutation stopped before sending') from None
            raise
        return super()._send(path,mutation=mutation,**kwargs)

class FeedbackHost:
    def __init__(self,worker,*,runtime=None,state=None,classifier=None,synchronizer=None,native_credential_id='weknora-owner'):
        if not isinstance(native_credential_id,str) or not native_credential_id or len(native_credential_id)>200:raise ValueError('Invalid feedback native credential reference')
        self.native_credential_id=native_credential_id
        self.worker=worker;bridge=worker.config.get('feedback_bridge',{})
        required={'enabled','policy_file','policy_sha256','flow_state_dir','framework_root'}
        if not isinstance(bridge,dict) or set(bridge)!=required or bridge['enabled'] is not True:raise ValueError('Feedback bridge requires an explicit frozen host configuration')
        self.policy_path=real_path(bridge['policy_file']);self.policy_hash=bridge['policy_sha256']
        if not self.policy_path.is_file() or self.policy_path.stat().st_size>65536 or digest(self.policy_path.read_bytes())!=self.policy_hash:raise ValueError('Feedback host policy fingerprint mismatch')
        self.policy=json.loads(self.policy_path.read_text(encoding='utf8'))
        fields={'schema_version','policy_id','authorizing_event_id','since_created','poll_seconds','global_agents_path','targets'}
        if set(self.policy)!=fields or self.policy['schema_version']!=1 or not isinstance(self.policy['targets'],dict) or not 1<=len(self.policy['targets'])<=20 or not 5<=self.policy['poll_seconds']<=60:raise ValueError('Invalid feedback host policy')
        if runtime is None:
            from .config import RuntimeConfig
            runtime=RuntimeConfig.load(real_path(bridge['framework_root']))
        self.runtime=runtime;self.state=state or FlowState(real_path(bridge['flow_state_dir']))
        if real_path(self.state.directory)!=real_path(bridge['flow_state_dir']):raise ValueError('Feedback state root differs from authorized bridge')
        entries=runtime.knowledge_skill_entries() if hasattr(runtime,'knowledge_skill_entries') else configured_entries(runtime)
        self.entries={entry['name']:entry for entry in entries};self.stop=threading.Event();self.thread=None
        self.health_lock=threading.Lock();self.health={'phase':'starting','last_states':[]}
        self._activation_drain=MaintenanceDrain(self.state.directory)
        self._round_lock=self.worker.queue.root/'feedback-round.lock'
        self.synchronizer=synchronizer
        self.classifier=classifier or FeedbackCLI(worker.queue.root/'feedback-native',classifier_config(worker.config),guard=self.guard,cancel_event=self.stop,runtime=runtime)
        self._register()
        self.touch('starting')

    def touch(self,phase=None,*,states=None,error_type=None,error_types=None,hook_drain=None,lease=None):
        """Local health only; the existing worker pulse refreshes this in flight."""
        with self.health_lock:
            if phase is not None:
                self.health['phase']=phase
                self.health.pop('error_type',None)
                self.health.pop('drain_lease',None)
            if error_type is not None:self.health['error_type']=error_type
            if states is not None:self.health['last_states']=list(states[:3])
            if error_types is not None:self.health['last_error_types']=list(error_types[:3])
            if hook_drain is not None:self.health['hook_drain']=hook_drain
            if lease is not None:self.health['drain_lease']={key:lease[key] for key in ('task_id','token','expires_at')}
            value=self.health|{'worker_id':self.worker.worker_id,'heartbeat_at':time.time(),
                'thread_alive':bool(self.thread and self.thread.is_alive()),'policy_id':self.policy['policy_id'],
                'runtime':_HOST_RUNTIME}
            try:
                save_json(self.worker.queue.root/'feedback-host-status.json',value)
            except OSError:
                pass  # The next pulse republishes this state. Operation receipts are separate.
            return value

    def _register(self):
        self.registered={}
        relocated=None;block_sets=[]
        for identifier,target in self.policy['targets'].items():
            if not isinstance(identifier,str) or not identifier or not isinstance(target,dict):raise ValueError('Invalid feedback target identity')
            kind=target.get('kind');common={'kind','queue_repository','description','sync_names'}
            if kind=='skill':
                if set(target)!=common|{'skill_name'} or target['skill_name']=='huayang-global-rules':raise ValueError('Skill target outside explicit maintenance scope')
                entry=self.entries.get(target['skill_name'])
                if not entry:raise ValueError('Skill target is not a configured canonical source')
                root=real_path(entry['source_root']);path='SKILL.md'
                if metadata((root/path).read_bytes())['name']!=target['skill_name']:raise ValueError('Canonical skill identity mismatch')
                if target['sync_names']!=[target['skill_name']]:raise ValueError('Skill must sync its original same-name package')
            elif kind=='rule':
                if set(target)!=common|{'allowed_blocks','snapshot_skill','dependencies'} or target['snapshot_skill']!='huayang-global-rules':raise ValueError('Rule requires fixed existing backup and dependencies')
                agents=real_path(self.policy['global_agents_path'])
                if agents.name!='AGENTS.md':raise ValueError('Global rule target requires its exact AGENTS file')
                original=(self.worker.queue.feedback_rules_baseline(agents)
                          if target['queue_repository']=='feedback-global-rules' else agents)
                if not original.is_file() or original.stat().st_size>1048576:raise ValueError('Global rule target requires its exact AGENTS file')
                root,path=agents.parent,agents.name;blocks(original.read_bytes(),target['allowed_blocks'])
                if target['snapshot_skill'] not in self.entries:raise ValueError('Global rule backup is not configured')
                if not isinstance(target['dependencies'],list) or len(target['dependencies'])>3:raise ValueError('Rule dependencies must be explicitly bounded')
            else:raise ValueError('Unsupported feedback carrier')
            repository=self.worker.queue.repositories.get(target['queue_repository'])
            physical=None
            if repository and real_path(repository)!=root and kind=='rule' and target['queue_repository']=='feedback-global-rules':
                if relocated not in (None,agents):raise ValueError('Only one relocated global rules file may be bound')
                physical=agents
                relocated=physical;block_sets.append(target['allowed_blocks'])
            elif not repository or real_path(repository)!=root:raise ValueError('Feedback queue repository differs from canonical source')
            if not isinstance(target['sync_names'],list) or not 1<=len(target['sync_names'])<=4 or any(n not in self.entries for n in target['sync_names']):raise ValueError('Feedback sync names outside existing native skills')
            self.registered[identifier]={'root':str(root),'path':path,'target':dict(target)}
            if physical:self.registered[identifier]['physical_source']=str(physical)
        for value in self.registered.values():
            target=value['target']
            if target['kind']=='rule':
                deps=[self.registered.get(name) for name in target['dependencies']]
                if any(not item or item['target']['kind']!='skill' for item in deps):raise ValueError('Rule dependency is not an existing skill target')
                if set(target['sync_names'])!={target['snapshot_skill'],*[item['target']['skill_name'] for item in deps]}:raise ValueError('Every specialized rule sync needs its own reviewed dependency task')
        if relocated is not None:self.worker.queue.bind_feedback_rules(relocated,block_sets)

    def guard(self):
        if self.stop.is_set() or self.worker.stop_requested():raise WorkerStopRequested('worker_stop_requested')
        if digest(self.policy_path.read_bytes())!=self.policy_hash:raise MaintenancePaused('feedback_policy_changed')
        with self.state.db() as db:
            if not _running(db,self.policy['authorizing_event_id']):raise MaintenancePaused('background_maintenance_paused')

    def guard_feedback_event(self, event_id):
        with self.state.db() as db:
            if not _running(db, event_id):
                raise MaintenancePaused('feedback_event_paused')

    def guard_task(self,root=None):
        task_id=Path(root).name if root is not None else self.worker._daemon_task_id
        if task_id:
            try:task=self.worker.queue.load(task_id)
            except (KeyError,ValueError):return
            if not task['spec']['request_id'].startswith(('feedback-','feedbackdep-')):return
        self.guard()  # A recovery context with no task identity fails closed.

    def targets(self):
        result={}
        for identifier,item in self.registered.items():
            path=real_path(Path(item['root'])/item['path']);target=item['target']
            result[identifier]={'kind':target['kind'],'policy_id':self.policy['policy_id']+':'+identifier,'root':item['root'],'allowed_paths':[item['path']],
                'expected_hashes':{item['path']:digest(path.read_bytes())},'description':target['description']}
            if 'physical_source' in item:result[identifier]['physical_source']=item['physical_source']
        return result

    def _existing(self,request_id):
        with self.worker.queue.connect() as db:row=db.execute('SELECT id FROM tasks WHERE request_id=?',(request_id,)).fetchone()
        return self.worker.queue.load(row[0]) if row else None

    def _task(self,request,identifier,request_id,objective,*,recover=False):
        item=self.registered[identifier];target=item['target'];task=self._existing(request_id)
        if task is None:
            admission=self.worker.queue.root/'feedback-admissions'/(fingerprint(request_id)+'.json')
            binding=fingerprint(canonical([request,identifier,request_id,objective]))
            prior=None
            if admission.is_file() and admission.stat().st_size<=16384:
                prior=json.loads(admission.read_text(encoding='utf8'))
            proven=(isinstance(prior,dict) and prior.get('state')=='not_sent'
                    and prior.get('reason')=='queue_begin_not_admitted' and prior.get('binding')==binding)
            config_retry=(isinstance(prior,dict) and prior.get('state')=='not_sent'
                    and prior.get('reason')=='queue_config_changed_not_admitted' and prior.get('binding')==binding)
            if recover and not (proven or config_retry):return None
            self.guard();root=real_path(item['root']);path=item['path']
            if identifier==request['target_id'] and (request['target_root']!=str(root) or request['allowed_paths']!=[path] or request['expected_hashes']!={path:digest((root/path).read_bytes())}):raise ValueError('Feedback original source version changed')
            checks=prepare(self.worker.queue.root,request_id,root,path,kind=target['kind'],skill_name=target.get('skill_name'),allowed_blocks=target.get('allowed_blocks'))
            specification={'request_id':request_id,'target_id':target['queue_repository'],'route':'bounded_edit','objective':objective,'allowed_paths':[path],'improvement_spec':checks}
            if config_retry:
                rejected=specification|({'native_execution':prior['native_execution']} if prior.get('native_execution') is not None else {})
                if prior.get('spec_sha256')!=digest(canonical(rejected).encode('utf8')):
                    raise ValueError('Rejected feedback admission contract changed')
            original=(self.worker.restore_admission(specification,path=admission,binding=binding) if proven else None)
            execution=(self.worker.prepare_admission(specification,native_execution=original) if proven
                       else self.worker.prepare_admission(specification))
            specification_hash=digest(canonical(specification|({'native_execution':execution} if execution is not None else {})).encode('utf8'))
            if proven and prior.get('spec_sha256')!=specification_hash:raise ValueError('Original feedback admission contract changed')
            admission.parent.mkdir(exist_ok=True)
            intent={'state':'intent','binding':binding,'spec_sha256':specification_hash}
            if execution is not None:intent['native_execution']=execution
            # Consume any earlier not-sent proof before another admission attempt.
            # A crash or unproven exception after this point remains unknown.
            save_json(admission,intent)
            try:row=self.worker.submit(specification,native_execution=original if proven else execution)
            except (QueueAdmissionNotSent,QueueAdmissionConfigChanged) as exc:
                if exc.request_id!=request_id or exc.spec_sha256!=specification_hash:raise ValueError('Feedback admission proof mismatch') from None
                reason=('queue_config_changed_not_admitted' if isinstance(exc,QueueAdmissionConfigChanged)
                        else 'queue_begin_not_admitted')
                save_json(admission,intent|{'state':'not_sent','reason':reason})
                raise
            save_json(admission,intent|{'state':'queued','task_id':row['id']})
            task=self.worker.queue.load(row['id'])
        expected=self.worker.queue.repositories.get(target['queue_repository'])
        if real_path(task['repo'])!=real_path(expected) or task['spec']['target_id']!=target['queue_repository'] or task['spec']['allowed_paths']!=[item['path']]:raise ValueError('Original feedback task scope mismatch')
        if 'physical_source' in item and (task['details'].get('feedback_rules_source')!=item['physical_source']
                or self.worker.queue.task_source(task,item['path'])!=Path(item['physical_source'])):
            raise ValueError('Original feedback task has no matching frozen physical source')
        return task

    def _adopted(self,task):
        if task['phase'] not in {'adopted','effective'} or task['details'].get('checked') is not True or task['details'].get('reviewed') is not True:return None
        files=task['details'].get('adoption',{}).get('files',{})
        if set(files)!=set(task['spec']['allowed_paths']):return None
        for name,expected in files.items():
            source=self.worker.queue.task_source(task,name)
            if not source.is_file() or digest(source.read_bytes())!=expected:raise ValueError('Reviewed adopted feedback bytes changed')
        return files

    def _backup(self,task,request,target):
        self.guard();source=self.worker.queue.task_source(task,task['spec']['allowed_paths'][0]);content=source.read_bytes()
        entry=self.entries[target['snapshot_skill']];root=real_path(entry['source_root']);snapshot=real_path(root/'references/AGENTS.md');meta=real_path(root/'references/snapshot.json')
        receipt=self.worker.queue.root/'feedback-backups'/(request['request_id']+'.json');receipt.parent.mkdir(exist_ok=True)
        with writer_lock(self.worker.queue.root/'feedback-backups'/'snapshot.lock'):
            if receipt.exists():record=json.loads(receipt.read_text(encoding='utf8'))
            else:
                value=json.loads(meta.read_text(encoding='utf8'));files=[row for row in value.get('files',[]) if row.get('path')=='references/AGENTS.md']
                if value.get('schema_version')!=1 or value.get('rule_id')!='global/global-rules-backup' or value.get('skill')!='huayang-global-rules' or len(files)!=1 or files[0].get('sha256')!=digest(snapshot.read_bytes()) or files[0].get('bytes')!=snapshot.stat().st_size:raise ValueError('Original global rule snapshot identity/hash mismatch')
                files[0].update(sha256=digest(content),bytes=len(content));value['source_path']=str(source);value['snapshot_date']=datetime.now(timezone(timedelta(hours=8))).date().isoformat()
                generated=canonical(value).encode('utf8')
                record={'state':'intent','source_sha256':digest(content),'before':{'AGENTS':digest(snapshot.read_bytes()),'metadata':digest(meta.read_bytes())},'after':{'AGENTS':digest(content),'metadata':digest(generated)},'metadata':value}
                save_json(receipt,record)
            if digest(content)!=record['source_sha256']:raise ValueError('Original reviewed global rule changed during backup recovery')
            for label,path,raw in [('AGENTS',snapshot,content),('metadata',meta,canonical(record['metadata']).encode('utf8'))]:
                self.guard();actual=digest(path.read_bytes())
                if actual==record['after'][label]:continue
                if actual!=record['before'][label]:raise ValueError('Global rule snapshot changed by another writer')
                temporary=path.with_name(path.name+'.feedback-'+fingerprint(request['request_id'])+'.tmp')
                if temporary.exists() and temporary.read_bytes()!=raw:raise ValueError('Original generated backup bytes changed')
                if not temporary.exists():temporary.write_bytes(raw)
                temporary.replace(path)
                if digest(path.read_bytes())!=record['after'][label]:raise ValueError('Generated rule backup readback mismatch')
            save_json(receipt,record|{'state':'verified'})

    @staticmethod
    def _verified_package_receipt(package,receipt):
        files=[{'path':path,'sha256':digest(raw),'bytes':len(raw)} for path,raw in sorted(package['files'].items())]
        return (receipt.get('state')=='verified' and receipt.get('name')==package['name']
            and receipt.get('source_hash')==package['source_hash'] and receipt.get('source_root')==package['source_root']
            and receipt.get('files')==files and isinstance(receipt.get('verified_at'),str) and bool(receipt['verified_at'])
            and all(isinstance(receipt.get(key),str) and receipt[key] for key in ('catalog_id','remote_hash')))

    def _sync_one(self,name,*,client=None):
        # Same reviewed SkillSync protocol as runtime_activation._sync_skills,
        # using a private guarded transport for this feedback lane only.
        self.guard()
        sync=SkillSync(self.runtime.work_root/'skill-sync',list(self.entries.values()),
            client=client or FeedbackNativeClient(self.runtime,guard=self.guard,credential_id=self.native_credential_id))
        package,receipt=sync._package(name),sync._receipt(name)
        if self._verified_package_receipt(package,receipt):
            # A prior complete byte readback stays valid at the same immutable
            # native bundle. Recheck current source/receipt under its own gate,
            # then read the catalog once; never turn received/unknown into proof.
            with writer_lock(sync.directory/'writer.lock'):
                self.guard();package,receipt=sync._package(name),sync._receipt(name)
                if self._verified_package_receipt(package,receipt):
                    row=sync._catalog().get(name)
                    self.guard()
                    if row and row['id']==receipt['catalog_id'] and row['bundle_sha256']==receipt['remote_hash']:
                        return receipt
        if receipt.get('state') in ('intent','unknown','received'):current=sync.reconcile(name)
        else:
            if receipt.get('state')=='not_sent':
                if receipt.get('source_hash')!=package['source_hash'] or receipt.get('name')!=name or not receipt.get('previous_id') or not receipt.get('previous_hash'):raise ValueError('Original not-sent skill scope/version unavailable')
                previous=receipt['previous_hash']
            elif receipt.get('state')=='verified':previous=receipt['remote_hash']
            else:raise ValueError('Skill has no verified previous native revision')
            current=sync.sync(name,expected_source_hash=package['source_hash'],expected_remote_hash=previous,reviewed=True,replace_existing=True)
        if current.get('source_hash')!=package['source_hash'] or current.get('state')!='verified':raise ValueError('Feedback native skill byte receipt missing')
        return current

    def consume(self,request,*,recover=False):
        self.guard();identifier=request.get('target_id');item=self.registered.get(identifier)
        if not item or request['policy_id']!=self.policy['policy_id']+':'+identifier or request['kind']!=item['target']['kind']:raise ValueError('Feedback request not in frozen host policy')
        with writer_lock(self.worker.queue.root/'feedback-consume.lock'):
            try:task=self._task(request,identifier,request['request_id'],request['objective'],recover=recover)
            except (QueueAdmissionNotSent,QueueAdmissionConfigChanged) as exc:
                if exc.request_id!=request['request_id']:raise ValueError('Feedback admission identity mismatch') from None
                return {'state':'not_sent','admission_receipt':{'reason':'queue_begin_not_admitted','request_id':exc.request_id,'spec_sha256':exc.spec_sha256}}
            if task is None:return {'state':'unknown','reason':'original_host_queue_receipt_missing'}
            if task['phase'] in {'failed','conflict','unsupported_route','cancelled'}:return {'state':'rejected','task_id':task['id']}
            adopted=self._adopted(task)
            if adopted is None:return {'state':'unknown' if task['phase']=='unknown' else 'pending','task_id':task['id']}
            target=item['target'];dependencies=[]
            if target['kind']=='rule':
                content=self.worker.queue.task_source(task,item['path']).read_bytes();selected=b'\n'.join(content[a:b] for a,b,_ in blocks(content,target['allowed_blocks'])).decode('utf8')
                objective=request['objective']+'\nAlign only this existing skill with the following independently reviewed global rule; preserve its other safeguards:\n'+selected
                if len(objective)>16000:raise ValueError('Reviewed rule context exceeds bounded dependency objective')
                for dep in target['dependencies']:
                    rid='feedbackdep-'+fingerprint(canonical([request['request_id'],dep]))
                    dependency=self._task(request,dep,rid,objective)
                    if dependency['phase'] in {'failed','conflict','unsupported_route','cancelled'}:return {'state':'rejected','task_id':dependency['id']}
                    if not self._adopted(dependency):return {'state':'pending','task_id':dependency['id']}
                    dependencies.append(dependency)
                self._backup(task,request,target)
            sync=SkillSync(self.runtime.work_root/'skill-sync',list(self.entries.values()))
            receipts=[]
            for name in target['sync_names']:
                self.guard()
                if self.synchronizer is None:
                    self._sync_one(name)
                else:self.synchronizer(self.runtime,self.state,task,[name])
                package,current=sync._package(name),sync._receipt(name)
                if current.get('state')!='verified' or current.get('source_hash')!=package['source_hash'] or not current.get('catalog_id'):raise ValueError('Native skill readback is not current and verified')
                receipts.append({k:current[k] for k in ('state','name','catalog_id','source_hash')})
            self.guard();self._adopted(task)
            for dependency in dependencies:self._adopted(dependency)
            for finished in [task,*dependencies]:
                self.worker.queue.update(finished['id'],'effective',activation_verified=True,feedback_synced=True,
                    cleanup=finished['details'].get('cleanup') or {'status':'pending','retry_after':time.time()})
            primary=target.get('skill_name',target.get('snapshot_skill'))
            return {'state':'verified','reviewed':True,'adopted_hashes':adopted,'sync_receipt':next(row for row in receipts if row['name']==primary),'sync_receipts':receipts,'task_id':task['id']}

    def run_once(self):
        # The operator can hold this same lock through supervisor shutdown to
        # prove that no feedback round is in flight. Keep the short lease lock
        # out of the work itself so lease publication never interrupts a round.
        with ExitStack() as locks:
            try:
                locks.enter_context(writer_lock(self._round_lock))
            except LockBusy:
                lease=self._activation_drain.active()
                self.touch('draining' if lease else 'waiting_round_gate',lease=lease,error_type='LockBusy')
                return {'items':[]}
            try:
                with writer_lock(self._activation_drain.lock):
                    lease=self._activation_drain.active()
            except LockBusy:
                self.touch('waiting_drain_gate',error_type='LockBusy')
                return {'items':[]}
            if lease:
                self.touch('draining',lease=lease)
                return {'items':[]}
            self.guard()
            self.touch('reading_hooks')
            hook_items = []
            deadline = time.monotonic() + 2
            for _ in range(4):
                hooks = hook_inbox.drain(self.state, limit=100)
                page = hooks['items']
                hook_items.extend(page)
                if (len(page) < 100 or any(row['state'] != 'recorded' for row in page)
                        or time.monotonic() >= deadline or self._activation_drain.active()):
                    break
                self.guard()
            counts=Counter(row['state'] for row in hook_items if row.get('state') in _DRAIN_ITEM_STATES)
            drain_state = 'processed' if hook_items and hooks.get('state') == 'idle' else hooks.get('state')
            hook_summary={'state':drain_state if drain_state in _DRAIN_RESULTS else 'needs_review',
                'counts':dict(counts),'error_types':_error_types(hook_items)}
            self.touch('running',hook_drain=hook_summary)
            consumer=FeedbackFallback(self.state,self.classifier,targets=self.targets(),
                knowledge_config=self.runtime.knowledge_config(),maintenance_consumer=self.consume,
                guard=self.guard,event_guard=self.guard_feedback_event,since_created=self.policy['since_created'])
            result=consumer.run_ready(limit=3)
            items=result['items'][:3]
            lease=self._activation_drain.active()
            self.touch('draining' if lease else 'idle',states=[row['state'] for row in items],
                error_types=_error_types(items),lease=lease)
            return result

    def start(self):
        if self.thread and self.thread.is_alive():return
        self.thread=threading.Thread(target=self._loop,name='huayang-feedback',daemon=True);self.thread.start()

    def _loop(self):
        while not self.stop.is_set() and not self.worker.stop.is_set():
            try:self.run_once()
            except WorkerStopRequested:break
            except MaintenancePaused:self.touch('paused')
            except LockBusy:self.touch('waiting_database',error_type='LockBusy')
            except Exception as exc:
                self.touch('needs_review',error_type=type(exc).__name__)
            self.stop.wait(self.policy['poll_seconds'])

    def close(self):
        self.touch('stopping')
        self.stop.set()
        if self.thread:self.thread.join(timeout=60)
        if self.thread and self.thread.is_alive():
            self.touch('needs_review');raise RuntimeError('Feedback thread has not finished its original operation')
        self.touch('stopped')
