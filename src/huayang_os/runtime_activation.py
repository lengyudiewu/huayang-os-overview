"""Identify loaded workbench source and activate an adopted framework revision.

Reload only this project's workbench after all its background lanes are idle.
An accepted edit or HTTP 200 alone never proves that a long-lived process loaded it.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4

from .cli_executor import digest, real_path, save_json
from .flow_state import FlowState
from .knowledge_lock import writer_lock
from .locking import LockBusy
from .background_tasks import MaintenanceDrain


STAMP = 'workbench-runtime.json'
PENDING = 'RSI_ACTIVATION_PENDING'
VERIFIED = 'RSI_LIVE_VERIFIED'


class RuntimeStamp:
    """One boot snapshot; heartbeat never replaces its original source hashes."""
    def __init__(self, root, directory, *, clock=time.time):
        self.clock, self.path = clock, Path(directory) / STAMP
        root = real_path(root)
        files = sorted((root/'src/huayang_os').rglob('*.py'))
        if len(files) > 1000:
            raise ValueError('Runtime source inventory exceeds scope')
        hashes = {}
        for path in files:
            source = real_path(path)
            if root not in source.parents or source.stat().st_size > 1048576:
                raise ValueError('Runtime source inventory is not bounded')
            hashes[source.relative_to(root).as_posix()] = digest(source.read_bytes())
        self.value = {'schema_version':1, 'component':'workbench', 'boot_id':uuid4().hex,
                      'pid':os.getpid(), 'started_at':clock(), 'source_sha256':hashes}
        self.touch()

    def touch(self):
        save_json(self.path, self.value | {'heartbeat_at':self.clock(), 'running':True})

    def stop(self):
        save_json(self.path, self.value | {'heartbeat_at':self.clock(), 'running':False})


def loaded(directory, expected, *, clock=time.time):
    path = real_path(Path(directory)/STAMP)
    if not path.is_file() or path.stat().st_size > 262144:
        return False
    value = json.loads(path.read_text(encoding='utf8'))
    return bool(value.get('schema_version') == 1 and value.get('component') == 'workbench'
        and value.get('running') is True and 0 <= clock()-value.get('heartbeat_at',0) <= 90
        and all(value.get('source_sha256',{}).get(name) == version for name,version in expected.items()))


def _versions(task, repo):
    expected = task['details'].get('adoption',{}).get('files',{})
    if not expected or not set(expected) <= set(task['spec']['allowed_paths']):
        raise ValueError('Activation requires original adopted file identities')
    checked = {}
    for name,value in expected.items():
        expected_hash = value.get('after') if isinstance(value,dict) else value
        path = real_path(repo/name)
        if repo not in path.parents or not path.is_file() or digest(path.read_bytes()) != expected_hash:
            raise ValueError('Adopted source changed before activation')
        checked[name] = expected_hash
    return checked


def _sync_skills(runtime, state, task, names):
    from .native_user import NativeUserClient
    from .skill_sync import SkillSync, configured_entries
    sync = SkillSync(runtime.work_root/'skill-sync', configured_entries(runtime),
                     client=NativeUserClient(runtime,actor='rsi-reviewed-skill-adoption'))
    result = []
    for name in names:
        package, receipt = sync._package(name), sync._receipt(name)
        # Existing mirrors must still match the previous verified native revision.
        # The CLI independent review authorizes these exact newly adopted bytes.
        if receipt.get('state') in ('intent','unknown','received'):
            current = sync.reconcile(name)
        else:
            if receipt.get('state') != 'verified':
                raise ValueError('Skill has no verified previous native revision')
            current = sync.sync(name, expected_source_hash=package['source_hash'],
                expected_remote_hash=receipt['remote_hash'], reviewed=True, replace_existing=True)
        if current['source_hash'] != package['source_hash'] or current['state'] != 'verified':
            raise ValueError('Skill activation has no current byte receipt')
        result.append({'name':name,'source_hash':current['source_hash'],'remote_hash':current['remote_hash']})
    return result


def activate(runtime, queue, task_id, *, restart=None, clock=time.time):
    """Trusted host action. Returns pending while another task owns a lane."""
    from .engineering_rsi import _running
    task = queue.load(task_id)
    repo = real_path(runtime.root)
    if (real_path(task['repo']) != repo or task['spec']['target_id'] != 'framework'
            or not task['spec'].get('rsi_candidate') or task['phase'] not in ('adopted','activating','effective')
            or task['details'].get('checked') is not True or task['details'].get('reviewed') is not True):
        raise ValueError('Activation is restricted to this reviewed framework task')
    state = FlowState(runtime.work_root/'knowledge-flow')
    drain = MaintenanceDrain(state.directory, clock=clock)
    config = json.loads((runtime.work_root/'config/engineering-rsi.json').read_text(encoding='utf8'))
    paused = False
    def release_drain(token=None):
        try:
            drain.release(task_id, token)
        except LockBusy:
            pass  # A fixed lease still expires naturally after a crash/contention.
    def guard():
        nonlocal paused
        with state.db() as db:
            if not _running(db,config['authorizing_event_id']):
                paused = True
                raise LockBusy('Framework maintenance is paused')
    try:
        guard()
    except LockBusy:
        release_drain()
        raise
    try:
        expected = _versions(task,repo)
    except Exception:
        release_drain()
        raise
    modules = {name:value for name,value in expected.items() if name.startswith('src/huayang_os/') and name.endswith('.py')}
    # A workbench boot cannot attest the code loaded by the independent Windows
    # CLI owner. These controls are outside this automatic activation route.
    if any(Path(name).name.startswith(('cli_','rsi_')) or Path(name).name in
           ('engineering_rsi.py','runtime_activation.py','improvements.py','locking.py',
            'flow_state.py','knowledge_lock.py','description_maintenance.py') for name in modules):
        return {'verified':False,'status':PENDING,'reason':'host_owned_module_requires_host_activation'}
    skills = sorted({name.split('/')[2] for name in expected if name.startswith('.agents/skills/')})
    receipt_path = real_path(queue.root/'activation'/f'{task_id}.json')
    receipt_path.parent.mkdir(parents=True,exist_ok=True)
    prior = json.loads(receipt_path.read_text(encoding='utf8')) if receipt_path.is_file() else {}
    if prior and prior.get('files') != expected:
        raise ValueError('Activation receipt does not match the original adoption')
    if skills:
        guard()
        try:
            skill_receipts = _sync_skills(runtime,state,task,skills)
        except Exception:
            release_drain()
            raise
    else:
        skill_receipts = []
    if not modules or loaded(queue.root,modules,clock=clock):
        release_drain()
        save_json(receipt_path,{'state':'verified','files':expected,'skill_receipts':skill_receipts,'verified_at':clock()})
        return {'verified':True,'status':VERIFIED}
    if prior.get('state') in ('reload_intent','reload_unconfirmed'):
        # Original service action may have happened. Never repeat it just because
        # the new process has not produced its load receipt yet.
        release_drain()
        return {'verified':False,'status':PENDING,'reason':'original_reload_receipt_pending'}
    try:
        lease = drain.acquire(task_id)
    except LockBusy:
        return {'verified':False,'status':PENDING,'reason':'independent_activation_drain_owned'}
    try:
        with ExitStack() as stack:
            stack.enter_context(writer_lock(state.directory/'system-scheduler.lock'))
            directories = [state.directory/'background']
            queues = state.directory/'system-queues'
            if queues.is_dir():
                directories += sorted(p for p in queues.iterdir() if p.is_dir())
            if len(directories)>16:
                raise ValueError('Unexpected system lane scope')
            for directory in directories:
                stack.enter_context(writer_lock(real_path(directory)/'background-tasks.lock'))
            stack.enter_context(writer_lock(state.directory/'writer.lock'))
            guard()
            _versions(task,repo)
            current_lease = drain.active()
            if not current_lease or current_lease['task_id'] != task_id or current_lease['token'] != lease['token']:
                raise LockBusy('Activation drain lease expired')
            save_json(receipt_path,{'state':'reload_intent','files':expected,'created_at':clock()})
            if restart is None:
                command=['C:/Program Files/PowerShell/7/pwsh.exe','-NoProfile','-File',
                         str(repo/'tools/core.ps1'),'-Action','Restart','-RestartService','workbench']
                result=subprocess.run(command,capture_output=True,timeout=90,check=False,
                    creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                success=result.returncode==0
            else:
                success=restart()
            save_json(receipt_path,{'state':'reload_unconfirmed','files':expected,
                'command_succeeded':success,'updated_at':clock()})
    except LockBusy:
        if paused:
            release_drain(lease['token'])
        # Keep the SAME fixed lease while already-sent handlers finish. Releasing
        # it here would let the next pending batch win the lock forever.
        return {'verified':False,'status':PENDING,'reason':'framework_maintenance_paused' if paused else 'independent_tasks_still_active'}
    except Exception:
        release_drain(lease['token'])
        raise
    release_drain(lease['token'])
    if loaded(queue.root,modules,clock=clock):
        save_json(receipt_path,{'state':'verified','files':expected,'skill_receipts':skill_receipts,'verified_at':clock()})
        return {'verified':True,'status':VERIFIED}
    return {'verified':False,'status':PENDING,'reason':'waiting_for_loaded_revision'}
