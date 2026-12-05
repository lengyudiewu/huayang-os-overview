"""End expired feedback consumers while retaining exact original receipts."""

from contextlib import ExitStack
from copy import copy
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import time

from .cli_executor import ACTIVE, digest, real_path
from .cli_worker import validate_native_receipts
from .feedback_cli import FeedbackCLI, SCHEMA, process_running
from .flow_state import DAY, canonical, fingerprint, redact
from .knowledge_lock import writer_lock
from .locking import LockBusy
from .turn_completion import ended_turn_sql


PREFIX = 'feedback-fallback-ended:v2:'
STATES = frozenset(('unknown', 'not_sent', 'maintenance_unknown'))
_REQUEST_FIELDS = {'id','session','turn','excerpt','targets','knowledge_base_ids','input_hash'}
# The older send-intent format had no host identity. Only this independently
# verified local Windows attempt may use a subsequent reboot as exit evidence.
_LOCAL_WINDOWS_INTENT = ('evt-bd1c7fa5d82732d0937cd125ec4c1bf5',
    '33b0bc3e5d8a572e7c9ee02136a748fc8e638135a7e5642cbc32d2f2a87aeb1d',
    '36ebe4aab5be8b39b52a56f8e88397217d5abe9a1c73aab6dca0a176e4a814b5',
    'efe0815224ad2db6c59de1d3745a4117fe59552b70de69fd0db690e87d086c32')


def _hash(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def _read(path, *, maximum=16384):
    if not path.exists() and not path.is_symlink():
        return None
    status = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(status.st_mode)
            or getattr(status, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not 0 < status.st_size <= maximum):
        raise ValueError('invalid feedback evidence file')
    value = json.loads(path.read_text(encoding='utf8'))
    if not isinstance(value, dict):
        raise ValueError('invalid feedback evidence')
    return value


def _expired(event, now):
    return (event.get('kind') == 'UserPromptSubmit' and event.get('state') == 'captured'
            and event.get('evidence_complete') == 1 and event.get('excerpt') == ''
            and type(event.get('updated')) in (int, float) and event['updated'] < now - 7 * DAY)


def _windows_boot_time():
    if os.name != 'nt':
        return None
    import ctypes
    import struct

    # SystemTimeOfDayInformation begins with BootTime and CurrentTime in
    # Windows FILETIME units. Require the expected response and live clock.
    raw, length = ctypes.create_string_buffer(48), ctypes.c_ulong()
    query = ctypes.WinDLL('ntdll').NtQuerySystemInformation
    query.argtypes = [ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,ctypes.POINTER(ctypes.c_ulong)]
    query.restype = ctypes.c_long
    if query(3,raw,ctypes.sizeof(raw),ctypes.byref(length)) != 0 or length.value != ctypes.sizeof(raw):
        return None
    boot, current = (ticks/1e7-11644473600 for ticks in struct.unpack_from('<qq',raw.raw))
    if 0 < boot < current and abs(current-time.time()) < 2:
        return boot
    return None


def _windows_fixed_root(path):
    if os.name != 'nt':
        return False
    import ctypes

    drive = PureWindowsPath(path).drive.removeprefix('\\\\?\\')
    if not re.fullmatch('[A-Za-z]:',drive):
        return False
    drive_type = ctypes.WinDLL('kernel32').GetDriveTypeW
    drive_type.argtypes, drive_type.restype = [ctypes.c_wchar_p],ctypes.c_uint
    return drive_type(drive+'\\') == 3  # DRIVE_FIXED


def _windows_file_times(path):
    attributes = path.lstat()
    return {'created':getattr(attributes,'st_birthtime',None),'modified':attributes.st_mtime}


def _reboot_valid(reboot,event_id,input_hash,ended):
    try:
        request, binding, intent = (reboot[name] for name in ('request','binding','intent'))
        boot, frozen = reboot['boot_at'],reboot['binding_created_at']
        times = (request['created'],request['modified'],binding['created'],binding['modified'],
                 intent['created'],intent['modified'],boot,frozen)
        return (all(type(value) in (int,float) and math.isfinite(value) and value > 0 for value in times)
                and (event_id,input_hash,reboot['intent_file_sha256'],reboot['binding_sha256']) == _LOCAL_WINDOWS_INTENT
                and reboot['platform'] == 'win32' and reboot['source'] == 'local_windows_system_boot'
                and all(value['created'] <= value['modified'] < boot for value in (request,binding,intent))
                and request['modified'] <= frozen <= binding['modified'] <= intent['modified'] < boot <= ended)
    except (KeyError,TypeError):
        return False


def _windows_reboot_proof(classifier,folder,original,started):
    if 'pid' in started or (original['id'],original['input_hash']) != _LOCAL_WINDOWS_INTENT[:2]:
        return None
    intent_path, binding_path = folder/'classify-started.json',folder/'classify-execution.json'
    intent_sha = digest(intent_path.read_bytes())
    if intent_sha != _LOCAL_WINDOWS_INTENT[2]:
        return None
    execution = _read(binding_path,maximum=65536)
    if not execution or execution != classifier._execution_record(folder,original):
        return None
    binding, reference = execution['binding'],execution['execution_binding']
    if (reference['sha256'] != _LOCAL_WINDOWS_INTENT[3] or binding['transport'] != 'codex_cli'
            or binding['role'] != 'feedback_classify'
            or binding['profile_snapshot']['connection']['auth_mode'] != 'existing_codex_account'
            or not _windows_fixed_root(folder) or not _windows_fixed_root(binding['native_context']['executable'])):
        return None
    validate_native_receipts(binding,reference,(started,))
    boot = _windows_boot_time()
    if boot is None:
        return None
    proof = {'platform':'win32','source':'local_windows_system_boot','boot_at':boot,
        'request':_windows_file_times(folder/'request.json'),'binding':_windows_file_times(binding_path),
        'intent':_windows_file_times(intent_path),'binding_created_at':binding['created_at'],
        'intent_file_sha256':intent_sha,'binding_sha256':reference['sha256']}
    return proof if _reboot_valid(proof,original['id'],original['input_hash'],time.time()) else None


def audit_valid(audit, record, now):
    try:
        if record.get('retry_pending'):
            return False
        if isinstance(audit,str):
            audit = json.loads(audit)
        proof = audit['proof']
        classified = proof['classifier']
        consumer = proof['consumer']
        updated, ended = proof['event_updated'], audit['ended_at']
        scope = consumer['scope']
        activity = classified['activity']
        started, exited = classified['started_sha256'], classified['exit_sha256']
        preparation = classified.get('preparation_sha256')
        if (type(updated) not in (int,float) or not math.isfinite(updated)
                or type(ended) not in (int,float) or not math.isfinite(ended)
                or not 0 < updated < ended - 7 * DAY or ended > now
                or not _hash(record['input_hash']) or classified['request_sha256'] != record['input_hash']
                or classified['mode'] != 'original_attempt_locked'
                or type(classified['output_present']) is not bool
                or preparation is not None and (activity != 'before_send_intent' or not _hash(preparation))
                or not ((activity == 'before_send_intent' and started is None and exited is None)
                        or (activity == 'original_exit' and _hash(started) and _hash(exited))
                        or (activity == 'original_pid_ended' and _hash(started) and exited is None)
                        or (activity == 'original_windows_host_reboot' and _hash(started) and exited is None
                            and record['state'] == 'unknown' and _reboot_valid(
                                classified['reboot'],record['event_id'],record['input_hash'],ended)))):
            return False
        if record['state'] == 'maintenance_unknown':
            if (not classified['output_present'] or activity != 'original_exit'
                    or classified['decision_sha256'] != fingerprint(canonical(record['decision']))
                    or classified['binding_sha256'] is not None and not _hash(classified['binding_sha256'])
                    or scope not in ('original_task_unavailable_source_changed','reviewed_adoption_source_changed')
                    or not _hash(consumer.get('request_sha256'))):
                return False
        elif scope != 'expired_classification' or classified['output_present']:
            return False
        return (audit['schema_version'] == 2 and type(audit['schema_version']) is int
                and audit['disposition'] == 'no_judgment_no_disposal' and audit['replay_policy'] == 'no_resend'
                and audit['outcome'] == record['state'] in STATES and proof['event_id'] == record['event_id']
                and proof['input_sha256'] == record['input_hash']
                and proof['record_sha256'] == fingerprint(canonical(record))
                and audit['proof_sha256'] == fingerprint(canonical(proof)))
    except (TypeError, KeyError, ValueError):
        return False


def projection(event_id, record):
    return {'event_id':event_id,'state':'ended_expired_feedback','outcome':record['state'],
            'reason':'original_feedback_consumer_ended_no_resend'}


def _classifier_proof(classifier, folder, event, input_hash, *, maintenance=None, decision=None, allow_reboot=False):
    original = _read(folder/'request.json')
    if (not original or set(original) != _REQUEST_FIELDS or original['input_hash'] != input_hash
            or any(original[k] != event[k] for k in ('id','session','turn'))
            or fingerprint(canonical({k:v for k,v in original.items() if k != 'input_hash'})) != input_hash):
        return None
    excerpt = original['excerpt']
    if (not isinstance(excerpt,str) or not excerpt.strip() or len(excerpt) > 8192
            or '[REDACTED' in excerpt or redact(excerpt) != excerpt):
        return None
    started = _read(folder/'classify-started.json')
    exited = _read(folder/'classify-exit.json')
    output = folder/'classify-result.json'
    if output.is_symlink():
        return None
    preparation = None
    if started is not None and started.get('state') == 'preparing':
        if not classifier._prepared_not_sent(folder,original,started):
            return None
        preparation = fingerprint(canonical(started))
        started = None
    if started is None and preparation is None:
        diagnostic = folder/'classify-diagnostic.json'
        if diagnostic.exists() or diagnostic.is_symlink():
            return None
    if started is not None and (started.get('state') != 'send_intent' or started.get('input_hash') != input_hash):
        return None
    if exited is not None and (not started or exited.get('input_hash') != input_hash):
        return None
    reboot = None
    if started and not exited and process_running(started) is not False:
        # Popen precedes the recorded PID. The local attempt gate alone does
        # not prove that a child from an interrupted host has stopped.
        if allow_reboot and not maintenance and not output.exists():
            reboot = _windows_reboot_proof(classifier,folder,original,started)
        if reboot is None:
            return None
    activity = 'original_exit' if exited else 'original_pid_ended' if started else 'before_send_intent'
    verified = {}
    if started and not reboot:
        reader = copy(classifier)
        # Reuse the original bound receipt validation without its optional
        # model-settings schema observation write. _recover never dispatches.
        reader.runtime = None
        reader.probe = process_running
        verified = reader._recover(folder,original)
    if maintenance:
        from .cli_output import strict_result
        from .feedback_fallback import FeedbackFallback

        if (not exited or exited.get('exit_code') != 0 or not output.is_file()
                or not _read(output) or verified.get('state') != 'completed'
                or not any(isinstance(target,dict) and target.get('id') == maintenance['target_id']
                           and target.get('kind') == maintenance['kind'] for target in original['targets'])):
            return None
        checked = FeedbackFallback._decision(strict_result(output.read_bytes(),SCHEMA,limit=16384))
        if checked != verified.get('result') or checked != decision:
            return None
    elif output.exists():
        return None  # An original output still deserves receipt reconciliation.
    elif started and not reboot and verified.get('reason') not in ('original_final_output_missing','native_cli_exited_unsuccessfully'):
        return None
    proof = {'request_sha256':input_hash,'started_sha256':fingerprint(canonical(started)) if started else None,
            'exit_sha256':fingerprint(canonical(exited)) if exited else None,
            'output_present':output.is_file(),'mode':'original_attempt_locked','activity':activity}
    if preparation:
        proof['preparation_sha256'] = preparation
    if maintenance:
        binding = verified.get('execution_binding')
        proof.update(decision_sha256=fingerprint(canonical(decision)),
                     binding_sha256=binding['sha256'] if binding else None)
    if reboot:
        proof.update(activity='original_windows_host_reboot',reboot=reboot)
    return proof


def _adopted_versions(task):
    if (not task or task.get('phase') not in ('adopted','effective')
            or task['details'].get('checked') is not True or task['details'].get('reviewed') is not True):
        return None
    expected = task['details'].get('adoption',{}).get('files',{})
    if not expected or set(expected) != set(task['spec']['allowed_paths']) or not all(map(_hash,expected.values())):
        return None
    root = real_path(task['repo'])
    files = {}
    for name, previous in expected.items():
        path = real_path(root/name)
        if root not in path.parents or not path.is_file() or path.stat().st_size > 1048576:
            return None
        files[name] = {'adopted_sha256':previous,'current_sha256':digest(path.read_bytes())}
    return {'id':task['id'],'request_id':task['spec']['request_id'],'phase':task['phase'],'files':files}


def _maintenance_proof(host, record):
    request = record.get('maintenance_request')
    if not isinstance(request,dict) or record.get('host_dispatched') is not True:
        return None
    identifier, request_id = request['target_id'], request['request_id']
    registered = host.registered.get(identifier)
    decision = record.get('decision',{})
    if (not registered or request['event_id'] != record['event_id'] or request['input_hash'] != record['input_hash']
            or request_id != 'feedback-'+fingerprint(canonical([record['event_id'],record['input_hash'],identifier]))
            or decision.get('target_id') != identifier or decision.get('decision') != request['kind']
            or decision.get('summary') != request['objective']
            or request['policy_id'] != host.policy['policy_id']+':'+identifier or request['target_root'] != registered['root']
            or request['allowed_paths'] != [registered['path']] or request['kind'] != registered['target']['kind']):
        return None
    target = registered['target']
    sync_root = host.runtime.work_root/'skill-sync'
    for name in target['sync_names']:
        if name not in host.entries or not re.fullmatch('[a-z0-9][a-z0-9-]{0,99}',name):
            return None
        receipt = _read(real_path(sync_root)/(name+'.json'),maximum=131072)
        if receipt is not None and receipt.get('state') != 'verified':
            return None
    queue = host.worker.queue
    binding = fingerprint(canonical([request,identifier,request_id,request['objective']]))
    admission = _read(queue.root/'feedback-admissions'/(fingerprint(request_id)+'.json'))
    task = host._existing(request_id)
    if not task:
        # A missing local receipt never proves no send. The expired consumer
        # has no remaining task or admissible source, and its outcome stays unknown.
        phases = sorted(ACTIVE | {'queued'})
        with queue.connect() as db:
            active = db.execute('SELECT 1 FROM tasks WHERE phase IN ('+
                                ','.join('?' for _ in phases)+') LIMIT 1',phases).fetchone()
        if admission or record.get('task_id') or active or (queue.root/'feedback-backups'/(request_id+'.json')).exists():
            return None
        current = host.targets()[identifier]['expected_hashes']
        if (set(current) != set(request['expected_hashes']) or current == request['expected_hashes']
                or not all(map(_hash,request['expected_hashes'].values()))):
            return None
        return {'request_sha256':binding,'scope':'original_task_unavailable_source_changed',
                'original_source':request['expected_hashes'],'current_source':current}
    if (not admission or admission.get('state') != 'queued' or admission.get('binding') != binding
            or admission.get('task_id') != task['id']
            or task['repo'] != registered['root'] or task['spec']['target_id'] != target['queue_repository']
            or task['spec']['allowed_paths'] != request['allowed_paths']):
        return None
    dependencies = []
    for name in target.get('dependencies',[]):
        dep = host._existing('feedbackdep-'+fingerprint(canonical([request_id,name])))
        scope = host.registered.get(name)
        if (not dep or not scope or dep['repo'] != scope['root'] or dep['spec']['allowed_paths'] != [scope['path']]
                or dep['spec']['target_id'] != scope['target']['queue_repository']):
            return None
        dependencies.append(dep)
    versions = [_adopted_versions(item) for item in (task,*dependencies)]
    if (not all(versions) or record.get('task_id') not in {item['id'] for item in versions}
            or not any(file['current_sha256'] != file['adopted_sha256']
                       for item in versions for file in item['files'].values())):
        return None
    return {'request_sha256':binding,'scope':'reviewed_adoption_source_changed','tasks':versions}


def close_expired(fallback, event, record):
    """Called under the original feedback event lock after its actual end."""
    state = fallback.state
    now = state.clock()
    if (record['state'] not in STATES or record.get('retry_pending') or record.get('event_id') != event['id']
            or not _hash(record.get('input_hash')) or not _expired(event,now)
            or not isinstance(fallback.classifier,FeedbackCLI)):
        return None
    maintenance = record['state'] == 'maintenance_unknown'
    from .feedback_host import FeedbackHost
    host = getattr(fallback.consumer,'__self__',None)
    if maintenance and not isinstance(host,FeedbackHost):
        return None
    try:
        classifier_root = real_path(fallback.classifier.directory)
        if classifier_root != state.directory.parent/'cli-worker/feedback-native':
            return None
        folder = classifier_root/('feedback-'+fingerprint(canonical([event['id'],record['input_hash']])))
        if not folder.is_dir() or real_path(folder) != folder:
            return None
        with ExitStack() as locks:
            locks.enter_context(writer_lock(folder/'classify.lock'))
            # A recovery ledger can reach disk before the event's next state.
            # This legacy proof covers only the first classification attempt.
            try:
                (folder/'recovery.json').lstat()
            except FileNotFoundError:
                pass
            else:
                return None
            if maintenance:
                locks.enter_context(writer_lock(host.worker.queue.root/'feedback-consume.lock'))
                sync_root = real_path(host.runtime.work_root/'skill-sync')
                if not sync_root.is_dir():
                    return None
                # Same order as the feedback host's original native sync.
                locks.enter_context(writer_lock(sync_root/'writer.lock'))
            classified = _classifier_proof(fallback.classifier,folder,event,record['input_hash'],
                maintenance=record.get('maintenance_request') if maintenance else None,decision=record.get('decision'),
                allow_reboot=record['state']=='unknown')
            if not classified:
                return None
            consumer = _maintenance_proof(host,record) if maintenance else {'scope':'expired_classification'}
            if not consumer:
                return None
            fallback.guard()
            with state.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row = db.execute("SELECT value FROM meta WHERE key=?",('feedback-fallback:'+event['id'],)).fetchone()
                current = db.execute("SELECT id,session,turn,kind,state,excerpt,evidence_complete,updated "
                                     "FROM events WHERE id=?",(event['id'],)).fetchone()
                if (not row or json.loads(row[0]) != record or not current or not _expired(dict(current),now)
                        or any(current[key] != event[key] for key in ('session','turn','updated'))
                        or not db.execute('SELECT '+ended_turn_sql('?','?'),(event['session'],event['turn'])).fetchone()[0]):
                    return None
                proof = {'event_id':event['id'],'input_sha256':record['input_hash'],
                         'record_sha256':fingerprint(canonical(record)),'event_updated':event['updated'],
                         'classifier':classified,'consumer':consumer}
                audit = {'schema_version':2,'proof':proof,'proof_sha256':fingerprint(canonical(proof)),
                         'ended_at':now,'outcome':record['state'],'disposition':'no_judgment_no_disposal','replay_policy':'no_resend'}
                if not audit_valid(audit,record,now):
                    return None
                db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)',(PREFIX+event['id'],canonical(audit)))
                saved = db.execute('SELECT value FROM meta WHERE key=?',(PREFIX+event['id'],)).fetchone()
                if audit_valid(json.loads(saved[0]),record,now):
                    return projection(event['id'],record)
    except (LockBusy,OSError,ValueError,TypeError,KeyError,AttributeError):
        return None
    return None
