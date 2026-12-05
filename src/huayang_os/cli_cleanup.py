"""Move proven disposable effective-task artifacts; never delete or stop work."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess

from .cli_executor import CliExecutor, canonical, digest, now, save_json
from .locking import file_lock, LockBusy


DISPOSAL_ROOT = Path(os.environ.get('HUAYANG_MANUAL_DISPOSAL', '.build/manual-disposal')).resolve()
FILES = {'bounded-policy.json', 'adoption.json', 'checked.json', 'verified.json', 'model-input.json'}
FILES |= {label + '-' + suffix + '.json' for label in ('implement', 'review')
          for suffix in ('schema', 'result', 'response', 'started', 'exit', 'paused-not-sent')}
CONTROL = {'completion.json', 'cleanup.json'}


def plain(value):
    path = Path(os.path.abspath(value))
    for item in (path, *path.parents):
        if os.path.lexists(item):
            mode = item.lstat()
            if stat.S_ISLNK(mode.st_mode) or getattr(mode, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0):
                raise ValueError('Linked material must be retained')
    return path.resolve()


def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        while raw := stream.read(1048576):
            value.update(raw)
    return value.hexdigest()


def move_group(source, target):
    source, target = plain(source), plain(target)
    if target.exists():
        raise ValueError('Never overwrite a disposal destination')
    if source.anchor.casefold() != target.anchor.casefold():
        # The only cross-volume source is a proven per-task adoption backup.
        # Keep the entire move in PowerShell; never construct a delete command.
        if (os.name != 'nt' or not source.is_file()
                or not re.fullmatch(r'.+\.huayang-[0-9a-f]{32}\.original', source.name)
                or plain(DISPOSAL_ROOT) not in target.parents
                or target.parent.name != 'items' or not target.name.isdecimal()):
            raise ValueError('Cross-volume move is restricted to an owned adoption backup')
        shell=Path(os.environ.get('SystemRoot','C:/Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'
        if not shell.is_file():
            raise ValueError('Existing Windows PowerShell is unavailable')
        quote=lambda path:"'"+str(path).replace("'","''")+"'"
        command="$ErrorActionPreference='Stop'; Move-Item -LiteralPath "+quote(source)+" -Destination "+quote(target)+" -ErrorAction Stop"
        result=subprocess.run([str(shell),'-NoProfile','-NonInteractive','-Command',command],
            capture_output=True,timeout=30,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        if result.returncode or source.exists() or not target.is_file():
            raise OSError('Owned backup move is incomplete; retain original receipt')
    else:
        source.rename(target)


class CliTaskCleanup:
    def __init__(self, queue):
        self.queue = queue

    @staticmethod
    def _adoption_source(task,name):
        logical=Path(task['repo'])/name
        frozen=task['details'].get('feedback_rules_source')
        if frozen is None:return plain(logical)
        from .global_agents import linked_global_agents
        if (task['spec']['target_id']!='feedback-global-rules' or task['spec']['route']!='bounded_edit'
                or task['spec']['allowed_paths']!=['AGENTS.md'] or name!='AGENTS.md' or not logical.is_symlink()
                or plain(frozen)!=linked_global_agents(logical)):
            raise ValueError('Relocated global rules backup is outside its original file binding')
        return plain(frozen)

    @staticmethod
    def _result(task_id, status, reason=None):
        value = {'task_id': task_id, 'status': status}
        if reason:
            value['reason'] = reason
        return value

    @staticmethod
    def _shared_reference(db, task_id, origins):
        for row in db.execute('SELECT id,spec,details FROM tasks WHERE id!=?', (task_id,)):
            other_spec, other_details = json.loads(row['spec']), json.loads(row['details'])
            references = list(other_details.get('check_versions', {}))
            if other_details.get('candidate'):
                references.append(other_details['candidate'])
            references += list(other_spec.get('improvement_spec', {}).get('validation', {}).get('files', {}).values())
            references += other_spec.get('activation', {}).get('argv', [])
            for value in references:
                if isinstance(value, str) and Path(value).is_absolute():
                    referenced = plain(value)
                    if any(referenced == plain(source) or plain(source) in referenced.parents for source in origins):
                        return True
        return False

    def collect(self, task_id):
        if not isinstance(task_id, str) or not re.fullmatch(r'[a-f0-9]{32}', task_id):
            return self._result(task_id, 'retained', 'invalid_task_identity')
        try:
            with file_lock(plain(self.queue.root) / 'cleanup.lock'):
                task = self.queue.load(task_id)
                with self.queue.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    current = db.execute('SELECT phase,details FROM tasks WHERE id=?', (task_id,)).fetchone()
                    task['phase'], task['details'] = current['phase'], json.loads(current['details'])
                    if (task['phase'] != 'effective' or task['details'].get('activation_verified') is not True
                            or task['spec']['route'] != 'bounded_edit'):
                        return self._result(task_id, 'retained', 'not_proven_effective_bounded_task')
                    repo=Path(task['repo'])
                    sources={self._adoption_source(task,name) for name in task['spec']['allowed_paths']}
                    for pending in CliExecutor._unfinished_rows(db):
                        other_repo=Path(pending['repo'])
                        if (repo!=other_repo and repo not in other_repo.parents and other_repo not in repo.parents
                                and task['spec']['target_id']!='feedback-global-rules'
                                and json.loads(pending['spec']).get('target_id')!='feedback-global-rules'):
                            continue
                        other=dict(pending)
                        other['spec']=json.loads(other['spec'])
                        other['details']=json.loads(other['details'])
                        if any(self._adoption_source(other,name) in sources for name in other['spec']['allowed_paths']):
                            return self._result(task_id, 'retained', 'active_queue_or_task_usage')
                    heartbeat = self.queue.root / 'worker.json'
                    if heartbeat.is_file():
                        owner = json.loads(heartbeat.read_text(encoding='utf8'))
                        if owner.get('task_id') == task_id and owner.get('phase') != 'stopped':
                            age = (datetime.now(timezone.utc) - datetime.fromisoformat(owner['at'])).total_seconds()
                            if 0 <= age <= 45:
                                return self._result(task_id, 'retained', 'active_queue_or_task_usage')
                    return self._collect(db, task)
        except LockBusy:
            return self._result(task_id, 'retained', 'cleanup_busy')
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return self._result(task_id, 'retained', 'cleanup_validation_required')

    def _origins(self, task, root):
        origins = [root / name for name in sorted(FILES | {'candidate', 'checks'}) if (root / name).exists()]
        trusted = self.queue.root / 'trusted-checks' / task['request_id']
        dedicated = bool(re.fullmatch(r'rsi-[a-f0-9]{64}', task['request_id']))
        if (re.fullmatch(r'feedback(?:dep)?-[a-f0-9]{64}', task['request_id'])
                and task['details'].get('feedback_synced') is True):
            trusted = self.queue.root / 'feedback-checks' / task['request_id']
            dedicated = True
        if dedicated and trusted.exists():
            expected = {plain(value) for value in task['spec']['improvement_spec']['validation']['files'].values()}
            actual = {plain(value) for value in trusted.rglob('*') if value.is_file()}
            if actual != expected or any(sha(path) != task['details']['check_versions'].get(str(path)) for path in actual):
                raise ValueError('Dedicated checks ownership/version is not established')
            origins.append(trusted)
        retained_backup = False
        adoption = root / 'adoption.json'
        if adoption.is_file():
            record = json.loads(adoption.read_text(encoding='utf8'))
            for name, versions in record['files'].items():
                if name not in task['spec']['allowed_paths'] or versions['phase'] != 'applied':
                    raise ValueError('Adoption ownership is not established')
                target = self._adoption_source(task,name)
                backup = target.with_name(target.name + '.huayang-' + task['id'] + '.original')
                if backup.exists():
                    if (versions['before'] == task['details']['source_versions'].get(name)
                            and sha(plain(backup)) == versions['before'] and target.is_file()
                            and sha(target) == versions['after']):
                        origins.append(backup)
                    else:
                        retained_backup = True
        return origins, retained_backup

    @staticmethod
    def _inventory(source):
        source = plain(source)
        paths = [source] if source.is_file() else sorted(source.rglob('*'))
        files = []
        for path in paths:
            path = plain(path)
            if path.is_file():
                files.append({'relative': '.' if path == source else path.relative_to(source).as_posix(),
                              'bytes': path.stat().st_size, 'sha256': sha(path)})
            elif not path.is_dir():
                raise ValueError('Unrecognized filesystem object')
        return files

    def _collect(self, db, task):
        task_id = task['id']
        root = plain(self.queue.root / task_id)
        if root.parent != plain(self.queue.root) or not root.is_dir():
            raise ValueError('Task directory is not an owned ordinary directory')
        control = root / 'cleanup.json'
        receipt = json.loads(control.read_text(encoding='utf8')) if control.is_file() else None
        if any(path.name not in FILES | CONTROL | {'candidate', 'checks'} for path in root.iterdir()):
            return self._result(task_id, 'retained', 'unrecognized_task_material')
        for path in root.iterdir():
            plain(path)
        if receipt and (receipt.get('task_id') != task_id or receipt.get('fingerprint') != task['fingerprint']):
            raise ValueError('Existing cleanup identity differs')
        if receipt and receipt.get('status') == 'complete':
            if any(path.name not in CONTROL for path in root.iterdir()):
                return self._result(task_id, 'retained', 'new_material_after_cleanup')
            return self._result(task_id, 'already_complete')
        if not receipt and (root / 'completion.json').exists():
            return self._result(task_id, 'retained', 'unowned_completion_receipt')
        disposal = plain(DISPOSAL_ROOT)
        if receipt:
            batch = plain(receipt['destination'])
            if batch.parent != disposal:
                raise ValueError('Cleanup resume destination changed')
            manifest_path = batch / 'manifest.json'
            manifest = json.loads(manifest_path.read_text(encoding='utf8'))
            if sha(manifest_path) != receipt['manifest_sha256']:
                raise ValueError('Cleanup manifest changed')
        else:
            origins, retained_backup = self._origins(task, root)
            if self._shared_reference(db, task_id, origins):
                return self._result(task_id, 'retained', 'shared_material_reference')
            day = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
            batch = plain(disposal / (day + '-cli-' + task_id))
            if batch.parent != disposal or batch.exists():
                return self._result(task_id, 'retained', 'disposal_collision')
            groups = [{'source': str(plain(source)), 'target': str(batch / 'items' / str(index)),
                       'reason': '已确认effective且无活动使用的本任务临时材料', 'files': self._inventory(source)}
                      for index, source in enumerate(origins)]
            file_count = sum(len(group['files']) for group in groups)
            size = sum(entry['bytes'] for group in groups for entry in group['files'])
            if file_count > 20000 or size > 256 * 1024 * 1024:
                raise ValueError('Cleanup inventory exceeds bounded operation size')
            manifest = {'schema_version': 1, 'project': '花漾OS', 'task_id': task_id,
                        'request_id': task['request_id'], 'fingerprint': task['fingerprint'],
                        'file_count': file_count, 'bytes': size, 'groups': groups}
            batch.mkdir(parents=True, exist_ok=False)
            (batch / 'items').mkdir()
            manifest_path = batch / 'manifest.json'
            save_json(manifest_path, manifest)
            receipt = {'schema_version': 1, 'task_id': task_id, 'fingerprint': task['fingerprint'],
                       'status': 'moving', 'destination': str(batch), 'manifest_sha256': sha(manifest_path),
                       'retained_backup': retained_backup}
            save_json(control, receipt)
        self._completion(root, task, receipt)
        if (manifest.get('task_id') != task_id or manifest.get('request_id') != task['request_id']
                or manifest.get('fingerprint') != task['fingerprint']):
            raise ValueError('Manifest identity does not match original queue contract')
        # A queued dependent can have been added since an interrupted move.
        # Recheck under the same write transaction on every resume.
        if self._shared_reference(db, task_id, [group['source'] for group in manifest['groups']]):
            return self._result(task_id, 'retained', 'shared_material_reference')
        allowed_sources = {plain(root / name) for name in FILES | {'candidate', 'checks'}}
        allowed_sources.add(plain(self.queue.root / 'trusted-checks' / task['request_id']))
        if (re.fullmatch(r'feedback(?:dep)?-[a-f0-9]{64}', task['request_id'])
                and task['details'].get('feedback_synced') is True):
            allowed_sources.add(plain(self.queue.root / 'feedback-checks' / task['request_id']))
        backups = {}
        for name in task['spec']['allowed_paths']:
            target = self._adoption_source(task,name)
            backup = target.with_name(target.name + '.huayang-' + task_id + '.original')
            allowed_sources.add(backup)
            backups[backup] = (target, name)
        try:
            verified_count = verified_bytes = 0
            for index, group in enumerate(manifest['groups']):
                source, target = plain(group['source']), plain(group['target'])
                if source not in allowed_sources or target != batch / 'items' / str(index):
                    raise ValueError('Move left this task ownership boundary')
                if source.exists():
                    if source in backups:
                        current_source, name = backups[source]
                        adopted_sha = task['details'].get('adoption', {}).get('files', {}).get(name)
                        if (not current_source.is_file() or sha(current_source) != adopted_sha
                                or sha(source) != task['details']['source_versions'].get(name)):
                            raise ValueError('Original backup became necessary after source changed')
                    if target.exists() or self._inventory(source) != group['files']:
                        raise ValueError('Source or existing destination changed before move')
                    move_group(source, target)
                if not target.exists() or self._inventory(target) != group['files'] or source.exists():
                    raise ValueError('Destination hash/count/size or source remainder differs')
                verified_count += len(group['files'])
                verified_bytes += sum(entry['bytes'] for entry in group['files'])
            if verified_count != manifest['file_count'] or verified_bytes != manifest['bytes']:
                raise ValueError('Moved inventory totals differ')
            if any(path.name not in CONTROL for path in root.iterdir()):
                raise ValueError('Unexpected source remainder after move')
            receipt.update(status='complete', verified_at=now())
            save_json(control, receipt)
            result = self._result(task_id, 'complete')
        except (OSError, ValueError, subprocess.TimeoutExpired):
            # A mover timeout cannot prove which files moved. Keep this exact
            # manifest; the next pass verifies both locations before any move.
            receipt['status'] = 'pending'
            save_json(control, receipt)
            result = self._result(task_id, 'pending', 'cleanup_move_or_verification_incomplete')
        details = task['details'] | {'cleanup': {'status': receipt['status'], 'at': now(),
                                                'manifest_sha256': receipt['manifest_sha256']}}
        db.execute('UPDATE tasks SET details=? WHERE id=?', (canonical(details), task_id))
        return result

    @staticmethod
    def _completion(root, task, receipt):
        completion_path = root / 'completion.json'
        if completion_path.exists():
            previous = json.loads(completion_path.read_text(encoding='utf8'))
            if previous.get('task_id') != task['id'] or previous.get('fingerprint') != task['fingerprint']:
                raise ValueError('Completion identity changed')
        else:
            models = {}
            for label in ('implement', 'review'):
                model_receipt = root / (label + '-exit.json')
                if model_receipt.is_file():
                    model = json.loads(model_receipt.read_text(encoding='utf8'))
                    models[label] = {key: model.get(key) for key in ('exit_code', 'thread_id', 'at', 'model', 'reasoning_effort', 'cache_sha256')}
            completion = {'schema_version': 1, 'task_id': task['id'], 'request_id': task['request_id'],
                          'fingerprint': task['fingerprint'], 'phase': 'effective', 'activation_verified': True,
                          'adoption': task['details'].get('adoption'), 'model_receipts': models,
                          'manifest_sha256': receipt['manifest_sha256'], 'at': now()}
            save_json(completion_path, completion)
