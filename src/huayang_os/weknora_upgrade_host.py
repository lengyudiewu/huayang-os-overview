"""One-shot Windows maintenance executor, outside the supervised CLI child Job.

The scheduler publishes intent only. Every destructive action retains its original
ProductionMaintenance journal; an absent receipt never proves a request unsent.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from uuid import uuid4

from .locking import file_lock, LockBusy
from .weknora_maintenance import (MaintenanceError, require, no_links, read_json,
    atomic_json, file_hash, digest, pid_alive)

ID = re.compile(r'[0-9a-f]{32}')
ACTIONS = ('seal', 'backup', 'restore-old', 'verify-old', 'restore-new',
           'migrate', 'verify-new', 'cutover', 'commit-writes')
TERMINALS = {'backup': 'publish-backup', 'restore-old': 'restore-complete-old',
    'restore-new': 'restore-complete-new', 'migrate': 'migration-complete',
    'cutover': 'formal-switch-verified', 'rollback': 'formal-switch-verified',
    'commit-writes': 'production-commit-complete',
    'activate-ingress': 'production-ingress-activation-complete'}


def paths(runtime, identity):
    require(isinstance(identity, str) and ID.fullmatch(identity), 'upgrade_request_id_invalid')
    base = no_links(runtime.work_root / 'maintenance/auto-upgrade')
    require(base.is_relative_to(no_links(runtime.work_root)), 'upgrade_root_outside_work')
    return base, no_links(base / 'requests' / (identity + '.json')), no_links(base / 'receipts' / (identity + '.json'))


def load_request(runtime, identity, expected=None):
    base, path, receipt = paths(runtime, identity)
    require(path.is_file() and path.stat().st_size <= 65536, 'upgrade_request_missing_or_oversized')
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    sidecar = no_links(path.with_suffix('.sha256'))
    require(sidecar.is_file() and sidecar.read_text(encoding='ascii').strip() == sha,
            'upgrade_request_transport_hash_mismatch')
    require(expected is None or sha == expected, 'upgrade_request_changed')
    request = json.loads(raw)
    require(request.get('id') == identity and request.get('schema_version') == 1,
            'upgrade_request_identity_changed')
    return base, request, sha, receipt


def validate(runtime, state, request):
    from .weknora_upgrade_policy import validate_request
    return validate_request(runtime, state, request)


def execution_gate(runtime, request, phase):
    from .weknora_upgrade_contract import validate_execution_gate
    return validate_execution_gate(runtime, request, phase)


def mutation_dispatched(result):
    return any(not name.startswith('verify-') and row.get('status') in ('intent', 'done', 'unknown')
               for name, row in result.get('operations', {}).items())


def can_wait(result):
    # Completed original actions can precede a later read-only gate. No pending
    # mutation may be relabelled as a preparation wait or resent after restart.
    return all(row.get('status') == 'done' for row in result.get('operations', {}).values())


def preparation_deferred(error):
    return isinstance(error, (MaintenanceError, LockBusy)) or (type(error).__name__ == 'UpgradeDeferred' and
        type(error).__module__ == 'huayang_os.weknora_upgrade_policy')


def preparation_code(error):
    return 'upgrade_local_gate_lock_busy' if isinstance(error, LockBusy) else str(error)


def local_contention_waitable(result):
    if not can_wait(result):
        return False
    attempt = result.get('qualification_attempt', {})
    if attempt.get('status') in ('intent', 'unknown') and not attempt.get('disposed'):
        return False
    return all(transfer.get('status') not in ('intent', 'started', 'unknown')
        for row in result.get('resources', {}).values() for transfer in row.get('transfers', []))


def poll(runtime, *, state=None, launcher=None, supervisor_id=None):
    """Called by supervisor, never its Job-owned CLI worker; no waiting for child."""
    base = no_links(runtime.work_root / 'maintenance/auto-upgrade')
    requests = no_links(base / 'requests')
    if not requests.is_dir():
        return {'status': 'idle'}
    if state is None:
        from .flow_state import FlowState
        state = FlowState(runtime.work_root / 'knowledge-flow')
    launcher = launcher or subprocess.Popen
    # Bounded scan and one launch per poll; global executor lock serializes runs.
    for path in sorted(requests.glob('*.json'))[:32]:
        if not ID.fullmatch(path.stem):
            continue
        try:
            with file_lock(no_links(base / 'launch.lock')):
                _, request, sha, receipt = load_request(runtime, path.stem)
                previous = read_json(receipt) if receipt.exists() else {}
                if previous.get('status') in ('completed', 'blocked', 'recovered_old', 'cancelled'):
                    continue
                waiting = previous.get('status') == 'waiting'
                if waiting:
                    require(can_wait(previous), 'upgrade_waiting_contains_pending_mutation')
                    if previous.get('retry_after', 0) > time.time():
                        continue
                launch = previous.get('launch', {})
                if launch:
                    if launch.get('pid') and pid_alive(launch['pid']):
                        continue
                    # A prior child acknowledgement permits read-first recovery.
                    # Unknown spawn without that acknowledgement cannot be repeated.
                    if not previous.get('execution_started'):
                        return {'status': 'unknown', 'code': 'upgrade_launch_unacknowledged', 'id': path.stem}
                    if not waiting and (not supervisor_id or previous.get('recovery_supervisor') == supervisor_id):
                        continue
                try:
                    validate(runtime, state, request)
                except Exception as error:
                    waitable = (local_contention_waitable(previous) if isinstance(error, LockBusy)
                        else not mutation_dispatched(previous))
                    if not preparation_deferred(error) or not waitable:
                        raise
                    previous.update(schema_version=1, id=path.stem, request_sha256=sha,
                        status='waiting', retry_after=time.time() + 300, code=preparation_code(error))
                    atomic_json(receipt, previous)
                    continue
                nonce = uuid4().hex
                previous.update(schema_version=1, id=path.stem, request_sha256=sha,
                    status='launching', execution_started=False,
                    launch={'id': nonce, 'status': 'intent', 'at': time.time()})
                previous['recovery_supervisor'] = supervisor_id
                atomic_json(receipt, previous)
                try:
                    require(os.name == 'nt' or launcher is not subprocess.Popen,
                            'upgrade_windows_host_required')
                    command = [str(runtime.root / '.venv/Scripts/python.exe'), '-B',
                        str(runtime.root / 'tools/weknora_upgrade_host.py'),
                        '--framework-root', str(runtime.root), '--request-id', path.stem,
                        '--request-sha256', sha, '--launch-id', nonce]
                    # Supervisor itself is outside _ChildJob. Never assign this
                    # child to that Job; it must survive graceful CLI shutdown.
                    flags = (subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP) if os.name == 'nt' else 0
                    child = launcher(command, cwd=runtime.root, stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        close_fds=True, creationflags=flags)
                    # The child may already have acknowledged. Never overwrite
                    # its stage receipt with the parent's older launch snapshot.
                    current = read_json(receipt)
                    require(current.get('launch', {}).get('id') == nonce, 'upgrade_launch_identity_changed')
                    if not current.get('execution_started') or current['launch'].get('status') == 'intent':
                        current['launch'].update(status='spawned', pid=child.pid)
                        atomic_json(receipt, current)
                    return {'status': 'spawned', 'id': path.stem, 'pid': child.pid}
                except Exception:
                    current = read_json(receipt)
                    current['status'] = 'unknown'
                    current['launch']['status'] = 'unknown'
                    atomic_json(receipt, current)
                    return {'status': 'unknown', 'id': path.stem, 'code': 'upgrade_launch_unknown_no_replay'}
        except (MaintenanceError, ValueError, OSError, LockBusy, ImportError):
            # No service/model action on invalid configuration; other lanes run.
            continue
    return {'status': 'idle'}


def reconcile_action(maintenance, action, operation):
    """Original journal plus terminal evidence, never absence-based replay."""
    path = no_links(maintenance.root / 'operations' / (operation + '.json'))
    require(path.is_file(), 'upgrade_original_action_receipt_missing_no_replay')
    status = maintenance.status(operation)
    steps = status['steps']
    require(all(value == 'done' for value in steps.values()), 'upgrade_original_action_unknown_no_replay')
    if action == 'seal':
        require(maintenance.state().get('phase') == 'maintenance_closed', 'upgrade_seal_not_terminal')
    elif action == 'activate-ingress':
        require(maintenance.state().get('phase') == 'ingress_activated', 'upgrade_ingress_not_terminal')
    else:
        require(steps.get(TERMINALS[action]) == 'done', 'upgrade_original_action_incomplete_no_replay')
    return {'status': 'reconciled_original_receipt'}


def execute(runtime, identity, expected_sha, launch_id, *, state=None, preparer=None, factory=None,
            qualification=None):
    base, request, sha, receipt = load_request(runtime, identity, expected_sha)
    if state is None:
        from .flow_state import FlowState
        state = FlowState(runtime.work_root / 'knowledge-flow')
    automatic = preparer is None
    if preparer is None:
        from .weknora_upgrade_contract import prepare
        preparer = prepare
    if factory is None:
        from .weknora_production import ProductionMaintenance
        factory = ProductionMaintenance
    with file_lock(no_links(base / 'execute.lock')):
        # Same lock used by parent prevents launch receipt overwrite races.
        deadline = time.monotonic() + 5
        while True:
            try:
                with file_lock(no_links(base / 'launch.lock')):
                    result = read_json(receipt)
                    require(result.get('request_sha256') == sha and result.get('launch', {}).get('id') == launch_id,
                            'upgrade_launch_ack_identity_changed')
                    result.update(status='running', execution_started=True, executor_pid=os.getpid())
                    result['launch'].update(status='acknowledged', pid=os.getpid())
                    atomic_json(receipt, result)
                break
            except LockBusy:
                require(time.monotonic() < deadline, 'upgrade_parent_launch_lock_not_released')
                time.sleep(.05)
        maintenance = None
        def save():
            result['at'] = time.time()
            atomic_json(receipt, result)
        def checked(phase='prepare'):
            load_request(runtime, identity, sha)
            validate(runtime, state, request)
            execution_gate(runtime, request, phase)
        def action(name, method, *arguments):
            checked(name)
            operation = maintenance.authorization['operations'][name]
            previous = result.setdefault('operations', {}).get(name)
            maintenance.authorize_action(name, operation)
            if previous:
                require(previous['operation_id'] == operation, 'upgrade_action_identity_changed')
                if previous['status'] == 'done':
                    return
                if name.startswith('verify-'):
                    # Verification is read-only and has no external write replay.
                    pass
                else:
                    value = reconcile_action(maintenance, name, operation)
                    previous.update(status='done', result=value)
                    save()
                    return
            row = {'operation_id': operation, 'status': 'intent'}
            result['operations'][name] = row
            result['current_action'] = name
            save()
            try:
                value = method(operation, *arguments) if not name.startswith('verify-') else method(*arguments)
            except Exception:
                row['status'] = 'unknown'
                save()
                raise
            row.update(status='done', result=value)
            save()
        try:
            checked('resume' if mutation_dispatched(result) else 'prepare')
            if (automatic or qualification is not None) and not mutation_dispatched(result):
                if qualification is None:
                    from .weknora_upgrade_qualify import ensure_native_qualification
                    qualification = ensure_native_qualification
                def preparation_guard(phase):
                    result['current_action'] = 'qualification-' + phase
                    save()
                    checked(phase)
                qualification(runtime, state, request, result, save, preparation_guard)
            bundle_path = no_links(base / 'contracts' / (identity + '.json'))
            if result.get('contract_sha256'):
                require(file_hash(bundle_path) == result['contract_sha256'], 'upgrade_frozen_contract_changed')
                bundle = read_json(bundle_path)
            else:
                bundle = preparer(runtime, request)
                require(isinstance(bundle, dict) and (isinstance(bundle.get('manifest'), dict) or
                        isinstance(bundle.get('ingress_activation'), dict)),
                        'upgrade_contract_not_ready')
                require(all(bundle.get('gates', {}).get(key) == 'passed' for key in
                    ('feedback', 'capacity', 'idle', 'compatibility_plan')), 'upgrade_preflight_gates_incomplete')
                atomic_json(bundle_path, bundle)
                result['contract_sha256'] = file_hash(bundle_path)
                save()
            if bundle.get('ingress_activation'):
                activation = bundle['ingress_activation']
                require(digest(activation['manifest']) == activation['manifest_sha256'] and
                        digest(activation['authorization']) == activation['authorization_sha256'],
                        'upgrade_ingress_contract_fingerprint_invalid')
                require(activation['manifest']['production_execution']['ingress_state'] == 'pending',
                        'upgrade_ingress_contract_not_pending')
                activation_path = no_links(base / 'contracts' / (identity + '-ingress.json'))
                if activation_path.exists():
                    require(digest(read_json(activation_path)) == digest(activation),
                            'upgrade_ingress_original_contract_changed')
                else:
                    atomic_json(activation_path, activation)
                result['ingress_contract_sha256'] = file_hash(activation_path)
                save()
                maintenance = factory(runtime.root, activation['manifest'], authorization=activation['authorization'])
                action('activate-ingress', maintenance.activate_ingress)
                from .weknora_production import activated_ingress_deployment
                require(activated_ingress_deployment(runtime) is not None,
                        'upgrade_ingress_activation_not_read_back')
                if automatic or qualification is not None:
                    from .weknora_upgrade_qualify import complete_native_acceptance
                    complete_native_acceptance(runtime, state, request, result, save, maintenance)
                checked()
                bundle = preparer(runtime, request)
                require(not bundle.get('ingress_activation') and isinstance(bundle.get('manifest'), dict),
                        'upgrade_post_activation_contract_not_ready')
                require(all(bundle.get('gates', {}).get(key) == 'passed' for key in
                    ('feedback', 'capacity', 'idle', 'compatibility_plan')), 'upgrade_post_activation_gates_incomplete')
                atomic_json(bundle_path, bundle)
                result['contract_sha256'] = file_hash(bundle_path)
                save()
            manifest, authorization = bundle['manifest'], bundle['authorization']
            require(digest(manifest) == bundle['manifest_sha256'] and digest(authorization) == bundle['authorization_sha256'],
                    'upgrade_contract_fingerprint_invalid')
            require(manifest.get('scope') == 'production', 'upgrade_contract_scope_invalid')
            maintenance = factory(runtime.root, manifest, authorization=authorization)
            require(manifest['production_execution'].get('ingress_state') == 'activated',
                    'upgrade_native_ingress_activation_contract_required')
            backup = authorization['operations']['backup']
            for name in ACTIONS:
                if name == 'seal': action(name, maintenance.seal)
                elif name == 'backup':
                    action(name, maintenance.backup)
                    maintenance.validate_backup(backup)
                elif name.startswith('restore-'): action(name, maintenance.restore, backup, name.split('-')[1])
                elif name.startswith('verify-'):
                    action(name, maintenance.verify, name.split('-')[1], backup)
                    if name == 'verify-old':
                        maintenance.validate_backup(backup)
                        result['backup_recovery'] = 'passed'
                        save()
                elif name == 'migrate': action(name, maintenance.migrate, backup)
                elif name == 'cutover':
                    require(result.get('backup_recovery') == 'passed', 'upgrade_old_recovery_not_verified')
                    maintenance.validate_backup(backup)
                    action(name, maintenance.cutover, backup)
                else: action(name, maintenance.commit_writes)
            result.update(status='completed', phase='business_writes_open')
            save()
        except Exception as error:
            # Only stable error codes enter shared status, never raw exceptions,
            # credentials, subprocess output, SQL, or confidential contract data.
            result['code'] = preparation_code(error) if preparation_deferred(error) else 'upgrade_executor_failed'
            result['status'] = 'blocked'
            local_busy = isinstance(error, LockBusy)
            waitable = local_contention_waitable(result) if local_busy else can_wait(result)
            if local_busy and not waitable:
                result.update(status='unknown', recovery='reconcile_original_action_before_recovery')
            if preparation_deferred(error) and waitable:
                result.update(status='waiting', retry_after=time.time() + 300,
                    recovery='original_done_actions_preserved_no_pending_mutation')
                from .background_tasks import MaintenanceDrain
                drain = MaintenanceDrain(runtime.work_root / 'knowledge-flow')
                leases = () if result.get('operations', {}).get('seal') else (
                    result.get('producer_freeze', {}).get('lease'), result.get('dispatch_lease'))
                for item in leases:
                    if item:
                        drain.release(item['task_id'], item['token'])
            native_attempt = result.get('qualification_attempt', {})
            if native_attempt.get('status') == 'unknown' and not native_attempt.get('disposed'):
                result.update(status='unknown', recovery='original_native_attempt_requires_identity_and_disposal_evidence')
            if maintenance is not None:
                current = maintenance.state()
                result['phase'] = current.get('phase')
                if current.get('business_write_commit'):
                    result.update(status='unknown', recovery='write_fence_preserve_new_data_no_snapshot_rollback')
                elif any(row.get('status') != 'done' for row in result.get('operations', {}).values()):
                    result.update(status='unknown', recovery='reconcile_original_action_before_recovery')
                else:
                    result['recovery'] = 'original_runtime_or_verified_old_requires_original_authorized_recovery'
                # Read-only verification failures and preflight failures after a
                # verified old restore can use the independently restored old
                # deployment. No recovery action after a write fence, unknown
                # switch, or pause/cancel; preserve all original action receipts.
                if (not current.get('business_write_commit') and
                        result.get('status') != 'waiting' and
                        result.get('backup_recovery') == 'passed' and
                        current.get('phase') in ('maintenance_closed', 'selected_closed')):
                    try:
                        checked('recovery')
                        maintenance.validate_backup(backup)
                        if current.get('selected_slot') != 'old':
                            action('rollback', maintenance.rollback, backup)
                        action('commit-writes', maintenance.commit_writes)
                        result.update(status='recovered_old', recovery='verified_old_reopened_before_new_business_writes')
                    except Exception:
                        result.update(status='unknown', recovery='original_recovery_receipts_require_reconciliation')
            save()
        return result
