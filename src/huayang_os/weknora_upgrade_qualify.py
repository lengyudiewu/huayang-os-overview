"""Qualification coordinator. Never upgrades production or manufactures acceptance.

A synthetic source must be initialized by the project's native fixture adapter.
The isolated Maintenance engine supplies actual read/restore/migration evidence;
parser/skill/ingress checks remain explicit until their real probes finish.
"""
import re
import time
import os
import subprocess
import hashlib
from uuid import uuid4

from .weknora_maintenance import (Maintenance, Docker, MaintenanceError, require, no_links, inside, digest,
    read_json, atomic_json, file_hash, validate_manifest, pid_alive)
from .weknora_production import COMPATIBILITY_CHECKS, validate_compatibility_receipt
from .locking import file_lock


class QualificationNotPassed(MaintenanceError):
    """A completed read-only assertion, distinct from transport/write unknown."""
    def __init__(self, evidence):
        super().__init__('native_api_negative_keyword_false_positive')
        self.evidence = evidence


def readonly_negative_evidence(engine, error):
    if not isinstance(error, MaintenanceError) or str(error) != 'native_api_positive_negative_search_failed':
        return None
    trace = error.__traceback__
    while trace:
        frame = trace.tb_frame
        if frame.f_code is Maintenance.native_consumer_probe.__code__ and frame.f_locals.get('self') is engine:
            values = frame.f_locals
            fixture = engine.manifest.get('api_probe', {}).get('fixture', {})
            positive, negative = values.get('positive', {}), values.get('negative', {})
            pos, neg = positive.get('results'), negative.get('results')
            if (values.get('slot') == 'new' and values.get('fixture') == fixture and
                    isinstance(pos, list) and isinstance(neg, list) and neg and
                    all(isinstance(row, dict) for row in pos + neg) and
                    any(row.get('knowledge_id') == fixture.get('knowledge_id') for row in pos)):
                return {'kind': 'completed_readonly_negative_keyword_assertion', 'slot': 'new',
                    'code': 'native_api_negative_keyword_false_positive', 'fixture_sha256': digest(fixture),
                    'positive_count': len(pos), 'negative_count': len(neg),
                    'positive_sha256': digest(positive), 'negative_sha256': digest(negative),
                    'body_complete_and_hash_verified': True, 'positive_fixture_matched': True}
        trace = trace.tb_next
    return None


def prepare_resources(runtime, target, result, save, guard, *, docker=None, launcher=None, sleep=time.sleep):
    """Pull only approved immutable images, retaining each original transmission."""
    docker = docker or Docker(runtime)
    launcher = launcher or subprocess.Popen
    for role, spec in sorted(target['images'].items()):
        guard('resources')
        reference = spec['immutable_reference']
        require(re.fullmatch(r'[^\s]+@sha256:[0-9a-f]{64}', reference), 'upgrade_resource_image_not_immutable')
        key = digest(reference)
        row = result.setdefault('resources', {}).setdefault(key, {'reference': reference, 'transfers': []})
        require(row['reference'] == reference, 'upgrade_resource_identity_changed')
        def present():
            try:
                info = docker.inspect('image', reference)
            except MaintenanceError:
                return False
            require(any(value.endswith('@' + reference.rsplit('@', 1)[1]) for value in info.get('RepoDigests', [])),
                    'upgrade_resource_inspected_digest_mismatch')
            row.update(status='done', image_id=info['Id'], inspected_at=time.time())
            save()
            return True
        if present(): continue
        transfers = row['transfers']
        if transfers:
            original = transfers[-1]
            if original.get('pid') and pid_alive(original['pid']):
                raise MaintenanceError('upgrade_image_pull_original_process_still_running')
            require(original.get('status') == 'failed', 'upgrade_image_pull_original_unknown_no_replay')
            require(len(transfers) < 3 and original.get('retry_after', 0) <= time.time(),
                    'upgrade_image_pull_waiting_for_bounded_retry')
        transfer = {'id': uuid4().hex, 'status': 'intent', 'at': time.time()}
        transfers.append(transfer)
        row['status'] = 'pulling'
        result['current_action'] = 'prepare-image-' + role
        save()
        try:
            flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
            process = launcher([docker.executable, '--host', runtime.docker_host, 'pull', reference],
                cwd=runtime.root, env=runtime.docker_environment(), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, creationflags=flags)
            transfer.update(pid=process.pid, status='started')
            save()
            deadline = time.monotonic() + 1800
            while process.poll() is None:
                guard('resources')
                require(time.monotonic() < deadline, 'upgrade_image_pull_original_process_still_running')
                result['at'] = time.time()
                save()
                sleep(2)
            transfer['exit_code'] = process.returncode
            if process.returncode != 0:
                transfer.update(status='failed', retry_after=time.time()+300)
                save()
                raise MaintenanceError('upgrade_image_pull_failed_waiting')
            require(present(), 'upgrade_image_pull_exit_without_expected_digest')
            transfer['status'] = 'done'
            save()
        except Exception:
            if transfer['status'] != 'failed':
                transfer['status'] = 'unknown'
                save()
            raise


def ensure_native_qualification(runtime, state, request, result, save, guard):
    from .weknora_upgrade_policy import validate_request
    from .weknora_upgrade_probe import NativeQualification
    from .weknora_upgrade_contract import _retain_descriptor
    from .weknora_production import activated_ingress_deployment
    checked = validate_request(runtime, state, request)
    # Cache lookup precedes image preparation and allocating another native
    # attempt. Constructor reads local binding inputs only; it creates no data.
    work_target = inside(no_links(runtime.work_root / request['target_ref']['path']), runtime.work_root)
    require(file_hash(work_target) == request['target_ref']['sha256'], 'upgrade_qualification_target_source_changed')
    retained_target = _retain_descriptor(runtime, 'upgrade-targets', checked['target']['manifest_sha256'], work_target)
    retained_target = inside(no_links(retained_target), runtime.root / 'deploy/upgrade-targets')
    require(file_hash(retained_target) == request['target_ref']['sha256'], 'upgrade_qualification_retained_target_changed')
    target_ref = {'path': str(retained_target), 'manifest_sha256': checked['target']['manifest_sha256']}
    cached = NativeQualification(runtime, request, target_ref, attempt_id='cache-read').cached_result(guard=guard)
    if cached and cached.get('status') == 'qualification_not_passed':
        result['native_qualification_negative'] = cached
        save()
        raise MaintenanceError('upgrade_native_qualification_known_not_passed')
    prepare_resources(runtime, checked['target'], result, save, guard)
    attempt = result.get('qualification_attempt')
    if not attempt or attempt.get('disposed'):
        history = result.setdefault('qualification_attempts', [])
        require(len(history) < 3, 'upgrade_qualification_attempt_limit_reached')
        attempt = {'id': uuid4().hex, 'status': 'intent', 'at': time.time()}
        history.append(attempt)
        result['qualification_attempt'] = attempt
        save()
    qualifier = NativeQualification(runtime, request, target_ref, attempt_id=attempt['id'])
    attempt['root'] = str(qualifier.root)
    save()
    if result.get('native_qualification'):
        if result['native_qualification'].get('qualification_fingerprint') != qualifier.fingerprint:
            # Completed, already disposed synthetic environments can be replaced
            # under a fresh identity when their actual dependencies changed.
            attempt['previous_result'] = result.pop('native_qualification')
            attempt.update(disposed=True, status='superseded_dependencies_changed')
            save()
            raise MaintenanceError('upgrade_native_qualification_dependency_changed_new_attempt_waiting')
    if not result.get('native_qualification'):
        native = None
        try:
            native = qualifier.run(guard=guard)
            if native.get('status') == 'qualification_not_passed':
                result['native_qualification_negative'] = native
                attempt.update(status='qualification_not_passed', disposed=True,
                    operation_receipt=native['operation_receipt'])
                save()
                raise MaintenanceError('upgrade_native_qualification_known_not_passed')
            require(native.get('status') == 'partial' and
                    native.get('source_lock_sha256') == file_hash(runtime.root / 'upstream/weknora.lock.json') and
                    native.get('target_manifest_sha256') == checked['target']['manifest_sha256'],
                    'upgrade_native_qualification_identity_changed')
            result['native_qualification'] = native
            attempt['status'] = 'done'
            save()
        except Exception:
            if native and native.get('status') == 'qualification_not_passed':
                raise
            original = no_links(qualifier.attempt_path)
            expected_identity = hashlib.sha256((request['id'] + ':' + attempt['id']).encode()).hexdigest()[:16]
            expected_path = no_links(runtime.work_root / 'maintenance/auto-upgrade/qualification-attempts' /
                                     (expected_identity + '.json'))
            attempt['status'] = 'unknown'
            if original == expected_path and original.is_file():
                failure = read_json(original)
                attempt['operation_receipt'] = {'path': str(original), 'sha256': file_hash(original)}
                if (failure.get('request_id') == request['id'] and failure.get('attempt_id') == attempt['id'] and
                        failure.get('qualification_fingerprint') == qualifier.fingerprint and
                        failure.get('environment_destroyed') is True and failure.get('host_files_archived') is True):
                    attempt.update(disposed=True, original_failure_sha256=file_hash(original))
            save()
            if attempt.get('disposed'):
                raise MaintenanceError('upgrade_synthetic_disposed_original_preserved_new_attempt_waiting') from None
            raise
    # Normal source/activation contracts need a short real claim fence. Models
    # and image downloads above never hold this lease or global state locks.
    if activated_ingress_deployment(runtime) is None:
        result['producer_freeze'] = freeze_producers(runtime, state, request)
        save()
    else:
        complete_native_acceptance(runtime, state, request, result, save)
        freeze_dispatch(runtime, request, result, save)


def freeze_dispatch(runtime, request, result, save):
    from .background_tasks import MaintenanceDrain
    from .weknora_upgrade_contract import validate_execution_gate
    drain = MaintenanceDrain(runtime.work_root / 'knowledge-flow')
    lease = drain.acquire(request['id'], ttl=180)
    try:
        validate_execution_gate(runtime, request, 'prepare')
        result['dispatch_lease'] = lease
        save()
    except Exception:
        drain.release(request['id'], lease['token'])
        raise


def complete_native_acceptance(runtime, state, request, result, save, activation_engine=None):
    from .weknora_production import activated_ingress_deployment
    require(activated_ingress_deployment(runtime) is not None, 'upgrade_real_ingress_activation_required')
    descriptor_path = no_links(runtime.work_root / 'config/native-ingress-activation.json')
    descriptor = read_json(descriptor_path)
    journal_path = no_links(runtime.work_root / 'maintenance' / descriptor['maintenance_id'] /
                           'operations' / (descriptor['operation_id'] + '.json'))
    journal = read_json(journal_path)
    require(journal.get('fingerprint') == descriptor['manifest_sha256'] and
            journal.get('operation_id') == descriptor['operation_id'], 'upgrade_ingress_original_receipt_changed')
    steps = journal['steps']
    require(all(row['status'] == 'done' for row in steps.values()) and
            steps.get('activation-complete', {}).get('status') == 'done', 'upgrade_ingress_original_action_unknown')
    idle = steps['activation-controlled-idle']['result']
    closed = steps['activation-actual-four-port-gate']['result']
    require(idle['native_gateway'].get('outer_asgi_registration_present') is True and
            idle.get('consecutive_observations', 0) >= 3 and
            idle.get('backlog', {}).get('active_excluding_this_authenticated_backlog_probe') == 0 and
            closed.get('status') == 'all_four_ingress_closed_and_prior_http_drained' and
            closed.get('active_requests_excluding_this_status_probe') == 0,
            'upgrade_ingress_actual_evidence_incomplete')
    native = result['native_qualification']
    checks = dict(native['checks'])
    checks.update(gateway_outer_request_drain='passed', native_ingress_drain='passed', temporary_measures='passed')
    ids = sorted(set(re.findall(r'WK-[A-Z]+-\d+', (runtime.root / 'docs/知识工作说明.md').read_text(encoding='utf-8'))))
    receipt = {'schema_version': 1, 'source_lock_sha256': native['source_lock_sha256'],
        'target_manifest_sha256': native['target_manifest_sha256'], 'checks': checks,
        'temporary_measures': [{'id': identity, 'decision': 'retain', 'checked': 'retained_without_new_fix_claim'} for identity in ids],
        'qualification_fingerprint': native['qualification_fingerprint'],
        'activation_evidence': {'path': str(journal_path), 'sha256': file_hash(journal_path)},
        'qualification_attempt_id': result['qualification_attempt']['id']}
    result['acceptance_ref'] = publish_acceptance(runtime, state, request, receipt)
    save()
    if activation_engine is not None:
        freeze_dispatch(runtime, request, result, save)


def freeze_producers(runtime, state, request):
    """Short real claim fence, acquired only after idle; caller consumes now.

    Does not cancel/stop a handler, modify user pause controls, or hold scheduler
    locks. If a competing handler raced idle, readback rejects and releases only
    this lease. Expiry bounds the fence if the host dies before activation.
    """
    from .weknora_upgrade_policy import validate_request
    from .weknora_upgrade_contract import validate_execution_gate, collect_producer_freeze
    from .background_tasks import MaintenanceDrain
    checked = validate_request(runtime, state, request)
    validate_execution_gate(runtime, request, 'prepare')
    drain = MaintenanceDrain(runtime.work_root / 'knowledge-flow')
    owner = 'ing-' + request['id']
    lease = drain.acquire(owner, ttl=180)
    try:
        validate_execution_gate(runtime, request, 'prepare')
        frozen = collect_producer_freeze(runtime, request)
        require(frozen['producer_drain_token'] == lease['token'], 'upgrade_freeze_lease_changed')
        path = no_links(runtime.work_root / 'maintenance/auto-upgrade/qualification' /
                        (request['id'] + '-producer-freeze.json'))
        atomic_json(path, frozen)
        reference = {'path': str(path), 'sha256': file_hash(path)}
        _register_ref(state, checked['target']['manifest_sha256'], 'ingress_producer_freeze_ref', reference)
        return {'status': 'frozen', 'reference': reference, 'lease': lease,
                'must_activate_before': lease['expires_at']}
    except Exception:
        drain.release(owner, lease['token'])
        raise


def _register_ref(state, target_sha, name, reference):
    import json
    require(re.fullmatch(r'[0-9a-f]{64}', target_sha), 'upgrade_qualification_target_invalid')
    key = 'weknora-auto-upgrade:adapter:' + target_sha
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        adapter = json.loads(row[0]) if row else {}
        adapter[name] = reference
        db.execute('INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)', (key, json.dumps(adapter)))


def run_isolated(runtime, request, manifest, *, engine_factory=Maintenance, guard=None):
    """Run actual existing isolated engine, retaining original IDs and journals.

    No Production.verify call occurs, so its prior compatibility receipt cannot
    become a circular prerequisite. The manifest must contain only synthetic
    fixtures under this project's .build/experiments with frozen source IDs.
    """
    require(manifest.get('scope') == 'isolated' and manifest.get('synthetic') is True,
            'upgrade_qualification_requires_synthetic_source')
    validate_manifest(manifest, runtime.root)
    location = inside(manifest['root'], runtime.root / '.build/experiments')
    receipt_path = no_links(location / 'auto-qualification.json')
    with file_lock(no_links(location / 'auto-qualification.lock')):
        result = read_json(receipt_path) if receipt_path.exists() else {
            'schema_version': 1, 'request_id': request['id'], 'manifest_sha256': digest(manifest),
            'steps': {}, 'checks': {}, 'production_mutations': False}
        require(result['request_id'] == request['id'] and result['manifest_sha256'] == digest(manifest),
                'upgrade_qualification_original_identity_changed')
        engine = engine_factory(runtime.root, manifest)
        def step(name, callback):
            if guard is not None:
                require(callable(guard) and guard('resources') is not False,
                        'synthetic_qualification_paused_before_action')
            operation = 'qual-' + request['id'] + '-' + name
            previous = result['steps'].get(name)
            if previous:
                require(previous['operation_id'] == operation, 'upgrade_qualification_operation_changed')
                if previous['status'] == 'done': return previous['result']
                if name.startswith('verify-'):
                    value = callback(operation)  # Read-only verification can resume.
                else:
                    # Query original receipt; never infer completion from absence.
                    status = engine.status(operation)
                    terminal = {'seal': 'sealed', 'backup': 'publish-backup',
                        'restore-old': 'restore-complete-old', 'restore-new': 'restore-complete-new',
                        'migrate': 'migration-complete', 'api-read': 'api-read-probe-verified',
                        'select-old': 'activate-old-pointer', 'select-new': 'cutover-pointer',
                        'rollback-old': 'rollback-pointer'}[name]
                    require(status['steps'].get(terminal) == 'done' and
                            all(s == 'done' for s in status['steps'].values()),
                            'upgrade_qualification_original_action_requires_reconciliation')
                    original = read_json(no_links(engine.root / 'operations' / (operation + '.json')))
                    value = original['steps'][terminal]['result']
                previous.update(status='done', result=value)
                atomic_json(receipt_path, result)
                return value
            row = {'operation_id': operation, 'status': 'intent'}
            result['steps'][name] = row
            atomic_json(receipt_path, result)
            try:
                value = callback(operation)
            except Exception as error:
                row['status'] = 'unknown'
                atomic_json(receipt_path, result)
                evidence = readonly_negative_evidence(engine, error) if name == 'api-read' else None
                if evidence is not None:
                    evidence.update(original_operation_id=operation,
                        original_qualification_receipt_sha256=file_hash(receipt_path),
                        original_steps={key: row['status'] for key, row in result['steps'].items()})
                    raise QualificationNotPassed(evidence) from None
                raise
            row.update(status='done', result=value)
            atomic_json(receipt_path, result)
            return value
        backup = 'qual-' + request['id'] + '-backup'
        step('seal', engine.seal)
        step('backup', engine.backup)
        engine.validate_backup(backup)
        step('restore-old', lambda op: engine.restore(op, backup, 'old'))
        old = step('verify-old', lambda op: engine.verify('old', backup))
        step('restore-new', lambda op: engine.restore(op, backup, 'new'))
        step('migrate', lambda op: engine.migrate(op, backup))
        new = step('verify-new', lambda op: engine.verify('new', backup))
        api = step('api-read', lambda op: engine.api_read_probe(op, backup, 'new'))
        require(old.get('status') == new.get('status') == 'verified' and
                api.get('status') == 'native_api_verified', 'upgrade_qualification_engine_result_incomplete')
        selected_old = step('select-old', lambda op: engine.pointer(op, backup, initialize_old=True))
        selected_new = step('select-new', lambda op: engine.pointer(op, backup))
        rolled_back = step('rollback-old', lambda op: engine.pointer(op, backup, rollback=True))
        require(selected_old.get('status') == 'activated_old' and selected_new.get('status') == 'cut_over'
                and rolled_back.get('status') == 'rolled_back' and rolled_back.get('slot') == 'old',
                'upgrade_independent_old_selection_rollback_not_verified')
        # Only checks evidenced by these engine paths. Original download bytes
        # prove preservation, not fresh parsing; SQL skill rows are not ZIP API.
        for check in ('native_uid_acl', 'keyword_vector',
                      'redis_ttl_queue', 'migration_extensions', 'independent_rollback'):
            result['checks'][check] = 'passed'
        # read_all only exercises pagination when the frozen fixture spans more
        # than its 20-row page size. A one-page fixture cannot certify this gate.
        chunks = manifest.get('api_probe', {}).get('fixture', {}).get('expected_chunk_count')
        if type(chunks) is int and chunks > 20:
            result['checks']['body_pagination'] = 'passed'
        result.update(status='partial', checked_at=time.time(),
            remaining=sorted(COMPATIBILITY_CHECKS - set(result['checks'])),
            required_native_probes=['actual_parser_sample_and_original_readback',
                'native_skill_zip_import_export_readback', 'actual_gateway_outer_request_drain',
                'actual_native_ingress_drain', 'temporary_measure_retain_or_checked_removal'])
        atomic_json(receipt_path, result)
        return {'status': 'partial', 'reference': {'path': str(receipt_path), 'sha256': file_hash(receipt_path)},
                'checks': result['checks'], 'remaining': result['remaining']}


def publish_acceptance(runtime, state, request, receipt):
    """Publish only an already complete real receipt; never fill missing passed."""
    from .weknora_upgrade_policy import validate_request
    checked = validate_request(runtime, state, request)
    ids = set(re.findall(r'WK-[A-Z]+-\d+', (runtime.root / 'docs/知识工作说明.md').read_text(encoding='utf-8')))
    validate_compatibility_receipt(receipt, file_hash(runtime.root / 'upstream/weknora.lock.json'),
                                   checked['target']['manifest_sha256'], measure_ids=ids)
    path = no_links(runtime.work_root / 'maintenance/auto-upgrade/qualification' /
                    (request['id'] + '-acceptance.json'))
    atomic_json(path, receipt)
    reference = {'path': str(path), 'sha256': file_hash(path)}
    _register_ref(state, checked['target']['manifest_sha256'], 'isolated_acceptance_ref', reference)
    return reference
