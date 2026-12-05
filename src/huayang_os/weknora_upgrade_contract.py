"""Read-only collection and exact production contracts for the reviewed 082->083 adapter.

Collection never closes ingress, stops a producer, backs up or migrates a database.
The host owns those journalled actions and their independent receipts.
"""
from copy import deepcopy
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import time
from uuid import uuid4

from .weknora_maintenance import (Docker, MaintenanceError, TARGET, TARGET_IMAGES,
    SQL_NAME, require, inside, no_links, read_json, file_hash, digest, atomic_json,
    validate_probe_sql, env_values, pid_alive)
from .weknora_production import (ProductionMaintenance, ROLES, WEKNORA,
    DEPLOYMENT_SOURCES, LEGACY_COMPOSE, RUNTIME_CONFIG_NAMES, READ_MCP_TOOLS,
    GATEWAY_NATIVE_CODE, GATEWAY_SOURCE_FILES, reference_environment,
    activated_ingress_deployment, validate_compatibility_receipt, COMPATIBILITY_CHECKS)

ADAPTER = 'weknora-v0.8.2-v0.8.3'
SEQUENCE = ['seal', 'backup', 'restore-old', 'verify-old', 'restore-new',
            'migrate', 'verify-new', 'cutover', 'commit-writes']
# Exact guard phases emitted by the host and NativeQualification. These share
# controls/target/idle/capacity checks; no prefix wildcard grants new phases.
QUALIFICATION_PHASES = frozenset(('resources', 'synthetic_images_prepare',
    'synthetic_image_pull', 'synthetic_embedding_budget', 'synthetic_upload_send',
    'synthetic_parser_wait', 'synthetic_initialize', 'synthetic_create_source',
    'synthetic_database_bootstrap_wait', 'synthetic_database_wait',
    'synthetic_owner_register', 'synthetic_schema_wait', 'synthetic_owner_login',
    'synthetic_target_probe', 'synthetic_target_login', 'synthetic_qualification_cache',
    'synthetic_cleanup', 'synthetic_scrub_deployment_copies', 'synthetic_cleanup_host_files'))
EXECUTION_PHASES = frozenset(('prepare', 'resume', 'recovery', 'activate-ingress',
    'rollback', 'abort-maintenance', *SEQUENCE)) | QUALIFICATION_PHASES
PROBE_KINDS = {'identity', 'acl', 'body', 'native_skill', 'bm25_positive',
               'bm25_negative', 'hnsw', 'hnsw_index'}
STATE_PATH_NAMES = ('knowledge-flow', 'cli-worker', 'skill-sync', 'rules', 'skills',
    'natural', 'pricing', 'reliability', 'model-settings', 'maintenance/auto-upgrade')
QUIESCENCE = [
    {'kind': 'native_async_pending', 'sql': "SELECT (SELECT count(*) FROM knowledges WHERE deleted_at IS NULL AND (parse_status IN ('pending','processing','running') OR summary_status IN ('pending','processing','running') OR pending_subtasks_count>0))+(SELECT count(*) FROM task_pending_ops);"},
    {'kind': 'scheduled_datasources', 'sql': "SELECT count(*) FROM data_sources WHERE deleted_at IS NULL AND (status IN ('syncing','running','pending') OR coalesce(sync_schedule,'')<>'');"},
    {'kind': 'cleanup_candidates', 'sql': "SELECT count(*) FROM resources WHERE deleted_at IS NULL AND expires_at IS NOT NULL AND expires_at<=CURRENT_TIMESTAMP;"},
]


def _ref(runtime, spec, code):
    require(isinstance(spec, dict) and re.fullmatch(r'[0-9a-f]{64}', spec.get('sha256', '')), code)
    supplied = Path(spec.get('path', ''))
    path = no_links(supplied if supplied.is_absolute() else runtime.work_root / supplied).resolve()
    require(any(path.is_relative_to(no_links(root).resolve()) for root in (runtime.root, runtime.work_root)), code)
    require(path.is_file() and file_hash(path) == spec['sha256'], code)
    return read_json(path), path


def _retain_descriptor(runtime, kind, identity, source):
    """Retain exact public deployment-gate bytes at the engine's supported path."""
    from .locking import file_lock
    require(kind in ('upgrade-targets', 'upgrade-compatibility') and
        re.fullmatch(r'[0-9a-f]{64}', identity), 'upgrade_deployment_descriptor_identity_invalid')
    directory = inside(runtime.root / 'deploy' / kind, runtime.root)
    destination = inside(directory / (identity + '.json'), runtime.root)
    raw = no_links(source).read_bytes()
    require(len(raw) <= 4 * 1024 * 1024, 'upgrade_deployment_descriptor_too_large')
    with file_lock(no_links(directory / (identity + '.lock'))):
        if destination.exists():
            require(destination.read_bytes() == raw, 'upgrade_deployment_descriptor_conflict')
            return destination
        temporary = no_links(directory / (identity + '.' + uuid4().hex + '.tmp'))
        try:
            with temporary.open('xb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            temporary.replace(destination)
        finally:
            if temporary.exists():
                temporary.unlink()
        require(destination.read_bytes() == raw, 'upgrade_deployment_descriptor_readback_changed')
    return destination


def _sql(docker, user, database, sql):
    require(SQL_NAME.fullmatch(user or '') and SQL_NAME.fullmatch(database or ''), 'upgrade_database_identity_invalid')
    validate_probe_sql(sql)
    # No original output or command stderr enters public receipts.
    raw = docker.run(['exec', '-i', 'huayang-os-postgres', 'psql', '-X', '-qAt',
        '-v', 'ON_ERROR_STOP=1', '-U', user, '-d', database],
        data=("BEGIN READ ONLY;\nSET LOCAL statement_timeout='10s';\n" + sql.rstrip(';') + ';\nCOMMIT;').encode())
    require(len(raw) <= 16 * 1024 * 1024, 'upgrade_read_probe_output_too_large')
    return raw


def _database_identity(docker):
    info = docker.inspect('container', 'huayang-os-postgres')
    values = dict(item.split('=', 1) for item in info['Config'].get('Env', []) if '=' in item)
    user, name = values.get('POSTGRES_USER'), values.get('POSTGRES_DB')
    require(SQL_NAME.fullmatch(user or '') and SQL_NAME.fullmatch(name or ''), 'upgrade_database_identity_unavailable')
    return user, name


def _literal(value):
    require(isinstance(value, str) and len(value) <= 200 and '\x00' not in value and '\\' not in value,
            'upgrade_fixture_literal_invalid')
    return "'" + value.replace("'", "''") + "'"


def collect_source_fixture(runtime, *, docker=None, client=None):
    """Select an existing scoped document; freeze actual SQL/API bytes, never templates.

    Returns a non-secret fixture contract. Caller may atomically retain it under
    its request directory. Native API reads use the existing Vault audit path.
    No vector embedding request or content write is issued.
    """
    docker = docker or Docker(runtime)
    user, name = _database_identity(docker)
    from .native_records import NativeRecordClient
    config = dict(runtime.knowledge_config())
    config.update(base_url=runtime.url('api'), write_enabled=False)
    if client is None:
        vault = runtime.vault()
        permitted = {config.get('api_credential_id'), config.get('mcp_credential_id')}
        class SelectedVault:
            def api_secret(self, reference, *, actor=None):
                require(reference in permitted, 'upgrade_native_credential_outside_scope')
                row = vault.get(reference)
                require(row.get('enabled') is True and row.get('kind') == 'api', 'upgrade_native_credential_unavailable')
                return vault.reveal(reference, actor='weknora-auto-upgrade-source-read')
        client = NativeRecordClient(config, SelectedVault())
    client.connect()
    selected = None
    for kb in sorted(client.mcp_kb_ids)[:8]:
        documents = client.documents(kb, page=1, page_size=8).get('documents', [])
        for row in documents:
            doc = row.get('id') or row.get('knowledge_id')
            if not isinstance(doc, str) or not re.fullmatch(r'[0-9a-f-]{36}', doc):
                continue
            if _sql(docker, user, name, 'SELECT count(*) FROM embeddings WHERE knowledge_id=' + _literal(doc) +
                    ' AND embedding IS NOT NULL;').strip() == b'0':
                continue
            original = client.read_all(doc, limit=20, max_pages=10)
            if original.get('complete') is not True:
                continue
            body = '\n'.join(chunk['content'] for chunk in original['chunks'])
            terms = re.findall(r'[A-Za-z][A-Za-z0-9_-]{3,30}|[\u4e00-\u9fff]{2,8}', row.get('title', '') + '\n' + body[:300])
            for term in list(dict.fromkeys(terms))[:3]:
                query = term[:2] if re.match(r'[\u4e00-\u9fff]', term) else term
                if not _sql(docker, user, name, 'SELECT id FROM embeddings WHERE id @@@ ' +
                        _literal('content:' + query) + ' AND knowledge_id=' + _literal(doc) + ' LIMIT 1;').strip():
                    continue
                result = client.search(query, mode='keyword', knowledge_base_ids=[kb], limit=10)
                if any(item.get('knowledge_id') == doc for item in result['results']):
                    selected = {'knowledge_base_id': kb, 'knowledge_id': doc,
                        'body_sha256': hashlib.sha256(body.encode()).hexdigest(), 'positive_query': query,
                        'negative_query': ''.join(chr(97 + int(x, 16)) for x in hashlib.sha256(doc.encode()).hexdigest()[:40]), 'originals': []}
                    break
            if selected:
                break
        if selected:
            break
    require(selected is not None, 'upgrade_source_scoped_keyword_fixture_unavailable')
    require(not client.search(selected['negative_query'], mode='keyword',
        knowledge_base_ids=[selected['knowledge_base_id']])['results'], 'upgrade_negative_fixture_not_empty')
    # One existing source original is enough for a bounded parser/download check.
    for kb in sorted(getattr(client, 'source_kb_ids', set()))[:4]:
        for row in client.source_documents(kb, page=1, page_size=4).get('documents', []):
            doc = row.get('id') or row.get('knowledge_id')
            if not doc:
                continue
            raw, receipt = client._original_bytes(doc)
            require(receipt['knowledge_base_id'] == kb, 'upgrade_original_fixture_scope_changed')
            selected['originals'].append({'knowledge_id': doc, 'knowledge_base_id': kb,
                'sha256': hashlib.sha256(raw).hexdigest()})
            break
        if selected['originals']:
            break
    require(selected['originals'], 'upgrade_source_original_fixture_unavailable')
    doc, kb, term, negative = map(_literal, (selected['knowledge_id'], selected['knowledge_base_id'],
        'content:' + selected['positive_query'], 'content:' + selected['negative_query']))
    queries = {
        'identity': "SELECT id,tenant_id,is_active,can_access_all_tenants,is_system_admin FROM users ORDER BY id;",
        'acl': "SELECT user_id,tenant_id,role,status FROM tenant_members WHERE deleted_at IS NULL ORDER BY tenant_id,user_id;",
        'body': 'SELECT id,chunk_index,content,is_enabled FROM chunks WHERE knowledge_id=' + doc + ' AND deleted_at IS NULL ORDER BY chunk_index,id;',
        'native_skill': "SELECT id,tenant_id,name,version,bundle_ref,bundle_sha256 FROM tenant_skill_catalog WHERE deleted_at IS NULL ORDER BY tenant_id,id;",
        'bm25_positive': 'SELECT knowledge_id,chunk_id FROM embeddings WHERE id @@@ ' + term + ' AND knowledge_base_id=' + kb + ' ORDER BY knowledge_id,chunk_id;',
        'bm25_negative': 'SELECT knowledge_id,chunk_id FROM embeddings WHERE id @@@ ' + negative + ' AND knowledge_base_id=' + kb + ' ORDER BY knowledge_id,chunk_id;',
        'hnsw': 'SELECT id,knowledge_id,chunk_id FROM embeddings WHERE embedding IS NOT NULL AND knowledge_id=' + doc + ' ORDER BY embedding <=> (SELECT embedding FROM embeddings WHERE knowledge_id=' + doc + ' AND embedding IS NOT NULL ORDER BY id LIMIT 1),id LIMIT 10;',
        'hnsw_index': "SELECT c.relname,i.indisvalid,i.indisready FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam WHERE a.amname='hnsw' ORDER BY c.relname;",
    }
    probes = []
    for kind, sql in queries.items():
        raw = _sql(docker, user, name, sql)
        require(kind == 'bm25_negative' or bool(raw.strip()), 'upgrade_source_probe_empty_' + kind)
        require(kind != 'bm25_negative' or not raw.strip(), 'upgrade_source_negative_sql_not_empty')
        probes.append({'kind': kind, 'sql': sql, 'expected_sha256': hashlib.sha256(raw).hexdigest()})
    for row in QUIESCENCE:
        raw = _sql(docker, user, name, row['sql'])
        require(re.fullmatch(rb'\d+\s*', raw), 'upgrade_quiescence_probe_unavailable_' + row['kind'])
    refs = sorted({config.get('api_credential_id'), config.get('mcp_credential_id')} - {None})
    return {'schema_version': 1, 'adapter_id': ADAPTER, 'probes': probes,
        'api_probe': {'knowledge_config': config, 'credential_ids': refs, 'fixture': selected,
            'allow_draft_write': False, 'quiescence_probes': deepcopy(QUIESCENCE)},
        'source_lock_sha256': file_hash(runtime.root / 'upstream/weknora.lock.json'),
        'collected_at': time.time()}


def compatibility_plan(runtime, request):
    """A concrete plan is not a backup recovery or compatibility success receipt."""
    target, _ = _ref(runtime, request['target_ref'], 'upgrade_target_reference_invalid')
    lock = read_json(runtime.root / 'upstream/weknora.lock.json')
    supported = lock.get('release') == 'v0.8.2' and target.get('target', {}).get('commit') == TARGET['commit']
    return {'status': 'planned' if supported else 'needs_adapter', 'adapter_id': ADAPTER if supported else None,
        'source_release': lock.get('release'), 'target_release': target.get('target', {}).get('release'),
        'sequence': SEQUENCE, 'recovery_before_cutover': ['backup', 'restore-old', 'verify-old'],
        'checks': sorted(COMPATIBILITY_CHECKS),
        'backup_recovery': 'pending_host_execution', 'business_write_commit_fence': 'never_restore_old_snapshot_after_commit_writes',
        'required_receipt': 'policy.contract_adapter.isolated_acceptance_ref', 'production_mutations': False}


def _bindings(runtime, adapter, values):
    vault = runtime.vault()
    selected = adapter.get('secret_bindings', {})
    fields = {key for key, value in values.items() if value and re.search(r'(?:PASSWORD|SECRET|TOKEN|API_KEY|AES_KEY)$', key)}
    require(fields <= set(selected), 'upgrade_selected_environment_vault_bindings_required')
    result = {}
    for field in sorted(fields):
        ref = selected[field]
        reference = ref if isinstance(ref, str) else ref.get('id')
        row = vault.get(reference)
        require(row.get('enabled') is True and row.get('kind') == 'application', 'upgrade_environment_vault_binding_unavailable')
        result[field] = {key: row[key] for key in ('id', 'version', 'kind', 'service', 'address', 'account')}
    reference_environment(values, result, vault)  # comparison occurs only in memory; auditable reveal
    return result


def _port_pair(runtime, identity):
    used = set(runtime.ports.values())
    start = 20000 + int(identity[:8], 16) % 20000
    for offset in range(512):
        ports = [start + offset * 2, start + offset * 2 + 1]
        if used.intersection(ports):
            continue
        sockets = []
        try:
            for port in ports:
                handle = socket.socket()
                sockets.append(handle)
                handle.bind(('127.0.0.1', port))
            return ports
        except OSError:
            pass
        finally:
            for handle in sockets:
                handle.close()
    raise MaintenanceError('upgrade_isolated_ports_unavailable')


def _host(runtime):
    path = runtime.work_root / 'cli-worker/worker.json'
    require(path.is_file(), 'upgrade_actual_host_cli_identity_missing')
    value = read_json(path)
    require(value.get('worker_id') and type(value.get('pid')) is int and value['pid'] > 0,
            'upgrade_actual_host_cli_identity_invalid')
    alive = pid_alive(value['pid'])
    if alive:
        require(value.get('phase') == 'idle' and not value.get('task_id'), 'upgrade_busy_host_cli_wait_for_idle')
    return {'worker_id': value['worker_id'], 'pid': value['pid'], 'was_running': alive,
        'config_sha256': file_hash(runtime.work_root / 'config/cli-worker.json')}


def _capacity(runtime, docker, adapter, containers):
    sizes = {}
    # du/df inspect existing mounts in their existing owner containers; no helper image.
    for role, destination in (('postgres', '/var/lib/postgresql/data'), ('redis', '/data'), ('docreader', '/tmp/docreader')):
        raw = docker.run(['exec', containers[role]['id'], 'du', '-sk', destination])
        require(re.match(rb'^\d+\s', raw), 'upgrade_volume_size_unavailable_' + role)
        sizes[role] = int(raw.split()[0]) * 1024
    raw = docker.run(['exec', containers['postgres']['id'], 'df', '-Pk', '/var/lib/postgresql/data'])
    lines = raw.splitlines()
    require(len(lines) >= 2 and len(lines[-1].split()) >= 6, 'upgrade_docker_free_space_unavailable')
    docker_free = int(lines[-1].split()[3]) * 1024
    info = json.loads(docker.run(['info', '--format', '{{json .}}']))
    stats = docker.run(['stats', '--no-stream', '--format', '{{json .}}'])
    memory_used = 0
    for line in stats.splitlines():
        row = json.loads(line)
        number = row.get('MemUsage', '').split('/')[0].strip()
        match = re.fullmatch(r'([0-9.]+)\s*(B|KiB|MiB|GiB|kB|MB|GB)', number)
        require(match, 'upgrade_docker_memory_usage_unavailable')
        memory_used += int(float(match[1]) * {'B': 1, 'KiB': 1024, 'MiB': 1024**2, 'GiB': 1024**3,
            'kB': 1000, 'MB': 1000**2, 'GB': 1000**3}[match[2]])
    local = 0
    for root in [runtime.work_root / name for name in ('weknora/files', *STATE_PATH_NAMES)]:
        if root.is_dir():
            for path in root.rglob('*'):
                no_links(path)
                if path.is_file():
                    local += path.stat().st_size
    for name in RUNTIME_CONFIG_NAMES | {'weknora.env'}:
        path = no_links(runtime.work_root / 'config' / name)
        if path.is_file():
            local += path.stat().st_size
    # Backup + two independent restore slots + migration headroom, and 4GiB spare.
    total = sum(sizes.values()) + local
    minimum_disk = max(8 * 1024**3, total * 4 + 4 * 1024**3)
    # Existing Maintenance.render limits each slot to postgres 1536MiB and
    # app/redis/docreader 768MiB each. Both slots plus 512MiB control headroom.
    minimum_memory = (2 * (1536 + 3 * 768) + 512) * 1024**2
    minimum_cpus = 4  # four 1-CPU roles in the serially exercised restore slot
    limits = adapter.get('capacity', {})
    minimum_disk = max(minimum_disk, int(limits.get('min_free_bytes', 0)))
    minimum_memory = max(minimum_memory, int(limits.get('min_free_memory_bytes', 0)))
    host_free = shutil.disk_usage(runtime.work_root).free
    result = {'source_volume_bytes': sizes, 'local_files_bytes': local, 'host_free_bytes': host_free,
        'docker_free_bytes': docker_free, 'docker_memory_bytes': info.get('MemTotal'),
        'measured_container_memory_bytes': memory_used, 'cpus': info.get('NCPU'),
        'required_free_bytes': minimum_disk, 'required_free_memory_bytes': minimum_memory,
        'required_cpus': minimum_cpus}
    require(host_free >= minimum_disk and docker_free >= minimum_disk, 'upgrade_capacity_disk_insufficient')
    require(type(info.get('MemTotal')) is int and info['MemTotal'] - memory_used >= minimum_memory
        and type(info.get('NCPU')) is int and info['NCPU'] >= minimum_cpus, 'upgrade_capacity_memory_or_cpu_insufficient')
    return result


def _selected_state_paths(runtime):
    # Only the metadata subtree: maintenance/<operation>/backups and snapshots
    # are siblings, so including this path cannot recurse into this backup.
    return [name for name in STATE_PATH_NAMES if no_links(runtime.work_root / name).is_dir()]


def _authorization(manifest, request, actions, now):
    # validate_request has verified the persistent policy and original user event.
    return {'schema_version': 1, 'kind': 'explicit-production-maintenance',
        'user_event_id': request['event_id'], 'policy_ref': deepcopy(request['policy_ref']),
        'manifest_sha256': digest(manifest), 'target_manifest_sha256': manifest['target_freeze']['manifest_sha256'],
        'maintenance_id': manifest['production_execution']['maintenance_id'],
        'not_before': now, 'expires_at': now + 14400,
        'operations': {action: 'upgrade-' + request['id'] + '-' + action for action in actions}}


def _bundle(manifest, request, actions, now):
    authorization = _authorization(manifest, request, actions, now)
    return {'manifest': manifest, 'authorization': authorization, 'manifest_sha256': digest(manifest),
        'authorization_sha256': digest(authorization)}


def _idle_lanes(runtime, code):
    """Let a short self-observation finish; never exclude its still-running row.

    The dispatcher takes the existing short MaintenanceDrain immediately after
    this observation, then calls this again under that fence. Discovery/model
    work in the same lane is still busy and is never treated as a status read.
    """
    state_root = runtime.work_root / 'knowledge-flow'
    deadline = time.monotonic() + 1
    own_lane = 'system-queues/weknora-upgrade/background-tasks.sqlite3'
    while True:
        queues = {}
        for path in [state_root / 'background/background-tasks.sqlite3',
                *sorted((state_root / 'system-queues').glob('*/background-tasks.sqlite3'))]:
            if not path.is_file():
                continue
            no_links(path)
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=.1)) as db:
                counts = dict(db.execute('SELECT status,count(*) FROM background_tasks GROUP BY status'))
            queues[path.relative_to(state_root).as_posix()] = counts
        running = [name for name, counts in queues.items() if counts.get('running', 0)]
        if not running:
            return queues
        require(running == [own_lane] and time.monotonic() < deadline, code)
        time.sleep(.05)


def collect_producer_freeze(runtime, request):
    """Read back an already acquired engine lease; this function never acquires it."""
    from .background_tasks import MaintenanceDrain
    lease = MaintenanceDrain(runtime.work_root / 'knowledge-flow').active()
    require(lease and lease['task_id'] == 'ing-' + request['id'], 'upgrade_actual_ingress_producer_lease_required')
    queues = _idle_lanes(runtime, 'upgrade_busy_producer_handler_wait_for_idle')
    return {'schema_version': 1, 'request_id': request['id'], 'state': 'frozen',
        'producer_drain_token': lease['token'], 'producer_drain_owner': lease['task_id'],
        'expires_at': lease['expires_at'], 'queue_counts': queues,
        'scope': 'existing_maintenance_claim_gate_only_hooks_may_persist_local_events'}


def validate_execution_gate(runtime, request, phase):
    """Revalidate current controls and remaining space without resurrecting stopped sources.

    The ProductionMaintenance action still verifies its exact source identity,
    ingress/drain, restore receipts and cutover fence. This supplemental check
    cannot turn a plan or an earlier preflight into a cutover success.
    """
    from .flow_state import FlowState
    from .weknora_upgrade_policy import validate_request
    checked = validate_request(runtime, FlowState.open_existing(runtime.work_root / 'knowledge-flow'), request)
    require(isinstance(phase, str) and phase in EXECUTION_PHASES, 'upgrade_execution_phase_invalid')
    target = checked['target']
    require(target.get('target', {}).get('commit') == TARGET['commit'], 'upgrade_needs_adapter_target_changed')
    queues = _idle_lanes(runtime, 'upgrade_busy_execution_handler_wait_for_idle')
    docker = Docker(runtime)
    # Both capacity stores must retain a real measured 1GiB reserve. Full
    # preflight already accounts for backup/two slots. Requiring that original
    # free budget again after every consumed slot would falsely block progress.
    host_free = shutil.disk_usage(runtime.work_root).free
    raw = docker.run(['exec', 'huayang-os-postgres', 'df', '-Pk', '/var/lib/postgresql/data'])
    lines = raw.splitlines()
    require(len(lines) >= 2 and len(lines[-1].split()) >= 6, 'upgrade_execution_disk_measurement_unavailable')
    docker_free = int(lines[-1].split()[3]) * 1024
    require(min(host_free, docker_free) >= 1024**3, 'upgrade_execution_disk_reserve_exhausted')
    if phase in ('prepare', 'seal', 'activate-ingress') or phase in QUALIFICATION_PHASES:
        # _host checks a live worker is idle; it accepts an addressed worker that
        # is already stopped. Resume/recovery need no old-worker liveness check.
        _host(runtime)
    return {'status': 'passed', 'phase': phase, 'measured_at': time.time(),
        'host_free_bytes': host_free, 'docker_free_bytes': docker_free, 'queue_counts': queues,
        'action_specific_checks': 'required_in_existing_production_engine'}


def prepare(runtime, request):
    """Freeze one exact contract; reject missing evidence and keep busy work waiting."""
    from .flow_state import FlowState
    from .weknora_upgrade_policy import validate_request
    state = FlowState.open_existing(runtime.work_root / 'knowledge-flow')
    checked = validate_request(runtime, state, request)
    policy, assessment, frozen = checked['policy'], checked['assessment'], checked['target']
    require(assessment.get('decision') == 'recommend' and not assessment.get('unresolved_severe_regressions'),
        'upgrade_feedback_recommendation_not_ready')
    lock_path = runtime.root / 'upstream/weknora.lock.json'
    lock = read_json(lock_path)
    require(lock.get('release') == 'v0.8.2' and frozen.get('target', {}).get('release') == TARGET['release']
        and frozen['target'].get('commit') == TARGET['commit']
        and all(frozen['images'][role]['immutable_reference'] == value for role, value in TARGET_IMAGES.items()),
        'upgrade_needs_adapter_target_not_v082_to_v083')
    selected_target, target_path = _ref(runtime, request['target_ref'], 'upgrade_target_reference_changed')
    require(selected_target == frozen, 'upgrade_target_reference_differs_from_validated_request')
    adapter = policy.get('contract_adapter', {})
    require(adapter.get('id') == ADAPTER, 'upgrade_needs_adapter_contract_configuration_missing')
    docker = Docker(runtime)
    user, database = _database_identity(docker)
    exact = {}
    pinned = {row['service']: row['reference'] for row in lock['runtime_images']}
    for role in sorted(ROLES):
        info = docker.inspect('container', 'huayang-os-' + role)
        require(info.get('State', {}).get('Running') is True and info['Config']['Image'] == pinned[role],
            'upgrade_current_container_not_running_locked_' + role)
        require(info['Config'].get('Labels', {}).get('com.docker.compose.project') == 'huayang-os'
            and info['Config'].get('Labels', {}).get('com.docker.compose.service') == role,
            'upgrade_current_container_not_owned_' + role)
        exact[role] = {'name': 'huayang-os-' + role, 'id': info['Id'], 'image': info['Config']['Image'],
            'mounts': info.get('Mounts', []), 'networks': sorted(info['NetworkSettings']['Networks']),
            'ports': info['HostConfig'].get('PortBindings') or {}}
    host = _host(runtime)
    capacity = _capacity(runtime, docker, adapter, exact)
    values = env_values(runtime.work_root / 'config/weknora.env')
    bindings = _bindings(runtime, adapter, values)
    vault = runtime.vault()
    if adapter.get('source_fixture_ref'):
        fixture, _ = _ref(runtime, adapter['source_fixture_ref'], 'upgrade_source_fixture_reference_changed')
    else:
        fixture = collect_source_fixture(runtime, docker=docker)
    require(fixture.get('adapter_id') == ADAPTER and fixture.get('source_lock_sha256') == file_hash(lock_path)
        and {row.get('kind') for row in fixture.get('probes', [])} >= PROBE_KINDS,
        'upgrade_source_fixture_adapter_or_lock_changed')
    # Recollect every golden SHA from the current source, including a supplied fixture.
    for probe in fixture['probes']:
        probe['expected_sha256'] = hashlib.sha256(_sql(docker, user, database, probe['sql'])).hexdigest()
    for probe in fixture['api_probe']['quiescence_probes']:
        require(_sql(docker, user, database, probe['sql']).strip() == b'0',
            'upgrade_busy_native_' + probe['kind'] + '_wait_for_idle')
    configs = {'config.yaml': {'path': str(runtime.root / 'upstream/weknora/config/config.yaml'),
        'sha256': file_hash(runtime.root / 'upstream/weknora/config/config.yaml')}}
    for name in sorted(RUNTIME_CONFIG_NAMES):
        path = runtime.work_root / 'config' / name
        if path.is_file():
            configs[name] = {'path': str(path), 'sha256': file_hash(path)}
    native_bindings = {}
    for reference in fixture['api_probe']['credential_ids']:
        row = vault.get(reference)
        require(row.get('enabled') is True and row.get('kind') == 'api', 'upgrade_native_credential_changed')
        native_bindings[reference] = {key: row[key] for key in ('version', 'kind', 'service', 'address', 'account')}
    gateway = vault.get('litellm-admin')
    require(gateway.get('enabled') is True and gateway.get('kind') == 'application', 'upgrade_gateway_admin_unavailable')
    gateway_binding = {key: gateway[key] for key in ('id', 'version', 'kind', 'service', 'address', 'account')}
    gateway_binding['auth_kind'] = 'native_admin_login'
    native = json.loads(docker.run(['exec', '-i', exact['litellm']['id'], 'python', '-c', GATEWAY_NATIVE_CODE],
        data=json.dumps(sorted(GATEWAY_SOURCE_FILES)).encode()))
    require(native.get('version') == '1.100.3' and native.get('outer_asgi_registration_present') is True
        and len(native.get('worker_pids', [])) == 1, 'upgrade_gateway_source_or_worker_unverified')
    pending = activated_ingress_deployment(runtime) is None
    mid = ('ing-' if pending else '') + request['id']
    root = inside(runtime.work_root / 'maintenance' / mid, runtime.work_root)
    identity = runtime.instance_file or runtime.root / 'deploy/instance.example.json'
    state_paths = _selected_state_paths(runtime)
    sources = DEPLOYMENT_SOURCES | ({LEGACY_COMPOSE} if pending else set())
    contract = {'schema_version': 1, 'maintenance_id': mid, 'instance_file': str(identity),
        'instance_sha256': file_hash(identity), 'source_lock_sha256': file_hash(lock_path), 'containers': exact,
        'writers': ['frontend', 'app', 'docreader', 'workbench', 'litellm', 'host-cli'],
        'database_user': user, 'database_name': database,
        'database_catalog': _sql(docker, user, 'postgres', 'SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname;').decode().splitlines(),
        'secret_bindings': bindings, 'native_credential_bindings': native_bindings,
        'gateway_credential_binding': gateway_binding, 'gateway_native_sources': native['sources'],
        'native_read_tools': sorted(READ_MCP_TOOLS), 'deployment_sources': {name: file_hash(runtime.root / name) for name in sources},
        'files_path': str(runtime.work_root / 'weknora/files'), 'env_path': str(runtime.work_root / 'config/weknora.env'),
        'state_paths': state_paths, 'config_files': configs, 'host_cli': host, 'other_writer_pids': [],
        'temporary_measure_registry_sha256': file_hash(runtime.root / 'docs/知识工作说明.md'),
        'ingress_state': 'pending' if pending else 'activated'}
    require(contract['database_user'] == bindings['DB_PASSWORD']['account'], 'upgrade_database_vault_account_mismatch')
    source = {'namespace': 'huayang-os', 'root': str(root / 'source-snapshot'), 'synthetic': False,
        'containers': {role: exact[role]['name'] for role in WEKNORA}, 'images': {role: pinned[role] for role in WEKNORA},
        'volumes': {}, 'writers': ['app', 'docreader'], 'db_user': user, 'db_name': database,
        'local_paths': ['config', *state_paths], 'api_port': runtime.ports['api']}
    networks = set.intersection(*[set(exact[role]['networks']) for role in ('app', 'postgres', 'redis', 'docreader')])
    require(len(networks) == 1, 'upgrade_source_core_network_ambiguous')
    source['network'] = next(iter(networks))
    for role, destination in (('postgres', '/var/lib/postgresql/data'), ('redis', '/data'), ('docreader', '/tmp/docreader')):
        mounts = [m for m in exact[role]['mounts'] if m.get('Type') == 'volume' and m.get('Destination') == destination]
        require(len(mounts) == 1, 'upgrade_source_volume_unavailable_' + role)
        source['volumes'][role] = mounts[0]['Name']
    instances = {'source': source}
    for slot, port in zip(('old', 'new'), _port_pair(runtime, request['id'])):
        namespace = 'huayang-maint-' + mid + '-' + slot
        instances[slot] = {**source, 'root': str(root / slot), 'namespace': namespace,
            'containers': {role: namespace + '-' + role for role in ('app', 'postgres', 'redis', 'docreader')},
            'volumes': {role: namespace + '-' + role + '-data' for role in ('postgres', 'redis', 'docreader')},
            'images': {role: pinned[role] for role in ('app', 'postgres', 'redis', 'docreader')},
            'network': namespace + '-core', 'api_port': port}
    instances['new']['images']['docreader'] = frozen['images']['docreader']['immutable_reference']
    target_path = _retain_descriptor(runtime, 'upgrade-targets', frozen['manifest_sha256'], target_path)
    manifest = {'schema_version': 1, 'scope': 'production', 'synthetic': False, 'root': str(root),
        'target': deepcopy(TARGET), 'target_freeze': {'path': str(target_path),
            'manifest_sha256': frozen['manifest_sha256']}, 'instances': instances,
        'native_docreader_target': {'manifest_sha256': frozen['manifest_sha256'],
            'reference': frozen['images']['docreader']['immutable_reference']},
        'probes': fixture['probes'], 'api_probe': fixture['api_probe'], 'production_execution': contract}
    if pending:
        # This claim is established by the existing engine's held drain + locks,
        # not a Boolean supplied by the model or fixture configuration.
        require(adapter.get('ingress_producer_freeze_ref'), 'upgrade_ingress_producer_freeze_receipt_required')
        freeze, _ = _ref(runtime, adapter['ingress_producer_freeze_ref'], 'upgrade_ingress_producer_freeze_receipt_changed')
        require(freeze.get('request_id') == request['id'] and freeze.get('state') == 'frozen'
            and type(freeze.get('expires_at')) in (int, float) and time.time() < freeze['expires_at']
            and freeze.get('producer_drain_token'), 'upgrade_ingress_producer_freeze_not_current')
        current_freeze = collect_producer_freeze(runtime, request)
        require(all(current_freeze[key] == freeze.get(key) for key in
            ('producer_drain_token', 'producer_drain_owner', 'expires_at')),
            'upgrade_ingress_producer_lease_changed')
        contract.update(activation_producers_frozen=True, activation_user_event_id=request['event_id'])
    else:
        acceptance, path = _ref(runtime, adapter.get('isolated_acceptance_ref'), 'upgrade_isolated_compatibility_receipt_required')
        ids = set(re.findall(r'WK-[A-Z]+-\d+', (runtime.root / 'docs/知识工作说明.md').read_text(encoding='utf-8')))
        validate_compatibility_receipt(acceptance, file_hash(lock_path), frozen['manifest_sha256'], measure_ids=ids)
        path = _retain_descriptor(runtime, 'upgrade-compatibility', frozen['manifest_sha256'], path)
        contract['isolated_acceptance'] = {'path': str(path), 'sha256': file_hash(path)}
    engine = ProductionMaintenance(runtime.root, manifest, docker=docker)
    engine.validate_contract()
    engine.source_guard()
    engine.lane_metadata()
    engine.gateway_loaded()
    engine.gateway_backlog()
    engine.native_consumer_probe('source')
    # Plan-only metadata stays distinct from future actual backup/restore checks.
    evidence = {'capacity': capacity, 'compatibility_plan': compatibility_plan(runtime, request),
        'source_fixture_sha256': digest(fixture), 'backup_recovery': 'pending_host_execution'}
    gates = {'feedback': 'passed', 'capacity': 'passed', 'idle': 'passed', 'compatibility_plan': 'passed'}
    bundle = _bundle(manifest, request, ['activate-ingress'] if pending else [*SEQUENCE, 'rollback', 'abort-maintenance'], time.time())
    return {'ingress_activation': bundle, 'gates': gates, 'evidence': evidence} if pending else {**bundle, 'gates': gates, 'evidence': evidence}
