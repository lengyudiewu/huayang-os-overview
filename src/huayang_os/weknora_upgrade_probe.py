"""Executable synthetic native fixtures for the fixed 0.8.2 -> 0.8.3 adapter.

Uses Maintenance's Docker/render/restore engine, NativeUserClient,
NativeRecordClient and SkillSync. It never calls Production.verify or inspects
private knowledge. All writes target newly owned, labeled rehearsal resources.
Nothing runs on import, and no check is passed before its actual probe returns.
"""
from copy import deepcopy
import hashlib
import importlib
import io
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace
from urllib.parse import urlencode, quote
from uuid import uuid4
import zipfile

from .weknora_maintenance import (Maintenance, Docker, Journal, TARGET, TARGET_IMAGES,
    LABEL, SYNTHETIC, inside, no_links, require, read_json, atomic_json, file_hash,
    digest, validate_manifest, private_directory, inventory_tree, MaintenanceError, env_values)
from .weknora_production import selected_secret, write_environment


PROCESS = {'summary_enabled': False, 'enable_multimodel': False, 'graph_enabled': False,
           'question_generation_config': {'enabled': False}}
EMBEDDING = 'qwen3.7-text-embedding'
FIXTURE_VERSION = 'native-qualification-v4-distinct-parser-payload'
FIELDS = {'DB_PASSWORD', 'REDIS_PASSWORD', 'SYSTEM_AES_KEY', 'JWT_SECRET'}


def _data(answer):
    require(isinstance(answer, dict) and answer.get('success') is True and 'data' in answer,
            'synthetic_native_response_invalid')
    return answer['data']


def _uuid(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F-]{36}', value),
            'synthetic_native_id_invalid')
    return value


def fixture_files(identity):
    """Small deterministic originals; >20 chunks must be verified, not assumed."""
    marker = 'qualmarker' + identity[:12]
    paragraphs = [f'{marker} section {number:02d}. ' +
                  ('Synthetic public qualification text for upload parsing and pagination. ' * 3)
                  for number in range(22)]
    return marker, ('\n\n'.join(paragraphs) + '\n').encode('utf8')


def negative_keyword_query(identity):
    """One absent alphabetic token, independent of the positive marker.

    Native PostgreSQL keyword recall uses match-any-token (|||). Lindera
    splits a hex identity into shared letter/number tokens, so reusing that
    identity inside a supposedly absent query is a positive search control.
    """
    value = hashlib.sha256(('negative-keyword:' + identity).encode()).hexdigest()
    return 'zxqvabsent' + value.translate(str.maketrans('0123456789abcdef', 'ghijklmnopqrstuv'))


def skill_files(name):
    return {'SKILL.md': (f'---\nname: {name}\ndescription: Synthetic isolated upgrade probe.\n---\n\n'
                         'Read references/example.txt and return the literal fixture marker.\n').encode(),
            'references/example.txt': b'SYNTHETIC_UPGRADE_SKILL\n'}


class _ScopedVault:
    """Only an explicitly selected owner's address is rebound in memory."""
    def __init__(self, central, reference, origin):
        self.central, self.reference, self.origin = central, reference, origin
        self.initial = central.get(reference)
        require(self.initial.get('enabled') is True and self.initial.get('service') == 'WeKnora'
                and self.initial.get('kind') in ('application', 'website'), 'synthetic_owner_unavailable')

    def get(self, reference):
        require(reference == self.reference, 'synthetic_owner_reference_outside_scope')
        row = self.central.get(reference)
        require(row == self.initial, 'synthetic_owner_version_changed')
        return {**row, 'address': self.origin}

    def reveal(self, reference, *, actor):
        self.get(reference)
        return self.central.reveal(reference, actor=actor)


class NativeQualification:
    def __init__(self, runtime, request, target_freeze, *, root=None, docker=None,
                 native_factory=None, record_factory=None, budget_check=None, sleep=time.sleep,
                 discard_root=None, attempt_id=None):
        self.runtime, self.request = runtime, deepcopy(request)
        require(attempt_id is None or isinstance(attempt_id, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', attempt_id),
                'synthetic_attempt_identity_invalid')
        self.attempt_id = attempt_id or 'initial'
        self.identity = hashlib.sha256((str(request['id']) + ':' + self.attempt_id).encode()).hexdigest()[:16]
        self.root = inside(root or runtime.root / '.build/experiments/weknora-native-qualification' / self.identity,
                           runtime.root / '.build/experiments')
        self.target_freeze = deepcopy(target_freeze)
        self.docker = docker or Docker(runtime)
        self.native_factory, self.record_factory = native_factory, record_factory
        self.budget_check, self.sleep = budget_check, sleep
        self.config_path = no_links(runtime.work_root / 'config/weknora-upgrade.json')
        self.settings = read_json(self.config_path)
        adapter = self.settings.get('contract_adapter', {})
        require(self.settings.get('schema_version') == 1 and adapter.get('id') == 'weknora-v0.8.2-v0.8.3'
                and set(adapter.get('secret_bindings', {})) == FIELDS,
                'synthetic_selected_deployment_bindings_required')
        self.adapter = adapter
        self.configuration_sha256 = file_hash(self.config_path)
        self.credential_ids = []
        binding_file = self.root / 'credential-bindings.json'
        self.credential_bindings = read_json(binding_file) if binding_file.exists() else {}
        context = SimpleNamespace(manifest={'target_freeze': self.target_freeze}, framework_root=self.runtime.root)
        self.frozen_target = Maintenance.frozen_target(context)
        require(self.frozen_target['target']['commit'] == TARGET['commit'], 'synthetic_target_adapter_not_supported')
        dependencies = ['src/huayang_os/weknora_maintenance.py', 'src/huayang_os/weknora_isolated_http.py', 'src/huayang_os/native_user.py',
            'src/huayang_os/native_records.py', 'src/huayang_os/knowledge.py', 'src/huayang_os/skill_sync.py',
            'src/huayang_os/weknora_upgrade_qualify.py', 'upstream/weknora/config/config.yaml',
            'docs/知识工作说明.md']
        self.checked_source_files = {}
        dependency_hashes = {}
        for logical in dependencies:
            if logical.startswith('src/') and logical.endswith('.py'):
                module = importlib.import_module(logical[4:-3].replace('/', '.'))
                actual = no_links(module.__file__)
                require(actual.is_relative_to(runtime.root), 'synthetic_dependency_source_outside_project')
                dependency_hashes[logical] = file_hash(actual)
                self.checked_source_files[logical] = actual.relative_to(runtime.root).as_posix()
            else:
                actual = inside(runtime.root / logical, runtime.root)
                dependency_hashes[logical] = file_hash(actual) if actual.is_file() else None
                self.checked_source_files[logical] = logical
        self.binding = {'fixture_version': FIXTURE_VERSION,
            'target_contract': {'commit': self.frozen_target['target']['commit'],
                'images': {role: image['immutable_reference'] for role, image in self.frozen_target['images'].items()},
                'migrations': [{'path': row['path'], 'git_blob_sha1': row['git_blob_sha1']}
                               for row in self.frozen_target['migrations']]},
            'source_lock_sha256': file_hash(runtime.root / 'upstream/weknora.lock.json'),
            'configuration_sha256': self.configuration_sha256, 'fixture_adapter_sha256': file_hash(__file__),
            'sources': dependency_hashes}
        budget = runtime.work_root / 'knowledge-flow/budget.json'
        self.binding['budget_policy_sha256'] = file_hash(budget) if budget.is_file() else None
        self.fingerprint = digest(self.binding)
        self.cache_path = inside(runtime.work_root / 'maintenance/auto-upgrade/qualification-cache' /
                                 (self.fingerprint + '.json'), runtime.work_root)
        self.attempt_path = inside(runtime.work_root / 'maintenance/auto-upgrade/qualification-attempts' /
                                   (self.identity + '.json'), runtime.work_root)
        self.discard_root = Path(discard_root or runtime.work_root / 'maintenance/manual-disposal')

    def _guard(self, guard, phase):
        require(callable(guard) and guard(phase) is not False, 'synthetic_qualification_paused')
        require(file_hash(self.config_path) == self.configuration_sha256,
                'synthetic_selected_configuration_changed')

    def _owned(self, kind, name, namespace, *, images=None):
        info = self.docker.inspect(kind, name)
        config = info.get('Config', {}) if kind == 'container' else info
        require(config.get('Labels', {}).get(LABEL) == namespace
                and config.get('Labels', {}).get(SYNTHETIC) == 'true', 'synthetic_resource_not_owned')
        if images is not None:
            require(config.get('Image') in images, 'synthetic_resource_image_changed')
        return info

    def _sql(self, spec, sql):
        return self.docker.run(['exec', '-i', spec['containers']['postgres'], 'psql', '-X', '-qAt',
            '-v', 'ON_ERROR_STOP=1', '-U', spec['db_user'], '-d', spec['db_name']], data=sql.encode())

    def _source_postgres_ready(self, source):
        # The temporary init server only accepts local sockets; consumers need
        # the final TCP server, not an earlier successful local SELECT.
        self.docker.run(['exec', source['containers']['postgres'], 'pg_isready',
                         '-h', '127.0.0.1', '-p', '5432'])
        return self._sql(source, 'SELECT 1;').strip() == b'1'

    def _runtime(self, slot, manifest):
        origin = 'http://127.0.0.1:' + str(manifest['instances'][slot]['api_port'])
        reference = self.adapter.get('owner_credential_id', 'weknora-owner')
        scoped = _ScopedVault(self.runtime.vault(), reference, origin)
        return SimpleNamespace(knowledge_config=lambda: {'base_url': origin}, vault=lambda: scoped,
                               work_root=self.root / slot, root=self.runtime.root), reference

    def _native(self, slot, manifest):
        runtime, reference = self._runtime(slot, manifest)
        if self.native_factory:
            return self.native_factory(runtime, reference)
        from .native_user import NativeUserClient
        return NativeUserClient(runtime, actor='weknora-synthetic-qualification', credential_id=reference)

    def _record(self, slot, manifest):
        from .native_records import NativeRecordClient
        config = deepcopy(manifest['api_probe']['knowledge_config'])
        config['base_url'] = 'http://127.0.0.1:' + str(manifest['instances'][slot]['api_port'])
        return (self.record_factory(config, self.runtime.vault()) if self.record_factory
                else NativeRecordClient(config, self.runtime.vault()))

    def prepare(self, *, base_port=23810):
        require(type(base_port) is int and 18000 <= base_port <= 64997
                and not set(range(base_port, base_port+3)).intersection(self.runtime.ports.values()),
                'synthetic_api_ports_invalid')
        if (self.root / 'plan.json').exists():
            plan = read_json(self.root / 'plan.json')
            require(plan.get('request_id') == self.request['id']
                    and plan.get('configuration_sha256') == self.configuration_sha256,
                    'synthetic_original_plan_changed')
            return plan
        private_directory(self.root)
        old = {row['service']: row['reference'] for row in
               read_json(self.runtime.root / 'upstream/weknora.lock.json')['runtime_images']}
        roles = ('app', 'postgres', 'redis', 'docreader')
        require(all(role in old for role in roles), 'synthetic_old_images_missing')
        instances = {}
        for index, slot in enumerate(('source', 'old', 'new')):
            namespace = 'huayang-rehearsal-' + self.identity + '-' + slot
            instances[slot] = {'namespace': namespace, 'synthetic': True, 'root': str(self.root / slot),
                'network': namespace + '-core', 'containers': {role: namespace + '-' + role for role in roles},
                'volumes': {role: namespace + '-' + role + '-data' for role in ('postgres', 'redis', 'docreader')},
                'images': {role: old[role] for role in roles}, 'api_port': base_port + index,
                'db_user': self.adapter['secret_bindings']['DB_PASSWORD']['account'], 'db_name': 'WeKnora',
                'env_file': 'config/weknora.env', 'local_paths': ['config', 'credentials'],
                'host_writers_stopped': True, 'host_writer_pids': [], 'writers': ['app', 'docreader']}
        # The parser probe must run the same frozen docreader as final cutover.
        instances['new']['images']['docreader'] = self.frozen_target['images']['docreader']['immutable_reference']
        source = instances['source']
        source['seal_disconnect_networks'] = [source['namespace'] + '-egress']
        marker, raw = fixture_files(self.identity)
        (self.root / 'fixtures').mkdir()
        (self.root / 'fixtures/pagination.txt').write_bytes(raw)
        for slot in ('source', 'new'):
            name = 'qualification-' + self.identity + '-' + slot
            for path, content in skill_files(name).items():
                destination = inside(self.root / 'fixtures/skills' / name / path, self.root)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
        plan = {'schema_version': 1, 'scope': 'isolated', 'synthetic': True, 'status': 'planned',
                'request_id': self.request['id'], 'root': str(self.root), 'target': deepcopy(TARGET),
                'target_freeze': self.target_freeze, 'instances': instances,
                'native_docreader_target': {'manifest_sha256': self.target_freeze['manifest_sha256'],
                    'reference': instances['new']['images']['docreader']},
                'configuration_sha256': self.configuration_sha256, 'fixture_marker': marker,
                'fixture_sha256': hashlib.sha256(raw).hexdigest(), 'production_mutations': False}
        atomic_json(self.root / 'plan.json', plan)
        return plan

    def prepare_images(self, guard):
        """Prepare only required immutable images, never an inferred latest tag."""
        self._guard(guard, 'synthetic_images_prepare')
        lock = read_json(self.runtime.root / 'upstream/weknora.lock.json')
        roles = {'app', 'postgres', 'redis', 'docreader'}
        references = {row['reference'] for row in lock['runtime_images'] if row['service'] in roles}
        references.update(row['immutable_reference'] for role, row in self.frozen_target['images'].items()
                          if role in roles)
        listing = self.docker.run(['image', 'ls', '--digests', '--no-trunc', '--format',
                                   '{{.Repository}}:{{.Tag}}@{{.Digest}}']).decode().splitlines()
        # Digest pulls commonly leave Tag=<none>. Repository+digest, followed by
        # actual image/platform inspection, is the local immutable identity.
        known = {value.split('@', 1)[0].rsplit(':', 1)[0] + '@' + value.split('@', 1)[1]
                 for value in listing if '@sha256:' in value}
        results = []
        for reference in sorted(references):
            require(re.fullmatch(r'[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}', reference),
                    'synthetic_image_not_immutable')
            self._guard(guard, 'synthetic_image_pull')
            repository_digest = reference.split('@', 1)[0].rsplit(':', 1)[0] + '@' + reference.split('@', 1)[1]
            pulled = repository_digest not in known
            if pulled:
                self.docker.run(['pull', '--platform', 'linux/amd64', reference], timeout=600)
            actual = self.docker.inspect('image', reference)
            require(actual.get('Os') == 'linux' and actual.get('Architecture') == 'amd64'
                    and repository_digest in actual.get('RepoDigests', []), 'synthetic_image_digest_unverified')
            results.append({'reference': reference, 'status': 'pulled_and_verified' if pulled else 'already_verified'})
        return results

    def _bootstrap(self, plan):
        """Render source via Maintenance without fabricating live container IDs."""
        source = plan['instances']['source']
        require(source['namespace'] == 'huayang-rehearsal-' + self.identity + '-source'
                and Path(source['root']) == self.root / 'source', 'synthetic_bootstrap_scope_changed')
        context = SimpleNamespace(manifest=plan, resource_synthetic=lambda: 'true',
            require_isolated=lambda: require(plan.get('synthetic') is True and plan.get('scope') == 'isolated',
                                             'synthetic_bootstrap_scope_invalid'))
        rendered = Maintenance.render(context, 'source', migrate=True)
        rendered['services']['app']['environment'].update({'DOCREADER_ADDR': 'docreader:50051',
            'RETRIEVE_DRIVER': 'postgres', 'DB_DRIVER': 'postgres', 'GIN_MODE': 'release',
            'BATCH_EMBED_SIZE': '10',
            'SSRF_WHITELIST_EXTRA': 'host.docker.internal'})
        rendered['services']['app']['networks'].append('qualification-egress')
        rendered['networks']['qualification-egress'] = {'name': source['seal_disconnect_networks'][0],
            'internal': False, 'labels': {LABEL: source['namespace'], SYNTHETIC: 'true'}}
        return rendered

    def _environment(self, source):
        root = Path(source['root'])
        private_directory(root)
        (root / 'config').mkdir()
        (root / 'files').mkdir()
        values = {field: selected_secret(self.runtime.vault(), binding)
                  for field, binding in self.adapter['secret_bindings'].items()}
        write_environment(root / 'config/weknora.env', values)
        # Match Maintenance.restore's generated helper byte-for-byte; this is
        # synthetic bootstrap material covered by the original-config gate.
        (root / 'config/maintenance-postgres.env').write_text(
            'POSTGRES_USER=' + source['db_user'] + '\nPOSTGRES_DB=' + source['db_name'] +
            '\nPOSTGRES_PASSWORD=' + values['DB_PASSWORD'] + '\n', encoding='utf8')
        (root / 'config/maintenance-redis.conf').write_text('appendonly yes\nrequirepass ' +
            json.dumps(values['REDIS_PASSWORD']) + '\n', encoding='utf8')
        (root / 'config/config.yaml').write_bytes((self.runtime.root / 'upstream/weknora/config/config.yaml').read_bytes())
        # Empty encrypted synthetic custody fixture, never a central Vault copy.
        from .credentials import Vault
        Vault(root / 'credentials', root / 'config/credentials.key', initialize=True)

    def _wait(self, callback, guard, phase, *, attempts=90):
        for attempt in range(attempts):
            if phase in ('synthetic_schema_wait', 'synthetic_owner_login') and (self.root / 'plan.json').is_file():
                source = read_json(self.root / 'plan.json')['instances']['source']
                app = self._owned('container', source['containers']['app'], source['namespace'],
                                  images=[source['images']['app']])
                # An exited addressed source cannot create its schema or login
                # endpoint. Keep its original start result and fail immediately.
                require(app['State'].get('Status') not in ('exited', 'dead'),
                        'synthetic_source_app_exited_during_native_wait')
            self._guard(guard, phase)
            try:
                value = callback()
                if value:
                    return value
            except MaintenanceError as exc:
                if str(exc) in ('synthetic_dependency_or_model_unavailable',
                                'synthetic_parser_failed_requires_original_receipt'):
                    raise
                if attempt + 1 == attempts:
                    raise
            except Exception:
                if attempt + 1 == attempts:
                    raise
            self.sleep(1)
        require(False, 'synthetic_native_wait_exhausted')

    def _ensure_row(self, journal, label, client, path, payload, *, matches, token=None):
        existing = [row for row in _data(client.request(path)) if matches(row)]
        require(len(existing) <= 1, 'synthetic_duplicate_native_identity')
        if existing:
            row = existing[0]
            previous = journal.value['steps'].get(label)
            require(previous is not None and previous.get('status') == 'done'
                    and previous.get('result', {}).get('id') == row.get('id'),
                    'synthetic_original_write_requires_reconciliation')
            return row
        def create():
            row = _data(client.request(path, method='POST', body=payload))
            require(matches(row) and row.get('id'), 'synthetic_native_created_identity_invalid')
            if token:
                self._save_token(token, row)
            return {'id': row['id']}
        identity = journal.step(label, create)
        rows = [row for row in _data(client.request(path)) if row.get('id') == identity['id'] and matches(row)]
        require(len(rows) == 1, 'synthetic_created_native_readback_missing')
        return rows[0]

    def _save_token(self, suffix, row):
        value = row.get('token')
        require(isinstance(value, str) and value and len(value) <= 16384, 'synthetic_one_time_token_unknown')
        reference = 'upgrade-qual-' + self.identity + '-' + suffix
        vault = self.runtime.vault()
        public = vault.import_once(reference, {'name': 'Upgrade qualification ' + suffix,
            'kind': 'api', 'service': 'WeKnora synthetic qualification', 'address': '', 'account': '',
            'notes': 'isolated:' + self.identity + ';native-id:' + str(row['id']), 'enabled': True, 'secret': value})
        require(public.get('enabled') is True and public.get('notes') == 'isolated:' + self.identity + ';native-id:' + str(row['id']),
                'synthetic_token_reference_changed')
        self.credential_ids.append(reference)
        self.credential_bindings[reference] = {'id': reference, 'version': public['version'],
                                              'notes': public['notes']}
        atomic_json(self.root / 'credential-bindings.json', self.credential_bindings)

    def _budget(self, guard):
        self._guard(guard, 'synthetic_embedding_budget')
        if self.budget_check:
            self.budget_check(self.runtime)
        else:
            from .flow_budget import check_budget
            check_budget(self.runtime)

    def _bind_embedding(self, client, model_id, journal, label, guard):
        self._budget(guard)
        from .mimo_plan import central_api_key
        def bind():
            secret = central_api_key(self.runtime, 'knowledge-cash-access', actor='weknora-synthetic-parser')
            value = _data(client.request('/api/v1/models/' + model_id + '/credentials', method='PUT',
                                         body={'api_key': secret}))
            require(value.get('fields', {}).get('api_key', {}).get('configured') is True,
                    'synthetic_embedding_credential_not_bound')
            return {'model_id': model_id, 'credential_reference': 'knowledge-cash-access'}
        journal.step(label, bind)

    def _parser_diagnostic(self, record, client, knowledge_id):
        """Retain a bounded actual cause, redacted against only selected secrets."""
        metadata = record._document_metadata(knowledge_id)
        message = metadata.get('error_message')
        require(isinstance(message, str), 'synthetic_parser_failure_reason_missing')
        from .retrieval_reliability import classify_parse_failure
        http_status = classify_parse_failure(message).get('http_status')
        if http_status is None:
            match = re.search(r'\bstatus\s*(?:code\s*)?[:=]?\s*(400|401|403|429|500|502|503|504)\b', message, re.I)
            http_status = int(match[1]) if match else None
        message = self._redact_error_message(message, client)
        return {'reason': message, 'knowledge_id': knowledge_id,
                'knowledge_base_id': metadata.get('knowledge_base_id'),
                'http_status': http_status, 'source': 'actual_synthetic_document_metadata', 'redacted': True}

    def _redact_error_message(self, message, client=None, *, tail=False):
        vault = self.runtime.vault()
        refs = {binding['id'] for binding in self.adapter['secret_bindings'].values()}
        refs.update((self.adapter.get('owner_credential_id', 'weknora-owner'), 'knowledge-cash-access'))
        refs.update(self.credential_ids)
        values = [vault.reveal(ref, actor='weknora-synthetic-error-redaction') for ref in sorted(refs)]
        values.append(getattr(client, '_token', None))
        for secret in sorted((value for value in values if isinstance(value, str) and value), key=len, reverse=True):
            for form in (secret, json.dumps(secret, ensure_ascii=False)[1:-1], quote(secret, safe='')):
                message = message.replace(form, '[redacted]')
        message = re.sub(r'(?i)(bearer\s+)[A-Za-z0-9._~+/-]+', r'\1[redacted]', message)
        message = re.sub(r'(?i)((?:api[_-]?key|password|secret|token)\s*[:=]\s*[\"\x27]?)[^\s,;\"\x27}]+',
                         r'\1[redacted]', message)
        message = re.sub(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', '[redacted-jwt]', message)
        message = re.sub(r'(https?://)[^/\s@]+:[^/\s@]+@', r'\1[redacted]@', message)
        message = re.sub(r'\x1b\[[0-9;]*m', '', message)
        raw = message.encode('utf-8')
        return (raw[-1000:] if tail else raw[:1000]).decode('utf-8', 'ignore')

    def _failed_api_diagnostic(self, manifest):
        rows = []
        for slot in ('old', 'new'):
            instance = manifest['instances'][slot]
            name = instance['containers']['app']
            try:
                info = self._owned('container', name, instance['namespace'],
                    images={instance['images']['app'], TARGET_IMAGES['app']})
                if info['State'].get('Running') or not info['State'].get('StartedAt', '').startswith('20'):
                    continue
                environment = self.runtime.docker_environment()
                environment.update(self.runtime.compose_environment())
                logged = subprocess.run([self.docker.executable, '--host', self.runtime.docker_host,
                    'logs', '--tail', '60', info['Id']], stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, env=environment, timeout=15, check=False)
                text = (logged.stdout + logged.stderr).decode('utf8', 'replace')
                rows.append({'slot': slot, 'container_id': info['Id'],
                    'exit_code': info['State'].get('ExitCode'), 'redacted': True,
                    'reason': self._redact_error_message(text, tail=True)})
            except Exception:
                rows.append({'slot': slot, 'diagnostic_status': 'owned_read_unavailable'})
        return rows

    def _check_gateway_reachable(self, source):
        app = self._owned('container', source['containers']['app'], source['namespace'],
                          images=[source['images']['app']])
        origin = self.runtime.url('gateway').replace('127.0.0.1', 'host.docker.internal').replace('localhost', 'host.docker.internal')
        status = self.docker.run(['exec', app['Id'], 'curl', '--connect-timeout', '3', '--max-time', '5',
            '-s', '-o', '/dev/null', '-w', '%{http_code}', origin + '/v1/models']).decode().strip()
        require(status in ('200', '401', '403'), 'synthetic_gateway_not_reachable_before_model_upload')
        return {'status': int(status), 'model_call': False, 'origin': 'selected_host_gateway'}

    def _upload(self, slot, manifest, client, kb, journal, guard, *, label):
        self._budget(guard)
        raw = (self.root / 'fixtures/pagination.txt').read_bytes()
        if slot == 'new':
            # The restored source file already exists; native upload deduplicates by content hash.
            raw = b'Synthetic target-version parser qualification.\n\n' + raw
        filename = 'qualification-' + self.identity + '-' + slot + '.txt'
        boundary = 'huayang-qual-' + self.identity
        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="process_config"\r\n\r\n' +
                json.dumps(PROCESS) + f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                'Content-Type: text/plain; charset=utf-8\r\n\r\n').encode() + raw + f'\r\n--{boundary}--\r\n'.encode()
        def upload():
            self._guard(guard, 'synthetic_upload_send')
            row = _data(client.request('/api/v1/knowledge-bases/' + kb + '/knowledge/file', method='POST',
                raw_body=body, content_type='multipart/form-data; boundary=' + boundary))
            require(row.get('knowledge_base_id') == kb, 'synthetic_upload_response_scope_invalid')
            return {'knowledge_id': _uuid(row.get('id')), 'knowledge_base_id': kb,
                    'filename': filename, 'sha256': hashlib.sha256(raw).hexdigest()}
        created = journal.step(label, upload)
        record = self._record(slot, manifest)
        def parsed():
            item = record.document_info(created['knowledge_id'])
            if item.get('parse_status') in ('failed', 'cancelled'):
                failure = item.get('parse_failure', {})
                diagnostic = self._parser_diagnostic(record, client, created['knowledge_id'])
                if diagnostic['http_status'] == 429:
                    failure = {**failure, 'category': 'rate_limited', 'http_status': 429, 'retryable': True}
                atomic_json(self.root / ('parser-receipt-' + slot + '.json'), {
                    'knowledge_id': created['knowledge_id'], 'knowledge_base_id': kb,
                    'slot': slot, 'parse_status': item['parse_status'],
                    'failure': failure, 'diagnostic': diagnostic, 'original_upload_operation': label,
                    'request_id': self.request['id'], 'attempt_id': self.attempt_id})
                temporary = failure.get('retryable') is True or failure.get('category') in (
                    'dependency_unavailable', 'rate_limited', 'auth_or_permission', 'permanent_provider_error')
                raise MaintenanceError('synthetic_dependency_or_model_unavailable' if temporary
                                       else 'synthetic_parser_failed_requires_original_receipt')
            return item if item.get('parse_status') == 'completed' else None
        self._wait(parsed, guard, 'synthetic_parser_wait')
        pages = record.read_all(created['knowledge_id'], limit=20, max_pages=10)
        require(pages.get('complete') is True and pages.get('pages', 0) > 1
                and 20 < len(pages.get('chunks', [])) <= 200, 'synthetic_actual_pagination_not_exercised')
        content = '\n'.join(chunk['content'] for chunk in pages['chunks'])
        require(manifest['fixture_marker'] in content, 'synthetic_parser_marker_missing')
        original, receipt = record._original_bytes(created['knowledge_id'])
        require(receipt.get('knowledge_base_id') == kb and original == raw, 'synthetic_original_download_changed')
        verified = {**created, 'body_sha256': hashlib.sha256(content.encode()).hexdigest(),
                'expected_chunk_count': len(pages['chunks']), 'pages': pages['pages'],
                'parser_status': 'completed', 'original_download_sha256': hashlib.sha256(original).hexdigest()}
        atomic_json(self.root / ('parser-receipt-' + slot + '.json'), {
            **verified, 'slot': slot, 'parse_status': 'completed', 'original_upload_operation': label,
            'request_id': self.request['id'], 'attempt_id': self.attempt_id})
        return verified

    def _skill(self, slot, client):
        from .skill_sync import SkillSync
        name = 'qualification-' + self.identity + '-' + slot
        sync = SkillSync(self.root / 'skill-probes' / slot,
            [{'name': name, 'source_root': str(self.root / 'fixtures/skills' / name)}], client=client)
        current = sync.inspect()['items'][0]
        require(current['status'] in ('missing', 'matching'), 'synthetic_skill_name_collision')
        result = sync.sync(name, expected_source_hash=current['source_hash'],
            expected_remote_hash=current['remote_hash'], reviewed=True)
        require(result.get('state') == 'verified' and result.get('file_count', len(result.get('files', []))) == 2,
                'synthetic_skill_zip_readback_failed')
        atomic_json(self.root / ('skill-receipt-' + slot + '.json'), {
            'state': 'verified', 'catalog_id': result.get('catalog_id'), 'source_hash': result.get('source_hash'),
            'file_count': 2, 'slot': slot, 'request_id': self.request['id'], 'attempt_id': self.attempt_id})
        return result

    def _preserved_skill(self, client):
        from .skill_sync import SkillSync
        name = 'qualification-' + self.identity + '-source'
        sync = SkillSync(self.root / 'skill-probes/preserved',
            [{'name': name, 'source_root': str(self.root / 'fixtures/skills' / name)}], client=client)
        row = sync.inspect()['items'][0]
        require(row.get('status') == 'matching', 'synthetic_restored_skill_files_not_preserved')
        return {'catalog_id': row['catalog_id'], 'source_hash': row['source_hash'],
                'remote_hash': row['remote_hash'], 'file_count': row['file_count'],
                'original_zip_files_preserved': True, 'new_upload_performed': False}

    def initialize_source(self, *, guard):
        self._guard(guard, 'synthetic_initialize')
        plan = self.prepare()
        path = self.root / 'manifest.json'
        if path.exists():
            manifest = read_json(path)
            validate_manifest(manifest, self.runtime.root)
            return manifest
        source = plan['instances']['source']
        journal = Journal(self.root / 'initialize.json', 'native-qual-' + self.identity, digest(plan))
        def start():
            for argv, names in ((['ps', '-a', '--format', '{{.Names}}'], source['containers'].values()),
                               (['volume', 'ls', '--format', '{{.Name}}'], source['volumes'].values()),
                               (['network', 'ls', '--format', '{{.Name}}'],
                                [source['network'], *source['seal_disconnect_networks']])):
                require(not set(self.docker.run(argv).decode().splitlines()).intersection(names),
                        'synthetic_source_resources_already_exist')
            for image in source['images'].values(): self.docker.inspect('image', image)
            for image in TARGET_IMAGES.values(): self.docker.inspect('image', image)
            self._environment(source)
            compose_path = self.root / 'source/bootstrap.compose.json'
            atomic_json(compose_path, self._bootstrap(plan))
            self._guard(guard, 'synthetic_create_source')
            command = ['compose', '-f', str(compose_path), '--project-name', source['namespace']]
            self.docker.run(command + ['create', '--pull', 'never'])
            self.docker.run(['cp', str(self.root / 'source/config/maintenance-redis.conf'),
                             source['containers']['redis'] + ':/data/maintenance-redis.conf'])
            self.docker.run(command + ['start', 'postgres', 'redis'])
            self._wait(lambda: self._source_postgres_ready(source), guard,
                       'synthetic_database_bootstrap_wait')
            self.docker.run(command + ['start', 'docreader', 'app'])
            return {'namespace': source['namespace']}
        journal.step('start-source', start)
        self._wait(lambda: self._sql(source, 'SELECT 1;').strip() == b'1', guard, 'synthetic_database_wait')
        for role, name in source['containers'].items():
            self._owned('container', name, source['namespace'], images=[source['images'][role]])
        def redis_seed():
            context = SimpleNamespace(manifest=plan, transport=lambda: self.docker)
            ttl_key = 'qualification:' + self.identity + ':ttl'
            list_key = 'qualification:' + self.identity + ':list'
            require(json.loads(Maintenance.redis(context, 'source', ['SET', ttl_key, 'synthetic', 'PX', '3600000'])) == 'OK',
                    'synthetic_redis_ttl_seed_failed')
            require(json.loads(Maintenance.redis(context, 'source', ['RPUSH', list_key, 'synthetic-nonexecutable-marker'])) == 1,
                    'synthetic_redis_list_seed_failed')
            return {'ttl_key': ttl_key, 'list_key': list_key,
                    'meaning': 'restore_exact_data_and_absolute_expiry_not_native_queue_execution'}
        journal.step('seed-redis-fixture', redis_seed)
        runtime, reference = self._runtime('source', plan)
        def register():
            require(self._sql(source, 'SELECT count(*) FROM users;').strip() == b'0',
                    'synthetic_register_requires_blank_database')
            vault = runtime.vault(); row = vault.get(reference)
            from .gateway import request_json
            self._guard(guard, 'synthetic_owner_register')
            answer = request_json(runtime.knowledge_config()['base_url'] + '/api/v1/auth/register', method='POST',
                body={'username': 'qualification-' + self.identity, 'email': row['account'],
                      'password': vault.reveal(reference, actor='weknora-synthetic-register')})
            require(answer.get('success') is True, 'synthetic_owner_register_unknown')
            return {'credential_reference': reference}
        if not journal.value['steps'].get('owner-register'):
            self._wait(lambda: self._sql(source, "SELECT to_regclass('users') IS NOT NULL;").strip() == b't',
                       guard, 'synthetic_schema_wait')
            # Schema migration precedes HTTP listener startup. A safe health GET
            # must succeed before the one-shot registration mutation is sent.
            from .gateway import request_json
            self._wait(lambda: request_json(runtime.knowledge_config()['base_url'] + '/health').get('status') == 'ok',
                       guard, 'synthetic_owner_login')
        journal.step('owner-register', register)
        client = self._wait(lambda: self._native('source', plan), guard, 'synthetic_owner_login')
        self._budget(guard)
        gateway = self.runtime.url('gateway').replace('127.0.0.1', 'host.docker.internal').replace('localhost', 'host.docker.internal') + '/v1'
        model_payload = {'name': EMBEDDING, 'display_name': 'qualification-' + self.identity,
            'description': 'isolated synthetic ' + self.identity, 'type': 'Embedding', 'source': 'remote',
            'parameters': {'base_url': gateway, 'interface_type': 'openai', 'provider': 'openai',
                           'embedding_parameters': {'dimension': 1024, 'supports_dimension_override': True}}}
        model = self._ensure_row(journal, 'embedding-model', client, '/api/v1/models', model_payload,
            matches=lambda row: row.get('display_name') == model_payload['display_name'])
        require(model.get('name') == EMBEDDING and model.get('parameters', {}).get('base_url') == gateway and
                model.get('parameters', {}).get('embedding_parameters', {}).get('dimension') == 1024,
                'synthetic_actual_embedding_configuration_drift')
        kb_payload = {'name': 'qualification-' + self.identity, 'description': 'isolated synthetic fixture',
            'type': 'document', 'embedding_model_id': model['id'], 'summary_model_id': '', 'rerank_model_id': '',
            'chunking_config': {'chunk_size': 256, 'chunk_overlap': 0, 'separators': ['\n\n', '\n'],
                                'enable_parent_child': False},
            'auto_tag_config': {'enabled': False}, 'wiki_config': {'enabled': False}}
        kb = self._ensure_row(journal, 'knowledge-base', client, '/api/v1/knowledge-bases', kb_payload,
            matches=lambda row: row.get('name') == kb_payload['name'])
        require(kb.get('chunking_config', {}).get('chunk_size') == 256 and
                kb.get('chunking_config', {}).get('separators') == ['\n\n', '\n'],
                'synthetic_actual_chunking_configuration_drift')
        kb_id = _uuid(kb['id'])
        ep_payload = {'name': 'qualification-' + self.identity, 'description': 'isolated read-only fixture',
            'enabled': True, 'knowledge_base_ids': [kb_id], 'tools': ['list_knowledge_bases', 'list_documents',
            'search_knowledge', 'read_document'], 'rate_limit_per_minute': 30}
        endpoint = self._ensure_row(journal, 'mcp-endpoint', client, '/api/v1/mcp-endpoints', ep_payload,
            matches=lambda row: row.get('name') == ep_payload['name'], token='mcp')
        key_payload = {'name': 'qualification-' + self.identity, 'full_access': False,
                       'knowledge_base_ids': [kb_id], 'capabilities': ['retrieve']}
        self._ensure_row(journal, 'api-key', client, '/api/v1/tenants/' + str(client.tenant_id) + '/api-keys', key_payload,
            matches=lambda row: row.get('name') == key_payload['name'], token='api')
        prefix = 'upgrade-qual-' + self.identity + '-'
        knowledge_config = {'base_url': client.base_url, 'knowledge_base_ids': [kb_id],
            'default_search_knowledge_base_ids': [kb_id], 'mcp_knowledge_base_ids': [kb_id],
            'mcp_endpoint_id': endpoint['id'], 'mcp_credential_id': prefix + 'mcp',
            'api_credential_id': prefix + 'api', 'wiki_enabled': False, 'write_enabled': False}
        plan['api_probe'] = {'knowledge_config': knowledge_config,
            'credential_ids': [prefix + 'mcp', prefix + 'api'],
            'empty_redis_names': {slot: plan['instances'][slot]['namespace'] + '-api-redis' for slot in ('old', 'new')}}
        journal.step('gateway-reachability-read', lambda: self._check_gateway_reachable(source))
        self._bind_embedding(client, model['id'], journal, 'source-bind-embedding', guard)
        parsed = self._upload('source', plan, client, kb_id, journal, guard, label='source-upload')
        skill = self._skill('source', client)
        def scrub():
            answer = client.request('/api/v1/models/' + model['id'] + '/credentials/api_key', method='DELETE')
            require(answer == {}, 'synthetic_native_clear_credential_not_acknowledged')
            return {'model_id': model['id'], 'scrubbed': True}
        journal.step('source-scrub-model-credential', scrub)
        require(self._sql(source, "SELECT count(*) FROM models WHERE coalesce(parameters::jsonb->>'api_key','')<>'' OR coalesce(parameters::jsonb->>'app_secret','')<>'';").strip() == b'0',
                'synthetic_gateway_secret_not_scrubbed')
        manifest = self._freeze_manifest(plan, client, model, kb_id, parsed, skill)
        atomic_json(path, manifest)
        validate_manifest(manifest, self.runtime.root)
        return manifest

    def _freeze_manifest(self, plan, client, model, kb_id, parsed, skill):
        from .weknora_upgrade_contract import QUIESCENCE
        manifest = deepcopy(plan)
        manifest.update(status='initialized', source_manifest={'path': str(self.root / 'plan.json'),
                         'sha256': file_hash(self.root / 'plan.json')})
        source = manifest['instances']['source']
        source['container_ids'] = {role: self._owned('container', name, source['namespace'],
            images=[source['images'][role]])['Id'] for role, name in source['containers'].items()}
        manifest['api_probe'].update(quiescence_probes=deepcopy(QUIESCENCE), fixture={
            'knowledge_base_id': kb_id, 'knowledge_id': parsed['knowledge_id'], 'body_sha256': parsed['body_sha256'],
            'expected_chunk_count': parsed['expected_chunk_count'], 'positive_query': manifest['fixture_marker'],
            'negative_query': negative_keyword_query(self.identity), 'originals': [
                {'knowledge_base_id': kb_id, 'knowledge_id': parsed['knowledge_id'], 'sha256': parsed['sha256']}]})
        kid, tenant, marker = _uuid(parsed['knowledge_id']), int(client.tenant_id), manifest['fixture_marker']
        queries = {
            'identity': f"SELECT id||':'||tenant_id||':'||knowledge_base_id FROM knowledges WHERE id='{kid}';",
            'acl': f"SELECT id||':'||email FROM users WHERE id='{_uuid(client.user_id)}';",
            'body': f"SELECT content FROM chunks WHERE knowledge_id='{kid}' AND deleted_at IS NULL ORDER BY chunk_index;",
            'native_skill': f"SELECT name||':'||bundle_sha256 FROM tenant_skill_catalog WHERE id='{_uuid(skill['catalog_id'])}' AND tenant_id={tenant};",
            'bm25_positive': f"SELECT count(*) FROM embeddings WHERE knowledge_id='{kid}' AND content ||| '{marker}';",
            'bm25_negative': f"SELECT count(*) FROM embeddings WHERE knowledge_id='{kid}' AND content ||| '{negative_keyword_query(self.identity)}';",
            'hnsw': f"SELECT knowledge_id FROM embeddings WHERE knowledge_id='{kid}' AND dimension=1024 ORDER BY embedding::halfvec(1024) <=> (SELECT embedding::halfvec(1024) FROM embeddings WHERE knowledge_id='{kid}' AND dimension=1024 LIMIT 1),chunk_id LIMIT 1;",
            'hnsw_index': "SELECT count(*) FROM pg_indexes WHERE tablename='embeddings' AND indexdef ILIKE '%hnsw%' AND indexdef ILIKE '%1024%';"}
        # Use exactly the same read-only wrapper as Maintenance.read_probe.
        manifest['probes'] = []
        for kind, sql in queries.items():
            raw = self._sql(source, "BEGIN READ ONLY;\nSET LOCAL statement_timeout='10s';\n" + sql + '\nCOMMIT;')
            require(raw.strip(), 'synthetic_empty_probe_' + kind)
            if kind in ('bm25_positive', 'hnsw_index'): require(int(raw.strip()) > 0, 'synthetic_probe_not_positive_' + kind)
            if kind == 'bm25_negative': require(raw.strip() == b'0', 'synthetic_negative_search_not_empty')
            manifest['probes'].append({'kind': kind, 'sql': sql, 'expected_sha256': hashlib.sha256(raw).hexdigest()})
        manifest['secret_absence_probe'] = {'kind': 'model_secrets', 'sql': "SELECT count(*) FROM models WHERE coalesce(parameters::jsonb->>'api_key','')<>'' OR coalesce(parameters::jsonb->>'app_secret','')<>'';"}
        manifest['native_initialization'] = {'embedding_model_id': model['id'], 'source_parser': parsed,
            'source_skill': {'catalog_id': skill['catalog_id'], 'source_hash': skill['source_hash']},
            'owner_user_id': client.user_id, 'tenant_id': tenant}
        return manifest

    def probe_native(self, manifest, *, guard):
        """Fresh target-version native ZIP import and parser/original/pagination."""
        self._guard(guard, 'synthetic_target_probe')
        validate_manifest(manifest, self.runtime.root)
        target = manifest['instances']['new']; namespace = target['namespace']
        engine = Maintenance(self.runtime.root, manifest, docker=self.docker)
        journal = Journal(self.root / 'native-target.json', 'native-target-' + self.identity, digest(manifest))
        network = namespace + '-probe-egress'
        def start():
            engine.api_quiescence('new')
            engine.ensure_api_redis('new', journal, 'native-fixture')
            self.docker.run(['network', 'create', '--label', LABEL + '=' + namespace,
                '--label', SYNTHETIC + '=true', network])
            rendered = engine.render('new', upgraded=True, api=True)
            rendered['services']['app']['environment'].update({'DOCREADER_ADDR': 'docreader:50051',
                'BATCH_EMBED_SIZE': '10',
                'SSRF_WHITELIST_EXTRA': 'host.docker.internal'})
            rendered['services']['app']['networks'].append('probe-egress')
            rendered['networks']['probe-egress'] = {'external': True, 'name': network}
            path = self.root / 'new/native-probe.compose.json'; atomic_json(path, rendered)
            self.docker.run(['compose', '-f', str(path), '--project-name', namespace,
                             'up', '-d', '--pull', 'never', '--force-recreate', 'docreader', 'app'])
            return {'network': network}
        try:
            journal.step('start-probe-services', start)
            client = self._wait(lambda: self._native('new', manifest), guard, 'synthetic_target_login')
            preserved_skill = self._preserved_skill(client)
            model = manifest['native_initialization']['embedding_model_id']
            self._bind_embedding(client, model, journal, 'target-bind-embedding', guard)
            parsed = self._upload('new', manifest, client, manifest['api_probe']['fixture']['knowledge_base_id'],
                                  journal, guard, label='target-upload')
            skill = self._skill('new', client)
            return {'status': 'native_probes_verified', 'checks': {'body_pagination': 'passed',
                'native_skill_zip': 'passed', 'parser_originals': 'passed'}, 'target': deepcopy(TARGET),
                'request_id': self.request['id'], 'manifest_sha256': digest(manifest),
                'actual_origin': client.base_url, 'parser': parsed, 'skill': skill,
                'preserved_source_skill': preserved_skill,
                'checked_at': time.time(), 'production_mutations': False,
                'model_usage': 'native_embedding_via_current_LiteLLM_budget_no_chat_inference'}
        finally:
            # Stop only exact owned target writers; disconnect only our network.
            for role in ('app', 'docreader'):
                info = self._owned('container', target['containers'][role], namespace,
                    images=[target['images'][role], TARGET_IMAGES.get(role, target['images'][role])])
                if info['State'].get('Running'):
                    self.docker.run(['stop', '--time', '30', info['Id']])
            info = self._owned('container', target['containers']['app'], namespace,
                images=[target['images']['app'], TARGET_IMAGES['app']])
            if network in info['NetworkSettings']['Networks']:
                self.docker.run(['network', 'disconnect', network, info['Id']])

    def cached_result(self, *, guard):
        self._guard(guard, 'synthetic_qualification_cache')
        if not self.cache_path.exists():
            return None
        cached = read_json(self.cache_path)
        result = cached.get('result', {})
        require(cached.get('binding') == self.binding and cached.get('sha256') == digest(result)
                and result.get('qualification_fingerprint') == self.fingerprint
                and result.get('cleanup_status') == 'owned_resources_and_host_data_released',
                'synthetic_qualification_cache_invalid')
        if result.get('status') == 'qualification_not_passed':
            ref = result.get('operation_receipt', {})
            path = inside(no_links(ref['path']), self.runtime.work_root / 'maintenance/auto-upgrade/qualification-attempts')
            require(file_hash(path) == ref.get('sha256'), 'synthetic_negative_original_receipt_changed')
            original = read_json(path)
            evidence = result.get('negative_evidence', {})
            require(original.get('status') == 'qualification_not_passed' and
                original.get('qualification_fingerprint') == self.fingerprint and
                original.get('request_id') == result.get('request_id') and
                original.get('environment_destroyed') is True and original.get('host_files_archived') is True and
                original.get('negative_evidence') == evidence and
                evidence.get('kind') == 'completed_readonly_negative_keyword_assertion' and
                evidence.get('body_complete_and_hash_verified') is True and
                evidence.get('positive_fixture_matched') is True and evidence.get('negative_count', 0) > 0 and
                evidence.get('original_steps', {}).get('api-read') == 'unknown' and
                all(evidence.get('original_steps', {}).get(step) == 'done' for step in
                    ('seal', 'backup', 'restore-old', 'verify-old', 'restore-new', 'migrate', 'verify-new')),
                'synthetic_negative_evidence_incomplete')
        else:
            require(result.get('status') == 'partial', 'synthetic_qualification_cache_status_invalid')
        return {**result, 'request_id': self.request['id'], 'reused': True,
            'original_request_id': result['request_id'], 'original_qualification_sha256': cached['sha256'],
            'target_manifest_sha256': self.target_freeze['manifest_sha256']}

    def run(self, *, guard):
        """Automatic host entry: initialize -> existing engine -> native probes.

        gateway/native_ingress and temporary-measure decisions are intentionally
        not manufactured here; the caller merges only actual activation receipts.
        """
        from .weknora_upgrade_qualify import run_isolated, QualificationNotPassed
        cached = self.cached_result(guard=guard)
        if cached is not None:
            return cached
        if self.attempt_path.exists():
            previous = read_json(self.attempt_path)
            recovered = previous.get('result')
            if (previous.get('environment_destroyed') is True and previous.get('host_files_archived') is True
                    and isinstance(recovered, dict) and recovered.get('qualification_fingerprint') == self.fingerprint
                    and previous.get('status') == 'qualification_complete'):
                recovered['operation_receipt'] = {'path': str(self.attempt_path), 'sha256': file_hash(self.attempt_path)}
                atomic_json(self.cache_path, {'binding': self.binding, 'result': recovered, 'sha256': digest(recovered)})
                return {**recovered, 'reused': True, 'target_manifest_sha256': self.target_freeze['manifest_sha256']}
            require(previous.get('environment_destroyed') is not True,
                    'synthetic_disposed_original_requires_new_attempt_identity')
        manifest = None
        result = None
        original_error = None
        attempt = {'schema_version': 1, 'request_id': self.request['id'], 'attempt_id': self.attempt_id,
                   'qualification_fingerprint': self.fingerprint, 'status': 'started',
                   'environment_destroyed': False, 'host_files_archived': False,
                   'original_operations': ['native-qual-' + self.identity, 'native-target-' + self.identity]}
        atomic_json(self.attempt_path, attempt)
        try:
            self.prepare_images(guard)
            manifest = self.initialize_source(guard=guard)
            isolated = run_isolated(self.runtime, self.request, manifest, guard=guard)
            native = self.probe_native(manifest, guard=guard)
            result = {'schema_version': 1, 'request_id': self.request['id'], 'status': 'partial',
                'target': deepcopy(TARGET), 'manifest_sha256': digest(manifest),
                'source_lock_sha256': self.binding['source_lock_sha256'],
                'target_manifest_sha256': self.target_freeze['manifest_sha256'],
                'qualification_fingerprint': self.fingerprint,
                'checked_source_files': self.checked_source_files,
                'checks': {**isolated['checks'], **native['checks']}, 'native': native,
                'production_mutations': False, 'remaining': ['temporary_measures',
                    'gateway_outer_request_drain', 'native_ingress_drain']}
            attempt.update(status='actual_probes_completed', result=result)
            atomic_json(self.attempt_path, attempt)
        except Exception as exc:
            original_error = exc
            attempt.update(status='failed_or_unknown_preserved', error_type=type(exc).__name__,
                version_incompatible=False,
                category=('dependency_or_model_unavailable' if isinstance(exc, MaintenanceError)
                          and str(exc) == 'synthetic_dependency_or_model_unavailable'
                          else getattr(exc, 'category', 'requires_original_evidence')),
                no_automatic_mutation_replay=True)
            if isinstance(exc, MaintenanceError) and re.fullmatch(r'[a-z0-9_]{1,180}', str(exc)):
                attempt['error_code'] = str(exc)
            if isinstance(exc, QualificationNotPassed):
                attempt['negative_evidence'] = deepcopy(exc.evidence)
            if (self.root / 'plan.json').is_file():
                attempt['api_failure_diagnostic'] = self._failed_api_diagnostic(read_json(self.root / 'plan.json'))
            status = getattr(exc, 'status', None)
            if type(status) is int and 100 <= status <= 599:
                attempt['http_status'] = status
                attempt['transport_phase'] = getattr(exc, 'phase', 'unknown')
                if 400 <= status < 500:
                    attempt['failure_class'] = 'native_contract_or_authorization_rejection_preserve_original_request'
            atomic_json(self.attempt_path, attempt)
            if not isinstance(exc, QualificationNotPassed):
                raise
        finally:
            try:
                attempt['original_native_records'] = self._minimal_operations()
                atomic_json(self.attempt_path, attempt)
                planned = manifest or (read_json(self.root / 'plan.json') if (self.root / 'plan.json').exists() else None)
                if planned is not None:
                    cleanup = self.cleanup_owned(planned, guard=guard)
                    attempt.update(environment_destroyed=True, cleanup=cleanup,
                                   original_requests_not_reclassified_as_unsent=True)
                    atomic_json(self.attempt_path, attempt)
                if planned is not None and self.root.exists():
                    scrubbed = self._scrub_deployment_copies(guard)
                    if scrubbed.get('disposed_snapshot_statistics'):
                        attempt['disposed_snapshot_statistics'] = scrubbed['disposed_snapshot_statistics']
                        attempt['disposed_snapshot_restore_forbidden'] = True
                    self._archive_host_data(guard)
                    attempt['host_files_archived'] = True
                    atomic_json(self.attempt_path, attempt)
            except Exception as cleanup_error:
                code = str(cleanup_error)
                attempt['cleanup_failure'] = {'error_type': type(cleanup_error).__name__,
                    'code': code if isinstance(cleanup_error, MaintenanceError) and
                    re.fullmatch(r'[a-z0-9_]{1,180}', code) else 'private_cleanup_error_not_recorded'}
                atomic_json(self.attempt_path, attempt)
                if original_error is None:
                    raise
        if isinstance(original_error, QualificationNotPassed):
            if not (attempt.get('environment_destroyed') is True and attempt.get('host_files_archived') is True):
                raise original_error
            result = {'schema_version': 1, 'request_id': self.request['id'],
                'status': 'qualification_not_passed', 'qualification_fingerprint': self.fingerprint,
                'source_lock_sha256': self.binding['source_lock_sha256'],
                'target_manifest_sha256': self.target_freeze['manifest_sha256'],
                'negative_evidence': deepcopy(original_error.evidence), 'production_mutations': False}
        result['cleanup_status'] = 'owned_resources_and_host_data_released'
        attempt.update(status='qualification_not_passed' if original_error else 'qualification_complete', result=result)
        atomic_json(self.attempt_path, attempt)
        result['operation_receipt'] = {'path': str(self.attempt_path), 'sha256': file_hash(self.attempt_path)}
        atomic_json(self.cache_path, {'binding': self.binding, 'result': result, 'sha256': digest(result)})
        return result

    def _minimal_operations(self):
        result = []
        allowed = {'id', 'knowledge_id', 'knowledge_base_id', 'model_id', 'filename', 'sha256',
                   'credential_reference', 'parser_status', 'original_upload_operation', 'slot',
                   'parse_status', 'failure', 'diagnostic', 'status', 'attempt_id', 'request_id',
                   'expected_chunk_count', 'pages', 'original_download_sha256', 'body_sha256',
                   'state', 'catalog_id', 'source_hash', 'file_count'}
        for name in ('initialize.json', 'native-target.json', 'parser-receipt-source.json', 'parser-receipt-new.json',
                     'skill-receipt-source.json', 'skill-receipt-new.json'):
            path = self.root / name
            if not path.exists(): continue
            value = read_json(path)
            record = {'file': name}
            if 'steps' in value:
                record['operation_id'] = value['operation_id']
                record['steps'] = [{
                    'name': key, 'status': step['status'],
                    'result': {field: item for field, item in step.get('result', {}).items() if field in allowed}
                              if isinstance(step.get('result'), dict) else None}
                    for key, step in value['steps'].items()]
            else:
                record.update({field: item for field, item in value.items() if field in allowed})
            result.append(record)
        return result

    def cleanup_owned(self, manifest, *, guard):
        """Remove only inspected task resources. Host files remain for handoff cleanup."""
        self._guard(guard, 'synthetic_cleanup')
        if manifest.get('status') == 'planned':
            require(manifest == read_json(self.root / 'plan.json'), 'synthetic_cleanup_plan_changed')
        else:
            validate_manifest(manifest, self.runtime.root)
        removed = []
        for slot, spec in manifest['instances'].items():
            names = set(self.docker.run(['ps', '-a', '--format', '{{.Names}}']).decode().splitlines())
            candidates = {name: {spec['images'][role]} | ({TARGET_IMAGES[role]}
                if slot == 'new' and role in TARGET_IMAGES else set())
                for role, name in spec['containers'].items()}
            if slot in ('old', 'new'):
                candidates[spec['namespace'] + '-api-redis'] = {spec['images']['redis']}
            if slot == 'new':
                candidates[spec['namespace'] + '-migrator'] = {TARGET_IMAGES['app']}
            for name, images in candidates.items():
                if name not in names: continue
                info = self._owned('container', name, spec['namespace'], images=images)
                self.docker.run(['rm', '-f', info['Id']])
                removed.append({'kind': 'container', 'id': info['Id'], 'name': name, 'namespace': spec['namespace']})
            volumes = set(self.docker.run(['volume', 'ls', '--format', '{{.Name}}']).decode().splitlines())
            for name in spec['volumes'].values():
                if name not in volumes: continue
                self._owned('volume', name, spec['namespace'])
                self.docker.run(['volume', 'rm', name])
                removed.append({'kind': 'volume', 'name': name, 'namespace': spec['namespace']})
            existing = set(self.docker.run(['network', 'ls', '--format', '{{.Name}}']).decode().splitlines())
            for name in [spec['network'], *spec.get('seal_disconnect_networks', []),
                         spec['namespace'] + '-probe-egress']:
                if name not in existing: continue
                info = self._owned('network', name, spec['namespace'])
                require(not info.get('Containers'), 'synthetic_cleanup_network_has_unlisted_member')
                self.docker.run(['network', 'rm', name])
                removed.append({'kind': 'network', 'name': name, 'namespace': spec['namespace']})
        # Retire only the derived scoped API/MCP references, preserving originals.
        for suffix in ('api', 'mcp'):
            reference = 'upgrade-qual-' + self.identity + '-' + suffix
            frozen = self.credential_bindings.get(reference)
            # A lookalike record without our original import version is not ours.
            if frozen is None: continue
            from .credentials import CredentialError
            try:
                row = self.runtime.vault().get(reference)
            except CredentialError as exc:
                if exc.status == 404: continue
                raise
            require(row.get('notes') == frozen['notes'] and row.get('version') ==
                    frozen.get('retired_version', frozen['version']),
                    'synthetic_cleanup_credential_owner_changed')
            if row.get('enabled'):
                retired = self.runtime.vault().save({'enabled': False}, identifier=reference,
                    expected_version=row['version'], actor='weknora-synthetic-cleanup')
                # Production Vault returns its confirmed new public version.
                if retired is None: retired = self.runtime.vault().get(reference)
                frozen['retired_version'] = retired['version']
                atomic_json(self.root / 'credential-bindings.json', self.credential_bindings)
        return {'status': 'owned_containers_volumes_networks_removed',
                'removed_resources': removed, 'production_mutations': False}

    def _scrub_deployment_copies(self, guard):
        """Destroy plaintext only in inactive files produced by this fixture run."""
        self._guard(guard, 'synthetic_scrub_deployment_copies')
        require(self.attempt_path.exists() and read_json(self.attempt_path).get('environment_destroyed') is True,
                'synthetic_scrub_requires_destroyed_environment')
        bindings = self.adapter['secret_bindings']
        # Repeated cleanup must not lose its scanner inputs after env files were
        # already replaced by references in an earlier partial scrub.
        originals = {selected_secret(self.runtime.vault(), binding).encode() for binding in bindings.values()}
        originals.add(self.runtime.vault().reveal('knowledge-cash-access',
            actor='weknora-synthetic-disposed-snapshot-check').encode())
        disposed = []
        for path in self.root.rglob('*'):
            no_links(path)
            if not path.is_file(): continue
            if path.suffix == '.env':
                values = env_values(path)
                changed = False
                for field, value in values.items():
                    source = 'DB_PASSWORD' if field in ('POSTGRES_PASSWORD', 'PGPASSWORD') else field
                    if source in bindings:
                        reference = '@vault:' + bindings[source]['id'] + ':' + str(bindings[source]['version'])
                        if value and value != reference: originals.add(value.encode())
                        values[field] = reference
                        changed = True
                    elif value and re.search(r'(?:PASSWORD|SECRET|TOKEN|API_KEY|AES_KEY)$', field):
                        require(False, 'synthetic_unbound_secret_copy_cannot_archive')
                if changed: write_environment(path, values)
            elif path.name == 'maintenance-redis.conf':
                lines = path.read_text(encoding='utf8').splitlines()
                for index, line in enumerate(lines):
                    if line.startswith('requirepass '):
                        value = json.loads(line[len('requirepass '):])
                        binding = bindings['REDIS_PASSWORD']
                        reference = '@vault:' + binding['id'] + ':' + str(binding['version'])
                        if value and value != reference: originals.add(value.encode())
                        lines[index] = 'requirepass ' + json.dumps(reference)
                path.write_text('\n'.join(lines) + '\n', encoding='utf8')
        # Dumps/physical files should contain only synthetic rows, hashes or
        # encrypted values. Refuse the handoff if a selected plaintext survived.
        for path in self.root.rglob('*'):
            no_links(path)
            if not path.is_file(): continue
            overlap = max((len(value) for value in originals), default=1) - 1
            tail = b''
            with path.open('rb') as stream:
                while block := stream.read(1024 * 1024):
                    sample = tail + block
                    if any(value in sample for value in originals):
                        relative = path.relative_to(self.root).as_posix()
                        allowed_stat = (path.name == 'pg_stat_statements.stat' and
                            path.parent.name == 'pg_stat' and
                            path.parent.parent.name == 'postgres-physical' and
                            relative.startswith('backups/'))
                        require(allowed_stat, 'synthetic_plaintext_copy_remaining_no_archive')
                        disposed.append({'path': relative, 'original_sha256': file_hash(path),
                            'reason': 'destroyed_synthetic_snapshot_statement_statistics_contains_selected_credential'})
                        break
                    tail = sample[-overlap:] if overlap else b''
            if disposed and disposed[-1]['path'] == path.relative_to(self.root).as_posix():
                path.write_bytes(b'')
                disposed[-1]['disposed_sha256'] = file_hash(path)
                value = read_json(self.attempt_path)
                value['disposed_snapshot_statistics'] = disposed
                value['disposed_snapshot_restore_forbidden'] = True
                atomic_json(self.attempt_path, value)
        return {'status': 'selected_plaintext_copies_replaced_by_public_references',
                'disposed_snapshot_statistics': disposed,
                'disposed_snapshot_restore_forbidden': bool(disposed)}

    def _archive_host_data(self, guard):
        """Fixed handoff trash; verified disposable fixture files only."""
        self._guard(guard, 'synthetic_cleanup_host_files')
        if not self.root.exists(): return
        require(self.attempt_path.exists() and read_json(self.attempt_path).get('environment_destroyed') is True,
                'synthetic_archive_requires_destroyed_environment')
        destination = no_links(self.discard_root / (time.strftime('%Y%m%d') + '-native-upgrade-' + self.identity))
        require(not destination.exists(), 'synthetic_cleanup_destination_exists')
        no_links(destination.parent).mkdir(parents=True, exist_ok=True)
        before = inventory_tree(self.root)
        inventory = [{'source': str(self.root / relative), 'target': str(destination / relative),
                      'reason': 'completed_or_disposed_synthetic_qualification', **row}
                     for relative, row in before.items()]
        shutil.move(str(self.root), str(destination))
        require(inventory_tree(destination) == before and not self.root.exists(), 'synthetic_cleanup_readback_failed')
        atomic_json(destination / 'cleanup-inventory.json', {'project': '花漾OS',
            'request_id': self.request['id'], 'qualification_fingerprint': self.fingerprint, 'files': inventory})
