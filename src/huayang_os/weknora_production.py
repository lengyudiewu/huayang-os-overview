"""Explicit single-instance production maintenance; never active by default.

The authorization is separate from the manifest to avoid circular fingerprints.
No command in this module is executed merely by discovery or construction.
"""
from contextlib import ExitStack, contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sqlite3
import time
from uuid import uuid4
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError
from urllib.parse import urlsplit

from .weknora_maintenance import (Maintenance, MaintenanceError, Journal, TARGET, TARGET_IMAGES,
    LABEL, SYNTHETIC, require, inside, no_links, relative, digest, file_hash, read_json,
    atomic_json, private_directory, copy_snapshot, env_values, inventory_tree, pid_alive, validate_probe_sql, SQL_NAME,
    frozen_docreader_target)
from .locking import file_lock, LockBusy
from .config import RuntimeConfig

ROLES = frozenset(('frontend','app','postgres','redis','docreader','litellm','workbench'))
WEKNORA = frozenset(('frontend','app','postgres','redis','docreader'))
DEPLOYMENT_SOURCES=frozenset(('deploy/compose.yaml','deploy/workbench.compose.yaml','tools/core.ps1',
    'deploy/workbench.nginx.conf','deploy/litellm.nginx.conf','deploy/native-maintenance.nginx.conf'))
LEGACY_COMPOSE='deploy/workbench.pre-maintenance.compose.yaml'
PENDING_COMPOSE_SHA256='f9fce0d49b45d27c0edfb58470c5f8c402fbcaa8ec0b323ff69b00f570598616'
READ_MCP_TOOLS=frozenset(('list_knowledge_bases','list_documents','search_knowledge','read_document'))
GATEWAY_SOURCE_FILES=frozenset(('proxy/proxy_server.py','proxy/middleware/in_flight_requests_middleware.py',
    'proxy/health_endpoints/_health_endpoints.py'))
GATEWAY_NATIVE_CODE=r'''
import pathlib,json,hashlib,importlib.util,importlib.metadata,os
root=pathlib.Path(next(iter(importlib.util.find_spec('litellm').submodule_search_locations)))
names=json.load(__import__('sys').stdin)
inodes=set()
for name in ('tcp','tcp6'):
 for line in (pathlib.Path('/proc/net')/name).read_text().splitlines()[1:]:
  cells=line.split()
  if cells[3]=='0A' and int(cells[1].split(':')[1],16)==4000: inodes.add(cells[9])
workers=[]
for item in pathlib.Path('/proc').iterdir():
 if not item.name.isdigit() or int(item.name)==os.getpid(): continue
 try:
  if any(fd.readlink().as_posix() in {'socket:['+inode+']' for inode in inodes} for fd in (item/'fd').iterdir()): workers.append(int(item.name))
 except OSError: continue
print(json.dumps({'version':importlib.metadata.version('litellm'),'worker_pids':workers,
 'outer_asgi_registration_present':b'app.add_middleware(InFlightRequestsMiddleware)' in (root/'proxy/proxy_server.py').read_bytes(),
 'sources':{name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in names}}))
'''
GATEWAY_NATIVE_REQUEST_CODE=r'''
import json,sys,urllib.request
value=json.load(sys.stdin)
headers={'Content-Type':'application/json'}
if value['token']: headers['Authorization']='Bearer '+value['token']
request=urllib.request.Request('http://127.0.0.1:4000'+value['path'],method=value['method'],
 data=None if value['body'] is None else json.dumps(value['body']).encode(),headers=headers)
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(request,timeout=3) as response: result=json.load(response)
print(json.dumps(result))
'''
COMPATIBILITY_CHECKS = frozenset(('native_uid_acl','body_pagination','keyword_vector','parser_originals',
    'native_skill_zip','redis_ttl_queue','migration_extensions','independent_rollback','temporary_measures','gateway_outer_request_drain','native_ingress_drain'))
ACTION_NAMES = frozenset(('seal','backup','restore-old','restore-new','migrate','verify-old','verify-new',
    'cutover','rollback','commit-writes','abort-maintenance','activate-ingress'))
# Non-secret configuration identities consumed by the runtime. Secrets remain
# selected Vault references; the central Vault is never copied into this set.
RUNTIME_CONFIG_NAMES = frozenset(('knowledge.json','cli-worker.json','skills.json',
    'budget.json','personal-memory.json','workbench-owner.json','model-bindings.json',
    'engineering-rsi.json','engineering-host-policy.json','feedback-host-policy.json',
    'knowledge-organization.json','knowledge-health.json','knowledge-disposition.json',
    'weknora-upgrade.json'))

def validate_runtime_state_paths(runtime, paths):
    require('credentials' not in paths and 'persona' not in paths
            and set(paths) <= {'knowledge-flow','cli-worker','skill-sync','rules','skills',
                               'natural','pricing','reliability','model-settings','maintenance/auto-upgrade'},
            'production_state_paths_outside_scope')
    if (runtime.work_root/'model-settings').is_dir():
        require('model-settings' in paths, 'production_model_settings_not_snapshotted')
    upgrade=no_links(runtime.work_root/'maintenance/auto-upgrade')
    if upgrade.exists():
        require(upgrade.is_dir() and 'maintenance/auto-upgrade' in paths,
            'production_auto_upgrade_state_not_snapshotted')


def _validate_restore_images(source, restored, slot, docreader_target):
    for role,reference in restored.items():
        expected=docreader_target if slot=='new' and role=='docreader' and docreader_target is not None else source[role]
        require(reference == expected, 'production_restore_old_image_not_frozen')

def validate_selected_configs(framework_root, runtime, configurations):
    require({'config.yaml','knowledge.json'} <= set(configurations),
            'production_selected_config_contract_required')
    for name in RUNTIME_CONFIG_NAMES:
        if (runtime.work_root/'config'/name).is_file():
            require(name in configurations, 'production_runtime_configuration_not_snapshotted')
    for name,spec in configurations.items():
        path=no_links(spec['path']).resolve()
        require((name=='config.yaml' and path==framework_root/'upstream/weknora/config/config.yaml') or
                (name in RUNTIME_CONFIG_NAMES and path==runtime.work_root/'config'/name),
                'production_configuration_path_outside_selected_scope')

TCP_DRAIN_CODE = r'''
import json,sys,socket,pathlib
allowed={(host,int(port)) for host,port in json.load(sys.stdin)}
busy=0
for name in ('tcp','tcp6'):
 for line in (pathlib.Path('/proc/net')/name).read_text().splitlines()[1:]:
  cells=line.split()
  if cells[3] not in ('01','02','03'): continue
  remote,port=cells[2].split(':'); raw=bytes.fromhex(remote)
  if name=='tcp': host=socket.inet_ntop(socket.AF_INET,raw[::-1])
  else: host=socket.inet_ntop(socket.AF_INET6,b''.join(raw[i:i+4][::-1] for i in range(0,16,4)))
  if (host,int(port,16)) in allowed: continue
  if host in ('127.0.0.1','::1'): continue
  busy+=1
print(json.dumps({'active_or_connecting_tcp':busy}))
'''


def validate_authorization(value, *, manifest_sha256, target_sha256, maintenance_id, action, operation, now=None):
    now = time.time() if now is None else now
    require(value.get('schema_version') == 1 and value.get('kind') == 'explicit-production-maintenance'
        and bool(value.get('user_event_id')) and value.get('manifest_sha256') == manifest_sha256
        and value.get('target_manifest_sha256') == target_sha256 and value.get('maintenance_id') == maintenance_id,
        'production_authorization_identity_invalid')
    require(type(value.get('not_before')) in (int,float) and type(value.get('expires_at')) in (int,float)
        and 0 < value['expires_at']-value['not_before'] <= 14400
        and value['not_before'] <= now < value['expires_at'], 'production_authorization_window_invalid')
    require(action in ACTION_NAMES and value.get('operations',{}).get(action) == operation
        and re.fullmatch(r'[a-z0-9][a-z0-9-]{7,79}', operation or ''), 'production_action_operation_not_authorized')
    operations=value['operations']
    require(len(set(operations.values()))==len(operations)
        and all(key in ACTION_NAMES and re.fullmatch(r'[a-z0-9][a-z0-9-]{7,79}',op) for key,op in operations.items()),
        'production_operation_ids_must_be_unique')


def selected_secret(vault, binding):
    record = vault.get(binding['id'])
    require(record.get('enabled') is True and record.get('version') == binding['version']
        and ('kind' not in binding or record.get('kind')==binding['kind'])
        and all(record.get(key,'') == binding[key] for key in ('service','address','account')),
        'selected_vault_reference_changed')
    secret = vault.reveal(binding['id'], actor='weknora-production-maintenance')
    require(isinstance(secret,str) and secret and not any(c in secret for c in '\r\n\x00'),
        'selected_vault_value_not_environment_safe')
    return secret


def reference_environment(values, bindings, vault):
    result = dict(values)
    for field,binding in bindings.items():
        require(values.get(field) == selected_secret(vault,binding), 'source_environment_vault_binding_differs')
        result[field] = '@vault:' + binding['id'] + ':' + str(binding['version'])
    # No secret-bearing field may silently enter a general backup without a binding.
    for field,value in values.items():
        if value and re.search(r'(?:PASSWORD|SECRET|TOKEN|API_KEY|AES_KEY)$',field):
            require(field in bindings, 'source_secret_field_without_selected_vault_reference')
    return result


def materialize_environment(template, bindings, vault):
    result = dict(template)
    for field,binding in bindings.items():
        require(template.get(field) == '@vault:' + binding['id'] + ':' + str(binding['version']),
            'restore_secret_reference_changed')
        result[field] = selected_secret(vault,binding)
    require(not any(value.startswith('@vault:') for value in result.values()), 'restore_secret_reference_unresolved')
    return result


def write_environment(path, values):
    require(all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',key) and not any(c in value for c in '\r\n\x00')
        for key,value in values.items()), 'deployment_environment_not_safe')
    # Docker env-file values are literal; no shell interpretation or secret argv.
    Path(path).write_text(''.join(key+'='+value+'\n' for key,value in sorted(values.items())),encoding='utf-8')


def require_before_commit(state):
    require(not state.get('business_write_commit'), 'business_write_commit_fenced_new_data_recovery_required')


def nginx_inflight_status(raw):
    match=re.search(rb'Reading: (\d+) Writing: (\d+) Waiting: (\d+)',raw)
    require(match is not None,'production_native_nginx_status_unavailable')
    reading,writing,waiting=map(int,match.groups())
    require(reading+writing>=1,'production_native_status_self_not_observed')
    return {'active_requests_excluding_this_status_probe':reading+writing-1,'idle_keepalive':waiting}


class MaintenanceReadOpener:
    """Ephemeral ingress capability stays inside the existing authenticated client."""
    def __init__(self,client,token,*,expires_at): self.client,self.token,self.inner,self.expires_at=client,token,client.opener,expires_at
    def open(self,request,**kwargs):
        require(time.time()<self.expires_at,'production_native_read_capability_expired')
        require(request.full_url.startswith(self.client.base+'/'),'production_read_probe_origin_changed')
        if request.get_method()=='POST':
            require(request.full_url==self.client.mcp_url,'production_read_probe_mutation_rejected')
            body=json.loads(request.data)
            method=body.get('method')
            require(method in ('initialize','notifications/initialized','tools/list') or
                (method=='tools/call' and body.get('params',{}).get('name') in READ_MCP_TOOLS),
                'production_read_probe_mutation_rejected')
        else:
            path=urlsplit(request.full_url).path
            require(request.get_method()=='GET' and (path=='/health' or re.fullmatch(
                r'/api/v1/(?:knowledge/[0-9a-f-]{36}(?:/download)?|knowledge-bases/[0-9a-f-]{36}(?:/knowledge)?)',path)),
                'production_read_probe_mutation_rejected')
        request.add_header('X-Huayang-Maintenance-Probe',self.token)
        return self.inner.open(request,**kwargs)


def validate_compatibility_receipt(value, lock_sha, target_sha, *, measure_ids=None):
    require(value.get('schema_version') == 1 and value.get('source_lock_sha256') == lock_sha
        and value.get('target_manifest_sha256') == target_sha
        and all(value.get('checks',{}).get(name) == 'passed' for name in COMPATIBILITY_CHECKS),
        'reviewed_isolated_compatibility_checks_incomplete')
    measures=value.get('temporary_measures')
    require(isinstance(measures,list) and measures and len(measures)<=32 and all(
        row.get('id') and row.get('decision') in ('retain','remove') and
        ((row['decision']=='retain' and row.get('checked') in ('passed','retained_without_new_fix_claim'))
            or (row['decision']=='remove' and row.get('checked')=='passed' and row.get('evidence')))
        for row in measures), 'temporary_measure_exit_gate_missing')
    if measure_ids is not None:
        require({row['id'] for row in measures}==set(measure_ids),'temporary_measure_catalog_incomplete')


def validate_deployment_selection(value, framework_root, work_root):
    require(value.get('schema_version') == 1 and Path(value.get('framework_root','')).resolve() == Path(framework_root).resolve()
        and Path(value.get('work_root','')).resolve() == Path(work_root).resolve()
        and value.get('state') == 'committed' and re.fullmatch(r'[a-z0-9][a-z0-9-]{7,79}',value.get('maintenance_id','')),
        'committed_deployment_identity_invalid')
    path=inside(value.get('deployment_path',''),Path(work_root)/'maintenance'/value['maintenance_id'])
    require(path.is_file() and file_hash(path) == value.get('deployment_sha256'), 'committed_deployment_hash_changed')
    return path


def effective_runtime_images(runtime, source_images):
    """Source checkout lock stays intact; only an acknowledged deployment overrides it."""
    selected=runtime.work_root/'config/maintenance-deployment.json'
    if not selected.exists(): return dict(source_images),None
    value=read_json(selected)
    path=validate_deployment_selection(value,runtime.root,runtime.work_root)
    gate=read_json(runtime.work_root/'config/maintenance-window.json')
    require(gate==value,'effective_deployment_gate_differs')
    identity=runtime.instance_file or runtime.root/'deploy/instance.example.json'
    require(Path(value['instance_file']).resolve()==Path(identity).resolve() and value.get('source_control_event')
        and file_hash(identity)==value['instance_sha256']
        and file_hash(runtime.root/'upstream/weknora.lock.json')==value['source_lock_sha256'],
        'effective_deployment_source_instance_changed')
    model=read_json(path)
    require(set(model['services'])==ROLES,'effective_deployment_service_scope_changed')
    images={role:model['services'][role]['image'] for role in ROLES}
    require(images==value.get('effective_images'),'effective_deployment_images_changed')
    require(all(model['services'][role]['container_name']=='huayang-os-'+role for role in ROLES),
        'effective_deployment_container_scope_changed')
    lock=read_json(runtime.root/'upstream/weknora.lock.json')
    expected=dict(source_images)
    if value['effective_release']==TARGET['release']:
        from .weknora_releases import validate_frozen
        frozen=validate_frozen(read_json(inside(value['frozen_target']['path'],runtime.root)),expected_sha256=value['frozen_target']['manifest_sha256'])
        require(frozen['target']['commit']==TARGET['commit'],'effective_target_execution_not_supported')
        expected.update({role:row['immutable_reference'] for role,row in frozen['images'].items()})
        commit=TARGET['commit']
    else:
        require(value['effective_release']==lock['release'],'effective_runtime_release_not_supported')
        commit=lock['commit']
    require(images==expected and value['effective_commit']==commit,'effective_runtime_not_frozen_source_or_target')
    return images,{'release':value['effective_release'],'commit':value['effective_commit'],
        'deployment_sha256':value['deployment_sha256'],'manifest_sha256':value['manifest_sha256']}


def activated_ingress_deployment(runtime):
    """No receipt means pending legacy behavior, never implicit activation."""
    path=runtime.work_root/'config/native-ingress-activation.json'
    if not path.exists(): return None
    value=read_json(path)
    require(value.get('kind')=='huayang-native-ingress-activation' and value.get('state')=='activated'
        and value.get('operation_id') and value.get('manifest_sha256'),'native_ingress_activation_unacknowledged')
    deployment=validate_deployment_selection({**value,'state':'committed'},runtime.root,runtime.work_root)
    identity=runtime.instance_file or runtime.root/'deploy/instance.example.json'
    require(Path(value['instance_file']).resolve()==Path(identity).resolve() and value.get('source_control_event')
        and file_hash(identity)==value['instance_sha256']
        and file_hash(runtime.root/'upstream/weknora.lock.json')==value['source_lock_sha256'],
        'native_ingress_activation_instance_or_source_changed')
    model=read_json(deployment); lock=read_json(runtime.root/'upstream/weknora.lock.json')
    images={row['service']:row['reference'] for row in lock['runtime_images']}
    require(set(model['services'])==ROLES and all(model['services'][role]['container_name']=='huayang-os-'+role
        and model['services'][role]['image']==images[role] for role in ROLES),'native_ingress_activation_model_changed')
    ports=model['services']['frontend'].get('ports',[])
    require(len(ports)==4 and {(int(p['target']),int(p['published']),p['host_ip']) for p in ports}
        =={(port,runtime.ports[name],'127.0.0.1') for name,port in (('frontend',80),('api',8081),('gateway',4000),('workbench',8082))}
        and all(not service.get('ports') for role,service in model['services'].items() if role!='frontend'),
        'native_ingress_activation_ports_changed')
    return deployment


class ProductionMaintenance(Maintenance):
    """Current HuayangOS seven-service adapter, guarded by explicit authorization."""
    def __init__(self, framework_root, manifest, *, docker=None, authorization=None, runner=None):
        super().__init__(framework_root,manifest,docker=docker)
        self.authorization=authorization
        self.runner=runner or subprocess.run
        self.action=None
        self.operation_id=None
        self.contract=manifest.get('production_execution',{})

    def authorize_action(self, action, operation):
        self.validate_contract()
        require(self.authorization is not None, 'explicit_production_authorization_required')
        validate_authorization(self.authorization,manifest_sha256=self.fingerprint,
            target_sha256=self.manifest['target_freeze']['manifest_sha256'],maintenance_id=self.contract['maintenance_id'],
            action=action,operation=operation)
        if action=='activate-ingress':
            require(self.contract.get('activation_user_event_id')==self.authorization['user_event_id'],
                'production_activation_current_authorization_required')
        self.action,self.operation_id=action,operation

    def validate_contract(self):
        c=self.contract
        require(self.manifest.get('scope') == 'production' and c.get('schema_version') == 1,
            'production_execution_contract_required')
        default=RuntimeConfig.load(self.framework_root,environ={})
        require(self.runtime.instance_file == default.instance_file and self.runtime.work_root == default.work_root,
            'production_only_current_default_instance_supported')
        identity=self.runtime.instance_file or self.framework_root/'deploy/instance.example.json'
        require(c.get('instance_file') == str(identity) and file_hash(identity) == c.get('instance_sha256'),
            'production_runtime_instance_changed')
        require(c.get('maintenance_id') and re.fullmatch(r'[a-z0-9][a-z0-9-]{7,39}',c['maintenance_id']),
            'production_maintenance_identity_required')
        require(self.runtime.public_scheme=='http' and self.runtime.public_host=='127.0.0.1'
            and self.runtime.remote_base_url is None,'production_default_loopback_consumer_contract_required')
        require(Path(self.root).resolve() == inside(self.runtime.work_root/'maintenance'/c['maintenance_id'],self.runtime.work_root),
            'production_control_root_not_owned')
        lock=self.framework_root/'upstream/weknora.lock.json'
        require(file_hash(lock) == c.get('source_lock_sha256') and read_json(lock)['release'] == 'v0.8.2',
            'production_source_path_not_supported')
        pinned={row['service']:row['reference'] for row in read_json(lock)['runtime_images']}
        self.migration_assets()
        require(set(c.get('containers',{})) == ROLES and all(
            row.get('name') == 'huayang-os-'+role and re.fullmatch(r'[0-9a-f]{64}',row.get('id',''))
            and row.get('image') and isinstance(row.get('mounts'),list) and isinstance(row.get('networks'),list)
            and isinstance(row.get('ports'),dict) for role,row in c['containers'].items()),
            'production_exact_seven_container_contract_required')
        require(all(c['containers'][role]['image']==pinned[role] for role in ROLES), 'production_source_image_not_locked')
        require(set(c.get('writers',[])) == {'frontend','app','docreader','workbench','litellm','host-cli'},
            'production_complete_writer_contract_required')
        require(c.get('database_catalog') and len(set(c['database_catalog'])) == len(c['database_catalog']),
            'production_database_catalog_required')
        require(SQL_NAME.fullmatch(c.get('database_user','')) and SQL_NAME.fullmatch(c.get('database_name',''))
            and all(SQL_NAME.fullmatch(name) for name in c['database_catalog']),'production_database_identifiers_invalid')
        require({'DB_PASSWORD','REDIS_PASSWORD','SYSTEM_AES_KEY'} <= set(c.get('secret_bindings',{})),
            'production_selected_secret_bindings_required')
        require(all(row.get('kind')=='application' for row in c['secret_bindings'].values()),'production_environment_secret_reference_kind_invalid')
        require(c.get('native_credential_bindings') and all(row.get('kind')=='api' for row in c['native_credential_bindings'].values()),
            'production_selected_native_api_versions_required')
        require(c.get('native_read_tools')==sorted(READ_MCP_TOOLS),'production_read_tool_contract_changed')
        require(set(c.get('gateway_native_sources',{}))==GATEWAY_SOURCE_FILES and all(
            re.fullmatch(r'[0-9a-f]{64}',value) for value in c['gateway_native_sources'].values()),'production_gateway_native_source_contract_required')
        binding=c.get('gateway_credential_binding',{})
        require(binding.get('auth_kind')=='native_admin_login' and binding.get('kind')=='application'
            and binding.get('id')=='litellm-admin','production_selected_native_admin_login_required')
        for path,expected in c.get('deployment_sources',{}).items():
            require(file_hash(inside(self.framework_root/path,self.framework_root)) == expected,'production_deployment_source_changed')
        required_sources=DEPLOYMENT_SOURCES | ({LEGACY_COMPOSE} if c.get('ingress_state')=='pending' else set())
        require(set(c.get('deployment_sources',{})) == required_sources,
            'production_deployment_sources_not_frozen')
        expected_ports={str(port)+'/tcp':[{'HostIp':'127.0.0.1','HostPort':str(self.runtime.ports[name])}]
            for name,port in (('frontend',80),('api',8081),('gateway',4000),('workbench',8082))}
        pending=c.get('ingress_state','activated')=='pending'
        require(c.get('ingress_state','activated') in ('pending','activated'),'production_ingress_state_invalid')
        if pending:
            require(file_hash(self.framework_root/'deploy/workbench.pre-maintenance.compose.yaml')==PENDING_COMPOSE_SHA256,
                'production_pending_compatibility_snapshot_changed')
            old_ports={'frontend':{key:value for key,value in expected_ports.items() if key in ('80/tcp','4000/tcp')},
                'app':{'8080/tcp':[{'HostIp':'127.0.0.1','HostPort':str(self.runtime.ports['api'])}]},
                'workbench':{'8080/tcp':[{'HostIp':'127.0.0.1','HostPort':str(self.runtime.ports['workbench'])}]}}
            require(all(row['ports']==old_ports.get(role,{}) for role,row in c['containers'].items()),'production_pending_ports_not_frozen_legacy')
            require(c.get('activation_producers_frozen') is True and c.get('activation_user_event_id'),
                'production_activation_producer_freeze_required')
        else:
            require(c['containers']['frontend']['ports']==expected_ports and all(not row['ports']
                for role,row in c['containers'].items() if role!='frontend'),'production_native_ingress_direct_port_bypass')
        instances=self.manifest.get('instances',{})
        require(set(instances) == {'source','old','new'}, 'production_independent_restore_contract_required')
        source=instances['source']
        require(Path(source['root']).resolve() == Path(self.root)/'source-snapshot'
            and source['containers'] == {role:c['containers'][role]['name'] for role in WEKNORA}
            and source['writers'] == ['app','docreader'] and source['local_paths'] == ['config',*c['state_paths']],
            'production_source_snapshot_contract_invalid')
        require(source['images']=={role:pinned[role] for role in WEKNORA}
            and source['db_user']==c.get('database_user') and source['db_name']==c.get('database_name')
            and c['database_user']==c['secret_bindings']['DB_PASSWORD']['account'], 'production_source_database_image_identity_changed')
        for role,target in (('postgres','/var/lib/postgresql/data'),('redis','/data'),('docreader','/tmp/docreader')):
            mounts=[m for m in c['containers'][role]['mounts'] if m.get('Destination')==target and m.get('Type')=='volume']
            require(len(mounts)==1 and source['volumes'][role]==mounts[0]['Name'],'production_source_volume_not_bound_to_inspect')
        seen=set()
        docreader_target=frozen_docreader_target(self.manifest,self.framework_root)
        for slot in ('old','new'):
            item=instances[slot]
            require(item['namespace'] == 'huayang-maint-'+c['maintenance_id']+'-'+slot
                and Path(item['root']).resolve() == Path(self.root)/slot
                and item['local_paths'] == source['local_paths'] and item.get('synthetic') is False,
                'production_restore_namespace_invalid')
            require(item['db_user']==source['db_user'] and item['db_name']==source['db_name']
                and type(item.get('api_port')) is int and 1024<=item['api_port']<=65535
                and item['api_port'] not in self.runtime.ports.values(), 'production_restore_database_port_contract_invalid')
            require(set(item['containers']) == {'app','postgres','redis','docreader'}
                and all(name == item['namespace']+'-'+role for role,name in item['containers'].items())
                and set(item['volumes']) == {'postgres','redis','docreader'}
                and all(name == item['namespace']+'-'+role+'-data' for role,name in item['volumes'].items())
                and item['network'] == item['namespace']+'-core','production_restore_resources_not_owned')
            resources=set(item['containers'].values())|set(item['volumes'].values())|{item['network'],item['api_port']}
            require(not seen.intersection(resources),'production_restore_resource_overlap'); seen |= resources
            _validate_restore_images(source['images'],item['images'],slot,docreader_target)
            require(set(item['images'])=={'app','postgres','redis','docreader'},'production_restore_image_roles_incomplete')
        require(c.get('files_path') == str(self.runtime.work_root/'weknora/files')
            and c.get('env_path') == str(self.runtime.work_root/'config/weknora.env'), 'production_source_paths_changed')
        validate_runtime_state_paths(self.runtime,c['state_paths'])
        validate_selected_configs(self.framework_root,self.runtime,c.get('config_files',{}))
        require(c.get('host_cli',{}).get('worker_id') is not None and c['host_cli'].get('config_sha256')
            and isinstance(c['host_cli'].get('was_running'),bool),'production_cli_identity_contract_required')
        probes=self.manifest.get('probes',[])
        require({p.get('kind') for p in probes}>={'identity','acl','body','native_skill','bm25_positive','bm25_negative','hnsw','hnsw_index'},
            'production_golden_read_search_contract_required')
        for probe in probes:
            validate_probe_sql(probe.get('sql',''))
            require(re.fullmatch(r'[0-9a-f]{64}',probe.get('expected_sha256','')),'production_golden_result_hash_required')
        quiescence=self.manifest.get('api_probe',{}).get('quiescence_probes',[])
        require({p.get('kind') for p in quiescence}>={'native_async_pending','scheduled_datasources','cleanup_candidates'},
            'production_actual_background_probes_required')
        for probe in quiescence:
            validate_probe_sql(probe.get('sql',''))
            require(probe['sql'].strip().rstrip(';').upper()!='SELECT 0','production_literal_empty_probe_not_evidence')
        return c

    def require_isolated(self):
        # Deliberately separate production contract, never synthetic masquerading.
        self.validate_contract()
        require(self.action is not None and self.authorization is not None,'explicit_production_authorization_required')
        require((self.action=='activate-ingress')==(self.contract.get('ingress_state','activated')=='pending'),
            'production_pending_requires_explicit_ingress_activation')
        validate_authorization(self.authorization,manifest_sha256=self.fingerprint,
            target_sha256=self.manifest['target_freeze']['manifest_sha256'],maintenance_id=self.contract['maintenance_id'],
            action=self.action,operation=self.operation_id)

    def resource_synthetic(self): return 'false'

    @contextmanager
    def operation(self, operation):
        self.require_isolated()
        require(operation == self.operation_id,'production_operation_identity_changed')
        if not self.root.exists(): private_directory(self.root)
        with file_lock(self.root/'operations/maintenance.lock'):
            journal=Journal(self.root/'operations'/(operation+'.json'),operation,self.fingerprint)
            if self.action not in ('migrate','activate-ingress'):
                pending = {identity for identity, row in journal.value['steps'].items()
                           if row['status'] in ('started', 'unknown')}
                require(not pending or (self.action == 'backup' and pending == {'publish-backup'}
                                        and journal.pending_backup_publication() is not None),
                    'production_original_step_unknown_no_replay')
            yield journal

    def status(self,operation):
        require(re.fullmatch(r'[a-z0-9][a-z0-9-]{7,79}',operation or ''),'invalid_operation_id')
        value=read_json(inside(self.root/'operations'/(operation+'.json'),self.root))
        require(value['fingerprint']==self.fingerprint,'production_receipt_identity_changed')
        return {'operation_id':operation,'steps':{key:row['status'] for key,row in value['steps'].items()},
            'maintenance_phase':self.state()['phase'],'snapshot_rollback_forbidden':bool(self.state().get('business_write_commit'))}

    def state(self):
        path=self.root/'production-state.json'
        value=read_json(path) if path.exists() else {'manifest_sha256':self.fingerprint,'phase':'planned'}
        require(value.get('manifest_sha256') == self.fingerprint,'production_original_state_identity_changed')
        return value

    def save_state(self,value): atomic_json(self.root/'production-state.json',value)

    def plan(self):
        result=super().plan()
        if self.contract:
            self.validate_contract()
            result.update({'mutation_supported':True,'execution_requires':'separate_exact_authorization_and_execute',
                'supported_actions':sorted(ACTION_NAMES),'cutover':'stable_formal_services_independent_restore_volumes',
                'write_commit':'separate_irreversible_fence_before_any_business_write_resume',
                'production_execution':'implemented_not_executed'})
            result.pop('production_adaptation_missing',None)
            result['status']='authorized_contract_required_actual_acceptance_pending'
        return result

    def inventory(self):
        result=super().inventory()
        pinned={row['service']:row['reference'] for row in read_json(self.framework_root/'upstream/weknora.lock.json')['runtime_images']}
        pinned,effective=effective_runtime_images(self.runtime,pinned)
        exact={}
        for role in ROLES:
            info=self.transport().inspect('container','huayang-os-'+role)
            require(info['Config']['Image']==pinned[role],'production_inventory_image_not_locked')
            exact[role]={'name':'huayang-os-'+role,'id':info['Id'],'image':info['Config']['Image'],
                'mounts':info.get('Mounts',[]),'networks':sorted(info['NetworkSettings']['Networks']),
                'ports':info['HostConfig'].get('PortBindings') or {}}
        result['execution_container_inputs']=exact
        result['effective_runtime']=effective
        path=self.runtime.work_root/'cli-worker/worker.json'
        if path.is_file():
            value=read_json(path)
            result['host_cli_identity']={key:value.get(key) for key in ('worker_id','pid','phase')}
        result['writers']['native']=['huayang-os-'+role for role in ('frontend','app','docreader','workbench','litellm')]
        return result

    def source_guard(self, *, stopped=False, database_running=False):
        c=self.contract
        for role,row in c['containers'].items():
            actual=self.transport().inspect('container',row['name'])
            require(actual['Id'] == row['id'] and actual['Config']['Image'] == row['image']
                and actual['Config'].get('Labels',{}).get('com.docker.compose.project') == 'huayang-os'
                and actual['Config'].get('Labels',{}).get('com.docker.compose.service') == role,
                'production_source_container_identity_changed')
            require(sorted(actual['NetworkSettings']['Networks']) == sorted(row['networks'])
                and (actual['HostConfig'].get('PortBindings') or {}) == row['ports']
                and digest(actual.get('Mounts',[])) == digest(row['mounts']), 'production_source_resource_changed')
            require(not actual['HostConfig'].get('Privileged') and not actual['HostConfig'].get('Devices')
                and not actual['HostConfig'].get('CapAdd') and actual['HostConfig'].get('NetworkMode') != 'host',
                'production_source_capability_unsafe')
            for mount in actual.get('Mounts',[]):
                if mount.get('Type')=='volume':
                    volume=self.transport().inspect('volume',mount['Name'])
                    require(volume.get('Driver')=='local' and not volume.get('Options') and
                        volume.get('Labels',{}).get('com.docker.compose.project')=='huayang-os',
                        'production_source_volume_not_owned')
            for network in row['networks']:
                info=self.transport().inspect('network',network)
                require(info.get('Labels',{}).get('com.docker.compose.project')=='huayang-os'
                    and set(info.get('Containers',{})) <= {r['id'] for r in c['containers'].values()},
                    'production_source_network_has_unknown_member')
            if stopped and not (database_running and role in ('postgres','redis')):
                require(not actual['State'].get('Running'),'production_writer_not_stopped')
            if role=='postgres':
                user=next((item.split('=',1)[1] for item in actual['Config'].get('Env',[]) if item.startswith('POSTGRES_USER=')),None)
                require(user==c['database_user'],'production_database_admin_account_not_actual')
        if not stopped or database_running:
            require(set(self.databases('source')) == set(c['database_catalog']),'production_database_inventory_changed')
        return {'guard':'passed','slot':'source','production':True}

    def inspect_instance(self,slot,**kwargs):
        if slot == 'source': return self.source_guard(stopped=True,database_running=True)
        return super().inspect_instance(slot,**kwargs)

    def check_host_writers(self):
        host=self.contract['host_cli']
        if host.get('pid'):
            require(not pid_alive(host['pid']),'production_host_cli_still_live')
        for pid in self.contract.get('other_writer_pids',[]):
            require(not pid_alive(pid),'production_unowned_live_writer_blocks_maintenance')

    def freeze_host_identity(self):
        host=self.contract['host_cli']
        heartbeat=read_json(self.runtime.work_root/'cli-worker/worker.json')
        require(heartbeat.get('worker_id')==host['worker_id'] and heartbeat.get('pid')==host.get('pid')
            and file_hash(self.runtime.work_root/'config/cli-worker.json')==host['config_sha256'],
            'production_original_cli_identity_changed')
        require(bool(pid_alive(host['pid']))==host['was_running'],'production_original_cli_liveness_changed')
        return {'worker_id':host['worker_id'],'pid':host['pid'],'was_running':host['was_running']}

    def check_secret_absence(self):
        # Production preserves encrypted model config; it must NOT scrub business credentials.
        self.require_isolated()
        materialize_environment(env_values(Path(self.manifest['instances']['source']['root'])/'config/weknora.env'),
            self.contract['secret_bindings'],self.runtime.vault())

    def restore_deployment_environment(self,backup,root,instance):
        values=materialize_environment(env_values(backup/'deployment.env'),self.contract['secret_bindings'],self.runtime.vault())
        write_environment(root/instance.get('env_file','config/weknora.env'),values)

    def verify_deployment_environment(self,backup,root,instance):
        expected=materialize_environment(env_values(backup/'deployment.env'),self.contract['secret_bindings'],self.runtime.vault())
        require(env_values(root/instance.get('env_file','config/weknora.env')) == expected,'production_restored_secret_reference_differs')

    def verify_restored_credentials(self,root):
        require(not (root/'credentials').exists() and not (root/'config/credentials.key').exists(),'production_full_vault_copy_forbidden')
        for binding in self.contract['secret_bindings'].values(): selected_secret(self.runtime.vault(),binding)

    def core(self, action, *, drain_only=False):
        require(action == 'Stop','production_only_graceful_stop_uses_core_before_commit')
        environment=self.runtime.docker_environment()
        environment['PATH']=os.pathsep.join((str(self.framework_root/'.venv/Scripts'),os.environ.get('PATH','')))
        environment.pop('HUAYANG_INSTANCE_FILE',None)
        if self.runtime.instance_file is not None: environment['HUAYANG_INSTANCE_FILE']=str(self.runtime.instance_file)
        command=['C:/Program Files/PowerShell/7/pwsh.exe','-NoProfile','-File',
            str(self.framework_root/'tools/core.ps1'),'-Action',action,'-MaintenanceOperation',self.contract['maintenance_id']]
        if drain_only: command.append('-MaintenanceDrainOnly')
        result=self.runner(command,env=environment,
            capture_output=True,timeout=180,check=False,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        require(result.returncode == 0,'production_core_graceful_stop_unknown_no_replay')

    def deployment_command(self,path,*arguments):
        return ['compose','-f',str(path),'--project-name','huayang-os',*arguments]

    def initial_http_connections(self):
        counts={}
        for role,ports in (('frontend',{80,4000}),('app',{8080}),('workbench',{8080})):
            info=self.exact_current_formal(role)
            if not info['State']['Running']: counts[role]=0; continue
            raw=self.transport().run(['exec',info['Id'],'cat','/proc/net/tcp','/proc/net/tcp6'])
            count=0
            for line in raw.decode('ascii').splitlines():
                cells=line.split()
                if not cells or cells[0]=='sl': continue
                require(len(cells)>=10,'production_initial_http_probe_invalid')
                if int(cells[1].split(':')[1],16) in ports and cells[3] not in ('0A','06','07'): count+=1
            counts[role]=count
        require(not any(counts.values()),'production_initial_http_not_idle')
        return counts  # Initial controlled activation also waits for idle keepalive.

    @contextmanager
    def wait_for_initial_activation(self,drain,lease):
        deadline=min(time.monotonic()+120,time.monotonic()+max(0,lease['expires_at']-time.time()-10)); consecutive=0
        while True:
            stack=ExitStack()
            try:
                current=drain.active(); require(current and current['token']==lease['token'],'production_activation_lease_expired')
                stack.enter_context(self.writer_snapshot_locks())
                self.check_host_writers(); lanes=self.lane_metadata()
                self.api_quiescence('source',final_cutover=True)
                loaded=self.gateway_loaded(); backlog=self.gateway_backlog(); http=self.initial_http_connections()
                consecutive+=1
                if consecutive<3:
                    stack.close(); require(time.monotonic()<deadline,'production_initial_observation_window_expired'); time.sleep(.25); continue
                self.source_guard()  # Exact source/CAS/state is rechecked at the handoff.
                break
            except (LockBusy,MaintenanceError,sqlite3.Error):
                stack.close(); consecutive=0
                if time.monotonic()>=deadline: raise MaintenanceError('production_initial_activation_not_drained') from None
                time.sleep(.25)
        try: yield {'lanes':lanes,'native_gateway':loaded,'backlog':backlog,'initial_http':http,'consecutive_observations':consecutive}
        finally: stack.close()

    def activation_plan_guard(self,original,prospective):
        require(set(original['services'])==set(prospective['services'])==ROLES
            and original.get('volumes')==prospective.get('volumes') and original.get('networks')==prospective.get('networks'),
            'production_activation_resource_scope_changed')
        for role in ROLES:
            before=copy.deepcopy(original['services'][role]); after=copy.deepcopy(prospective['services'][role])
            if role in ('frontend','app','workbench'):
                before.pop('ports',None); after.pop('ports',None)
            if role=='frontend':
                extra={'/etc/nginx/conf.d/huayang-native-maintenance.conf':str(self.framework_root/'deploy/native-maintenance.nginx.conf'),
                    '/etc/huayang/maintenance':str(self.ingress_directory())}
                mounts=after.get('volumes',[])
                selected=[m for m in mounts if m['target'] in extra]
                require(len(selected)==2 and all(m['type']=='bind' and m.get('read_only') is True
                    and Path(m['source']).resolve()==Path(extra[m['target']]).resolve() for m in selected),
                    'production_activation_gate_mount_changed')
                after['volumes']=[m for m in mounts if m['target'] not in extra]
            require(digest(before)==digest(after),'production_activation_unrelated_service_change')
        expected={name:port for name,port in (('frontend',80),('api',8081),('gateway',4000),('workbench',8082))}
        ports=prospective['services']['frontend'].get('ports',[])
        require({(int(p['target']),int(p['published']),p['host_ip']) for p in ports}
            =={(port,self.runtime.ports[name],'127.0.0.1') for name,port in expected.items()}
            and len(ports)==4 and all(not service.get('ports') for role,service in prospective['services'].items() if role!='frontend'),
            'production_activation_published_port_bypass')

    def wait_activation_native_read(self, *, closed, lease=None):
        # Read-only readiness after recreation; no mutation request is retried.
        deadline=time.monotonic()+120
        if lease is not None: deadline=min(deadline,time.monotonic()+max(0,lease['expires_at']-time.time()-10))
        while True:
            require(time.monotonic()<deadline,'production_activation_native_read_timeout')
            try: return self.native_formal_probe(closed=closed)
            except Exception:
                if time.monotonic()>=deadline: raise MaintenanceError('production_activation_native_read_timeout') from None
                time.sleep(.25)

    def activate_ingress(self,operation):
        """One authorized controlled transition, reusing the lifecycle/receipt model."""
        from .background_tasks import MaintenanceDrain
        self.require_isolated()
        require(self.contract.get('ingress_state')=='pending' and self.action=='activate-ingress',
            'production_explicit_pending_activation_required')
        activation=self.runtime.work_root/'config/native-ingress-activation.json'
        with self.operation(operation) as journal:
            current=self.state()
            if current['phase']=='ingress_activated':
                require(activated_ingress_deployment(self.runtime)==Path(current['deployment_path']),
                    'production_activation_acknowledgement_changed')
                for role in ROLES: self.exact_current_formal(role)
                return journal.step('activation-complete',lambda:None)
            if current['phase'] in ('activation_opening_intent','activation_commit_unknown'):
                fence=current.get('opening_intent',{})
                require(fence.get('operation_id')==operation and fence.get('manifest_sha256')==self.fingerprint,
                    'production_activation_opening_fence_identity_changed')
                require(activated_ingress_deployment(self.runtime)==Path(current['deployment_path']),
                    'production_activation_opening_acknowledgement_changed')
                acknowledgement=read_json(activation)
                require(acknowledgement['operation_id']==operation and acknowledgement['maintenance_id']==self.contract['maintenance_id']
                    and digest(acknowledgement)==fence.get('acknowledgement_sha256'),
                    'production_activation_opening_original_ack_changed')
                for role in ROLES: self.exact_current_formal(role)
                native=self.ingress_directory()/'native-ingress.closed'
                lifecycle=self.runtime.work_root/'config/maintenance-window.json'
                if native.exists(): require(read_json(native)==current['native_ingress'],'production_activation_native_gate_changed')
                if lifecycle.exists(): require(read_json(lifecycle)==current['activation_gate'],'production_activation_lifecycle_gate_changed')
                # Observation never finalizes an interrupted opening or rewrites
                # its original started/unknown receipts as successful.
                return {'status':'activation_opening_unknown','phase':current['phase'],
                    'native_gate_present':native.exists(),'lifecycle_gate_present':lifecycle.exists(),
                    'original_steps':{key:row['status'] for key,row in journal.value['steps'].items()},
                    'automatic_rollback':False,'automatic_open_replay':False}
            if current['phase'] in ('activation_closing','switch_unknown','activation_closed','activation_rollback_unknown'):
                require(current.get('activation_original') and current.get('activation_gate'),
                    'production_activation_original_receipt_incomplete')
                self.restore_pending_activation(journal,current['activation_original'],current['activation_gate'],
                    MaintenanceDrain(self.runtime.work_root/'knowledge-flow'),current.get('drain'))
                return {'status':'original_pending_layout_restored','original_unknown_receipts':'preserved_no_forward_replay'}
            require(not activation.exists(),'production_ingress_already_acknowledged')
            require(self.state()['phase']=='planned','production_activation_original_state_not_planned')
            journal.step('activation-exact-source',self.source_guard)
            journal.step('activation-original-cli',self.freeze_host_identity)
            original=journal.step('activation-freeze-original',lambda:self.freeze_deployment(
                extension='workbench.pre-maintenance.compose.yaml',destination='activation-original.compose.json'))
            prospective=journal.step('activation-freeze-prospective',lambda:self.freeze_deployment(destination='activation-prospective.compose.json'))
            self.activation_plan_guard(read_json(original['path']),read_json(prospective['path']))
            def original_resources():
                require(file_hash(original['path'])==original['sha256'],'production_activation_original_plan_changed')
                model=read_json(original['path']); observed={}
                for role in ROLES:
                    info=self.exact_current_formal(role)
                    self.formal_resource_guard(info,role,model)
                    observed[role]=info['State']['Running']
                return observed  # Never journal the full inspect/Env.
            running=original_resources()  # Fresh even if a prior read-only receipt is already done.
            journal.step('activation-original-resources',lambda:running)
            require(all(running[role] for role in ('frontend','app','workbench')),'production_activation_requires_three_healthy_consumers')
            state=self.state(); state.update({'phase':'activation_closing','source_running':running,'selected_slot':'source',
                'activation_original':original,'deployment_path':prospective['path'],'selected_deployment_sha256':prospective['sha256']})
            self.save_state(state)
            gate={'schema_version':1,'framework_root':str(self.framework_root),'work_root':str(self.runtime.work_root),
                'maintenance_id':self.contract['maintenance_id'],'manifest_sha256':self.fingerprint,'state':'maintenance_closed',
                'instance_file':self.contract['instance_file'],'instance_sha256':self.contract['instance_sha256'],
                'source_lock_sha256':self.contract['source_lock_sha256']}
            gate_path=self.runtime.work_root/'config/maintenance-window.json'
            require(not gate_path.exists(),'production_activation_existing_window')
            state['activation_gate']=gate; self.save_state(state)
            journal.step('activation-close-lifecycle',lambda:atomic_json(gate_path,gate))
            drain=MaintenanceDrain(self.runtime.work_root/'knowledge-flow')
            lease=None
            try:
                lease=journal.step('activation-drain-lease',lambda:drain.acquire(self.contract['maintenance_id']))
                state['drain']=lease; self.save_state(state)
                journal.step('activation-stop-host-cli',lambda:self.core('Stop',drain_only=True))
                with self.wait_for_initial_activation(drain,lease) as evidence:
                    journal.step('activation-controlled-idle',lambda:evidence)
                    original_resources()  # Fresh exact original binding at the first container-stop handoff.
                    private_directory(self.ingress_directory(),exist_ok=True)
                    owner={'owner':self.contract['maintenance_id'],'manifest':self.fingerprint,'token':uuid4().hex}
                    closed=self.ingress_directory()/'native-ingress.closed'
                    require(not closed.exists(),'production_activation_native_gate_other_owner')
                    atomic_json(closed,owner); state['native_ingress']=owner; self.save_state(state)
                    for role in ('frontend','app','workbench'):
                        info=self.exact_current_formal(role)
                        journal.step('activation-stop-'+role,lambda i=info['Id']:self.transport().run(['stop','--time','60',i]))
                        require(not self.transport().inspect('container',info['Id'])['State']['Running'],'production_activation_stop_unknown')
                    plan=read_json(prospective['path'])
                    for role in ('frontend','app','workbench'):
                        plan['services'][role].setdefault('labels',{}).update({'org.huayang.production.maintenance':self.contract['maintenance_id'],
                            'org.huayang.production.operation':operation})
                    atomic_json(prospective['path'],plan)
                    state.update(phase='switch_unknown',attempt_operation=operation,attempt_deployment_path=prospective['path'],
                        attempt_deployment_sha256=file_hash(prospective['path']))
                    self.save_state(state)
                    journal.step('activation-start-new-layout',lambda:self.transport().run(self.deployment_command(prospective['path'],
                        'up','-d','--pull','never','--no-deps','--force-recreate','app','workbench','frontend')))
                    state.update(formal_ids={role:self.transport().inspect('container','huayang-os-'+role)['Id'] for role in ('frontend','app','workbench')},
                        phase='activation_closed',selected_deployment_sha256=file_hash(prospective['path']))
                    self.save_state(state)
                    for role in ROLES: self.exact_current_formal(role)
                    journal.step('activation-actual-four-port-gate',self.close_native_ingress)
                    journal.step('activation-nginx-syntax',lambda:self.transport().run(['exec',self.exact_current_formal('frontend')['Id'],'nginx','-t']))
                    journal.step('activation-original-native-read',lambda:self.wait_activation_native_read(closed=True,lease=lease))
                    self.validate_contract()  # Recheck frozen source/config before acknowledgement.
                    descriptor={**gate,'kind':'huayang-native-ingress-activation','state':'activated','operation_id':operation,
                        'deployment_path':prospective['path'],'deployment_sha256':file_hash(prospective['path']),
                        'activated_ids':state['formal_ids'],'source_control_event':self.authorization['user_event_id']}
                    journal.step('activation-publish-acknowledged',lambda:atomic_json(activation,descriptor))
                    state=self.state()
                    state.update(phase='activation_opening_intent',opening_intent={'operation_id':operation,
                        'manifest_sha256':self.fingerprint,'acknowledgement_sha256':digest(descriptor)})
                    self.save_state(state)  # Durable fence before any admission/dispatch can resume.
                    if self.contract['host_cli'].get('was_running'): journal.step('activation-restore-cli',self.start_cli)
                    journal.step('activation-release-native-gate',lambda:self.release_native_ingress(self.state()))
                    drain.release(self.contract['maintenance_id'],lease['token'])
                    require(read_json(gate_path)==gate,'production_activation_lifecycle_gate_changed')
                    journal.step('activation-release-lifecycle',lambda:gate_path.unlink())
                    state=self.state(); state['phase']='ingress_activated'; self.save_state(state)
                    return journal.step('activation-complete',lambda:{'status':'ingress_activated','ids':descriptor['activated_ids'],
                        'normal_startup':'acknowledged_resolved_layout','original_unknown_receipts':'preserved'})
            except Exception:
                if self.state().get('opening_intent'):
                    state=self.state(); state['phase']='activation_commit_unknown'; self.save_state(state)
                else:
                    self.restore_pending_activation(journal,original,gate,drain,lease)
                raise

    def restore_pending_activation(self,journal,original,gate,drain,lease):
        """Restore observed owned state; never replay an unknown activation up."""
        try:
            state=self.state(); roles=('frontend','app','workbench')
            require(file_hash(original['path'])==original['sha256'],'production_activation_original_plan_changed')
            existing=set(self.transport().run(['ps','-a','--format','{{.Names}}']).decode().splitlines())
            replacements='activation-start-new-layout' in journal.value['steps']
            if replacements:
                # If a previous restore up was unknown, accept only its actual
                # completed exact resource state, never submit that up again.
                restore=state.get('activation_restore_plan')
                if 'activation-restore-original-layout' in journal.value['steps']:
                    require(restore is not None,'production_activation_restore_receipt_missing')
                    model=read_json(restore)
                    state.update(phase='switch_unknown',attempt_deployment_path=restore,attempt_deployment_sha256=file_hash(restore),
                        attempt_operation=journal.value['operation_id'])
                    self.save_state(state)
                    for role in roles:
                        info=self.exact_current_formal(role); self.formal_resource_guard(info,role,model)
                        require(info['State']['Running'],'production_activation_original_restore_still_unknown')
                else:
                    for role in roles:
                        if 'huayang-os-'+role not in existing: continue
                        info=self.exact_current_formal(role)
                        if info['State']['Running']:
                            # Never issue a second TERM to the original unknown
                            # stop; that signal can force-close native handlers.
                            stopped=journal.value['steps'].get('activation-stop-'+role,{})
                            require(info['Id']!=self.contract['containers'][role]['id'] or stopped.get('status')=='done',
                                'production_activation_original_stop_still_unknown')
                            journal.step('activation-rollback-stop-'+role,lambda i=info['Id']:self.transport().run(['stop','--time','60',i]))
                        require(not self.transport().inspect('container',info['Id'])['State']['Running'],
                            'production_activation_rollback_stop_unknown')
                    model=read_json(original['path'])
                    for role in roles:
                        model['services'][role].setdefault('labels',{}).update({
                            'org.huayang.production.maintenance':self.contract['maintenance_id'],
                            'org.huayang.production.operation':journal.value['operation_id']})
                    restore=str(self.root/'activation-restore-original.compose.json'); atomic_json(restore,model)
                    state.update(phase='switch_unknown',attempt_deployment_path=restore,attempt_deployment_sha256=file_hash(restore),
                        attempt_operation=journal.value['operation_id'],activation_restore_plan=restore)
                    self.save_state(state)
                    journal.step('activation-restore-original-layout',lambda:self.transport().run(self.deployment_command(restore,
                        'up','-d','--pull','never','--no-deps','--force-recreate',*roles)))
                state=self.state(); state.update(formal_ids={role:self.transport().inspect('container','huayang-os-'+role)['Id'] for role in roles},
                    deployment_path=restore,selected_deployment_sha256=file_hash(restore),phase='activation_original_restored')
                self.save_state(state)
                for role in ROLES: self.exact_current_formal(role)
            else:
                for role in roles:
                    info=self.exact_current_formal(role)
                    if not info['State']['Running']:
                        journal.step('activation-restore-original-'+role,lambda i=info['Id']:self.transport().run(['start',i]))
                    else:
                        step=journal.value['steps'].get('activation-stop-'+role,{})
                        require(step.get('status') not in ('started','unknown'),'production_activation_original_stop_still_unknown')
                self.source_guard()
            journal.step('activation-original-read-restored',lambda:self.wait_activation_native_read(closed=False))
            if state.get('native_ingress'): self.release_native_ingress(state)
            activation=self.runtime.work_root/'config/native-ingress-activation.json'
            if activation.exists():
                value=read_json(activation)
                require(value['manifest_sha256']==self.fingerprint and value['operation_id']==journal.value['operation_id'],
                    'production_activation_other_acknowledgement')
                activation.unlink()
            if self.contract['host_cli'].get('was_running'):
                path=self.runtime.work_root/'cli-worker/worker.json'
                heartbeat=read_json(path) if path.exists() else {}
                if heartbeat.get('worker_id')==self.contract['host_cli']['worker_id'] and pid_alive(heartbeat.get('pid',0)):
                    require(file_hash(self.runtime.work_root/'config/cli-worker.json')==self.contract['host_cli']['config_sha256'],
                        'production_activation_restored_cli_configuration_changed')
                else:
                    require(journal.value['steps'].get('activation-restore-cli',{}).get('status') not in ('started','unknown'),
                        'production_activation_original_cli_start_unknown')
                    journal.step('activation-rollback-restore-cli',self.start_cli)
            current=drain.read()
            if current:
                require(current['task_id']==self.contract['maintenance_id'] and (lease is None or current['token']==lease['token']),
                    'production_activation_other_drain_owned')
                drain.release(self.contract['maintenance_id'],current['token'])
            gate_path=self.runtime.work_root/'config/maintenance-window.json'
            require(read_json(gate_path)==gate,'production_activation_original_gate_changed')
            journal.step('activation-restore-pending-lifecycle',lambda:gate_path.unlink())
            state=self.state(); state['phase']='activation_rolled_back_original'; self.save_state(state)
        except Exception:
            state=self.state(); state['phase']='activation_rollback_unknown'; self.save_state(state)
            raise

    def freeze_deployment(self, *, extension='workbench.compose.yaml', destination='source-runtime.compose.json'):
        # Confidential fully-resolved Compose contains runtime env; never publish its output.
        command=['compose','--project-name','huayang-os','--env-file',self.contract['env_path'],
            '-f',str(self.framework_root/'deploy/compose.yaml'),'-f',str(self.framework_root/'deploy'/extension),
            'config','--no-env-resolution','--format','json']
        if (self.runtime.work_root/'config/weknora-upgrade.json').is_file():
            # Reuse the lifecycle's narrow public mount generator for frozen
            # production deployments too; never copy the full host config.
            checked=self.runner(['C:/Program Files/PowerShell/7/pwsh.exe','-NoProfile','-File',
                str(self.framework_root/'tools/core.ps1'),'-Action','Check'],
                cwd=str(self.framework_root),capture_output=True,timeout=30,check=False,
                creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            require(checked.returncode==0,'upgrade_runtime_mount_generation_failed')
            overlay=no_links(self.runtime.work_root/'maintenance/auto-upgrade/workbench-runtime.compose.json')
            require(overlay.is_file(),'upgrade_runtime_mount_overlay_missing')
            command[command.index('config'):command.index('config')]=['-f',str(overlay)]
        value=json.loads(self.transport().run(command))
        require(set(value.get('services',{})) == ROLES,'production_compose_service_scope_changed')
        require(all(value['services'][role]['container_name'] == self.contract['containers'][role]['name']
            and value['services'][role]['image'] == self.contract['containers'][role]['image'] for role in ROLES),
            'production_resolved_deployment_not_exact')
        path=inside(self.root/destination,self.root)
        atomic_json(path,value)
        return {'sha256':file_hash(path),'path':str(path)}

    def publish_effective_selection(self, selection):
        atomic_json(self.runtime.work_root/'config/maintenance-deployment.json',selection)
        if (self.runtime.work_root/'config/weknora-upgrade.json').is_file():
            # This separate, read-only directory bind observes the first commit
            # and subsequent atomic replacements without another service reload.
            atomic_json(self.runtime.work_root/'maintenance/effective-deployment/maintenance-deployment.json',selection)

    def seal(self,operation):
        from .background_tasks import MaintenanceDrain
        with self.operation(operation) as journal:
            require_before_commit(self.state())
            initial=journal.step('production-source-preflight',lambda: self.source_guard())
            journal.step('gateway-native-asgi-single-worker-evidence',self.gateway_loaded)
            journal.step('production-original-cli',self.freeze_host_identity)
            frozen=journal.step('freeze-private-deployment',self.freeze_deployment)
            state=self.state()
            if state['phase']=='planned':
                state.update({'phase':'closing','source_running':{role:self.transport().inspect('container',row['id'])['State']['Running']
                    for role,row in self.contract['containers'].items()},'deployment_sha256':frozen['sha256']})
                self.save_state(state)
            gate={'schema_version':1,'framework_root':str(self.framework_root),'work_root':str(self.runtime.work_root),
                'maintenance_id':self.contract['maintenance_id'],'manifest_sha256':self.fingerprint,'state':'maintenance_closed',
                'instance_file':self.contract['instance_file'],'instance_sha256':self.contract['instance_sha256'],
                'source_lock_sha256':self.contract['source_lock_sha256']}
            gate_path=self.runtime.work_root/'config/maintenance-window.json'
            if gate_path.exists(): require(read_json(gate_path)==gate,'production_other_maintenance_gate_owned')
            journal.step('publish-lifecycle-gate',lambda: atomic_json(gate_path,gate))
            drain=MaintenanceDrain(self.runtime.work_root/'knowledge-flow')
            lease=journal.step('drain-maintenance-lanes',lambda: drain.acquire(self.contract['maintenance_id']))
            # First stop only the exact host CLI. No Docker stop while background
            # handlers or gateway/native requests may still own an in-flight call.
            journal.step('graceful-host-cli-stop',lambda:self.core('Stop',drain_only=True))
            try:
                with self.wait_for_drained_writers(drain,lease) as evidence:
                    journal.step('actual-inflight-drained',lambda:evidence)
                    journal.step('graceful-core-stop',lambda:self.core('Stop'))
            except Exception:
                if 'graceful-core-stop' not in journal.value['steps']:
                    # No container stop was dispatched. Release only this drain,
                    # restore the acknowledged original host worker state and
                    # original admission; an unknown restart remains unknown.
                    drain.release(self.contract['maintenance_id'],lease['token'])
                    self.release_native_ingress(self.state())
                    if self.contract['host_cli']['was_running']:
                        journal.step('restore-cli-after-drain-block',self.start_cli)
                    require(read_json(gate_path)==gate,'production_drain_block_gate_changed')
                    journal.step('release-gate-after-drain-block',lambda:gate_path.unlink())
                    state['phase']='aborted_original_restored'; self.save_state(state)
                raise
            self.source_guard(stopped=True)
            self.check_host_writers()
            # Only PG/Redis are restarted for read/dump; business consumers remain stopped.
            for role in ('postgres','redis'):
                journal.step('start-source-dump-'+role,lambda r=role:self.transport().run(['start',self.contract['containers'][r]['id']]))
            self.wait_postgres('source')
            self.api_quiescence('source',final_cutover=True)
            state=self.state(); state['phase']='maintenance_closed'; state['drain']=lease; self.save_state(state)
            return {'status':'production_sealed','business_writes':'closed','source_manifest_sha256':self.fingerprint}

    def lane_metadata(self):
        counts={}; state=self.runtime.work_root/'knowledge-flow'
        for path in [state/'background/background-tasks.sqlite3',*sorted((state/'system-queues').glob('*/background-tasks.sqlite3'))]:
            if not path.is_file(): continue
            no_links(path)
            db=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=.1)
            try:
                rows=dict(db.execute('SELECT status,count(*) FROM background_tasks GROUP BY status').fetchall())
            finally: db.close()
            require(rows.get('running',0)==0,'production_background_handler_not_drained')
            counts[path.relative_to(state).as_posix()]=rows
        return counts  # Preserve recovery/unknown as metadata; never alter/reissue it.

    def inflight_tcp(self,role):
        allowed=[]
        resources=('postgres',) if role=='litellm' else ('postgres','redis','docreader')
        for resource in resources:
            info=self.transport().inspect('container',self.contract['containers'][resource]['id'])
            port={'postgres':5432,'redis':6379,'docreader':50051}[resource]
            allowed += [[network['IPAddress'],port] for network in info['NetworkSettings']['Networks'].values() if network.get('IPAddress')]
        identity=self.contract['containers'][role]['id']
        python='python' if role=='litellm' else 'python3'
        raw=self.transport().run(['exec','-i',identity,python,'-c',TCP_DRAIN_CODE],data=json.dumps(allowed).encode())
        result=json.loads(raw)
        require(type(result.get('active_or_connecting_tcp')) is int,'production_tcp_probe_unavailable')
        return result

    def gateway_loaded(self):
        info=self.transport().inspect('container',self.contract['containers']['litellm']['id'])
        command=info['Config'].get('Cmd') or []
        require(info['Id']==self.contract['containers']['litellm']['id'] and info['State']['Running']
            and command.count('--num_workers')==1 and command[command.index('--num_workers')+1]=='1'
            and not any(flag in command for flag in ('--run_gunicorn','--run_granian')),
            'production_gateway_single_worker_command_unverified')
        value=json.loads(self.transport().run(['exec','-i',info['Id'],'python','-c',GATEWAY_NATIVE_CODE],data=json.dumps(sorted(GATEWAY_SOURCE_FILES)).encode()))
        require(value.get('version')=='1.100.3' and value.get('sources')==self.contract['gateway_native_sources']
            and value.get('outer_asgi_registration_present') is True
            and len(value.get('worker_pids',[]))==1,'production_gateway_native_image_code_or_worker_unverified')
        return {'container_id':info['Id'],**value,'scope':'native_asgi_outer_http_counter'}

    def gateway_backlog(self):
        from .mimo_plan import admin_gateway
        binding=self.contract['gateway_credential_binding']; vault=self.runtime.vault()
        identity=self.contract['containers']['litellm']['id']
        class SelectedVault:
            def get(self,reference):
                require(reference==binding['id'],'production_gateway_reference_outside_scope')
                row=vault.get(reference)
                require(row.get('enabled') is True and all(row.get(key)==binding[key]
                    for key in ('version','kind','service','address','account')),'production_gateway_reference_changed')
                return row
            def reveal(self,reference,*,actor):
                self.get(reference); return vault.reveal(reference,actor=actor)
        class AdminRuntime:
            def url(_,role): require(role=='gateway','production_gateway_role_changed'); return self.runtime.url(role)
            def vault(_): return SelectedVault()
        def request(url,*,token=None,method='GET',body=None,**kwargs):
            parsed=urlsplit(url); origin=urlsplit(self.runtime.url('gateway'))
            require((parsed.scheme,parsed.netloc)==(origin.scheme,origin.netloc) and not parsed.query
                and not parsed.fragment and ((parsed.path=='/v2/login' and method=='POST')
                    or (parsed.path in ('/model/info','/health/backlog') and method=='GET')),
                'production_gateway_native_management_request_outside_scope')
            return json.loads(self.transport().run(['exec','-i',identity,'python','-c',GATEWAY_NATIVE_REQUEST_CODE],
                data=json.dumps({'path':parsed.path,'method':method,'token':token,'body':body}).encode()))
        admin=admin_gateway(AdminRuntime(),request=request)
        value=request(self.runtime.url('gateway')+'/health/backlog',token=admin.key)
        count=value.get('in_flight_requests')
        require(type(count) is int and count>=1,'production_gateway_backlog_invalid')
        require(count==1,'production_gateway_outer_request_still_running')
        return {'active_excluding_this_authenticated_backlog_probe':count-1,'unknown_policy':'original_receipts_preserved_no_reissue'}

    def ingress_directory(self): return no_links(self.runtime.work_root/'reliability/maintenance-admission')

    def close_native_ingress(self):
        directory=self.ingress_directory(); require(directory.is_dir(),'production_native_ingress_not_activated')
        path=directory/'native-ingress.closed'
        if path.exists():
            value=read_json(path)
            require(value.get('owner')==self.contract['maintenance_id'] and value.get('manifest')==self.fingerprint,
                'production_native_ingress_other_owner')
        else:
            value={'owner':self.contract['maintenance_id'],'manifest':self.fingerprint,'token':uuid4().hex}
            atomic_json(path,value)
        state=self.state(); state['native_ingress']=value; self.save_state(state)
        frontend=self.exact_current_formal('frontend')
        if not frontend['State']['Running']: return {'status':'exact_frontend_stopped','active_requests_excluding_this_status_probe':0}
        from .knowledge import NoRedirect
        opener=build_opener(ProxyHandler({}),NoRedirect())
        # Exact marker proves all four running listeners loaded the file gate;
        # an unavailable upstream returning an unrelated 503 is not evidence.
        for role in ('frontend','api','gateway','workbench'):
            try: opener.open(Request(self.runtime.url(role)+'/_maintenance-admission-probe'),timeout=2)
            except HTTPError as exc:
                try: require(exc.code==503 and exc.read(128)==b'huayang-maintenance-closed','production_native_ingress_gate_not_loaded')
                finally: exc.close()
            else: raise MaintenanceError('production_native_ingress_gate_not_loaded')
        raw=self.transport().run(['exec',frontend['Id'],'/bin/sh','-ec','wget -S -O- http://127.0.0.1:9090/_maintenance-status 2>&1'])
        epoch=re.search(rb'X-Huayang-Maintenance-Epoch: ([0-9.]+)',raw,re.IGNORECASE)
        require(epoch is not None and abs(float(epoch[1])-time.time())<=5,'production_native_ingress_clock_unverified')
        status=nginx_inflight_status(raw)
        require(status['active_requests_excluding_this_status_probe']==0,'production_native_http_request_still_running')
        return {'status':'all_four_ingress_closed_and_prior_http_drained',**status}

    def release_native_ingress(self,state):
        if state.get('native_ingress'):
            path=self.ingress_directory()/'native-ingress.closed'
            require(read_json(path)==state['native_ingress'],'production_native_ingress_release_identity_changed')
            path.unlink()

    def auxiliary_tcp(self,role):
        try: return self.inflight_tcp(role)
        except Exception: return {'status':'unavailable_auxiliary_only'}

    @contextmanager
    def native_read_capability(self):
        directory=self.ingress_directory()
        require(read_json(directory/'native-ingress.closed')==self.state()['native_ingress'],
            'production_native_read_window_not_owned')
        receipts=self.root/'native-read-capabilities'; receipts.mkdir(exist_ok=True)
        previous=list(receipts.glob('*.json')); require(len(previous)<64,'production_native_read_receipt_bound')
        for path in previous:
            row=read_json(path)
            if row['status']!='active': continue
            require(row['manifest']==self.fingerprint and time.time()>=row['expires_at'],
                'production_native_original_read_capability_active')
            for name in row['files']:
                target=inside(directory/name,directory)
                if target.exists():
                    require(read_json(target)=={'receipt':path.name,'manifest':self.fingerprint},'production_native_probe_file_changed')
                    target.unlink()
            row['status']='expired_revoked'; row['original_read']='unknown_preserved'; atomic_json(path,row)
        token=uuid4().hex; window=int(time.time())//100; expires=(window+2)*100
        files=['probe-'+token+'-'+str(period) for period in (window,window+1)]
        path=receipts/(uuid4().hex+'.json')
        row={'manifest':self.fingerprint,'operation_id':self.operation_id,'status':'active','token':token,'files':files,
            'expires_at':expires,'original_read':'unknown_preserved'}
        atomic_json(path,row)
        try:
            for name in files: atomic_json(directory/name,{'receipt':path.name,'manifest':self.fingerprint})
            yield token,expires
            row['original_read']='completed'
        except Exception:
            row['original_read']='unknown_preserved'
            raise
        finally:
            for name in files:
                target=directory/name
                if target.exists():
                    require(read_json(target)=={'receipt':path.name,'manifest':self.fingerprint},'production_native_probe_file_changed')
                    target.unlink()
            row['status']='revoked'; atomic_json(path,row)

    @contextmanager
    def wait_for_drained_writers(self,drain,lease):
        deadline=min(time.monotonic()+120,time.monotonic()+max(0,lease['expires_at']-time.time()-10))
        consecutive=0
        while True:
            stack=ExitStack()
            try:
                active=drain.active()
                require(active and active['token']==lease['token'],'production_drain_lease_expired')
                stack.enter_context(self.writer_snapshot_locks())
                self.check_host_writers()
                metadata=self.lane_metadata()
                ingress=self.close_native_ingress()
                # Gate closed and prior HTTP requests ended before the final
                # source pending/queue read. New public requests cannot race it.
                self.api_quiescence('source',final_cutover=True)
                loaded=self.gateway_loaded(); receipts=self.gateway_backlog(); consecutive+=1
                if consecutive<3:
                    stack.close(); require(time.monotonic()<deadline,'production_gateway_observation_window_expired'); time.sleep(.25); continue
                evidence={'lanes':metadata,'gateway_native':loaded,'gateway_receipts':{**receipts,'consecutive_observations':consecutive},'native_ingress':ingress,
                    'gateway_tcp_auxiliary':self.auxiliary_tcp('litellm'),'native_api_tcp_auxiliary':self.auxiliary_tcp('app'),
                    'unknown_policy':'preserved_original_receipts_no_reissue'}
                break
            except (LockBusy,MaintenanceError,sqlite3.Error):
                consecutive=0
                stack.close()
                if time.monotonic()>=deadline: raise MaintenanceError('production_inflight_not_drained_no_container_stop') from None
                time.sleep(.25)
        try: yield evidence
        finally: stack.close()

    @contextmanager
    def writer_snapshot_locks(self):
        from .knowledge_lock import writer_lock
        state=self.runtime.work_root/'knowledge-flow'
        directories=[state/'background']
        queue_root=state/'system-queues'
        if queue_root.exists(): directories += sorted(p for p in queue_root.iterdir() if p.is_dir())
        require(len(directories)<=16,'production_lane_scope_changed')
        with ExitStack() as stack:
            for path in [state/'system-scheduler.lock',state/'writer.lock',*[p/'background-tasks.lock' for p in directories]]:
                stack.enter_context(writer_lock(no_links(path)))
            yield

    def stage_source(self):
        source=Path(self.manifest['instances']['source']['root'])
        private_directory(source)
        (source/'config').mkdir()
        for name,spec in self.contract['config_files'].items():
            require(relative(name)==name and '/' not in name and name not in ('credentials.key','weknora.env'),
                'production_config_file_outside_scope')
            original=no_links(spec['path'])
            require(file_hash(original)==spec['sha256'],'production_selected_configuration_changed')
            import shutil
            shutil.copy2(original,source/'config'/name)
        require((source/'config/config.yaml').is_file(),'production_native_configuration_required')
        template=reference_environment(env_values(self.contract['env_path']),self.contract['secret_bindings'],self.runtime.vault())
        write_environment(source/'config/weknora.env',template)
        copy_snapshot(self.contract['files_path'],source/'files')
        for name in self.contract['state_paths']:
            copy_snapshot(inside(self.runtime.work_root/name,self.runtime.work_root),source/name)
        return {'status':'private_snapshot_staged_without_full_vault'}

    def backup(self,operation):
        require(self.state()['phase']=='maintenance_closed','production_backup_requires_closed_window')
        with self.writer_snapshot_locks():
            with self.operation(operation) as journal:
                journal.step('stage-production-source',self.stage_source)
            return super().backup(operation)

    def compatibility(self):
        spec=self.contract['isolated_acceptance']
        path=inside(spec['path'],self.framework_root)
        require(file_hash(path)==spec['sha256'],'production_isolated_acceptance_changed')
        registry=self.framework_root/'docs/知识工作说明.md'
        require(file_hash(registry)==self.contract['temporary_measure_registry_sha256'],'temporary_measure_registry_changed')
        ids=set(re.findall(r'WK-[A-Z]+-\d+',registry.read_text(encoding='utf-8')))
        validate_compatibility_receipt(read_json(path),self.contract['source_lock_sha256'],self.manifest['target_freeze']['manifest_sha256'],measure_ids=ids)

    def verify(self,slot,backup_operation):
        self.require_isolated()
        result=super().verify(slot,backup_operation)
        self.compatibility()
        return result

    def render_formal_deployment(self,slot):
        state=self.state(); path=self.root/'source-runtime.compose.json'
        require(file_hash(path)==state['deployment_sha256'],'production_original_deployment_changed')
        value=copy.deepcopy(read_json(path)); instance=self.manifest['instances'][slot]
        frozen=self.frozen_target()
        images={role:spec['immutable_reference'] for role,spec in frozen['images'].items()}
        for role in WEKNORA:
            service=value['services'][role]
            if slot=='new' and role in images: service['image']=images[role]
            service.pop('build',None); service['pull_policy']='never'
            service.setdefault('labels',{})['org.huayang.production.maintenance']=self.contract['maintenance_id']
            for mount in service.get('volumes',[]):
                target=mount.get('target')
                if mount.get('type')=='volume' and target in ('/var/lib/postgresql/data','/data','/tmp/docreader'):
                    resource={'/var/lib/postgresql/data':'postgres','/data':'redis','/tmp/docreader':'docreader'}[target]
                    name='maintenance-'+resource
                    mount['source']=name
                    value.setdefault('volumes',{})[name]={'external':True,'name':instance['volumes'][resource]}
                elif role=='app' and target in ('/data/files','/app/config/config.yaml'):
                    mount['source']=str(Path(instance['root'])/('files' if target=='/data/files' else 'config/config.yaml'))
            if role=='app':
                service.setdefault('environment',{}).update({'AUTO_MIGRATE':'false','AUTO_RECOVER_DIRTY':'false'})
            if role=='postgres':
                service['command']=['postgres','-c','default_transaction_read_only=on']
        require(all(value['services'][r]['container_name']=='huayang-os-'+r for r in ROLES),'formal_consumer_identity_drift')
        return value

    def exact_current_formal(self,role):
        info=self.transport().inspect('container','huayang-os-'+role)
        state=self.state()
        expected=state.get('formal_ids',{}).get(role) or self.contract['containers'][role]['id']
        labels=info['Config'].get('Labels',{})
        require(labels.get('com.docker.compose.project')=='huayang-os'
            and labels.get('com.docker.compose.service')==role,'production_formal_identity_changed')
        if info['Id']==self.contract['containers'][role]['id']:
            frozen=self.contract['containers'][role]
            require(info['Config']['Image']==frozen['image'] and digest(info.get('Mounts',[]))==digest(frozen['mounts'])
                and sorted(info['NetworkSettings']['Networks'])==sorted(frozen['networks'])
                and (info['HostConfig'].get('PortBindings') or {})==frozen['ports'],'production_original_formal_resource_changed')
            plan=None
        else:
            plan_path=state['attempt_deployment_path'] if state['phase']=='switch_unknown' else state['deployment_path']
            plan_hash=state['attempt_deployment_sha256'] if state['phase']=='switch_unknown' else state['selected_deployment_sha256']
            require(file_hash(plan_path)==plan_hash,'production_selected_plan_changed')
            plan=read_json(plan_path)
            self.formal_resource_guard(info,role,plan)
        host=info['HostConfig']
        require(not host.get('Privileged') and not host.get('Devices') and not host.get('CapAdd')
            and not host.get('PidMode') and host.get('NetworkMode') not in ('host','none'),'production_formal_capability_changed')
        if info['Id'] != expected:
            # Observe an unknown create on a later explicitly authorized recovery;
            # this is not replay of that original request. Accept only its owned,
            # frozen image/resource identity, never merely the reused name.
            require(state['phase']=='switch_unknown' and labels.get('org.huayang.production.maintenance')==self.contract['maintenance_id']
                and labels.get('org.huayang.production.operation')==state.get('attempt_operation'),
                'production_unknown_container_not_owned')
            plan=read_json(state['attempt_deployment_path'])
            require(file_hash(state['attempt_deployment_path'])==state['attempt_deployment_sha256']
                and info['Config']['Image']==plan['services'][role]['image'],'production_unknown_image_changed')
            expected_volumes={plan['volumes'][m['source']]['name']:m['target'] for m in plan['services'][role].get('volumes',[])
                if m.get('type')=='volume'}
            actual_volumes={m['Name']:m['Destination'] for m in info.get('Mounts',[]) if m.get('Type')=='volume'}
            require(actual_volumes==expected_volumes,'production_unknown_volume_changed')
        return info

    def formal_resource_guard(self,info,role,plan):
        service=plan['services'][role]
        require(info['Config']['Image']==service['image'],'production_selected_image_changed')
        expected={}
        for mount in service.get('volumes',[]):
            if mount['type']=='volume': source=plan['volumes'][mount['source']]['name']
            else: source=mount['source']
            expected[mount['target']]=(mount['type'],str(source).replace('\\','/').lower())
        actual={}
        for mount in info.get('Mounts',[]):
            source=mount.get('Name') if mount['Type']=='volume' else mount.get('Source','')
            source=str(source).replace('\\','/')
            if source.lower().startswith('/run/desktop/mnt/host/'):
                source=source[len('/run/desktop/mnt/host/'):]; source=source[0]+':'+source[1:]
            actual[mount['Destination']]=(mount['Type'],source.lower())
        networks={plan['networks'][key].get('name','huayang-os_'+key) for key in service.get('networks',{})}
        ports={}
        for port in service.get('ports',[]):
            require(port.get('host_ip') in ('127.0.0.1','::1'),'production_formal_public_port_not_loopback')
            ports.setdefault(str(port['target'])+'/'+port.get('protocol','tcp'),[]).append(
                {'HostIp':port['host_ip'],'HostPort':str(port['published'])})
        require(actual==expected and set(info['NetworkSettings']['Networks'])==networks
            and (info['HostConfig'].get('PortBindings') or {})==ports,'production_selected_mount_network_port_changed')

    def native_formal_probe(self, *, closed=True):
        # Same credentials/scope, but the existing formal API address serves the selected restored DB.
        from .native_records import NativeRecordClient
        spec=self.contract['config_files']['knowledge.json']
        require(file_hash(spec['path'])==spec['sha256'],'production_formal_knowledge_configuration_changed')
        config=self.runtime.knowledge_config()
        config['base_url']=self.runtime.url('api')
        config['write_enabled']=False
        references={config.get('api_credential_id'),config.get('mcp_credential_id')}
        bindings=self.contract['native_credential_bindings']
        require(None not in references and references==set(bindings),'production_formal_native_reference_scope_changed')
        vault=self.runtime.vault()
        class SelectedVault:
            def api_secret(self,reference):
                require(reference in bindings,'production_native_reference_outside_scope')
                return selected_secret(vault,{'id':reference,**bindings[reference]})
        client=NativeRecordClient(config,SelectedVault())
        require(self.manifest['api_probe']['fixture']['knowledge_base_id'] in client.mcp_kb_ids,
            'production_read_fixture_requires_frozen_mcp_scope')
        original=self.native_client
        self.native_client=lambda slot,**kwargs:client
        slot=self.state()['selected_slot']
        require(self.runtime.public_scheme=='http' and self.runtime.public_host=='127.0.0.1',
            'production_native_probe_loopback_contract_required')
        self._formal_probe=True
        try:
            @contextmanager
            def read_window():
                if closed:
                    with self.native_read_capability() as capability: yield capability
                else: yield None
            with read_window() as capability:
                if capability:
                    token,expires=capability
                    client.opener=MaintenanceReadOpener(client,token,expires_at=expires)
                for attempt in range(60):
                    try:
                        with client.opener.open(Request(client.base+'/health'),timeout=2) as response:
                            require(response.status==200,'production_native_read_health_failed')
                        break
                    except Exception:
                        if attempt==59: raise MaintenanceError('production_native_read_health_failed') from None
                        time.sleep(1)
                return self.native_consumer_probe(slot)
        finally:
            self.native_client=original
            self._formal_probe=False

    def native_origin(self,slot):
        return self.runtime.url('api') if getattr(self,'_formal_probe',False) else super().native_origin(slot)

    def switch_formal(self,operation,backup_operation,slot):
        self.require_isolated(); require_before_commit(self.state())
        self.compatibility()
        self.verify(slot,backup_operation); self.api_quiescence(slot,final_cutover=True)
        require(self.state()['phase'] in ('maintenance_closed','selected_closed','switch_unknown'),'production_switch_window_not_closed')
        with self.operation(operation) as journal:
            state=self.state()
            # A rollback following a verified selection first stops only the
            # exact current formal read-only consumers; no live volume removal.
            existing=set(self.transport().run(['ps','-a','--format','{{.Names}}']).decode().splitlines())
            current_formal={role:self.exact_current_formal(role) for role in WEKNORA if 'huayang-os-'+role in existing}
            require(len(current_formal)==len(WEKNORA) or state['phase']=='switch_unknown',
                'production_missing_formal_identity_unexplained')
            for role in ('frontend','app','docreader','postgres','redis'):
                if 'huayang-os-'+role in existing:
                    current=self.exact_current_formal(role)
                    if current['State'].get('Running'):
                        journal.step('stop-previous-formal-'+role,lambda i=current['Id']:self.transport().run(['stop','--time','30',i]))
            plan=self.root/(slot+'-formal.compose.json')
            journal.step('render-formal-deployment',lambda:atomic_json(plan,self.render_formal_deployment(slot)))
            value=read_json(plan)
            for role in WEKNORA:
                value['services'][role]['labels']['org.huayang.production.operation']=operation
            atomic_json(plan,value)
            state.update({'phase':'switch_unknown','attempt_operation':operation,'attempt_deployment_path':str(plan),
                'attempt_deployment_sha256':file_hash(plan)})
            self.save_state(state)
            # Stop helpers before attaching the same independent volume to formal services.
            for role in ('app','docreader','postgres','redis'):
                helper=self.transport().inspect('container',self.manifest['instances'][slot]['containers'][role])
                require(helper['Config'].get('Labels',{}).get(LABEL)==self.manifest['instances'][slot]['namespace'],
                    'production_helper_identity_not_owned')
                journal.step('stop-helper-'+role,lambda i=helper['Id']:self.transport().run(['stop','--time','30',i]))
            for role in WEKNORA:
                key='remove-formal-container-'+role
                if key not in journal.value['steps']:
                    if 'huayang-os-'+role in existing:
                        current=self.transport().inspect('container',current_formal[role]['Id'])
                        require(current['Id']==current_formal[role]['Id'] and not current['State'].get('Running'),
                            'production_formal_old_writer_running')
                        journal.step(key,lambda i=current['Id']:self.transport().run(['rm',i]))
                    else:
                        require(state.get('attempt_operation') is not None,'production_missing_formal_identity_unexplained')
                        journal.step('observed-absent-formal-'+role,lambda:{'status':'absent_not_original_request_result'})
                else:
                    journal.step(key,lambda:None)  # Unknown must block, never infer success from absence.
            # Only data/read API; frontend/docreader/workbench/CLI remain closed until commit.
            try:
                journal.step('start-selected-formal-read',lambda:self.transport().run(self.deployment_command(plan,
                    'up','-d','--pull','never','--no-deps','postgres','redis','app','frontend')))
                state['formal_ids']={role:self.transport().inspect('container','huayang-os-'+role)['Id'] for role in ('app','postgres','redis','frontend')}
                # Frontend is running with all public ingress closed; only the
                # short-lived read capability may reach the selected native API.
                journal.step('create-selected-passive',lambda:self.transport().run(self.deployment_command(plan,'create','--pull','never','docreader')))
                state['formal_ids']['docreader']=self.transport().inspect('container','huayang-os-docreader')['Id']
                state.update({'selected_slot':slot,'backup_operation':backup_operation,'deployment_path':str(plan),
                    'selected_deployment_sha256':file_hash(plan)})
                self.save_state(state)
                self.native_formal_probe()
                state['phase']='selected_closed'; self.save_state(state)
                return journal.step('formal-switch-verified',lambda:{'status':'formal_native_consumers_selected_closed',
                    'slot':slot,'business_writes':'closed','formal_origin':self.runtime.url('frontend')})
            except Exception:
                # Never blindly replay partial create/rm/up. Explicit rollback uses a new
                # authorized operation and exact recorded IDs; write window stays closed.
                state['phase']='switch_unknown'; self.save_state(state)
                raise

    def cutover(self,operation,backup_operation):
        try:
            return self.switch_formal(operation,backup_operation,'new')
        except Exception:
            # The separate reviewed authorization must also contain a concrete
            # fallback operation. Never manufacture authority from the error.
            fallback=self.authorization.get('operations',{}).get('rollback') if self.authorization else None
            if fallback and self.state().get('phase') in ('maintenance_closed','selected_closed','switch_unknown'):
                self.authorize_action('rollback',fallback)
                self.rollback(fallback,backup_operation)
            raise
    def rollback(self,operation,backup_operation): return self.switch_formal(operation,backup_operation,'old')

    def commit_writes(self,operation):
        self.require_isolated(); state=self.state(); require_before_commit(state)
        require(state['phase']=='selected_closed','production_commit_requires_verified_closed_selection')
        self.compatibility(); self.native_formal_probe()
        # Fence BEFORE changing PG or restarting a single consumer, including on timeout.
        with self.operation(operation) as journal:
            state['business_write_commit']={'status':'intent','operation_id':operation,'at':time.time()}; self.save_state(state)
            try:
                pg=self.exact_current_formal('postgres')
                journal.step('release-database-readonly',lambda:self.transport().run(['exec','-i',pg['Id'],'psql','-X','-q',
                    '-v','ON_ERROR_STOP=1','-U',self.manifest['instances']['source']['db_user'],'-d','postgres'],
                    data=b"SET default_transaction_read_only = off; ALTER SYSTEM SET default_transaction_read_only = 'off'; SELECT pg_reload_conf();"))
                plan=Path(state['deployment_path'])
                require(file_hash(plan)==state['selected_deployment_sha256'],'production_selected_deployment_changed')
                deployment=read_json(plan)
                deployment['services']['postgres']['command']=['postgres']
                atomic_json(plan,deployment)
                state['selected_deployment_sha256']=file_hash(plan)
                # -c on the original postmaster overrides postgresql.auto.conf;
                # recreate ONLY its exact selected container after the write fence.
                journal.step('restart-selected-postgres-writable',lambda:self.transport().run(self.deployment_command(plan,
                    'up','-d','--pull','never','--no-deps','--force-recreate','postgres')))
                state['formal_ids']['postgres']=self.transport().inspect('container','huayang-os-postgres')['Id']
                self.save_state(state)
                # Original disabled services stay disabled. Existing gateway/workbench
                # names and config remain unchanged, including their selected Vault refs.
                roles=[role for role,was_running in state['source_running'].items() if was_running]
                journal.step('restore-formal-business-consumers',lambda:self.transport().run(self.deployment_command(plan,
                    'up','-d','--pull','never','--no-recreate','--no-deps',*roles)))
                self.native_formal_probe()
                for role,was_running in state['source_running'].items():
                    info=self.exact_current_formal(role)
                    if info['State']['Running'] and not was_running:
                        journal.step('restore-disabled-state-'+role,lambda i=info['Id']:self.transport().run(['stop','--time','30',i]))
                        info=self.exact_current_formal(role)
                    require(bool(info['State']['Running'])==was_running,'production_original_service_state_not_restored')
                journal.step('release-native-ingress',lambda:self.release_native_ingress(state))
                host=self.contract['host_cli']
                if host.get('was_running'):
                    journal.step('restore-original-cli',lambda:self.start_cli())
                from .background_tasks import MaintenanceDrain
                MaintenanceDrain(self.runtime.work_root/'knowledge-flow').release(self.contract['maintenance_id'],state['drain']['token'])
                selection={'schema_version':1,'framework_root':str(self.framework_root),'work_root':str(self.runtime.work_root),
                    'maintenance_id':self.contract['maintenance_id'],'state':'committed','manifest_sha256':self.fingerprint,
                    'instance_file':self.contract['instance_file'],'instance_sha256':self.contract['instance_sha256'],
                    'source_lock_sha256':self.contract['source_lock_sha256'],
                    'deployment_path':str(plan),'deployment_sha256':file_hash(plan),
                    'effective_release':TARGET['release'] if state['selected_slot']=='new' else 'v0.8.2',
                    'effective_commit':TARGET['commit'] if state['selected_slot']=='new' else read_json(self.framework_root/'upstream/weknora.lock.json')['commit'],
                    'effective_images':{role:deployment['services'][role]['image'] for role in ROLES}}
                selection['frozen_target']=self.manifest['target_freeze']
                self.publish_effective_selection(selection)
                atomic_json(self.runtime.work_root/'config/maintenance-window.json',{**selection,'state':'committed'})
                state['business_write_commit']['status']='committed'; state['phase']='business_writes_open'; self.save_state(state)
                return journal.step('production-commit-complete',lambda:{'status':'committed','snapshot_rollback':'forbidden'})
            except Exception:
                state['business_write_commit']['status']='unknown'; self.save_state(state)
                raise

    def start_cli(self):
        config=self.runtime.work_root/'config/cli-worker.json'
        require(file_hash(config)==self.contract['host_cli']['config_sha256'],'production_cli_configuration_changed')
        result=self.runner([str(self.framework_root/'.venv/Scripts/python.exe'),'-B',str(self.framework_root/'tools/cli_worker.py'),
            '--config',str(config),'start'],capture_output=True,timeout=40,check=False,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        require(result.returncode==0,'production_cli_restore_unknown_no_replay')

    def abort_maintenance(self,operation,backup_operation):
        self.require_isolated(); state=self.state(); require_before_commit(state)
        if backup_operation:
            # Abort after replacement selects a verified old independent volume,
            # then a separate explicit commit may reopen normal business writes.
            self.switch_formal(operation,backup_operation,'old')
            return {'status':'old_selected_closed','next':'separately_authorized_commit-writes','business_writes':'closed'}
        require(state['phase'] in ('closing','maintenance_closed') and not state.get('formal_ids')
            and not state.get('attempt_operation'),'production_original_resume_no_longer_safe')
        with self.operation(operation) as journal:
            self.release_native_ingress(state)
            for role,was_running in state['source_running'].items():
                info=self.exact_current_formal(role)
                if info['State']['Running'] != was_running:
                    journal.step('restore-original-source-'+role,lambda i=info['Id'],running=was_running:
                        self.transport().run(['start',i] if running else ['stop','--time','30',i]))
            if self.contract['host_cli'].get('was_running'):
                journal.step('restore-original-cli',self.start_cli)
            from .background_tasks import MaintenanceDrain
            if state.get('drain'):
                MaintenanceDrain(self.runtime.work_root/'knowledge-flow').release(self.contract['maintenance_id'],state['drain']['token'])
            gate=self.runtime.work_root/'config/maintenance-window.json'
            value=read_json(gate)
            require(value.get('maintenance_id')==self.contract['maintenance_id'] and value.get('manifest_sha256')==self.fingerprint,
                'production_original_gate_identity_changed')
            journal.step('release-original-lifecycle-gate',lambda:gate.unlink())
            state['phase']='aborted_original_restored'; self.save_state(state)
            return {'status':'original_runtime_states_restored','upgraded_volume_downgraded':False}
