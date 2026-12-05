"""One non-secret settings file and immutable, task-bound execution proofs.

Configuration is selection, not authorization. Live controls, the existing
gateway budgets and native executor still gate every first send.
"""
from contextlib import nullcontext
from copy import deepcopy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import time
from uuid import uuid4

from .flow_state import FlowError, canonical
from .locking import file_lock
from .model_catalog import catalog, configured_routes, native_catalog
from .mimo_plan import ensure_api_route, validate_plan_provider, plan_model_access, configured_model_access
from .flow_budget import AUTHORIZED_ROUTE_POLICY
from .native_knowledge_queue import (
    EFFORT as NATIVE_KNOWLEDGE_EFFORT, MODEL as CODEX_SOL_MODEL, MODELS as NATIVE_KNOWLEDGE_MODELS,
)

FLASH = 'mimo-v2.6-flash'
PRO = 'mimo-v2.6-pro'
FLASH_ROLES = frozenset(('saved_conclusion', 'duplicate_catalog', 'organization_catalog',
                         'rsi_candidate', 'knowledge_retirement_catalog'))
PRO_ROLES = frozenset(('organization_catalog_recovery', 'published_unit', 'public_conclusion',
                       'knowledge_organization', 'knowledge_retirement', 'research_absorption'))
NATIVE_ROLES = {'classify': 'feedback_classify', 'implement': 'engineering_implement',
                'review': 'engineering_review'}
ROLES = FLASH_ROLES | PRO_ROLES | frozenset(NATIVE_ROLES.values())
# Keep the schema-v1 required roles unchanged for installed configurations.
OPTIONAL_PRO_ROLES = frozenset(('weknora_upgrade_assessment',))
API_PRO_ROLES = PRO_ROLES | OPTIONAL_PRO_ROLES
NATIVE_KNOWLEDGE_ROLES = FLASH_ROLES | PRO_ROLES
ASSESSMENT_PROVIDERS = frozenset(('openai/mimo-v2.6-pro', 'mimo-v2.6-pro'))
API_PARAMETERS = frozenset(('temperature', 'max_tokens', 'response_format', 'top_p', 'frequency_penalty',
                            'presence_penalty', 'reasoning_effort'))
API_REASONING_EFFORTS = ('low', 'medium', 'high', 'xhigh', 'max')
OPENAI_GPT6_MODELS = frozenset(('openai/gpt-6-astra', 'openai/gpt-6-sol', 'openai/gpt-6-luna',
                              'openai/gpt-6.1-sol', 'openai/gpt-6.1-terra'))
SAMPLING_PARAMETERS = frozenset(('temperature', 'top_p', 'frequency_penalty', 'presence_penalty'))
SHA = re.compile(r'[0-9a-f]{64}')
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}')


class BindingError(FlowError):
    def __init__(self, code):
        self.code = code
        self.status = (409 if any(word in code for word in ('conflict', 'changed', 'existing_receipt', 'legacy_receipt_cannot'))
                       else 503 if any(word in code for word in ('unavailable', 'unreadable', 'disabled')) else 422)
        super().__init__(code)


class ModelSettingsSaveError(BindingError):
    def __init__(self, outcome):
        self.outcome = outcome
        super().__init__('model_settings_save_' + outcome)
        self.status = 503


class _Prepared(dict):
    """Local runtime handle is never serialized into the public frozen body."""
    def __init__(self, value, runtime, *, revision_required=True):
        super().__init__(value)
        self.runtime = runtime
        self.revision_required = revision_required


def canonical_sha256(value):
    return hashlib.sha256(canonical(value).encode('utf8')).hexdigest()


def _require(value, code):
    if not value:
        raise BindingError(code)


def _identifier(value):
    return isinstance(value, str) and bool(IDENTIFIER.fullmatch(value))


def _hash(value):
    return isinstance(value, str) and bool(SHA.fullmatch(value))


def _assessment_quality(role, route):
    if role in OPTIONAL_PRO_ROLES:
        _require(isinstance(route, dict) and route.get('provider_model') in ASSESSMENT_PROVIDERS,
                 'assessment_same_quality_profile_required')


def _assessment_config_quality(runtime, model):
    directory = configured_routes(runtime)
    rows = [row for row in directory['models'] if row.get('gateway_model') == model['model_id']]
    _require(not directory['stale'] and len(rows) == 1, 'exact_route_unavailable')
    _assessment_quality('weknora_upgrade_assessment', rows[0])


def configuration_path(runtime):
    # A directory bind is required: replacing a bind-mounted single file is
    # not atomic across host/container readers. Keep credentials/config read-only.
    return Path(runtime.work_root) / 'model-settings/model-bindings.json'


def _read_configuration_path(runtime):
    path = configuration_path(runtime)
    if path.exists():
        return path
    return Path(runtime.work_root) / 'config/model-bindings.json'


def default_config():
    connections = {
        'mimo-token-plan': {'transport': 'litellm', 'enabled': True,
            'provider_vault_credential_id': 'mimo', 'application_vault_credential_id': 'knowledge-plan-access',
            'billing_policy': 'existing_mimo_token_plan'},
        'codex-native': {'transport': 'codex_cli', 'enabled': True, 'auth_mode': 'existing_codex_account'}}
    models = {name: {'connection_id': connection, 'model_id': model, 'source': source}
              for name, connection, model, source in (
                  ('mimo-flash', 'mimo-token-plan', FLASH, 'litellm_configured_route'),
                  ('mimo-pro', 'mimo-token-plan', PRO, 'litellm_configured_route'),
                  ('codex-sol', 'codex-native', CODEX_SOL_MODEL, 'native_account_cache'),
                  ('codex-astra', 'codex-native', 'gpt-6-astra', 'native_account_cache'))}
    profiles = {
        'flash-json': {'model_ref': 'mimo-flash', 'required_capabilities': ['chat', 'json_object'],
            'request_parameters': {'temperature': 0, 'max_tokens': 4096, 'response_format': {'type': 'json_object'}}},
        'pro-json': {'model_ref': 'mimo-pro', 'required_capabilities': ['chat', 'json_object'],
            'request_parameters': {'temperature': 0, 'max_tokens': 8192, 'response_format': {'type': 'json_object'}}},
        'feedback-sol-low': {'model_ref': 'codex-sol', 'required_capabilities': ['native_output_schema'], 'reasoning_effort': 'low'},
        'engineering-astra-max': {'model_ref': 'codex-astra', 'required_capabilities': ['native_output_schema'], 'reasoning_effort': 'max'}}
    tasks = {role: 'flash-json' for role in FLASH_ROLES}
    tasks.update({role: 'pro-json' for role in PRO_ROLES})
    tasks.update({'feedback_classify': 'feedback-sol-low', 'engineering_implement': 'engineering-astra-max',
                  'engineering_review': 'engineering-astra-max'})
    return {'schema_version': 1, 'revision': 0, 'connections': connections, 'models': models,
            'profiles': profiles, 'task_bindings': tasks}


def openai_gpt6(provider_model):
    return provider_model in OPENAI_GPT6_MODELS


def native_knowledge_binding(binding):
    return bool(binding and binding.get('transport') == 'codex_cli'
                and binding.get('role') in NATIVE_KNOWLEDGE_ROLES)


def _parameters(value, *, provider_model=None):
    _require(isinstance(value, dict) and not set(value) - API_PARAMETERS, 'request_parameters_not_allowed')
    _require(value.get('response_format') == {'type': 'json_object'}, 'json_object_required')
    _require(type(value.get('max_tokens')) is int and 1 <= value['max_tokens'] <= 131072, 'max_tokens_invalid')
    _require('reasoning_effort' not in value or value['reasoning_effort'] in API_REASONING_EFFORTS,
             'api_reasoning_effort_invalid')
    # GPT-6 uses reasoning by default and these profiles only allow reasoning-on efforts.
    if openai_gpt6(provider_model):
        _require(not SAMPLING_PARAMETERS.intersection(value), 'gpt6_sampling_parameters_not_supported')
    elif provider_model is not None:
        _require('reasoning_effort' not in value, 'api_reasoning_effort_route_unsupported')
    for key, lower, upper in (('temperature', 0, 2), ('top_p', 0, 1), ('frequency_penalty', -2, 2), ('presence_penalty', -2, 2)):
        if key in value:
            _require(type(value[key]) in (int, float) and math.isfinite(value[key]) and lower <= value[key] <= upper,
                     'request_parameter_invalid')
    return deepcopy(value)


def validate_config(value):
    _require(isinstance(value, dict) and set(value) == {'schema_version', 'revision', 'connections', 'models', 'profiles', 'task_bindings'}, 'config_fields_invalid')
    _require(value['schema_version'] == 1 and type(value['schema_version']) is int and type(value['revision']) is int and value['revision'] >= 0, 'config_revision_invalid')
    for section in ('connections', 'models', 'profiles', 'task_bindings'):
        _require(isinstance(value[section], dict) and 0 < len(value[section]) <= 256 and all(_identifier(k) for k in value[section]), 'config_section_invalid')
    for connection in value['connections'].values():
        _require(isinstance(connection, dict) and type(connection.get('enabled')) is bool, 'connection_invalid')
        if connection.get('transport') == 'litellm':
            _require(set(connection) == {'transport', 'enabled', 'provider_vault_credential_id', 'application_vault_credential_id', 'billing_policy'}
                     and connection['billing_policy'] in ('existing_mimo_token_plan', AUTHORIZED_ROUTE_POLICY)
                     and _identifier(connection['application_vault_credential_id'])
                     and (connection['billing_policy'] != 'existing_mimo_token_plan'
                          or connection['application_vault_credential_id'] == 'knowledge-plan-access')
                     and _identifier(connection['provider_vault_credential_id']), 'connection_authorization_invalid')
        else:
            account = connection == {'transport': 'codex_cli', 'enabled': connection['enabled'], 'auth_mode': 'existing_codex_account'}
            api = ({'transport','enabled','auth_mode','api_connection_id'} <= set(connection)
                   and not set(connection)-{'transport','enabled','auth_mode','api_connection_id','reasoning_efforts','output_protocol'}
                   and connection.get('output_protocol','native_json_schema') in ('native_json_schema','validated_json_object')
                   and connection['transport'] == 'codex_cli' and connection['auth_mode'] == 'litellm_api'
                   and connection['api_connection_id'] in value['connections']
                   and value['connections'][connection['api_connection_id']].get('transport') == 'litellm'
                   and isinstance(connection.get('reasoning_efforts', ['none']), list)
                   and 0 < len(connection.get('reasoning_efforts', ['none'])) <= 8
                   and len(set(connection.get('reasoning_efforts', ['none']))) == len(connection.get('reasoning_efforts', ['none']))
                   and all(e in ('none','minimal','low','medium','high','xhigh','max','ultra')
                           for e in connection.get('reasoning_efforts', ['none'])))
            _require(account or api, 'native_connection_invalid')
    for model in value['models'].values():
        _require(isinstance(model, dict) and set(model) == {'connection_id', 'model_id', 'source'}
                 and model['connection_id'] in value['connections'] and _identifier(model['model_id'])
                 and model['source'] in ('litellm_configured_route', 'native_account_cache', 'manual'), 'model_invalid')
        connection = value['connections'][model['connection_id']]
        api = connection['transport'] == 'litellm' or connection.get('auth_mode') == 'litellm_api'
        _require(model['source'] in ('manual', 'litellm_configured_route' if api else 'native_account_cache'), 'model_source_transport_mismatch')
    for profile in value['profiles'].values():
        _require(isinstance(profile, dict) and profile.get('model_ref') in value['models'], 'profile_model_invalid')
        transport = value['connections'][value['models'][profile['model_ref']]['connection_id']]['transport']
        required = ['chat', 'json_object'] if transport == 'litellm' else ['native_output_schema']
        _require(profile.get('required_capabilities') == required, 'profile_capabilities_invalid')
        if transport == 'litellm':
            _require(set(profile) == {'model_ref', 'required_capabilities', 'request_parameters'}, 'profile_fields_invalid')
            _parameters(profile['request_parameters'])
        else:
            _require(set(profile) == {'model_ref', 'required_capabilities', 'reasoning_effort'} and profile['reasoning_effort'] in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max', 'ultra'), 'native_profile_invalid')
    _require(ROLES <= set(value['task_bindings']) <= ROLES | OPTIONAL_PRO_ROLES, 'task_roles_invalid')
    for role, selected in value['task_bindings'].items():
        _require(selected in value['profiles'], 'task_profile_invalid')
        profile = value['profiles'][selected]
        model = value['models'][profile['model_ref']]
        connection = value['connections'][model['connection_id']]
        transport = connection['transport']
        if role in NATIVE_KNOWLEDGE_ROLES and transport == 'codex_cli':
            _require(connection.get('auth_mode') == 'existing_codex_account'
                     and model['model_id'] in NATIVE_KNOWLEDGE_MODELS and profile['reasoning_effort'] == NATIVE_KNOWLEDGE_EFFORT,
                     'native_knowledge_account_profile_required')
        else:
            _require(transport == ('codex_cli' if role in NATIVE_ROLES.values() else 'litellm'), 'task_transport_not_allowed')
        if role in OPTIONAL_PRO_ROLES:
            _require(value['models'][profile['model_ref']]['model_id'] != FLASH,
                     'assessment_same_quality_profile_required')
    _require(len(canonical(value).encode('utf8')) <= 131072, 'config_exceeds_bound')
    return deepcopy(value)


def configuration_installed(runtime):
    if not _read_configuration_path(runtime).exists():
        return False
    load_config(runtime)
    return True


def load_config(runtime):
    path = _read_configuration_path(runtime)
    if not path.exists():
        return default_config()
    try:
        _require(path.stat().st_size <= 131072, 'config_exceeds_bound')
        return validate_config(json.loads(path.read_text(encoding='utf-8-sig')))
    except (OSError, ValueError) as exc:
        if isinstance(exc, BindingError):
            raise
        raise BindingError('config_unreadable') from None


def _public_connection(runtime, connection):
    vault = runtime.vault()
    provider = vault.get(connection['provider_vault_credential_id'])
    application = vault.get(connection['application_vault_credential_id'])
    _require(provider.get('kind') == 'model_api' and provider.get('enabled') is True
             and provider.get('usage') != 'coding', 'provider_credential_disabled')
    if connection['billing_policy'] == 'existing_mimo_token_plan':
        validate_plan_provider(provider)
    address = application.get('address', '').rstrip('/')
    _require(application.get('kind') == 'api' and application.get('enabled') is True
             and application.get('service') == 'LiteLLM'
             and (not address or address in (runtime.url('gateway').rstrip('/'), runtime.url('gateway').rstrip('/') + '/v1')),
             'application_credential_disabled_or_mismatched')
    _require(type(provider.get('version')) is int and provider['version'] > 0
             and type(application.get('version')) is int and application['version'] > 0,
             'credential_version_unavailable')
    return {'provider_version': provider['version'], 'application_version': application['version']}


def _validate_settings_delta(runtime, value, current, *, installed=True):
    # Turning existing connections off cannot grant execution. Preserve this
    # offline escape even when the old provider route has gone stale/vanished.
    same_settings = all(value[key] == current[key] for key in value if key != 'connections')
    connection_ids = value['connections'].keys() == current['connections'].keys()
    changed = [key for key in value['connections']
               if key in current['connections'] and value['connections'][key] != current['connections'][key]]
    if same_settings and connection_ids and changed and all(
            current['connections'][key].get('enabled') is True
            and value['connections'][key].get('enabled') is False
            and {field: item for field, item in value['connections'][key].items() if field != 'enabled'} ==
                {field: item for field, item in current['connections'][key].items() if field != 'enabled'}
            for key in changed):
        return
    # This purpose's tier is a persisted invariant even for disabled or
    # otherwise unchanged profiles. Do not infer it from a gateway alias.
    for role in OPTIONAL_PRO_ROLES & value['task_bindings'].keys():
        profile = value['profiles'][value['task_bindings'][role]]
        _assessment_config_quality(runtime, value['models'][profile['model_ref']])
    for identifier, connection in value['connections'].items():
        if connection['transport'] != 'litellm' or (installed and connection == current['connections'].get(identifier)):
            continue
        if not installed and not connection['enabled']:
            continue
        previous = current['connections'].get(identifier)
        if (previous and connection['enabled'] is False
                and {k: v for k, v in connection.items() if k != 'enabled'} ==
                    {k: v for k, v in previous.items() if k != 'enabled'}):
            continue  # A broken existing connection must remain stoppable.
        _public_connection(runtime, connection)
    for identifier, model in value['models'].items():
        if model['source'] != 'manual' or model == current['models'].get(identifier):
            continue
        connection = value['connections'][model['connection_id']]
        _require(connection['enabled'], 'connection_disabled')
        if connection.get('auth_mode') == 'litellm_api':
            from .cli_api import responses_capability
            responses_capability(runtime)
            connection = value['connections'][connection['api_connection_id']]
            _require(connection['enabled'], 'cli_api_connection_disabled')
        if connection['transport'] == 'litellm':
            _public_connection(runtime, connection)
            directory = configured_routes(runtime)
            rows = [row for row in directory['models'] if row['gateway_model'] == model['model_id']]
            _require(not directory['stale'] and len(rows) == 1
                     and rows[0]['credential_reference'] == 'huayang-' + connection['provider_vault_credential_id']
                     and rows[0]['route_verified'] and rows[0]['entitlement']['allowed']
                     and set(('chat', 'json_object')) <= set(rows[0]['capabilities'])
                     and (connection['billing_policy'] == AUTHORIZED_ROUTE_POLICY) == bool(rows[0].get('authorization')), 'manual_route_unverified')
            if connection['billing_policy'] == AUTHORIZED_ROUTE_POLICY:
                from .flow_budget import configured_route_authorization
                configured_route_authorization(runtime, rows[0], connection=connection)
                _require(configured_model_access(runtime, rows[0], connection=connection)['allowed'],
                         'application_model_access_unverified')
        else:
            directory = native_catalog(runtime)
            _require(not directory['stale'] and sum(row['slug'] == model['model_id'] for row in directory['models']) == 1,
                     'manual_native_model_unverified')


    checked = set()
    for role, profile_id in value['task_bindings'].items():
        profile = value['profiles'][profile_id]
        model = value['models'][profile['model_ref']]
        connection = value['connections'][model['connection_id']]
        old_profile_id = current['task_bindings'].get(role, current['task_bindings']['organization_catalog_recovery'])
        old_profile = current['profiles'][old_profile_id]
        old_model = current['models'][old_profile['model_ref']]
        old_connection = current['connections'][old_model['connection_id']]
        if (not installed or role not in current['task_bindings'] or (profile, model, connection) != (old_profile, old_model, old_connection)) and connection['enabled']:
            identity = canonical([profile, model, connection,
                role if role in OPTIONAL_PRO_ROLES or connection.get('billing_policy') == AUTHORIZED_ROUTE_POLICY else None])
            if identity not in checked:
                _selection(runtime, role, config=value)
                checked.add(identity)


def save_config(runtime, proposed, *, expected_revision, actor, mutation_guard=None):
    _require(isinstance(actor, str) and 1 <= len(actor) <= 200 and '\n' not in actor, 'actor_required')
    _require(type(expected_revision) is int and expected_revision >= 0, 'expected_revision_invalid')
    _require(mutation_guard is None or callable(mutation_guard), 'mutation_guard_invalid')
    value = validate_config(proposed)
    _require(value['revision'] == expected_revision, 'proposed_revision_conflict')
    path = configuration_path(runtime)
    installed = path.exists()
    current = load_config(runtime)
    _require(current['revision'] == expected_revision, 'config_revision_conflict')
    before_sha256 = canonical_sha256(current)
    # Directory and grant reads can be slow. Do them outside the lock shared
    # with execution freezing, then compare the exact original settings in CAS.
    _validate_settings_delta(runtime, value, current, installed=installed)
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path.with_suffix('.lock')):
        current = load_config(runtime)
        _require(current['revision'] == expected_revision and path.exists() == installed
                 and canonical_sha256(current) == before_sha256, 'config_revision_conflict')
        with (mutation_guard() if mutation_guard is not None else nullcontext()):
            value['revision'] = expected_revision + 1
            serialized = canonical(value)
            _require(len(serialized.encode('utf8')) <= 131072, 'config_exceeds_bound')
            audit = {'action': 'model_settings_update_intent', 'actor': actor, 'at': time.time(),
                     'before_revision': expected_revision, 'revision': value['revision'], 'sha256': canonical_sha256(value)}
            temporary = path.with_name(path.name + '.' + uuid4().hex + '.tmp')
            try:
                # The durable intent binds the exact replacement before publication.
                _append_settings_audit(path, audit)
                with temporary.open('x', encoding='utf8') as stream:
                    stream.write(serialized)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
                _append_settings_audit(path, {**audit, 'action': 'model_settings_update_confirmed'})
            except OSError:
                try:
                    observed = load_config(runtime)
                    observed_sha256 = canonical_sha256(observed)
                    current_path_exists = path.exists()
                except (BindingError, OSError):
                    raise ModelSettingsSaveError('unconfirmed') from None
                if current_path_exists and observed_sha256 == audit['sha256']:
                    # The settings are effective. The earlier intent remains in the audit.
                    return observed
                if current_path_exists == installed and observed_sha256 == before_sha256:
                    raise ModelSettingsSaveError('unchanged') from None
                raise ModelSettingsSaveError('unconfirmed') from None
            finally:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass  # Cleanup of this private staging file cannot change the persisted outcome.
    return value


def _append_settings_audit(path, record):
    with path.with_suffix('.audit.jsonl').open('a', encoding='utf8') as stream:
        stream.write(canonical(record) + '\n')
        stream.flush()
        os.fsync(stream.fileno())


def role_for_api_subject(subject):
    _require(isinstance(subject, dict), 'subject_invalid')
    kind = subject.get('kind')
    _require(kind in FLASH_ROLES | (API_PRO_ROLES - {'organization_catalog_recovery'}), 'subject_kind_unsupported')
    if subject.get('catalog_recovery') is not None:
        from .background_model import catalog_recovery
        _require(catalog_recovery(subject) is not None, 'catalog_recovery_invalid')
        return 'organization_catalog_recovery', PRO
    return kind, FLASH if kind in FLASH_ROLES else PRO


def legacy_slot_for(subject):
    return role_for_api_subject(subject)[1]


def binding_id_for(receipt_key):
    return 'execbind-' + canonical_sha256(['api', receipt_key])[:32]


def binding_ref(body):
    return {'id': body['binding_id'], 'sha256': canonical_sha256(body)}


binding_reference = binding_ref


def _selection(runtime, role, *, config=None):
    _require(role in ROLES | OPTIONAL_PRO_ROLES, 'role_unsupported')
    config = config or load_config(runtime)
    source_role = (role if role in config['task_bindings'] else 'organization_catalog_recovery')
    profile_id = config['task_bindings'][source_role]
    profile = config['profiles'][profile_id]
    model = config['models'][profile['model_ref']]
    connection = config['connections'][model['connection_id']]
    _require(connection['enabled'], 'connection_disabled')
    selected = {'profile': deepcopy(profile), 'model': deepcopy(model), 'connection': deepcopy(connection)}
    if connection['transport'] == 'litellm':
        directory = configured_routes(runtime)
        rows = [row for row in directory['models'] if row['gateway_model'] == model['model_id']]
        _require(not directory['stale'] and len(rows) == 1, 'exact_route_unavailable')
        row = rows[0]
        _assessment_quality(role, row)
        _require((connection['billing_policy'] == AUTHORIZED_ROUTE_POLICY) == bool(row.get('authorization')),
                 'route_billing_policy_mismatch')
        _require(row['route_verified'] and row['entitlement']['allowed'], 'route_or_entitlement_unverified')
        _require(row['credential_reference'] == 'huayang-' + connection['provider_vault_credential_id'], 'route_credential_mismatch')
        _require(row['provider_model'] not in ('openai/mimo-v2.5', 'openai/mimo-v2.5-pro')
                 or connection['provider_vault_credential_id'] == 'mimo', 'personal_plan_tier_unverified')
        _require(set(profile['required_capabilities']) <= set(row['capabilities']), 'capabilities_unverified')
        _parameters(profile['request_parameters'], provider_model=row['provider_model'])
        if connection['billing_policy'] == 'existing_mimo_token_plan':
            _public_connection(runtime, connection)
            _require(plan_model_access(runtime, model['model_id'])['allowed'], 'application_model_access_unverified')
        observation = {'source': row['capability_source'], 'capabilities': row['capabilities']}
        route = {'model_id': row['model_id'], 'sha256': row['sha256'], 'gateway_model': row['gateway_model'],
                 'provider_model': row['provider_model'], 'credential_reference': row['credential_reference']}
        if connection['billing_policy'] == AUTHORIZED_ROUTE_POLICY:
            from .flow_budget import configured_route_authorization
            route.update({key: row[key] for key in ('route_identity_sha256', 'mode', 'input_cost_per_token', 'output_cost_per_token')})
            route['authorization'] = configured_route_authorization(runtime, row, connection=connection, role=role)
            _require(configured_model_access(runtime, row, connection=connection, role=role)['allowed'],
                     'application_model_access_unverified')
            route['credential_observation'] = _public_connection(runtime, connection)
    elif connection.get('auth_mode') == 'litellm_api':
        from .cli_api import select
        route, observation = select(runtime, role, config, selected)
    else:
        directory = native_catalog(runtime)
        rows = [row for row in directory['models'] if row['slug'] == model['model_id']]
        _require(not directory['stale'] and len(rows) == 1 and profile['reasoning_effort'] in rows[0]['efforts'], 'native_model_effort_unavailable')
        observation = {'source': 'host_account_cache_snapshot', 'capabilities': ['native_output_schema']}
        route = {'model_id': model['model_id'], 'sha256': directory['sha256'], 'cache_sha256': directory['cache_sha256']}
    observation['sha256'] = canonical_sha256(observation)
    result = {'config_revision': config['revision'], 'profile_id': profile_id,
            'profile_sha256': canonical_sha256(selected), 'profile_snapshot': selected,
            'connection_id': model['connection_id'], 'transport': connection['transport'],
            'actual_model': model['model_id'], 'route_observation': route,
            'capability_observation': observation}
    if role in OPTIONAL_PRO_ROLES:
        _assessment_quality(role, route)
        result['selection_source_role'] = source_role
        result['selection_derived_default'] = source_role != role
    return result


def prepare_binding(runtime, *, role, request_identity, input_sha256, subject_kind=None, logical_slot=None, receipt_key=None, recovery_from=None, fallback_policy=None):
    _require(role in FLASH_ROLES | API_PRO_ROLES, 'api_role_unsupported')
    expected_slot = FLASH if role in FLASH_ROLES else PRO
    _require(logical_slot in (None, expected_slot), 'logical_slot_invalid')
    logical_slot = expected_slot
    expected_kind = 'organization_catalog' if role == 'organization_catalog_recovery' else role
    _require(subject_kind in (None, expected_kind) and _hash(input_sha256), 'api_subject_identity_invalid')
    key = 'background-model:' + logical_slot + ':' + input_sha256
    _require(receipt_key in (None, key), 'receipt_key_invalid')
    _require(isinstance(request_identity, dict) and set(request_identity) == {'kind', 'owner'}
             and request_identity['kind'] == 'api_review' and isinstance(request_identity['owner'], (dict, str))
             and len(canonical(request_identity).encode()) <= 4096, 'request_identity_invalid')
    owner = request_identity['owner']
    _require((isinstance(owner, str) and _identifier(owner)) or (isinstance(owner, dict)
             and not set(owner) - {'event_id', 'job_id', 'session', 'turn'} and all(_identifier(v) for v in owner.values())), 'request_owner_invalid')
    if role == 'organization_catalog_recovery':
        _require(isinstance(recovery_from, dict), 'recovery_frozen_policy_required')
        _body_policy(recovery_from)
        policy = recovery_from.get('role_policy', {})
        _require(recovery_from.get('role') == 'organization_catalog' and policy.get('recovery_policy') == 'organization-received-invalid-pro-v1'
                 and isinstance(policy.get('recovery_selection'), dict), 'recovery_not_frozen_in_original')
        selection = deepcopy(policy['recovery_selection'])
    else:
        _require(recovery_from is None, 'unexpected_recovery_binding')
        selection = _selection(runtime, role)
    connection = selection['profile_snapshot']['connection']
    body = {'schema_version': 1, 'binding_id': binding_id_for(key), 'role': role,
            'subject_kind': expected_kind, 'logical_slot': logical_slot, 'receipt_key': key,
            'input_sha256': input_sha256, 'request_identity': deepcopy(request_identity), **selection,
            'role_policy': {'transport': selection['transport'],
                'required_capabilities': selection['profile_snapshot']['profile']['required_capabilities'],
                'recovery_policy': 'organization-received-invalid-pro-v1' if role in ('organization_catalog', 'organization_catalog_recovery') else None},
            'created_at': time.time()}
    if native_knowledge_binding(body):
        body['reasoning_effort'] = selection['profile_snapshot']['profile']['reasoning_effort']
    else:
        body.update(application_vault_credential_id=connection['application_vault_credential_id'],
                    provider_vault_credential_id=connection['provider_vault_credential_id'],
                    billing_policy=connection['billing_policy'],
                    request_parameters=deepcopy(selection['profile_snapshot']['profile']['request_parameters']))
    if fallback_policy is not None and not native_knowledge_binding(body):
        body['connection_fallback'] = {'policy': deepcopy(fallback_policy), 'selection': None,
                                       'unavailable_reason': 'no_same_quality_fallback'}
        if (role in FLASH_ROLES and body['actual_model'] == FLASH
                and body['billing_policy'] == 'existing_mimo_token_plan'):
            try:
                alternative = _selection(runtime, 'organization_catalog_recovery')
                candidate_connection = alternative['profile_snapshot']['connection']
                _require(alternative['actual_model'] == PRO and alternative['config_revision'] == body['config_revision']
                    and alternative['connection_id'] == body['connection_id']
                    and candidate_connection == connection, 'same_plan_quality_fallback_unavailable')
                body['connection_fallback'].update(selection=alternative, unavailable_reason=None)
            except BindingError as exc:
                body['connection_fallback']['unavailable_reason'] = exc.code
    if role == 'organization_catalog':
        try:
            recovery = _selection(runtime, 'organization_catalog_recovery')
            _require(recovery['config_revision'] == selection['config_revision'], 'config_changed_prepare_again')
            body['role_policy']['recovery_selection'] = recovery
        except BindingError as exc:
            body['role_policy']['recovery_selection'] = None
            body['role_policy']['recovery_unavailable_reason'] = exc.code
    if role == 'organization_catalog_recovery':
        body['role_policy']['original_execution_binding'] = binding_ref(recovery_from)
    return _Prepared(body, runtime, revision_required=recovery_from is None)


def load_binding(db, binding_id):
    _require(isinstance(binding_id, str) and re.fullmatch(r'execbind-[0-9a-f]{32}', binding_id), 'binding_id_invalid')
    row = db.execute('SELECT value FROM meta WHERE key=?', ('execution-binding:' + binding_id,)).fetchone()
    if row is None:
        return None
    try:
        value = json.loads(row[0])
        _require(isinstance(value, dict) and len(row[0].encode('utf8')) <= 65536
                 and canonical(value) == row[0] and value.get('binding_id') == binding_id, 'binding_bytes_invalid')
        return value
    except (TypeError, ValueError):
        raise BindingError('binding_bytes_invalid') from None


def fallback_binding_id(parent):
    return 'execbind-' + canonical_sha256(['connection-fallback-v1', binding_ref(parent)])[:32]


def prepare_fallback_binding(runtime, parent):
    _body_policy(parent)
    selection = parent.get('connection_fallback', {}).get('selection')
    _require(isinstance(selection, dict) and not parent.get('fallback_parent'), 'fallback_not_frozen')
    body = deepcopy(parent)
    body.update(deepcopy(selection))
    body.update(binding_id=fallback_binding_id(parent), fallback_parent=binding_ref(parent))
    body.pop('connection_fallback', None)
    body['request_parameters'] = deepcopy(selection['profile_snapshot']['profile']['request_parameters'])
    return _Prepared(body, runtime, revision_required=False)


def _validate_fallback_parent(db, body):
    reference = body.get('fallback_parent')
    if reference is None:
        return
    parent = load_binding(db, reference.get('id'))
    _require(parent is not None and binding_ref(parent) == reference, 'fallback_parent_missing_or_changed')
    _body_policy(parent)
    _require(not parent.get('fallback_parent') and parent.get('actual_model') == FLASH
        and body['actual_model'] == PRO and body['binding_id'] == fallback_binding_id(parent)
        and all(body.get(k) == parent.get(k) for k in
            ('role', 'subject_kind', 'logical_slot', 'receipt_key', 'input_sha256', 'request_identity',
             'application_vault_credential_id', 'provider_vault_credential_id', 'billing_policy', 'role_policy', 'created_at'))
        and parent.get('connection_fallback', {}).get('selection') == {k: body[k] for k in
            ('config_revision', 'profile_id', 'profile_sha256', 'profile_snapshot', 'connection_id', 'transport',
             'actual_model', 'route_observation', 'capability_observation')}, 'fallback_parent_proof_mismatch')


def freeze_binding(db, prepared, *, existing_receipt=None):
    existing = load_binding(db, prepared['binding_id'])
    if existing is not None:
        _body_policy(existing)
        identity_fields = ('transport', 'role', 'subject_kind', 'logical_slot', 'receipt_key', 'input_sha256', 'request_identity')
        _require(all(existing.get(field) == prepared.get(field) for field in identity_fields), 'frozen_binding_identity_conflict')
        return existing
    if prepared.get('fallback_parent'):
        _require(isinstance(prepared, _Prepared), 'binding_not_prepared')
        _body_policy(prepared)
        _validate_fallback_parent(db, prepared)
        body = deepcopy(dict(prepared))
        db.execute('INSERT INTO meta(key,value) VALUES(?,?)', ('execution-binding:' + body['binding_id'], canonical(body)))
        return body
    _require(existing_receipt is None, 'legacy_receipt_cannot_upgrade')
    row = db.execute('SELECT value FROM meta WHERE key=?', (prepared.get('receipt_key', ''),)).fetchone()
    _require(row is None, 'existing_receipt_cannot_upgrade')
    _require(isinstance(prepared, _Prepared), 'binding_not_prepared')
    if prepared.get('role') == 'organization_catalog_recovery':
        reference = prepared['role_policy']['original_execution_binding']
        original = load_binding(db, reference['id'])
        _require(original is not None and canonical_sha256(original) == reference['sha256']
                 and original.get('role') == 'organization_catalog'
                 and original['role_policy'].get('recovery_selection') == {key: prepared[key] for key in (
                     'config_revision', 'profile_id', 'profile_sha256', 'profile_snapshot', 'connection_id', 'transport',
                     'actual_model', 'route_observation', 'capability_observation')}, 'recovery_original_proof_mismatch')
    # Same settings lock as save: no revision change can race this INSERT.
    with file_lock(configuration_path(prepared.runtime).with_suffix('.lock')):
        _require(not prepared.revision_required or load_config(prepared.runtime)['revision'] == prepared['config_revision'], 'config_changed_prepare_again')
        body = deepcopy(dict(prepared))
        db.execute('INSERT INTO meta(key,value) VALUES(?,?)', ('execution-binding:' + body['binding_id'], canonical(body)))
    return body


def _body_policy_inner(body):
    _require(type(body.get('schema_version')) is int and body.get('schema_version') == 1
             and type(body.get('config_revision')) is int and body['config_revision'] >= 0
             and body.get('role') in ROLES | OPTIONAL_PRO_ROLES and _hash(body.get('input_sha256')), 'binding_policy_invalid')
    snapshot = body.get('profile_snapshot')
    _require(isinstance(snapshot, dict) and body.get('profile_sha256') == canonical_sha256(snapshot), 'profile_hash_invalid')
    _require(snapshot['model']['model_id'] == body.get('actual_model') and snapshot['model']['connection_id'] == body.get('connection_id')
             and snapshot['connection']['transport'] == body.get('transport'), 'profile_binding_mismatch')
    observation = body.get('capability_observation', {})
    _require(observation.get('sha256') == canonical_sha256({k: v for k, v in observation.items() if k != 'sha256'}), 'capability_hash_invalid')
    if body['transport'] == 'litellm':
        _require(body['role'] in FLASH_ROLES | API_PRO_ROLES and body.get('logical_slot') == (FLASH if body['role'] in FLASH_ROLES else PRO), 'binding_role_slot_invalid')
        if body['role'] in OPTIONAL_PRO_ROLES:
            _require(body.get('selection_source_role') in (body['role'], 'organization_catalog_recovery')
                and body.get('selection_derived_default') is (body['selection_source_role'] != body['role'])
                and body.get('actual_model') != FLASH, 'assessment_selection_invalid')
            _assessment_quality(body['role'], body.get('route_observation'))
        _require(body.get('request_parameters') == snapshot['profile']['request_parameters'], 'binding_parameters_mismatch')
        _parameters(body['request_parameters'])
        _require(snapshot['profile'].get('required_capabilities') == ['chat', 'json_object']
                 and set(('chat', 'json_object')) <= set(observation.get('capabilities', [])), 'binding_capabilities_invalid')
        policy = body.get('role_policy', {})
        _require(policy.get('transport') == 'litellm' and policy.get('required_capabilities') == ['chat', 'json_object']
                 and policy.get('recovery_policy') == ('organization-received-invalid-pro-v1' if body['role'] in ('organization_catalog', 'organization_catalog_recovery') else None), 'binding_role_policy_invalid')
        _require(body.get('provider_vault_credential_id') == snapshot['connection']['provider_vault_credential_id']
                 and body.get('application_vault_credential_id') == snapshot['connection']['application_vault_credential_id']
                 and body.get('billing_policy') == snapshot['connection']['billing_policy'], 'binding_billing_policy_invalid')
        if body['billing_policy'] == 'existing_mimo_token_plan':
            _require(body['application_vault_credential_id'] == 'knowledge-plan-access', 'binding_billing_policy_invalid')
        else:
            _require(body['billing_policy'] == AUTHORIZED_ROUTE_POLICY, 'binding_billing_policy_invalid')
            from .flow_budget import validate_configured_route_proof
            validate_configured_route_proof(body['route_observation'].get('authorization'),
                route=body['route_observation'], connection=snapshot['connection'], role=body['role'])
        expected = 'background-model:' + body['logical_slot'] + ':' + body['input_sha256']
        reference = body.get('fallback_parent')
        expected_id = ('execbind-' + canonical_sha256(['connection-fallback-v1', reference])[:32]
                       if isinstance(reference, dict) else binding_id_for(expected))
        _require(body.get('receipt_key') == expected and body.get('binding_id') == expected_id, 'binding_receipt_identity_invalid')
        if reference is not None:
            _require(isinstance(reference, dict) and set(reference) == {'id', 'sha256'}
                and _hash(reference['sha256']) and body['actual_model'] == PRO
                and body['role'] in FLASH_ROLES and body['billing_policy'] == 'existing_mimo_token_plan'
                and 'connection_fallback' not in body, 'fallback_policy_invalid')
    elif native_knowledge_binding(body):
        expected = 'background-model:' + (FLASH if body['role'] in FLASH_ROLES else PRO) + ':' + body['input_sha256']
        policy = body['role_policy']
        _require(body.get('logical_slot') == (FLASH if body['role'] in FLASH_ROLES else PRO)
                 and body.get('receipt_key') == expected and body.get('binding_id') == binding_id_for(expected)
                 and body.get('subject_kind') == ('organization_catalog' if body['role'] == 'organization_catalog_recovery' else body['role'])
                 and body.get('request_identity', {}).get('kind') == 'api_review', 'native_knowledge_identity_invalid')
        _require(body['actual_model'] in NATIVE_KNOWLEDGE_MODELS
                 and body['reasoning_effort'] == snapshot['profile']['reasoning_effort'] == NATIVE_KNOWLEDGE_EFFORT
                 and snapshot['connection'].get('auth_mode') == 'existing_codex_account'
                 and snapshot['profile'].get('required_capabilities') == ['native_output_schema']
                 and policy.get('transport') == 'codex_cli'
                 and policy.get('required_capabilities') == ['native_output_schema']
                 and policy.get('recovery_policy') == ('organization-received-invalid-pro-v1' if body['role'] in ('organization_catalog', 'organization_catalog_recovery') else None)
                 and observation.get('source') == 'host_account_cache_snapshot'
                 and observation.get('capabilities') == ['native_output_schema']
                 and body['route_observation'].get('model_id') == body['actual_model']
                 and _hash(body['route_observation'].get('cache_sha256'))
                 and _hash(body['route_observation'].get('sha256'))
                 and not set(body).intersection(('billing_policy', 'provider_vault_credential_id',
                    'application_vault_credential_id', 'request_parameters', 'fallback_parent', 'connection_fallback')),
                 'native_knowledge_policy_invalid')
    else:
        _require(body['transport'] == 'codex_cli' and body['role'] in NATIVE_ROLES.values()
                 and body.get('reasoning_effort') == snapshot['profile']['reasoning_effort'], 'native_binding_policy_invalid')
        if snapshot['connection'].get('auth_mode') == 'litellm_api':
            from .cli_api import validate
            validate(body)
    return body


def _body_policy(body):
    try:
        return _body_policy_inner(body)
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        if isinstance(exc, BindingError):
            raise
        raise BindingError('binding_policy_invalid') from None


def validate_binding(db, binding_ref, *, role, request_identity, input_sha256, logical_slot=None, receipt_key=None, actual_model=None):
    _require(isinstance(binding_ref, dict) and set(binding_ref) == {'id', 'sha256'} and _hash(binding_ref['sha256']), 'binding_reference_invalid')
    body = load_binding(db, binding_ref['id'])
    _require(body is not None and canonical_sha256(body) == binding_ref['sha256'], 'binding_proof_missing_or_changed')
    _body_policy(body)
    _validate_fallback_parent(db, body)
    if body['role'] == 'organization_catalog_recovery':
        original_ref = body['role_policy'].get('original_execution_binding', {})
        original = load_binding(db, original_ref.get('id'))
        _require(original is not None and canonical_sha256(original) == original_ref.get('sha256')
                 and original.get('role') == 'organization_catalog'
                 and original['role_policy'].get('recovery_selection') == {key: body[key] for key in (
                     'config_revision', 'profile_id', 'profile_sha256', 'profile_snapshot', 'connection_id', 'transport',
                     'actual_model', 'route_observation', 'capability_observation')}, 'recovery_original_proof_mismatch')
    _require(body['role'] == role and body['request_identity'] == request_identity and body['input_sha256'] == input_sha256, 'binding_task_identity_mismatch')
    for field, expected in (('logical_slot', logical_slot), ('receipt_key', receipt_key), ('actual_model', actual_model)):
        _require(expected is None or body.get(field) == expected, 'binding_' + field + '_mismatch')
    return body


def validate_receipt_execution(db, receipt_key, receipt, *, expected_role, input_sha256, expected_owner=None):
    _require(isinstance(receipt, dict), 'receipt_invalid')
    slot = FLASH if expected_role in FLASH_ROLES else PRO
    _require(expected_role in FLASH_ROLES | API_PRO_ROLES and receipt_key == 'background-model:' + slot + ':' + input_sha256
             and receipt.get('input_sha256') == input_sha256, 'receipt_logical_identity_invalid')
    if receipt.get('schema_version', 1) == 1:
        _require(receipt.get('model') == slot and not any(field in receipt for field in ('execution_binding', 'actual_model', 'logical_identity')), 'legacy_receipt_identity_invalid')
        return {'schema_version': 1, 'logical_slot': slot, 'actual_model': slot,
                'execution_binding': None, 'receipt_key': receipt_key, 'binding': None}
    _require(receipt.get('schema_version') == 2 and receipt.get('logical_identity') == {'slot': slot, 'receipt_key': receipt_key}
             and receipt.get('model') == receipt.get('actual_model'), 'receipt_v2_identity_invalid')
    reference = receipt.get('execution_binding')
    original = load_binding(db, reference.get('id')) if isinstance(reference, dict) else None
    _require(original is not None, 'receipt_binding_missing')
    identity = original.get('request_identity')
    _require(isinstance(identity, dict) and identity.get('kind') == 'api_review'
             and (expected_owner is None or identity.get('owner') == expected_owner), 'receipt_owner_mismatch')
    body = validate_binding(db, reference, role=expected_role, request_identity=identity,
                            input_sha256=input_sha256, logical_slot=slot, receipt_key=receipt_key, actual_model=receipt['actual_model'])
    return {'schema_version': 2, 'logical_slot': slot, 'actual_model': body['actual_model'],
            'execution_binding': reference, 'receipt_key': receipt_key, 'binding': body}


def api_request_parameters(binding):
    _body_policy(binding)
    _require(binding['transport'] == 'litellm', 'api_transport_required')
    return _parameters(binding['request_parameters'], provider_model=binding['route_observation']['provider_model'])


def resolve_native_admission(runtime, request_id, label):
    _require(isinstance(request_id, str) and 1 <= len(request_id) <= 200 and label in NATIVE_ROLES, 'native_identity_invalid')
    role = NATIVE_ROLES[label]
    selection = _selection(runtime, role)
    body = {'schema_version': 1, 'request_id': request_id, 'label': label, 'role': role, **selection,
            'reasoning_effort': selection['profile_snapshot']['profile']['reasoning_effort']}
    body['admission_sha256'] = canonical_sha256(body)
    return body


def prepare_native_execution(runtime, admission, context):
    _require(isinstance(admission, dict) and admission.get('admission_sha256') == canonical_sha256({k: v for k, v in admission.items() if k != 'admission_sha256'}), 'native_admission_hash_invalid')
    _require(admission.get('label') in NATIVE_ROLES and admission.get('role') == NATIVE_ROLES[admission['label']], 'native_admission_role_invalid')
    allowed = {'label', 'task_id', 'request_id', 'task_fingerprint', 'input_sha256', 'schema_sha256', 'prompt_sha256',
               'candidate_sha256', 'checked_sha256', 'executable', 'models_cache', 'executable_sha256', 'models_cache_sha256', 'edit_protocol', 'wire_prompt_sha256'}
    _require(isinstance(context, dict) and not set(context) - allowed, 'native_context_fields_invalid')
    for field in ('input_sha256', 'schema_sha256', 'prompt_sha256'):
        _require(_hash(context.get(field)), 'native_context_hash_missing')
    for field in ('candidate_sha256', 'checked_sha256', 'task_fingerprint', 'executable_sha256', 'models_cache_sha256', 'wire_prompt_sha256'):
        _require(field not in context or _hash(context[field]), 'native_context_hash_invalid')
    _require(context.get('label', admission['label']) == admission['label'] and context.get('request_id', admission['request_id']) == admission['request_id'], 'native_context_identity_mismatch')
    _require(all(isinstance(context.get(key), str) and 0 < len(context[key]) <= 2048 and '\x00' not in context[key]
                 for key in ('executable', 'models_cache')), 'native_executor_evidence_missing')
    _require(context.get('edit_protocol', 'full_content_v1') in ('full_content_v1', 'replace_once_v1'), 'native_edit_protocol_invalid')
    owner = {'request_id': admission['request_id'], 'label': admission['label']}
    if 'task_id' in context:
        owner['task_id'] = context['task_id']
    body = {k: deepcopy(v) for k, v in admission.items() if k not in ('admission_sha256', 'request_id', 'label')}
    body.update({'binding_id': 'execbind-' + canonical_sha256(['native', admission['request_id'], admission['label']])[:32],
                 'request_identity': {'kind': 'native_cli', 'owner': owner},
                 'input_sha256': context['input_sha256'], 'native_context': deepcopy(context),
                 'admission_sha256': admission['admission_sha256'], 'created_at': time.time()})
    _body_policy(body)
    return body


def native_execution_profile(binding, *, label):
    _body_policy(binding)
    _require(binding['transport'] == 'codex_cli' and NATIVE_ROLES.get(label) == binding['role'], 'native_label_mismatch')
    return {'actual_model': binding['actual_model'], 'reasoning_effort': binding['reasoning_effort']}


def preflight_execution(runtime, binding, *, guard, actor):
    _body_policy(binding)
    _require(callable(guard) and isinstance(actor, str) and actor, 'preflight_guard_actor_required')
    if guard() is False:
        raise BindingError('execution_control_blocked')
    if binding['profile_snapshot']['connection'].get('auth_mode') == 'litellm_api':
        from .cli_api import preflight
        preflight(runtime, binding, guard=guard, actor=actor)
    elif binding['transport'] == 'litellm':
        # Frozen identity is retained for readback; a current connection disable
        # still revokes permission to send another transport on that identity.
        current = load_config(runtime)['connections'].get(binding['connection_id'])
        _require(isinstance(current, dict) and current.get('enabled') is True, 'connection_disabled')
        from .flow_budget import check_mimo_budget, check_configured_route_budget
        from .mimo_plan import central_api_key
        from .gateway import request_json
        vault = runtime.vault()
        provider = vault.get(binding['provider_vault_credential_id'])
        _require(provider.get('enabled') is True and provider.get('kind') == 'model_api' and provider.get('usage') != 'coding', 'provider_credential_disabled')
        if binding['billing_policy'] == AUTHORIZED_ROUTE_POLICY:
            _require(_public_connection(runtime, binding['profile_snapshot']['connection']) ==
                     binding['route_observation'].get('credential_observation'), 'frozen_credential_version_changed')
            check_configured_route_budget(runtime, binding, actor=actor,
                request=getattr(runtime, 'request_json', request_json))
        else:
            _public_connection(runtime, binding['profile_snapshot']['connection'])
            _require(plan_model_access(runtime, binding['actual_model'])['allowed'], 'selected_model_not_in_scoped_key')
            check_mimo_budget(runtime, request=getattr(runtime, 'request_json', request_json))
        routes = configured_routes(runtime)
        rows = [row for row in routes['models'] if row['gateway_model'] == binding['actual_model']]
        _require(not routes['stale'] and len(rows) == 1 and rows[0]['sha256'] == binding['route_observation']['sha256']
                 and rows[0]['route_verified'] and rows[0]['entitlement']['allowed'], 'frozen_route_changed_or_unavailable')
    else:
        # Host's existing executable/cache checks are mandatory, never replaced
        # by the container snapshot. This helper additionally rejects stale lists.
        if native_knowledge_binding(binding):
            current = load_config(runtime)['connections'].get(binding['connection_id'])
            _require(current == binding['profile_snapshot']['connection'] and current['enabled'],
                     'native_knowledge_connection_changed')
        directory = native_catalog(runtime)
        rows = [row for row in directory['models'] if row['slug'] == binding['actual_model']]
        _require(not directory['stale'] and len(rows) == 1 and binding['reasoning_effort'] in rows[0]['efforts'], 'native_model_effort_unavailable')
    if guard() is False:
        raise BindingError('execution_control_blocked')
    return {'state': 'ready', 'actual_model': binding['actual_model'], 'execution_binding': binding_ref(binding)}
