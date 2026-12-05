"""Optional Codex CLI Responses transport through the existing gateway.

No key/configuration is written and no model is called by discovery. Route JSON
support plus a Responses endpoint is a compatibility candidate, not evidence
that the provider has already completed the CLI's output-schema protocol.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path


def enabled(selection):
    return selection.get('profile_snapshot', {}).get('connection', {}).get('auth_mode') == 'litellm_api'


def responses_capability(runtime):
    from .gateway import request_json
    from .model_bindings import canonical_sha256, BindingError
    request = getattr(runtime, 'request_json', request_json)
    try:
        document = request(runtime.url('gateway').rstrip('/') + '/openapi.json')
        paths = document.get('paths', {})
        routes = {p: paths[p] for p in ('/responses', '/v1/responses')
                  if isinstance(paths.get(p), dict) and 'post' in paths[p]}
        if not routes:
            raise ValueError('Responses endpoint unavailable')
        return {'source': 'gateway_openapi', 'sha256': canonical_sha256(routes),
                'state': 'responses_available_model_cli_schema_unverified'}
    except Exception:
        raise BindingError('cli_responses_endpoint_unavailable') from None


def schema_observation(runtime, model, route_sha256, base_url, effort, output_protocol='native_json_schema'):
    """Exact-route protocol evidence; successes and explicit incompatibility are not grants."""
    from .model_bindings import canonical_sha256
    identity = [model, route_sha256, base_url, effort]
    if output_protocol != 'native_json_schema':identity.append(output_protocol)
    path = Path(runtime.work_root) / 'model-settings/cli-api-observations' / (canonical_sha256(identity) + '.json')
    try:
        if path.stat().st_size > 8192:
            return None
        value = json.loads(path.read_text(encoding='utf8'))
        if (value.get('identity') == identity and value.get('state') in ('feedback_cli_schema_verified','feedback_cli_json_object_validated','responses_json_schema_unsupported')
                and value.get('sha256') == canonical_sha256({k:v for k,v in value.items() if k != 'sha256'})):
            return value
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return None


def note_feedback_schema(runtime, binding, folder, result):
    """Called only after the host validated original binding and exit receipts.

    The exact feedback schema is small and fixed. This records only its observed
    protocol compatibility, not engineering quality or every possible schema.
    Failure to record an observation must not change the original task receipt.
    """
    if runtime is None or not enabled(binding):
        return
    from .feedback_cli import SCHEMA
    from .model_bindings import canonical_sha256
    from .cli_executor import save_json
    from .locking import file_lock
    if not isinstance(result, dict) or set(result) != set(SCHEMA['required']):
        return
    for name, rules in SCHEMA['properties'].items():
        value = result[name]
        if rules['type'] == 'string':
            if not isinstance(value, str) or len(value) > rules.get('maxLength', 100000):return
            if 'enum' in rules and value not in rules['enum']:return
        elif (not isinstance(value, list) or len(value) > rules['maxItems']
              or any(not isinstance(v, str) or len(v) > rules['items']['maxLength'] for v in value)):
            return
    api = validate(binding)
    identity = [binding['actual_model'], binding['route_observation']['sha256'],
                api['gateway_base_url'], binding['reasoning_effort']]
    from .cli_output import protocol
    mode=protocol(binding)
    if mode!='native_json_schema':identity.append(mode)
    value = {'identity': identity, 'state': ('feedback_cli_schema_verified' if mode=='native_json_schema' else 'feedback_cli_json_object_validated'),
             'schema_sha256': binding['native_context']['schema_sha256'],
             'executable_sha256': binding['native_context']['executable_sha256'],
             'execution_binding': {'id': binding['binding_id'], 'sha256': canonical_sha256(binding)},
             'receipt_sha256': {name: hashlib.sha256((Path(folder)/name).read_bytes()).hexdigest()
                               for name in ('classify-started.json','classify-exit.json','classify-result.json')}}
    value['sha256'] = canonical_sha256(value)
    directory = Path(runtime.work_root) / 'model-settings/cli-api-observations'
    directory.mkdir(parents=True, exist_ok=True)
    with file_lock(directory/'observations.lock'):
        save_json(directory/(canonical_sha256(identity)+'.json'), value)


def select(runtime, role, config, selected):
    from . import model_bindings as b
    connection_id = selected['connection']['api_connection_id']
    connection = config['connections'][connection_id]
    b._require(connection['transport'] == 'litellm' and connection['enabled'], 'cli_api_connection_disabled')
    b._require(selected['profile']['reasoning_effort'] in selected['connection'].get('reasoning_efforts', ['none']),
               'cli_api_reasoning_effort_unsupported')
    # Reuse the existing route selection, application grant and exact cash-role
    # authorization. The native purpose is retained; it is never a cheaper role.
    projected = deepcopy(config)
    profile_id = config['task_bindings'][role]
    profile = projected['profiles'][profile_id]
    profile.pop('reasoning_effort')
    profile.update(required_capabilities=['chat', 'json_object'],
                   request_parameters={'max_tokens': 16384, 'response_format': {'type': 'json_object'}})
    projected['models'][profile['model_ref']]['connection_id'] = connection_id
    api = b._selection(runtime, role, config=projected)
    selected['api_connection'] = deepcopy(connection)
    api['role'] = role
    api['provider_vault_credential_id'] = connection['provider_vault_credential_id']
    api['application_vault_credential_id'] = connection['application_vault_credential_id']
    api['billing_policy'] = connection['billing_policy']
    api['credential_observation'] = b._public_connection(runtime, connection)
    api['gateway_base_url'] = runtime.url('gateway').rstrip('/') + '/v1'
    api['responses'] = responses_capability(runtime)
    api['output_protocol'] = selected['connection'].get('output_protocol','native_json_schema')
    observation = {'source': 'litellm_responses_and_route_json',
                   'capabilities': ['native_output_schema'],
                   'verification_state': api['responses']['state'], 'api_selection': api}
    if api['output_protocol']=='validated_json_object':
        observation['verification_state']='responses_available_json_object_adapter_unverified'
    actual = schema_observation(runtime, api['actual_model'], api['route_observation']['sha256'],
                                api['gateway_base_url'], selected['profile']['reasoning_effort'],api['output_protocol'])
    b._require(not actual or actual['state']!='responses_json_schema_unsupported','cli_api_model_json_schema_unsupported')
    if actual:
        observation['actual_feedback_schema_receipt'] = actual
        observation['verification_state'] = actual['state']
    return api['route_observation'], observation


def validate(binding):
    from . import model_bindings as b
    snapshot = binding['profile_snapshot']
    api = binding['capability_observation']['api_selection']
    b._require(snapshot['api_connection'] == api['profile_snapshot']['connection']
               and api['profile_sha256'] == b.canonical_sha256(api['profile_snapshot'])
               and api['role'] == binding['role'] and api['actual_model'] == binding['actual_model']
               and api['route_observation'] == binding['route_observation']
               and api['connection_id'] == snapshot['connection']['api_connection_id']
               and api['transport'] == 'litellm'
               and binding['capability_observation']['capabilities'] == ['native_output_schema'],
               'cli_api_frozen_selection_invalid')
    mode=snapshot['connection'].get('output_protocol','native_json_schema')
    b._require(mode in ('native_json_schema','validated_json_object') and api.get('output_protocol','native_json_schema')==mode,'cli_api_frozen_output_protocol_invalid')
    if mode=='validated_json_object' and 'native_context' in binding:
        b._require(b._hash(binding['native_context'].get('wire_prompt_sha256')),'cli_api_wire_prompt_proof_missing')
    connection = snapshot['api_connection']
    b._require(all(api[k] == connection[k] for k in ('billing_policy',
               'provider_vault_credential_id', 'application_vault_credential_id')),
               'cli_api_frozen_credentials_invalid')
    return api


def preflight(runtime, binding, *, guard, actor):
    from . import model_bindings as b
    from .flow_budget import check_mimo_budget, check_configured_route_budget, AUTHORIZED_ROUTE_POLICY
    from .gateway import request_json
    api = validate(binding)
    # The frozen selection is not reselected from today's task/profile model.
    # A deliberate disable or changed referenced connection still blocks send.
    config = b.load_config(runtime)
    for identifier, expected in ((binding['connection_id'], binding['profile_snapshot']['connection']),
                                 (api['connection_id'], api['profile_snapshot']['connection'])):
        b._require(config['connections'].get(identifier) == expected and expected['enabled'],
                   'cli_api_connection_changed_or_disabled')
    b._require(api['gateway_base_url'] == runtime.url('gateway').rstrip('/') + '/v1', 'cli_api_gateway_changed')
    actual=schema_observation(runtime,api['actual_model'],api['route_observation']['sha256'],api['gateway_base_url'],binding['reasoning_effort'],api.get('output_protocol','native_json_schema'))
    b._require(not actual or actual['state']!='responses_json_schema_unsupported','cli_api_model_json_schema_unsupported')
    b._require(b._public_connection(runtime, api['profile_snapshot']['connection']) == api['credential_observation'],
               'cli_api_credential_version_changed')
    directory = b.configured_routes(runtime)
    rows = [r for r in directory['models'] if r['gateway_model'] == binding['actual_model']]
    b._require(not directory['stale'] and len(rows) == 1
               and rows[0]['sha256'] == api['route_observation']['sha256']
               and rows[0]['route_verified'] and rows[0]['entitlement']['allowed'],
               'cli_api_frozen_route_changed_or_unavailable')
    b._require(responses_capability(runtime)['sha256'] == api['responses']['sha256'], 'cli_api_responses_changed')
    if api['billing_policy'] == AUTHORIZED_ROUTE_POLICY:
        check_configured_route_budget(runtime, api, actor=actor,
            request=getattr(runtime, 'request_json', request_json))
    else:
        b._require(b.plan_model_access(runtime, api['actual_model'])['allowed'], 'selected_model_not_in_scoped_key')
        check_mimo_budget(runtime, request=getattr(runtime, 'request_json', request_json))
    b._require(guard() is not False, 'execution_control_blocked')


def metadata(selection, cache, model, effort):
    if not selection or not enabled(selection):
        from .cli_worker import model_available
        return model_available(cache, model, effort)
    from .model_bindings import canonical_sha256
    return {'model': model, 'reasoning_effort': effort,
            'cache_sha256': canonical_sha256(selection['capability_observation']),
            'availability': 'gateway Responses route; CLI schema confirmed only by actual receipt',
            'auth_mode': 'litellm_api'}


def configure_process(runtime, binding, argv, env, *, guard, actor):
    """Last pre-send check; only the returned child environment contains a key."""
    if not binding or not enabled(binding):
        return argv, env
    from . import model_bindings as b
    from .mimo_plan import central_api_key
    from .flow_budget import AUTHORIZED_ROUTE_POLICY
    preflight(runtime, binding, guard=guard, actor=actor)
    api = validate(binding)
    key = central_api_key(runtime, api['application_vault_credential_id'], actor=actor,
                          binding=api if api['billing_policy'] == AUTHORIZED_ROUTE_POLICY else None)
    b._require(b._public_connection(runtime, api['profile_snapshot']['connection']) == api['credential_observation'],
               'cli_api_credential_version_changed')
    b._require(guard() is not False, 'execution_control_blocked')
    # Insert before the final '-' input marker. No secret is in argv/receipts.
    options = {'model_provider': 'huayang_gateway',
               'web_search': 'disabled',
               'model_providers.huayang_gateway.name': 'Huayang LiteLLM',
               'model_providers.huayang_gateway.base_url': api['gateway_base_url'],
               'model_providers.huayang_gateway.env_key': 'HUAYANG_CODEX_API_KEY',
               'model_providers.huayang_gateway.wire_api': 'responses',
               'model_providers.huayang_gateway.requires_openai_auth': False,
               'model_providers.huayang_gateway.request_max_retries': 0,
               'model_providers.huayang_gateway.stream_max_retries': 0}
    options['shell_environment_policy.ignore_default_excludes'] = False
    args = list(argv[:-1])
    for name, value in options.items():
        args.extend(('-c', name + '=' + json.dumps(value)))
    args.append(argv[-1])
    child = dict(env)
    for name in ('OPENAI_API_KEY', 'OPENAI_BASE_URL', 'AZURE_OPENAI_API_KEY', 'HUAYANG_CODEX_API_KEY'):
        child.pop(name, None)
    child['HUAYANG_CODEX_API_KEY'] = key
    return args, child
