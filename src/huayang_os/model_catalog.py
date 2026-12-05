"""Bounded non-secret projections; availability is not a catalog assertion."""
from datetime import datetime, timezone
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from .flow_state import canonical
from .gateway import request_json
from .mimo_plan import admin_gateway, plan_entitlement, validate_plan_routes, plan_application_models, plan_model_access, configured_model_access

PUBLIC_SOURCE = 'https://platform.xiaomimimo.com/api/v1/models'
JSON_SOURCE = 'https://mimo.mi.com/docs/en-US/quick-start/usage-guide/text-generation/structured-output'
MAX_MODELS = 256
_CACHE = {}
JSON_MODELS = frozenset(('mimo-v2.6-flash', 'mimo-v2.6-pro', 'mimo-v2.6-pro-ultraspeed', 'mimo-v2.5', 'mimo-v2.5-pro'))
# Explicit provider identifiers, never inferred by removing an arbitrary prefix.
PROVIDER_IDS = {name: 'xiaomi/' + name for name in JSON_MODELS}
PUBLIC_IDS = {**PROVIDER_IDS, **{name: 'xiaomi/' + name for name in ('mimo-v2-flash', 'mimo-v2-pro', 'mimo-v2-omni')}}


def sha(value):
    return hashlib.sha256(canonical(value).encode('utf8')).hexdigest()


def _text(value, limit=200):
    return value if isinstance(value, str) and 0 < len(value) <= limit else None


def route_projection(row, *, runtime=None, application_models=None, application_request=None):
    """Never expose api_base, api_key, raw metadata or arbitrary provider params."""
    params, info = row.get('litellm_params', {}), row.get('model_info', {})
    if not isinstance(params, dict) or not isinstance(info, dict):
        raise ValueError('invalid_route_projection')
    name, provider = _text(row.get('model_name')), _text(params.get('model'))
    if not name or not provider:
        raise ValueError('invalid_route_projection')
    result = {'gateway_model': name, 'model_id': _text(info.get('id')) or name,
              'provider_model': provider, 'mode': _text(info.get('mode')),
              'credential_reference': _text(params.get('litellm_credential_name')),
              'billing_basis': _text(info.get('billing_basis')),
              'input_cost_per_token': info.get('input_cost_per_token'),
              'output_cost_per_token': info.get('output_cost_per_token')}
    # Only these adapter-backed, reviewed provider IDs prove JSON support.
    exact = {('openai/' + key): key for key in JSON_MODELS}.get(provider)
    if exact is None:
        result['endpoint_sha256'] = hashlib.sha256(str(params.get('api_base', '')).encode('utf8')).hexdigest()
        result['fallbacks_disabled'] = not any(container.get(key) for container in (row, params, info)
            for key in ('fallbacks', 'context_window_fallbacks', 'content_policy_fallbacks', 'default_fallbacks'))
        result['route_identity_sha256'] = sha(result)
        result.update(capabilities=[], capability_source='unverified', provider_catalog_id=None,
                      entitlement={'allowed': False, 'reason': 'exact_authorization_missing'}, route_verified=False,
                      authorization_status='configured_authorization_missing')
        if (runtime is not None and result['fallbacks_disabled']
                and not provider.rsplit('/', 1)[-1].lower().startswith('mimo-')
                and 'xiaomimimo.com' not in str(params.get('api_base', '')).lower()):
            try:
                from .flow_budget import configured_route_authorization
                proof = configured_route_authorization(runtime, result)
                result.update(capabilities=proof['capabilities'], capability_source=proof['capability_source'],
                              entitlement={'allowed': True, 'reason': 'current_exact_budget_authorization',
                                           'expires_at': min(proof['grant_expires_at'], proof['budget_expires_at'])},
                              authorization=proof, route_verified=True, authorization_status='configured_authorized')
            except Exception:
                pass  # A configured route is visible; absence of proof never authorizes it.
        result['sha256'] = sha(result)
        result['application_access'] = (configured_model_access(runtime, result, request=application_request)
            if runtime is not None and result.get('authorization') else
            {'allowed': False, 'reason': 'application_access_unverified'})
        return result
    capabilities = ['chat', 'json_object'] if exact and result['mode'] == 'chat' else []
    result['capabilities'] = capabilities
    result['capability_source'] = JSON_SOURCE if capabilities else 'unverified'
    result['provider_catalog_id'] = PROVIDER_IDS.get(exact)
    result['entitlement'] = plan_entitlement(exact or '')
    try:
        validate_plan_routes([row], [name], credential_reference=None, require_active=True)
        result['route_verified'] = True
    except Exception:
        result['route_verified'] = False
    result['sha256'] = sha(result)
    # Key grants are live availability, not part of the immutable route identity.
    # Preserve the route fingerprint used by already frozen execution bindings.
    result['application_access'] = (plan_model_access(runtime, name, models=application_models)
        if application_models is not None else {'allowed': False, 'reason': 'application_access_unverified'})
    return result


def public_projection(payload):
    rows = payload.get('data', payload.get('models', []))
    if not isinstance(rows, list) or len(rows) > MAX_MODELS:
        raise ValueError('provider_catalog_exceeds_bound')
    result = []
    for row in rows:
        identifier = _text(row.get('id')) if isinstance(row, dict) else None
        if not identifier:
            continue
        architecture = row.get('architecture', {})
        item = {'provider_catalog_id': identifier}
        if isinstance(architecture, dict):
            for key in ('input_modalities', 'output_modalities'):
                values = architecture.get(key, [])
                item[key] = [x for x in values if _text(x, 32)][:16] if isinstance(values, list) else []
        for key in ('context_length', 'max_output_length'):
            if type(row.get(key)) is int and 0 < row[key] <= 100000000:
                item[key] = row[key]
        parameters = row.get('supported_parameters', [])
        item['supported_parameters'] = [x for x in parameters if _text(x, 64)][:64] if isinstance(parameters, list) else []
        exact = next((name for name, value in PROVIDER_IDS.items() if value == identifier), None)
        item['provider_model'] = 'openai/' + exact if exact else None
        item['gateway_model'] = exact
        item['entitlement'] = plan_entitlement(exact or '')
        item['capabilities'] = ['chat', 'json_object'] if exact else []
        item['capability_source'] = JSON_SOURCE if exact else 'unverified'
        result.append(item)
    return result


def provider_catalog(*, request=request_json, refresh=True):
    """Public unauthenticated metadata only; never a billed inference probe."""
    try:
        if not refresh:
            raise ValueError('explicit_refresh_required')
        rows = public_projection(request(PUBLIC_SOURCE, timeout=10))
        return {'catalog_scope': 'provider_public_models_not_subscription_entitlement',
                'source': PUBLIC_SOURCE, 'observed_at': datetime.now(timezone.utc).isoformat(),
                'stale': False, 'models': rows, 'sha256': sha(rows)}
    except Exception:
        # Reviewed dated source snapshot; clearly stale, and never used as route proof.
        rows = [{'provider_catalog_id': value, 'provider_model': 'openai/' + name,
                 'gateway_model': name,
                 'capabilities': ['chat', 'json_object'] if name in JSON_MODELS else [],
                 'capability_source': JSON_SOURCE if name in JSON_MODELS else 'unverified',
                 'entitlement': plan_entitlement(name)} for name, value in sorted(PUBLIC_IDS.items())]
        return {'catalog_scope': 'provider_public_models_not_subscription_entitlement',
                'source': PUBLIC_SOURCE, 'observed_at': '2026-10-15T15:14:32.707965+00:00',
                'stale': True, 'models': rows, 'sha256': sha(rows)}


def native_catalog(runtime):
    path = Path(runtime.work_root) / 'cli-worker/model-catalog.json'
    try:
        if path.stat().st_size > 262144:
            raise ValueError('native_catalog_exceeds_bound')
        value = json.loads(path.read_text(encoding='utf-8'))
        rows = value.get('models', [])
        if not isinstance(rows, list) or len(rows) > MAX_MODELS:
            raise ValueError('invalid_native_catalog')
        clean = []
        for row in rows:
            slug = _text(row.get('slug', row.get('model_id'))) if isinstance(row, dict) else None
            efforts = row.get('efforts', row.get('reasoning_efforts', [])) if isinstance(row, dict) else []
            if slug and isinstance(efforts, list):
                clean.append({'slug': slug, 'model_id': slug,
                              'efforts': [e for e in efforts if e in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max', 'ultra')],
                              'capabilities': ['native_output_schema']})
        observed = value.get('observed_at')
        age = datetime.now(timezone.utc).timestamp() - datetime.fromisoformat(observed).timestamp()
        cache = value.get('cache_sha256', value.get('cache_hash'))
        if not isinstance(cache, str) or len(cache) != 64:
            raise ValueError('native_catalog_cache_hash_missing')
        return {'catalog_scope': 'native_account_cache', 'source': 'host_account_cache_snapshot',
                'observed_at': observed, 'cache_sha256': cache, 'stale': not 0 <= age <= 300,
                'models': clean, 'sha256': sha(clean)}
    except (OSError, ValueError, TypeError, KeyError):
        return {'catalog_scope': 'native_account_cache', 'source': 'host_account_cache_snapshot',
                'observed_at': None, 'stale': True, 'models': [], 'sha256': sha([])}


def configured_routes(runtime):
    try:
        gateway = admin_gateway(runtime)
        rows = gateway.request('/model/info').get('data', [])
        if not isinstance(rows, list) or len(rows) > MAX_MODELS:
            raise ValueError('route_catalog_exceeds_bound')
        application_models = None
        if any(isinstance(row.get('litellm_params'), dict)
               and row['litellm_params'].get('model') in {'openai/' + name for name in JSON_MODELS}
               for row in rows):
            try:
                application_models = plan_application_models(runtime, actor='model-catalog-plan-access', routes=rows)
            except Exception:
                pass  # Keep routes visible while an application grant is unverified.
        # One invocation may verify multiple routes using the same application
        # key. Reuse only the exact authenticated read, never another key's grant.
        key_reads = {}
        request = getattr(runtime, 'request_json', request_json)
        def application_request(url, **options):
            identity = sha([url, options])
            if identity not in key_reads:
                try:
                    key_reads[identity] = (True, request(url, **options))
                except Exception as exc:
                    key_reads[identity] = (False, exc)
            success, value = key_reads[identity]
            if not success:
                raise value
            return deepcopy(value)
        clean = [route_projection(row, runtime=runtime, application_models=application_models,
                                 application_request=application_request) for row in rows]
        return {'catalog_scope': 'litellm_configured_routes',
                'observed_at': datetime.now(timezone.utc).isoformat(), 'stale': False,
                'models': clean, 'sha256': sha(clean)}
    except Exception:
        return {'catalog_scope': 'litellm_configured_routes', 'observed_at': None,
                'stale': True, 'models': [], 'sha256': sha([])}


def catalog(runtime, *, connection_id=None, refresh=False):
    from .model_bindings import load_config
    config = load_config(runtime)
    if connection_id is not None and connection_id not in config['connections']:
        raise ValueError('unknown_connection')
    result = {'schema_version': 1, 'connections': {}}
    key = str(Path(runtime.work_root).resolve())
    cached = _CACHE.get(key)
    selected = {identifier: connection for identifier, connection in config['connections'].items()
                if connection_id in (None, identifier)}
    routes = public = None
    if any(connection['transport'] == 'litellm' or connection.get('auth_mode') == 'litellm_api' for connection in selected.values()):
        if refresh or cached is None:
            routes = configured_routes(runtime)
            if routes['stale'] and cached:
                routes = deepcopy(cached['routes']); routes['stale'] = True
            public = provider_catalog(refresh=refresh)
        else:
            routes = deepcopy(cached['routes'])
            if routes.get('observed_at'):
                age = datetime.now(timezone.utc).timestamp() - datetime.fromisoformat(routes['observed_at']).timestamp()
                routes['stale'] = routes['stale'] or not 0 <= age <= 300
            public = deepcopy(cached['public'])
        # Shared projections stay unmodified by connection-specific rejection.
        _CACHE[key] = {'routes': deepcopy(routes), 'public': deepcopy(public)}
        result['provider_catalog'] = public
    for identifier, connection in selected.items():
        cli_api = connection.get('auth_mode') == 'litellm_api'
        cli_efforts = connection.get('reasoning_efforts', ['none'])
        output_protocol = connection.get('output_protocol','native_json_schema')
        if cli_api:
            connection = config['connections'][connection['api_connection_id']]
        if connection['transport'] == 'litellm':
            selected_routes = deepcopy(routes)
            selected_routes['models'] = [row for row in selected_routes['models'] if row['credential_reference'] == 'huayang-' + connection['provider_vault_credential_id']]
            for row in selected_routes['models']:
                if ((connection.get('billing_policy') == 'existing_authorized_litellm_route') != bool(row.get('authorization'))
                        or (row.get('authorization') and row['authorization'].get('application_vault_credential_id') != connection['application_vault_credential_id'])):
                    row.update(route_verified=False, entitlement={'allowed': False, 'reason': 'application_authorization_mismatch'},
                               authorization_status='configured_authorization_mismatch',
                               application_access={'allowed': False, 'reason': 'application_authorization_mismatch'})
            if cli_api:
                from .cli_api import responses_capability, schema_observation
                try:
                    compatibility = responses_capability(runtime)
                except Exception:
                    compatibility = {'state': 'responses_unavailable', 'sha256': None}
                for row in selected_routes['models']:
                    row['cli_api'] = dict(compatibility)
                    row['cli_api']['output_protocol']=output_protocol
                    if output_protocol=='validated_json_object' and compatibility.get('sha256'):
                        row['cli_api']['state']='responses_available_json_object_adapter_unverified'
                        native_rejection=schema_observation(runtime,row['gateway_model'],row['sha256'],
                            runtime.url('gateway').rstrip('/')+'/v1',cli_efforts[0])
                        if native_rejection and native_rejection['state']=='responses_json_schema_unsupported':
                            row['cli_api']['native_schema_rejection']=native_rejection
                    actual = schema_observation(runtime,row['gateway_model'],row['sha256'],
                        runtime.url('gateway').rstrip('/')+'/v1', cli_efforts[0],output_protocol)
                    if actual:
                        row['cli_api']['actual_feedback_schema_receipt'] = actual
                        row['cli_api']['state'] = actual['state']
                    row['cli_ready'] = bool(connection['enabled'] and row.get('route_verified')
                        and (not actual or actual['state']!='responses_json_schema_unsupported')
                        and row.get('entitlement', {}).get('allowed')
                        and row.get('application_access', {}).get('allowed')
                        and {'chat', 'json_object'} <= set(row.get('capabilities', []))
                        and compatibility['sha256'])
                    # No account-cache inference about a provider's effort levels.
                    row['efforts'] = list(cli_efforts)
                    row['source'] = 'litellm_configured_route'
            selected_routes['sha256'] = sha(selected_routes['models'])
            result['connections'][identifier] = selected_routes
        else:
            result['connections'][identifier] = native_catalog(runtime)
    return result
