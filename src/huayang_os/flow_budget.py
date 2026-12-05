"""Check explicit current authorization and the actual restricted gateway key."""
import json
import math
import hashlib
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .gateway import request_json
from .flow_state import FlowError
from .credentials import CredentialError
from .mimo_plan import admin_gateway, central_api_key, validate_plan_key, validate_plan_routes

AUTHORIZED_ROUTE_POLICY = 'existing_authorized_litellm_route'


def _approved(value, message='既有路由缺少当前精确授权，保留待办'):
    if not value:
        raise FlowError(message)


def _positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _proof_hash(value):
    from .flow_state import canonical
    return hashlib.sha256(canonical(value).encode('utf8')).hexdigest()


def configured_route_authorization(runtime, route, *, connection=None, role=None, now=None):
    """Read one exact grant and its independent purpose budget, never create one.

    Selection and provider metadata cannot grant spending authority. The maps
    are optional additions to the existing centrally maintained budget file;
    legacy embedding/MiMo amounts never become generic chat authorization.
    """
    now = time.time() if now is None else now
    path = runtime.work_root / 'knowledge-flow/budget.json'
    _approved(path.is_file() and not path.is_symlink() and path.stat().st_size <= 262144)
    policy = json.loads(path.read_text(encoding='utf8'))
    _approved(policy.get('schema_version') == 1 and policy.get('enabled') is True
              and policy.get('phase') in ('validation', 'daily')
              and isinstance(policy.get('authorization_ref'), str) and policy['authorization_ref'].strip()
              and policy.get('model_rates_verified') is True and _positive(policy.get('accounting_cny_per_usd')))
    grants, budgets = policy.get('api_route_authorizations'), policy.get('api_route_budgets')
    _approved(isinstance(grants, dict) and isinstance(budgets, dict) and len(grants) <= 256 and len(budgets) <= 256)
    grant = grants.get(route.get('gateway_model'))
    fields = {'enabled', 'authorization_ref', 'provider_vault_credential_id', 'application_vault_credential_id',
              'provider_model', 'route_sha256', 'capabilities', 'capability_source', 'task_roles', 'budget_item', 'expires_at'}
    _approved(isinstance(grant, dict) and set(grant) == fields and grant['enabled'] is True
              and isinstance(grant['authorization_ref'], str) and 0 < len(grant['authorization_ref'].strip()) <= 512)
    _approved(grant['provider_model'] == route.get('provider_model')
              and route.get('credential_reference') == 'huayang-' + grant['provider_vault_credential_id']
              and grant['route_sha256'] == route.get('route_identity_sha256')
              and all(type(route.get(k)) in (int, float) and math.isfinite(route[k]) and route[k] >= 0
                      for k in ('input_cost_per_token', 'output_cost_per_token')))
    _approved(grant['capabilities'] == ['chat', 'json_object'] and route.get('mode') == 'chat')
    source = urlsplit(grant['capability_source'])
    _approved(source.scheme == 'https' and bool(source.netloc) and not source.username and not source.password
              and len(grant['capability_source']) <= 2048)
    roles = grant['task_roles']
    _approved(isinstance(roles, list) and 0 < len(roles) <= 32 and len(set(roles)) == len(roles)
              and all(isinstance(item, str) and item for item in roles) and (role is None or role in roles))
    _approved(_positive(grant['expires_at']) and grant['expires_at'] > now)
    item = budgets.get(grant['budget_item'])
    budget_fields = {'enabled', 'authorization_ref', 'application_vault_credential_id', 'application_vault_credential_version', 'gateway_models', 'task_roles', 'cap_cny', 'expires_at', 'budget_duration',
                     'automatic_purchase_or_fallback'}
    _approved(isinstance(item, dict) and set(item) == budget_fields and item['enabled'] is True
              and isinstance(item['authorization_ref'], str) and 0 < len(item['authorization_ref'].strip()) <= 512
              and item['automatic_purchase_or_fallback'] is False and _positive(item['cap_cny'])
              and _positive(item['expires_at']) and item['expires_at'] > now
              and isinstance(item['budget_duration'], str) and item['budget_duration'] in ('1d', '7d', '30d'))
    # One purpose cap belongs to one actual scoped key, including after grants
    # are disabled, expire or disappear. Multiple models may share that key.
    _approved(isinstance(item['application_vault_credential_id'], str)
              and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}', item['application_vault_credential_id'])
              and item['application_vault_credential_id'] == grant['application_vault_credential_id'],
              '预算项缺少唯一应用凭证绑定或与路由授权不一致，未读取密钥或调用网关')
    # Vault updates monotonically increment this public version, including
    # same-reference key rotation. A new binding must not inherit a fresh cap.
    version = item['application_vault_credential_version']
    _approved(type(version) is int and version > 0, '预算项缺少已授权的应用凭证版本，未读取密钥或调用网关')
    application = runtime.vault().get(item['application_vault_credential_id'])
    _approved(application.get('id') == item['application_vault_credential_id']
              and type(application.get('version')) is int and application['version'] == version,
              '应用凭证版本与原预算授权不一致，未读取密钥或调用网关')
    models, budget_roles = item['gateway_models'], item['task_roles']
    _approved(isinstance(models, list) and 0 < len(models) <= 256 and len(set(models)) == len(models)
              and all(isinstance(model, str) and model and model != '*' for model in models)
              and route['gateway_model'] in models
              and isinstance(budget_roles, list) and 0 < len(budget_roles) <= 32
              and all(isinstance(value, str) and value for value in budget_roles)
              and set(roles) <= set(budget_roles) and (role is None or role in budget_roles))
    if connection is not None:
        _approved(connection.get('billing_policy') == AUTHORIZED_ROUTE_POLICY
                  and connection.get('provider_vault_credential_id') == grant['provider_vault_credential_id']
                  and connection.get('application_vault_credential_id') == grant['application_vault_credential_id'])
    source_fields = {'policy_authorization_ref': policy['authorization_ref'], 'phase': policy['phase'],
                     'accounting_cny_per_usd': policy['accounting_cny_per_usd'], 'grant': grant, 'budget': item}
    proof = {'schema_version': 1, 'billing_policy': AUTHORIZED_ROUTE_POLICY,
             'gateway_model': route['gateway_model'], 'provider_model': grant['provider_model'],
             'provider_vault_credential_id': grant['provider_vault_credential_id'],
             'application_vault_credential_id': grant['application_vault_credential_id'],
             'application_vault_credential_version': version,
             'route_sha256': grant['route_sha256'], 'capabilities': list(grant['capabilities']),
             'capability_source': grant['capability_source'], 'task_roles': list(roles),
             'authorization_ref': grant['authorization_ref'], 'budget_item': grant['budget_item'],
             'budget_authorization_ref': item['authorization_ref'], 'budget_cap_cny': item['cap_cny'],
             'scoped_models': list(models), 'grant_expires_at': grant['expires_at'],
             'budget_expires_at': item['expires_at'], 'budget_duration': item['budget_duration'],
             'accounting_cny_per_usd': policy['accounting_cny_per_usd'],
             'source_sha256': _proof_hash(source_fields)}
    proof['sha256'] = _proof_hash(proof)
    return proof


def validate_configured_route_proof(proof, *, route, connection, role):
    _approved(isinstance(proof, dict) and proof.get('sha256') == _proof_hash({k: v for k, v in proof.items() if k != 'sha256'}))
    _approved(proof.get('billing_policy') == AUTHORIZED_ROUTE_POLICY
              and proof.get('gateway_model') == route.get('gateway_model')
              and proof.get('provider_model') == route.get('provider_model')
              and proof.get('route_sha256') == route.get('route_identity_sha256')
              and proof.get('provider_vault_credential_id') == connection.get('provider_vault_credential_id')
              and proof.get('application_vault_credential_id') == connection.get('application_vault_credential_id')
              and proof.get('capabilities') == ['chat', 'json_object'] and role in proof.get('task_roles', []))
    return proof


def configured_binding_authorization(runtime, binding):
    route, connection = binding['route_observation'], binding['profile_snapshot']['connection']
    frozen = validate_configured_route_proof(route.get('authorization'), route=route, connection=connection, role=binding['role'])
    current = configured_route_authorization(runtime, route, connection=connection, role=binding['role'])
    _approved(current == frozen, '原请求的精确路由授权或预算已变化，保留原绑定，不重选或扩额')
    return current


def check_configured_route_budget(runtime, binding, *, actor, request=request_json):
    """Enforce the real existing scoped key limit/spend; never update the gateway."""
    proof = configured_binding_authorization(runtime, binding)
    key = central_api_key(runtime, proof['application_vault_credential_id'], actor=actor, binding=binding)
    # The consumer checks the pin before reveal; recheck current authorization
    # before gateway I/O if a concurrent save followed key acquisition.
    configured_binding_authorization(runtime, binding)
    info = request(runtime.url('gateway') + '/key/info', token=key)['info']
    maximum, spend, models = info.get('max_budget'), info.get('spend'), info.get('models')
    _approved(not info.get('blocked') and isinstance(models, list) and len(set(models)) == len(models)
              and set(models) == set(proof['scoped_models']) and proof['gateway_model'] in models
              and _positive(maximum) and maximum * proof['accounting_cny_per_usd'] <= proof['budget_cap_cny'] + 1e-6
              and type(spend) in (int, float) and math.isfinite(spend) and 0 <= spend < maximum,
              '实际网关模型范围、金额上限或用量未核实，未发模型请求')
    _approved(type(info.get('max_parallel_requests')) is int and 1 <= info['max_parallel_requests'] <= 4
              and type(info.get('rpm_limit')) is int and 1 <= info['rpm_limit'] <= 12
              and isinstance(info.get('metadata'), dict)
              and info['metadata'].get('automatic_purchase_or_fallback') is False,
              '实际网关并发或备用路由保护未核实，未发模型请求')
    _approved(info.get('budget_duration') == proof['budget_duration'], '实际网关预算周期与原批准预算项不一致')
    expiry = info.get('expires')
    if expiry is not None:
        try:
            epoch = (float(expiry) if type(expiry) in (int, float)
                     else datetime.fromisoformat(expiry.replace('Z', '+00:00')).timestamp())
            if isinstance(expiry, str):
                _approved(datetime.fromisoformat(expiry.replace('Z', '+00:00')).tzinfo is not None,
                          '实际网关凭证有效期缺少时区，未发模型请求')
        except (ValueError, TypeError, AttributeError):
            raise FlowError('实际网关凭证有效期未核实，未发模型请求') from None
        _approved(math.isfinite(epoch) and epoch > time.time(), '实际网关凭证已过期，未发模型请求')
    return {'state': 'ready', 'authorized_route': proof['gateway_model'], 'budget_item': proof['budget_item'],
            'native_cap_usd': maximum, 'native_spend_usd': spend, 'authorization_sha256': proof['sha256']}


def check_mimo_budget(runtime, *, request=request_json, legacy_model=None):
    """Check only the existing plan; cash embedding allowance is independent.

    Native indexing still uses check_budget before committing a knowledge write.
    This does not buy allowance, select a cash fallback or change any limit.
    """
    policy = json.loads((runtime.work_root / 'knowledge-flow/budget.json').read_text(encoding='utf8'))
    if (policy.get('schema_version') != 1 or policy.get('enabled') is not True
            or not policy.get('authorization_ref') or policy.get('phase') not in ('validation', 'daily')):
        raise FlowError('没有当前有效模型授权，保留待办')
    key = central_api_key(runtime, 'knowledge-plan-access', actor='flow-budget-plan-check')
    plan = request(runtime.url('gateway') + '/key/info', token=key)['info']
    gateway = admin_gateway(runtime, request=request)
    routes = request(runtime.url('gateway') + '/model/info', token=gateway.key)['data']
    try:
        validate_plan_key(plan, routes=routes)
        if legacy_model is not None:
            # Unbound historical sends retain their original exact provider
            # and credential. Configured bindings use their frozen route proof.
            validate_plan_routes(routes, [legacy_model])
            selected = next(row for row in routes if row.get('model_name') == legacy_model)
            if selected['litellm_params'].get('model') != 'openai/' + legacy_model:
                raise CredentialError('Legacy Token Plan provider model changed', 409)
    except CredentialError:
        raise FlowError('MiMo 现有套餐不可用；不购买、不切换现金入口') from None
    return {'phase': policy['phase'], 'mimo': 'existing_token_plan_no_cash_cap',
            'note': '既有套餐；现金向量调用在写入时独立核预算。'}


def private_value(runtime,filename,key):
    values={k:v for line in (runtime.work_root/'config'/filename).read_text(encoding='utf-8-sig').splitlines()
            if line and not line.startswith('#') and '=' in line for k,v in [line.split('=',1)]}
    return values[key]


def check_budget(runtime,*,request=request_json):
    policy=json.loads((runtime.work_root/'knowledge-flow/budget.json').read_text(encoding='utf8'))
    if policy.get('schema_version')!=1 or policy.get('enabled') is not True or not policy.get('authorization_ref') or policy.get('model_rates_verified') is not True:
        raise FlowError('没有当前有效费用授权/计量核验，保留待办，不调用收费模型')
    if policy.get('phase') not in ('validation','daily'):
        raise FlowError('预算阶段无效')
    cap=policy['validation_cap_cny'] if policy['phase']=='validation' else policy['monthly_cap_cny']
    fx=policy['accounting_cny_per_usd']
    def positive(value):
        return type(value) in (int,float) and math.isfinite(value) and value>0
    if not positive(cap) or not positive(fx):
        raise FlowError('预算/记账换算无效')
    key=central_api_key(runtime,'knowledge-cash-access',actor='flow-budget-cash-check')
    info=request(runtime.url('gateway')+'/key/info',token=key)['info']
    maximum,spend=info.get('max_budget'),info.get('spend')
    if (info.get('blocked') or set(info.get('models',[]))!={'qwen3.7-text-embedding'}
            or not positive(maximum) or maximum*fx>cap+1e-6 or type(spend) not in (int,float)
            or not math.isfinite(spend) or spend<0 or spend>=maximum
            or not 1<=info.get('max_parallel_requests',0)<=4 or not 0<info.get('rpm_limit',0)<=12):
        raise FlowError('实际网关费用/模型范围/并发门槛不符或额度用尽，未发模型请求')
    if policy['phase']=='daily' and info.get('budget_duration')!='30d':
        raise FlowError('网关日常预算未按约定的30天周期重置')
    # Check the current routes and accounting, not merely an old installation flag.
    gateway=admin_gateway(runtime,request=request)
    route_rows=request(runtime.url('gateway')+'/model/info',token=gateway.key)['data']
    rows={r['model_name']:r for r in route_rows}
    qwen=rows['qwen3.7-text-embedding']
    rate=qwen['model_info'].get('input_cost_per_token')
    if (type(rate) not in (int,float) or not math.isfinite(rate)
            or abs(rate-(.5/7/1000000))>1e-15):
        raise FlowError('当前向量模型计量单价已变化，保留待办等待核对')
    # A fully native knowledge lane has no MiMo provider dependency. Keep all
    # embedding cash guards above; optional upgrade/API roles retain their own
    # separate model preflight and token-plan checks.
    from .model_bindings import load_config, NATIVE_KNOWLEDGE_ROLES
    from .native_knowledge_queue import EFFORT, MODELS
    config = load_config(runtime)
    def native(role):
        profile = config['profiles'][config['task_bindings'][role]]
        model = config['models'][profile['model_ref']]
        connection = config['connections'][model['connection_id']]
        return (connection.get('enabled') is True and connection.get('transport') == 'codex_cli'
                and connection.get('auth_mode') == 'existing_codex_account'
                and model['model_id'] in MODELS and profile['reasoning_effort'] == EFFORT)
    if all(native(role) for role in NATIVE_KNOWLEDGE_ROLES):
        return {'approved_cap_cny':cap,'native_cap_usd':maximum,'native_spend_usd':spend,
                'phase':policy['phase'],'knowledge_text':'existing_codex_account',
                'note':'仅核当前向量索引现金预算；知识文本走现有本机CLI账户。'}
    mimo=rows['mimo-v2.6-flash']
    if (mimo['litellm_params'].get('api_base')!='https://token-plan-cn.xiaomimimo.com/v1'
            or mimo['model_info'].get('input_cost_per_token')!=0
            or mimo['model_info'].get('output_cost_per_token')!=0):
        raise FlowError('当前模型路由或计量单价已变化，保留待办等待核对')
    mimo_key=central_api_key(runtime,'knowledge-plan-access',actor='flow-budget-plan-check')
    plan=request(runtime.url('gateway')+'/key/info',token=mimo_key)['info']
    try:
        validate_plan_key(plan, routes=route_rows)
    except CredentialError:
        raise FlowError('MiMo 须使用独立的既有 Token Plan 入口；不能与百炼现金上限混用')
    return {'approved_cap_cny':cap,'native_cap_usd':maximum,'native_spend_usd':spend,
            'phase':policy['phase'],'mimo':'existing_token_plan_no_cash_cap',
            'note':'计量为网关估算，不是供应商结算账单；不购买、不自动换模型。'}
