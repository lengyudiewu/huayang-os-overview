"""Explicit MiMo Token Plan route extension; no inference or cash-budget writes."""

from contextlib import nullcontext, contextmanager
import base64
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .credentials import CredentialError
from .gateway import Gateway, request_json

FLASH = 'mimo-v2.6-flash'
PRO = 'mimo-v2.6-pro'
PLAN_MODELS = frozenset((FLASH, PRO, 'mimo-v2.5', 'mimo-v2.5-pro'))
PLAN_URL = 'https://token-plan-cn.xiaomimimo.com/v1'
ENTITLEMENT_SOURCE = 'https://mimo.mi.com/docs/en-US/price/token-plan'
LEGACY_PERSONAL_END = datetime(2026, 10, 21, 2, tzinfo=timezone.utc).timestamp()


def plan_entitlement(model, *, plan='personal', now=None):
    """Dated public entitlement, independent of directory and configured route."""
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    legacy = model in ('mimo-v2.5', 'mimo-v2.5-pro')
    allowed = model in (FLASH, PRO) or (legacy and plan == 'personal' and now < LEGACY_PERSONAL_END)
    return {'model': model, 'allowed': allowed, 'plan': plan,
            'source': ENTITLEMENT_SOURCE, 'source_updated_at': '2026-09-21',
            'observed_at': '2026-10-15T15:14:32.707965+00:00',
            'expires_at': LEGACY_PERSONAL_END if legacy else None,
            'reason': 'expired_or_unproven_entitlement' if not allowed else 'existing_token_plan'}


def _require(value, message):
    if not value:
        raise CredentialError(message, 409)


def validate_plan_provider(record):
    """Public Vault identity must prove the selected secret belongs to this plan.

    Model API records may have no address (Vault's editor clears it); in that
    case the existing exact service identity is required. A present address
    must agree with the fixed Token Plan endpoint, never override it.
    """
    address = record.get('address', '')
    _require(record.get('enabled') is True and record.get('kind') == 'model_api'
             and record.get('usage') != 'coding'
             and record.get('service') == 'Xiaomi MiMo Token Plan'
             and isinstance(address, str), 'Provider does not identify the existing MiMo Token Plan')
    if address:
        try:
            target = urlsplit(address)
            valid = (target.scheme == 'https' and target.hostname == 'token-plan-cn.xiaomimimo.com'
                     and target.port in (None, 443) and target.path.rstrip('/') in ('', '/v1')
                     and not target.username and not target.password and not target.query and not target.fragment)
        except ValueError:
            valid = False
        _require(valid, 'Provider address differs from the existing MiMo Token Plan')


def plan_application_models(runtime, *, actor, routes=None):
    """Read current scoped key grants and existing guards; never perform inference."""
    key = central_api_key(runtime, 'knowledge-plan-access', actor=actor)
    request = getattr(runtime, 'request_json', request_json)
    info = request(runtime.url('gateway') + '/key/info', token=key)['info']
    models = info.get('models')
    if (routes is None and isinstance(models, list) and all(isinstance(model, str) for model in models)
            and not set(models) <= PLAN_MODELS):
        # A key can retain existing, exactly verified route aliases. Only this
        # exceptional scope needs management readback; standard keys do not.
        routes = admin_gateway(runtime).request('/model/info')['data']
    validate_plan_key(info, routes=routes)
    return list(info['models'])


def plan_model_access(runtime, model, *, models=None):
    if models is None:
        try:
            models = plan_application_models(runtime, actor='model-selection-plan-access')
        except Exception:
            return {'allowed': False, 'reason': 'application_access_unverified'}
    allowed = model in models
    return {'allowed': allowed, 'reason': 'application_model_granted' if allowed else 'application_model_not_granted'}


def configured_model_access(runtime, route, *, connection=None, role=None, request=None):
    """Reuse the existing read-only scoped-key budget gate for selection."""
    from .flow_budget import configured_route_authorization, check_configured_route_budget
    try:
        proof = configured_route_authorization(runtime, route, connection=connection, role=role)
        connection = connection or {field: proof[field] for field in
            ('billing_policy', 'provider_vault_credential_id', 'application_vault_credential_id')}
        binding = {'billing_policy': proof['billing_policy'], 'role': role or proof['task_roles'][0],
                   'route_observation': {**route, 'authorization': proof},
                   'profile_snapshot': {'connection': connection}}
        check_configured_route_budget(runtime, binding, actor='model-selection-configured-access',
            request=request or getattr(runtime, 'request_json', request_json))
        return {'allowed': True, 'reason': 'application_model_granted'}
    except Exception:
        return {'allowed': False, 'reason': 'application_access_unverified'}


def central_api_key(runtime, identifier, *, actor, binding=None):
    if binding is not None or identifier not in ('knowledge-plan-access','knowledge-cash-access'):
        from .flow_budget import configured_binding_authorization, AUTHORIZED_ROUTE_POLICY
        _require(isinstance(binding, dict) and binding.get('billing_policy') == AUTHORIZED_ROUTE_POLICY,
                 'Unknown application credential')
        proof = configured_binding_authorization(runtime, binding)
        _require(proof['application_vault_credential_id'] == identifier, 'Application credential differs from exact authorization')
    vault = runtime.vault()
    row = vault.get(identifier)
    address = row.get('address', '')
    _require(row.get('enabled') is True and row.get('kind') == 'api'
             and row.get('service') == 'LiteLLM'
             and (not address or address.rstrip('/') in (runtime.url('gateway'), runtime.url('gateway')+'/v1')),
             'Central application credential is disabled or targets another gateway')
    if binding is not None:
        _require(type(row.get('version')) is int
                 and row['version'] == proof.get('application_vault_credential_version'),
                 'Application credential differs from the approved budget version')
    key = vault.reveal(identifier, actor=actor)
    _require(vault.get(identifier) == row and isinstance(key,str) and bool(key),
             'Central application credential changed or is invalid')
    return key


def admin_gateway(runtime, *, request=None):
    """Use the existing central UI credential through native login, not as an API key.

    The session JWT payload is only a transport envelope. The returned key is
    authenticated by /model/info before it can be used for management.
    """
    if request is None:
        request = getattr(runtime, 'request_json', request_json)
    vault = runtime.vault()
    row = vault.get('litellm-admin')
    target, expected = urlsplit(row.get('address', '')), urlsplit(runtime.url('gateway'))
    _require(row.get('enabled') is True and row.get('kind') == 'application'
             and row.get('service') == 'LiteLLM' and row.get('account')
             and (target.scheme, target.netloc) == (expected.scheme, expected.netloc)
             and target.path.rstrip('/') in ('', '/ui') and not target.query
             and not target.fragment, 'Central model administrator does not match this gateway')
    password = vault.reveal(row['id'], actor='mimo-plan-admin-login')
    _require(vault.get(row['id']) == row, 'Administrator credential changed')
    login = request(runtime.url('gateway') + '/v2/login', method='POST',
                    body={'username': row['account'], 'password': password})
    try:
        token = login['token']
        parts = token.split('.')
        _require(len(parts) == 3, 'Invalid native administrator session')
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) % 4)))
        key = payload['key']
        _require(isinstance(key, str) and bool(key), 'Missing native administrator session key')
    except (KeyError, TypeError, ValueError):
        raise CredentialError('Invalid native administrator session', 502) from None
    request(runtime.url('gateway') + '/model/info', token=key)
    _require(vault.get(row['id']) == row, 'Administrator credential changed')
    return Gateway(runtime.url('gateway'), key, request_fn=request)


def validate_plan_key(info, *, now=None, plan='personal', routes=None):
    # A shared key can retain historical grants after entitlement expires.
    # Validate their safe scope here; the selected model is checked at dispatch.
    models = info.get('models')
    _require(isinstance(models, list) and all(isinstance(m, str) for m in models)
             and len(set(models)) == len(models) and FLASH in models
             and (routes is not None or set(models) <= PLAN_MODELS), 'Unexpected Token Plan model scope')
    if routes is not None:
        validate_plan_routes(routes, models, now=now, plan=plan, credential_reference=None)
    _require(not info.get('blocked') and info.get('max_budget') is None,
             'Token Plan key must remain separate from cash accounting')
    for field, ceiling in [('max_parallel_requests', 4), ('rpm_limit', 12)]:
        value = info.get(field)
        _require(type(value) is int and 0 < value <= ceiling, 'Unexpected Token Plan concurrency/rate guard')
    tpm = info.get('tpm_limit')
    _require(tpm is None or type(tpm) is int and tpm > 0, 'Invalid Token Plan TPM limit')
    metadata = info.get('metadata', {})
    _require(isinstance(metadata, dict) and metadata.get('billing_basis') == 'existing_token_plan'
             and metadata.get('automatic_purchase_or_fallback') is False,
             'Token Plan must forbid automatic purchase and fallback')


def validate_plan_routes(rows, names, *, now=None, plan='personal', credential_reference='huayang-mimo', require_active=False):
    for name in names:
        found = [row for row in rows if row.get('model_name') == name]
        _require(len(found) == 1, 'Token Plan route is missing or ambiguous')
        params, info = found[0].get('litellm_params', {}), found[0].get('model_info', {})
        exact = {('openai/' + model): model for model in PLAN_MODELS}.get(params.get('model'))
        _require(exact is not None, 'Unexpected MiMo model outside the known Token Plan scope')
        _require(credential_reference != 'huayang-mimo' or params.get('model') == 'openai/' + name,
                 'Legacy MiMo route must match the exact named provider model')
        if require_active:
            _require(plan_entitlement(exact, now=now, plan=plan)['allowed'], 'Selected MiMo model entitlement has expired')
        reference = params.get('litellm_credential_name')
        _require(params.get('api_base') == PLAN_URL
                 and isinstance(reference, str) and reference.startswith('huayang-')
                 and (credential_reference is None or reference == credential_reference)
                 and info.get('mode') == 'chat', 'MiMo route is not the existing Token Plan credential')
        _require(all(type(info.get(field)) in (int, float) and info[field] == 0
                     for field in ('input_cost_per_token', 'output_cost_per_token'))
                 and info.get('cache_read_input_token_cost', 0) == 0,
                 'Token Plan route has unexpected cash accounting')
        for container in (found[0], params, info):
            _require(not any(container.get(key) for key in ('fallbacks', 'context_window_fallbacks',
                         'content_policy_fallbacks', 'default_fallbacks')),
                     'MiMo route must not configure fallback')


def ensure_api_route(runtime, connection_id, provider_model, gateway_model, actor, *, legacy_default=False, expected_application_key=None, mutation_guard=None, expected_connection_sha256=None):
    """Explicit route admission through the existing native management API.

    Persist intent before mutation. An uncertain reply is reconciled by exact
    readback on the next call; absent readback is never permission to repeat it.
    """
    import re
    import time
    from pathlib import Path
    from .locking import file_lock
    from .cli_executor import save_json
    from .model_bindings import load_config, canonical_sha256, configuration_path, _hash
    def rejected(intent, endpoint):
        receipt = intent.get('rejection', {}) if intent else {}
        return bool(intent and intent.get('state') == 'rejected'
                    and receipt.get('endpoint') == endpoint and type(receipt.get('status')) is int
                    and receipt['status'] in (403, 422))

    def successor(intent, fields):
        if intent is None:
            return {**fields, 'attempt': 1}
        # Keep every original receipt, without recursively copying history.
        return {**fields, 'attempt': intent.get('attempt', 1) + 1,
                'previous_attempts': [*intent.get('previous_attempts', []),
                    {key: value for key, value in intent.items() if key != 'previous_attempts'}]}

    def post(endpoint, payload, intent_path, intent, record):
        try:
            return gateway.request(endpoint, method='POST', body=payload)
        except CredentialError as error:
            # request_json preserves a native HTTP status in CredentialError;
            # connection failures are 503. Never classify an absent reply.
            if type(error.status) is int and error.status in (403, 422):
                receipt = {'endpoint': endpoint, 'status': error.status}
                intent.update(state='rejected', rejection=receipt, rejected_at=time.time())
                save_json(intent_path, intent)
                record.update(state='rejected', rejection=receipt, rejected_at=time.time())
                save_json(path, record)
            raise

    def submitted_record(record):
        if any(rejected(record, stage) for stage in ('/credentials', '/model/new', '/key/update')):
            record = successor(record, {key: value for key, value in record.items()
                if key not in ('previous_attempts', 'rejection', 'rejected_at', 'confirmed_at', 'attempt')})
        record['state'] = 'submitted'
        return record
    _require(isinstance(actor, str) and 0 < len(actor) <= 200, 'Route actor is required')
    _require(type(legacy_default) is bool, 'Invalid legacy route policy')
    _require(mutation_guard is None or callable(mutation_guard), 'Invalid route mutation guard')
    config = load_config(runtime)
    connection = config['connections'].get(connection_id)
    _require(expected_connection_sha256 is None or _hash(expected_connection_sha256), 'Invalid expected connection identity')
    # Direct CLI/legacy callers capture their initial connection; the public UI
    # must supply the fingerprint of the connection it actually displayed.
    expected_connection_sha256 = expected_connection_sha256 or canonical_sha256(connection)
    _require(canonical_sha256(connection) == expected_connection_sha256, 'Selected connection changed; reload before route admission')
    @contextmanager
    def connection_guard():
        # Keep HTTP outside this settings lock, matching save/freeze ordering.
        with file_lock(configuration_path(runtime).with_suffix('.lock')):
            current = load_config(runtime)['connections'].get(connection_id)
            _require(canonical_sha256(current) == expected_connection_sha256,
                     'Selected connection changed; reload before route admission')
            _require(vault.get(application_id) == application,
                     'Selected application credential changed; retain its original intent')
            with (mutation_guard() if mutation_guard is not None else nullcontext()):
                yield
    _require(isinstance(connection, dict) and connection.get('enabled') is True
             and connection.get('transport') == 'litellm'
             and connection.get('billing_policy') == 'existing_mimo_token_plan', 'Token Plan connection is unavailable')
    _require(not legacy_default or (connection_id == 'mimo-token-plan'
             and connection['provider_vault_credential_id'] == 'mimo'
             and connection['application_vault_credential_id'] == 'knowledge-plan-access'),
             'Legacy Pro management requires the exact central MiMo connection')
    exact = {('openai/' + name): name for name in PLAN_MODELS}.get(provider_model)
    _require(exact and plan_entitlement(exact)['allowed'], 'Provider model has no current Token Plan entitlement')
    _require(isinstance(gateway_model, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}', gateway_model), 'Invalid gateway group name')
    _require(gateway_model == exact, 'New Token Plan routes must use the exact standard provider model name')
    provider_id = connection['provider_vault_credential_id']
    _require(exact not in ('mimo-v2.5', 'mimo-v2.5-pro') or provider_id == 'mimo',
             'Personal plan tier is unverified for this other provider reference')
    vault = runtime.vault(); provider = vault.get(provider_id)
    validate_plan_provider(provider)
    reference = 'huayang-' + provider_id
    gateway = admin_gateway(runtime)
    application_id = connection['application_vault_credential_id']
    application = vault.get(application_id)
    _require(type(application.get('version')) is int and application['version'] > 0,
             'Selected application credential version is unavailable')
    key = central_api_key(runtime, application_id, actor=actor)
    _require(vault.get(application_id) == application,
             'Selected application credential changed during key selection')
    _require(not legacy_default or (isinstance(expected_application_key, str) and bool(expected_application_key)),
             'Legacy management requires the original selected application key')
    _require(expected_application_key is None or key == expected_application_key,
             'Application key changed before the shared route transaction')
    identity = {'connection_id': connection_id, 'provider_model': provider_model,
                'gateway_model': gateway_model, 'credential_reference': reference}
    path = Path(runtime.work_root) / 'config/model-route-intents' / (canonical_sha256(identity) + '.json')
    path.parent.mkdir(parents=True, exist_ok=True)
    key_identity = {'application_vault_credential_id': connection['application_vault_credential_id']}
    key_path = path.parent / ('key-' + canonical_sha256(key_identity) + '.json')
    credential_identity = {'credential_reference': reference, 'provider_vault_credential_id': provider_id,
                           'vault_version': provider['version']}
    credential_path = path.parent / ('credential-' + canonical_sha256(reference) + '.json')
    model_identity = {'gateway_model': gateway_model, 'provider_model': provider_model,
                      'credential_reference': reference}
    model_path = path.parent / ('model-' + canonical_sha256(gateway_model) + '.json')
    # Native key/update replaces the entire model list. Different routes using
    # this key share one management transaction; ordinary inference never takes it.
    with (file_lock(key_path.with_suffix('.lock')), file_lock(credential_path.with_suffix('.lock')),
          file_lock(model_path.with_suffix('.lock')), file_lock(path.with_suffix('.lock'))):
        prior = json.loads(path.read_text(encoding='utf8')) if path.exists() else None
        _require(prior is None or prior.get('identity') == identity, 'Route intent identity changed')
        credential_intent = json.loads(credential_path.read_text(encoding='utf8')) if credential_path.exists() else None
        model_intent = json.loads(model_path.read_text(encoding='utf8')) if model_path.exists() else None
        if credential_intent:
            original_identity = credential_intent.get('identity', {})
            _require(all(original_identity.get(field) == credential_identity[field]
                         for field in ('credential_reference', 'provider_vault_credential_id')),
                     'Original provider projection identity changed')
            _require(credential_intent.get('state') == 'confirmed' or original_identity == credential_identity
                     or rejected(credential_intent, '/credentials'),
                     'Original provider projection changed; use credential center reconciliation')
        _require(model_intent is None or model_intent.get('identity') == model_identity
                 or rejected(model_intent, '/model/new'),
                 'Original model creation belongs to another provider binding; retain its receipt')
        before = request_json(gateway.url + '/key/info', token=key)['info']
        rows = gateway.request('/model/info')['data']
        validate_plan_key(before, routes=rows)
        if legacy_default:
            validate_plan_key(before)
            validate_plan_routes(rows, before['models'])
        guards = ('max_budget', 'max_parallel_requests', 'rpm_limit', 'tpm_limit', 'blocked', 'metadata', 'budget_duration')
        shared = json.loads(key_path.read_text(encoding='utf8')) if key_path.exists() else None
        _require(shared is None or shared.get('identity') == key_identity, 'Scoped key intent identity changed')
        if shared and shared.get('state') == 'submitted':
            _require(type(shared.get('application_vault_credential_version')) is int
                     and shared['application_vault_credential_version'] == application['version'],
                     'Original shared key credential version is unknown or changed; retain its receipt')
            _require(before['models'] == shared['wanted_models'] and
                     canonical_sha256({field: before.get(field) for field in guards}) == shared['guards_sha256'],
                     'Original shared key update is unknown; another route cannot overwrite its model list')
            with connection_guard():
                shared.update(state='confirmed', confirmed_at=time.time()); save_json(key_path, shared)
        if prior and 'original_guards' in prior:
            _require({field: before.get(field) for field in guards} == prior['original_guards'],
                     'Original management guards changed; retain the original intent')
        candidates = [row for row in rows if row.get('model_name') == gateway_model]
        _require(len(candidates) <= 1, 'Route group is ambiguous')
        if candidates:
            validate_plan_routes(rows, [gateway_model], credential_reference=reference, require_active=True)
            _require(candidates[0]['litellm_params']['model'] == provider_model, 'Existing route differs; it was not overwritten')
        elif ((model_intent or (prior and prior.get('route_intent')))
              and not rejected(model_intent, '/model/new')):
            raise CredentialError('Original route management reply is unknown; absent readback does not authorize resend', 409)
        record = prior or {'schema_version': 1, 'identity': identity, 'actor': actor, 'created_at': time.time(),
                           'original_guards': {field: before.get(field) for field in guards}}
        # Match the route's original Key attempt even when the selected Key
        # already grants this model. Another version cannot resolve its flag.
        original_key_attempts = [attempt for attempt in
            ([*shared.get('previous_attempts', []), shared] if shared else [])
            if attempt.get('route_identity') == identity and
                ('key_application_vault_credential_version' not in record or
                 (type(record['key_application_vault_credential_version']) is int and
                  type(attempt.get('application_vault_credential_version')) is int and
                  attempt.get('application_vault_credential_version') == record['key_application_vault_credential_version']))]
        _require(not record.get('key_intent') or
                 (original_key_attempts and (rejected(original_key_attempts[-1], '/key/update')
                                            or (original_key_attempts[-1].get('state') == 'confirmed'
                                                and ('key_application_vault_credential_version' in record
                                                     or record.get('state') == 'confirmed')))),
                 'Original key update is unknown; inspect its original receipt')
        credentials = gateway.request('/credentials').get('credentials', [])
        existing = [row for row in credentials if row.get('credential_name') == reference]
        _require(len(existing) <= 1 and (not existing or existing[0].get('credential_info', {}).get('managed_by') == 'huayang-os'),
                 'Reusable provider credential is ambiguous or unmanaged')
        if not existing:
            _require((credential_intent is None and not record.get('credential_intent'))
                     or (rejected(credential_intent, '/credentials')
                         and credential_intent.get('identity') == credential_identity),
                     'Original credential projection reply is unknown; retain its intent')
            # Authorization linearizes this exact persistent intent; HTTP stays outside.
            with connection_guard():
                record = submitted_record(record)
                record['credential_intent'] = True; save_json(path, record)
                # Same non-secret reference projection as Gateway.sync, selected row
                # only. The existing Vault resolver supplies secrets at consumption.
                payload = {'credential_name': reference, 'credential_values': {'api_key': 'huayang-vault:' + provider_id},
                           'credential_info': {'custom_llm_provider': 'openai', 'managed_by': 'huayang-os',
                                               'description': provider.get('name', provider_id), 'vault_version': provider['version']}}
                credential_intent = successor(credential_intent,
                    {'identity': credential_identity, 'state': 'submitted', 'created_at': time.time()})
                save_json(credential_path, credential_intent)
            post('/credentials', payload, credential_path, credential_intent, record)
            existing = [row for row in gateway.request('/credentials').get('credentials', []) if row.get('credential_name') == reference]
            _require(len(existing) == 1 and existing[0].get('credential_info', {}).get('managed_by') == 'huayang-os',
                     'Selected provider projection was not confirmed')
        _require(existing[0].get('credential_info', {}).get('vault_version') == provider['version'],
                 'Selected provider credential version differs; use the existing credential center sync')
        if credential_intent and (credential_intent.get('state') == 'submitted' or credential_intent['identity'] != credential_identity):
            if rejected(credential_intent, '/credentials'):
                # A changed Vault version must already have its exact managed
                # center projection. Keep the rejected request under its old identity.
                with connection_guard():
                    credential_intent = successor(credential_intent, {'identity': credential_identity,
                        'state': 'confirmed', 'created_at': time.time(), 'confirmed_at': time.time()})
                    save_json(credential_path, credential_intent)
            else:
                credential_intent.update(identity=credential_identity, state='confirmed', confirmed_at=time.time())
                save_json(credential_path, credential_intent)
        if not candidates:
            # Authorization linearizes this exact persistent intent; HTTP stays outside.
            with connection_guard():
                record = submitted_record(record)
                record['route_intent'] = True; save_json(path, record)
                model_intent = successor(model_intent,
                    {'identity': model_identity, 'state': 'submitted', 'created_at': time.time()})
                save_json(model_path, model_intent)
            post('/model/new', {'model_name': gateway_model,
                'litellm_params': {'model': provider_model, 'api_base': PLAN_URL, 'litellm_credential_name': reference},
                'model_info': {'mode': 'chat', 'input_cost_per_token': 0, 'output_cost_per_token': 0,
                    'cache_read_input_token_cost': 0, 'billing_basis': 'existing_token_plan'}}, model_path, model_intent, record)
            rows = gateway.request('/model/info')['data']
            validate_plan_routes(rows, [gateway_model], credential_reference=reference, require_active=True)
            created = [row for row in rows if row.get('model_name') == gateway_model]
            _require(len(created) == 1 and created[0]['litellm_params']['model'] == provider_model,
                     'Created route differs; retain the original intent without granting key access')
        if model_intent and model_intent.get('state') == 'submitted':
            model_intent.update(state='confirmed', confirmed_at=time.time())
            save_json(model_path, model_intent)
        wanted = [*before['models'], *([] if gateway_model in before['models'] else [gateway_model])]
        current = request_json(gateway.url + '/key/info', token=key)['info']
        if gateway_model not in current['models']:
            _require(current == before, 'Scoped key changed during route admission')
            # Authorization linearizes this exact persistent intent; HTTP stays outside.
            with connection_guard():
                record = submitted_record(record)
                record['key_application_vault_credential_version'] = application['version']
                record['key_intent'] = True; record['key_before_hash'] = canonical_sha256(before); save_json(path, record)
                shared = successor(shared, {'schema_version': 1, 'identity': key_identity, 'route_identity': identity,
                          'application_vault_credential_version': application['version'],
                          'state': 'submitted', 'wanted_models': wanted, 'created_at': time.time(),
                          'guards_sha256': canonical_sha256({field: before.get(field) for field in guards})})
                save_json(key_path, shared)
            post('/key/update', {'key': key, 'models': wanted}, key_path, shared, record)
            current = request_json(gateway.url + '/key/info', token=key)['info']
        validate_plan_key(current, routes=rows)
        _require(current['models'] == wanted, 'Exact ordered scoped key grants were not confirmed')
        _require(all(current.get(field) == before.get(field) for field in guards), 'Token Plan limits changed unexpectedly')
        if shared and shared.get('state') == 'submitted':
            _require(type(shared.get('application_vault_credential_version')) is int
                     and shared['application_vault_credential_version'] == application['version'],
                     'Original shared key credential version is unknown or changed; retain its receipt')
            _require(current['models'] == shared['wanted_models'], 'Original shared key grant was not confirmed')
            with connection_guard():
                shared.update(state='confirmed', confirmed_at=time.time()); save_json(key_path, shared)
        record = submitted_record(record)
        record['state'] = 'confirmed'; record['confirmed_at'] = time.time()
        if prior is None and not any(record.get(field) for field in ('credential_intent', 'route_intent', 'key_intent')):
            with connection_guard():save_json(path, record)
        else:save_json(path, record)
        return {'state': 'confirmed', **identity, 'provider_requests': 0, 'models': current['models']}


def inspect_plan(gateway, key):
    info = request_json(gateway.url + '/key/info', token=key)['info']
    rows = gateway.request('/model/info')['data']
    validate_plan_key(info)
    validate_plan_routes(rows, info['models'])
    return info, rows


def extend_pro(gateway, key, *, request=None, runtime=None):
    """Extend the legacy central key through the existing shared transaction."""
    _require(runtime is not None and request is None,
             'Legacy management requires its runtime and the shared native transaction')
    _require(gateway.url == runtime.url('gateway'), 'Legacy management gateway differs')
    _require(key == central_api_key(runtime, 'knowledge-plan-access', actor='mimo-plan-configuration'),
             'Legacy management key differs from the central application reference')
    result = ensure_api_route(runtime, 'mimo-token-plan', 'openai/' + PRO, PRO,
                              'mimo-plan-configuration', legacy_default=True, expected_application_key=key)
    info, _ = inspect_plan(gateway, key)
    return {'models': result['models'], 'provider_requests': 0,
            'max_parallel_requests': info['max_parallel_requests'], 'rpm_limit': info['rpm_limit'],
            'tpm_limit': info.get('tpm_limit'), 'max_budget': info.get('max_budget')}
