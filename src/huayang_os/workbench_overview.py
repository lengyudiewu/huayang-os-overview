"""Allowlisted status observations. No secrets or configuration are returned."""

from datetime import datetime, timezone
import json
import math
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener

from .gateway import NoRedirect, request_json
from .credentials import CredentialError


SERVICES = ('weknora', 'gateway', 'workbench')
BUDGETS = {'cash_testing': '联调费用', 'cash_monthly': '每月现金费用',
           'gateway': '模型网关额度', 'token_plan': 'Token Plan 额度'}


def observation_time(value, now):
    if not isinstance(value, str) or len(value) > 40:
        return None, False
    try:
        checked = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if checked.tzinfo is None:
            return None, False
        age = (now - checked).total_seconds()
        return value, -5 <= age <= 180
    except ValueError:
        return None, False


def number(value):
    try:
        return value if type(value) in (int, float) and math.isfinite(value) and value >= 0 else None
    except OverflowError:
        return None


def _snapshot(path):
    try:
        raw = b''
        if path:
            with Path(path).open('rb') as snapshot:
                raw = snapshot.read(65537)
        if len(raw) > 65536:
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get('schema_version') != 1:
            return {}
        return data
    except (OSError, ValueError):
        return {}


def read_overview(path, *, now=None):
    now = now or datetime.now(timezone.utc)
    result = {'services': {name: {'status': 'unknown', 'checked_at': None} for name in SERVICES}, 'budgets': []}
    data = _snapshot(path)
    services, budgets = data.get('services', {}), data.get('budgets', [])
    if not isinstance(services, dict) or not isinstance(budgets, list):
        return result
    for name in SERVICES:
        observation = services.get(name, {})
        if not isinstance(observation, dict):
            continue
        checked, fresh = observation_time(observation.get('checked_at'), now)
        state = observation.get('status')
        result['services'][name] = {'status': state if fresh and state in ('online', 'offline') else 'unknown',
                                    'checked_at': checked}
    seen = set()
    for observation in budgets[:20]:
        if not isinstance(observation, dict):
            continue
        identifier, unit = observation.get('id'), observation.get('unit')
        if not isinstance(identifier, str) or identifier not in BUDGETS or identifier in seen or unit not in ('CNY', 'USD', 'tokens'):
            continue
        seen.add(identifier)
        used, limit = number(observation.get('used')), number(observation.get('limit'))
        checked, fresh = observation_time(observation.get('checked_at'), now)
        state = 'unknown'
        if fresh and used is not None and limit is not None:
            state = 'stopped' if used >= limit else ('near_limit' if used >= limit * .8 else 'normal')
        result['budgets'].append({'id': identifier, 'label': BUDGETS[identifier], 'unit': unit,
                                  'used': used, 'limit': limit, 'status': state,
                                  'checked_at': checked, 'fresh': fresh})
    return result


def refresh_cash_budget(result, path, vault, gateway):
    """Read only the known cash key's native accounting, using its audited key."""
    access = _snapshot(path).get('budget_access')
    if not isinstance(access, dict):
        return
    cash = next((budget for budget in result['budgets'] if budget['id'] == 'cash_monthly'), None)
    if cash is None:
        cash = {'id': 'cash_monthly', 'label': BUDGETS['cash_monthly'], 'unit': 'CNY',
                'used': None, 'limit': None, 'checked_at': None}
        result['budgets'].append(cash)
    # A failed current read never leaves a previous successful status looking live.
    cash.update(status='unknown', fresh=False)
    if not any(budget['id'] == 'token_plan' for budget in result['budgets']):
        result['budgets'].append({'id': 'token_plan', 'label': BUDGETS['token_plan'], 'unit': 'tokens',
                                  'used': None, 'limit': None, 'checked_at': None, 'fresh': False, 'status': 'unknown'})
    exchange = number(access.get('exchange_rate_cny_per_usd'))
    approved = number(access.get('approved_cap_cny'))
    identifier = access.get('credential_id')
    if identifier != 'knowledge-cash-access' or not exchange or approved is None:
        return
    try:
        record = vault.get(identifier)
        if record.get('enabled') is not True or record.get('kind') != 'api' or record.get('service') != 'LiteLLM':
            return
        key = vault.reveal(identifier, actor='workbench-budget-overview')
        # The address belongs to the existing Gateway, never to the snapshot.
        response = request_json(gateway.url.rstrip('/') + '/key/info', token=key, timeout=2)
        info = response.get('info') if isinstance(response, dict) else None
        if not isinstance(info, dict):
            return
        spend, limit = number(info.get('spend')), number(info.get('max_budget'))
        blocked = info.get('blocked', False)
        if blocked is None:
            blocked = False  # Native nullable field means no block has been set.
        if spend is None or limit is None or type(blocked) is not bool:
            return
        used, effective = number(spend * exchange), number(min(limit * exchange, approved))
        if used is None or effective is None:
            return
        used, effective = round(used, 8), round(effective, 8)
        state = 'stopped' if blocked or used >= effective else ('near_limit' if used >= effective * .8 else 'normal')
        cash.update(unit='CNY', used=used, limit=effective, approved_limit=approved, status=state,
                    fresh=True, checked_at=datetime.now(timezone.utc).isoformat())
    except (CredentialError, AttributeError, OSError, ValueError, OverflowError):
        # No raw gateway errors, keys, or response metadata leave this boundary.
        return


def probe_health(url):
    """Unauthenticated health endpoint only; no model or credential API calls."""
    try:
        with build_opener(NoRedirect, ProxyHandler({})).open(url, timeout=2) as response:
            state = 'online' if response.status == 200 else 'offline'
    except HTTPError as error:
        state = 'unknown' if error.code in (401, 403, 404) else 'offline'
        error.close()
    except (URLError, OSError, ValueError):
        state = 'offline'
    return {'status': state, 'checked_at': datetime.now(timezone.utc).isoformat()}
