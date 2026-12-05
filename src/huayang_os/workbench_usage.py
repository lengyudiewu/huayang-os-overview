"""Read-only, bounded LiteLLM usage summaries; display costs never alter budgets."""

from datetime import date, datetime, time, timedelta, timezone
import json
import math
from pathlib import Path
import time as clock
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode, urlsplit

from .credentials import CredentialError


# Shanghai has no DST in the supported calendar window; avoid an OS tzdata dependency.
SHANGHAI = timezone(timedelta(hours=8), 'Asia/Shanghai')
PAGE_SIZE = 25  # Native metadata can be large even on the lightweight v2 endpoint.
MAX_PAGES = 500
MAX_SECONDS = 12


def _usage_pages(gateway, params, deadline):
    """Read a fixed-time window in ordered batches, retaining all checks."""
    first = gateway.request('/spend/logs/v2?' + urlencode(params | {'page':1}))
    yield 1,first
    pages = first['total_pages']  # The caller validates before requesting more.
    with ThreadPoolExecutor(max_workers=4) as pool:
        for start_page in range(2,pages+1,4):
            if clock.monotonic() >= deadline:
                raise ValueError()
            pending = [(page,pool.submit(gateway.request,
                '/spend/logs/v2?' + urlencode(params | {'page':page})))
                for page in range(start_page,min(start_page+4,pages+1))]
            for page,future in pending:
                response = future.result()
                if clock.monotonic() >= deadline:
                    raise ValueError()
                yield page,response


def usage_window(period='30d', start=None, end=None, *, now=None):
    now = (now or datetime.now(timezone.utc)).astimezone(SHANGHAI).replace(microsecond=0)
    today = now.date()
    if period in ('today', '7d', '30d'):
        days = {'today': 1, '7d': 7, '30d': 30}[period]
        first = today - timedelta(days=days-1)
        return datetime.combine(first, time.min, SHANGHAI), now
    if period != 'custom':
        raise CredentialError('时间范围无效', 400)
    try:
        if not isinstance(start, str) or not isinstance(end, str) or len(start) != 10 or len(end) != 10:
            raise ValueError()
        first, last = date.fromisoformat(start), date.fromisoformat(end)
        if first > last or last > today or (last-first).days >= 366:
            raise ValueError()
        stop = datetime.combine(last+timedelta(days=1), time.min, SHANGHAI)
        return datetime.combine(first, time.min, SHANGHAI), min(stop, now)
    except (ValueError, OverflowError):
        raise CredentialError('请选择有效日期，最多一年，结束日期不得晚于今天', 400) from None


def _number(value):
    return value if type(value) in (int, float) and math.isfinite(value) and value >= 0 else None


def _tokens(value):
    return value if type(value) is int and value >= 0 else None


class _UnconfirmedFailureUsage(ValueError):
    """Recognized failure log whose provider consumption is not established."""


def _usage(row):
    meta = row.get('metadata')
    if meta is None:
        meta = {}
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except (ValueError, TypeError):
            raise ValueError('Invalid usage metadata') from None
    if not isinstance(meta, dict):
        raise ValueError('Invalid usage metadata')
    usage = meta.get('usage_object') if isinstance(meta, dict) else None
    if usage is not None and not isinstance(usage, dict):
        raise ValueError('Invalid provider usage')
    usage = usage if isinstance(usage, dict) else {}
    # Failure logs may contain estimated prompt size. Only provider-reported usage
    # establishes consumed tokens for those rows, never the estimated prompt size.
    source = usage if row.get('status') == 'failure' and usage else row
    inp, out = _tokens(source.get('prompt_tokens')), _tokens(source.get('completion_tokens'))
    if inp is None or out is None:
        raise ValueError('Incomplete token accounting')
    if row.get('status') == 'failure' and not usage:
        raise _UnconfirmedFailureUsage('Unconfirmed failure usage')
    details = usage.get('prompt_tokens_details')
    details = details if isinstance(details, dict) else {}
    cached = _tokens(details.get('cached_tokens'))
    if cached is None:
        cached = _tokens(usage.get('cache_read_input_tokens'))
    written = _tokens(usage.get('cache_creation_input_tokens'))
    if written is None:
        written = _tokens(details.get('cache_creation_tokens'))
    if inp == 0:
        cached, written = 0, 0
    if cached is not None and cached > inp:
        cached = None
    if written is not None and written > inp:
        written = None
    return inp, out, cached, written


def _effective_key(row):
    name = row.get('model')
    if not isinstance(name, str):
        return None
    try:
        host = urlsplit(row.get('api_base') or '').hostname
    except ValueError:
        return None
    return host + '|' + name.removeprefix('openai/') if host else None


def _price(row, inp, out, cached, written, prices):
    spend = _number(row.get('spend'))
    exchange = _number(prices.get('exchange_rate_cny_per_usd'))
    if inp + out == 0:
        if spend is not None and spend > 0:
            return spend * exchange if exchange else None
        return 0.0
    effective = prices.get('effective_rates', {})
    key = _effective_key(row)
    if key in effective:
        rate = effective[key]
        a, b, c, d = (_number(rate.get(name)) for name in ('input', 'output', 'cache_read', 'cache_write'))
        if a is None or b is None or rate.get('currency') not in ('CNY', 'USD'):
            return None
        if cached is None:
            if c != a:
                return None
            cached = 0
        if cached and c is None:
            return None
        if d is not None and written is None:
            return None
        written = written or 0
        if written and d is None or cached + written > inp:
            return None
        value = ((inp-cached-written)*a + out*b + cached*(c or 0) + written*(d or 0)) / 1_000_000
        return value if rate['currency'] == 'CNY' else value * exchange if exchange else None
    model = row.get('model', '')
    model = model.removeprefix('openai/') if isinstance(model, str) else ''
    try:
        host = urlsplit(row.get('api_base') or '').hostname
    except ValueError:
        host = None
    rate = prices.get('cny_per_million', {}).get(model)
    if host in prices.get('mimo_hosts', []) and rate is not None:
        if cached is None:
            return None
        values = [_number(rate.get(k)) for k in ('input', 'output', 'cache_read')]
        if any(v is None for v in values):
            return None
        a, b, c = values
        return ((inp-cached)*a + out*b + cached*c) / 1_000_000
    # Other providers' historical native costs already include their cache/tier
    # rules. Zero is ambiguous (e.g. plans or missing pricing), never assumed free.
    if spend is not None and spend > 0 and exchange is not None and exchange > 0:
        return spend * exchange
    return None


def _native_price(row, inp, out, cached, models, exchange):
    """Use explicit positive native token rates for otherwise unpriced current models.

    Complex service/tier pricing stays unknown rather than silently using a flat rate.
    Historical nonzero recorded costs above retain their original native calculation.
    """
    if not exchange:
        return None
    matches = []
    for model in models:
        info, params = model.get('model_info') or {}, model.get('litellm_params') or {}
        if not isinstance(info, dict) or not isinstance(params, dict):
            continue
        identifier = row.get('model_id')
        if identifier:
            matched = info.get('id') == identifier
        else:
            matched = (params.get('model') == row.get('model') and
                       (params.get('api_base') or '').rstrip('/') == (row.get('api_base') or '').rstrip('/'))
        if matched:
            matches.append(info)
    if len(matches) != 1:
        return None
    info = matches[0]
    allowed = {'input_cost_per_token', 'output_cost_per_token', 'cache_read_input_token_cost'}
    if any('cost' in k and k not in allowed and v not in (None, 0) for k, v in info.items()):
        return None
    a, b, c = (_number(info.get(k)) for k in ('input_cost_per_token', 'output_cost_per_token', 'cache_read_input_token_cost'))
    if a is None or b is None or a+b <= 0:
        return None
    if cached is None:
        if info.get('mode') != 'embedding' and c != a:
            return None
        cached = 0
    if cached and c is None:
        return None
    return ((inp-cached)*a + out*b + cached*(c or 0)) * exchange


def _new_totals():
    return {'input_tokens': 0, 'output_tokens': 0, 'cache_read_tokens': 0,
            'cache_write_tokens': 0, 'request_count': 0, 'unconfirmed_requests': 0, 'unpriced_requests': 0,
            '_priced': 0, '_cost': 0.0}


def _add_totals(totals, entry):
    totals['request_count'] += 1
    if entry['usage'] is None:
        totals['unconfirmed_requests'] += 1
        return
    inp, out, cached, written = entry['usage']
    totals['input_tokens'] += inp
    totals['output_tokens'] += out
    for key, value in (('cache_read_tokens', cached), ('cache_write_tokens', written)):
        if value is None:
            totals[key] = None
        elif totals[key] is not None:
            totals[key] += value
    if entry['estimate'] is None:
        totals['unpriced_requests'] += 1
    else:
        totals['_priced'] += 1
        totals['_cost'] += entry['estimate']


def _finish_totals(totals):
    result = {k: v for k, v in totals.items() if not k.startswith('_')}
    unpriced, priced = totals['unpriced_requests'], totals['_priced']
    unconfirmed = totals['unconfirmed_requests']
    unknown_only = unconfirmed > 0 and unconfirmed == totals['request_count']
    result.update(status='partial' if unpriced or unconfirmed else 'ok',
                  coverage_status='unconfirmed' if unknown_only else 'partial' if unconfirmed else 'complete',
                  total_tokens=totals['input_tokens'] + totals['output_tokens'],
                  estimated_cost_cny=totals['_cost'] if priced or not totals['request_count'] else None,
                  pricing_status=('partial' if priced else 'unpriced') if unpriced else 'complete')
    if unknown_only:
        for key in ('input_tokens', 'output_tokens', 'total_tokens', 'cache_read_tokens',
                    'cache_write_tokens', 'estimated_cost_cny'):
            result[key] = None
        result['pricing_status'] = 'unknown'
    return result


def _analysis(entries, first, last_day):
    totals, days, models = _new_totals(), {}, {}
    day = first
    while day.date() <= last_day:
        days[day.date().isoformat()] = _new_totals()
        day += timedelta(days=1)
    for entry in entries:
        group = models.setdefault(entry['model'], {'totals': _new_totals(), 'days': {}})
        model_day = group['days'].setdefault(entry['date'], _new_totals())
        for target in (totals, days[entry['date']], group['totals'], model_day):
            _add_totals(target, entry)
    result = _finish_totals(totals)
    result['daily'] = [dict(date=day, **_finish_totals(values)) for day, values in sorted(days.items())]
    result['models'] = [dict(model=name, **_finish_totals(group['totals']),
                            daily=[dict(date=day, **_finish_totals(values))
                                   for day, values in sorted(group['days'].items())])
                        for name, group in sorted(models.items(), key=lambda item: (-item[1]['totals']['request_count'], item[0]))]
    return result


def read_usage(gateway, period='30d', start=None, end=None, *, now=None, prices=None):
    first, stop = usage_window(period, start, end, now=now)
    result = {'status': 'unavailable', 'period': period, 'start': first.isoformat(),
              'end': stop.isoformat(), 'timezone': 'Asia/Shanghai',
              'checked_at': datetime.now(timezone.utc).isoformat(), 'total_tokens': None,
              'input_tokens': None, 'output_tokens': None, 'cache_read_tokens': None,
              'cache_write_tokens': None, 'estimated_cost_cny': None,
              'pricing_status': 'unknown', 'unpriced_requests': 0, 'request_count': None,
              'daily': None, 'models': None}
    try:
        if prices is None:
            with Path(__file__).with_name('usage_prices.json').open(encoding='utf-8') as f:
                prices = json.loads(f.read(32769))
        if prices.get('schema_version') != 1:
            raise ValueError()
        deadline = clock.monotonic() + MAX_SECONDS
        params = {'start_date': first.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                  # Native API uses an inclusive end. Recheck each row below.
                  'end_date': stop.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                  'page_size': PAGE_SIZE, 'exclude_internal_health_checks': 'true',
                  'sort_by': 'startTime', 'sort_order': 'asc'}
        seen, expected = set(), None
        entries, missing = [], []
        for page,response in _usage_pages(gateway,params,deadline):
            if clock.monotonic() >= deadline:
                raise ValueError()
            data = response.get('data')
            total, pages = response.get('total'), response.get('total_pages')
            if (not isinstance(data, list) or type(total) is not int or total < 0 or
                type(pages) is not int or pages < 0 or response.get('total_is_capped') is not False or
                response.get('page') != page or response.get('page_size') != PAGE_SIZE or
                pages != math.ceil(total/PAGE_SIZE) or pages > MAX_PAGES):
                raise ValueError()
            if expected is None:
                expected = total
            if total != expected or len(data) != min(PAGE_SIZE, max(0, total-(page-1)*PAGE_SIZE)):
                raise ValueError()
            for row in data:
                identifier = row.get('request_id')
                if not isinstance(identifier, str) or not identifier or identifier in seen:
                    raise ValueError()
                seen.add(identifier)
                timestamp = datetime.fromisoformat(row['startTime'].replace('Z', '+00:00'))
                if timestamp.tzinfo is None:
                    raise ValueError()
                if not first <= timestamp < stop:
                    continue
                try:
                    usage = _usage(row)
                except _UnconfirmedFailureUsage:
                    usage = None
                name = row.get('model')
                name = name.removeprefix('openai/') if isinstance(name, str) else ''
                if len(name) > 2000:
                    raise ValueError()
                estimate = _price(row, *usage, prices) if usage is not None else None
                entry = {'model': name or '未识别模型',
                         'date': timestamp.astimezone(SHANGHAI).date().isoformat(),
                         'usage': usage, 'estimate': None}
                entries.append(entry)
                if usage is None:
                    continue  # Keep the request count, never invent consumption or price.
                if estimate is None or not math.isfinite(estimate):
                    if _effective_key(row) not in prices.get('effective_rates', {}):
                        missing.append(({key: row.get(key) for key in ('model', 'model_id', 'api_base')}, entry))
                else:
                    entry['estimate'] = estimate
            if page >= pages:
                break
        if len(seen) != expected:
            raise ValueError()
        if missing and clock.monotonic() < deadline:
            try:
                models = gateway.request('/model/info').get('data', [])
                if isinstance(models, list):
                    exchange = _number(prices.get('exchange_rate_cny_per_usd'))
                    for item, entry in missing:
                        inp, out, cached, _ = entry['usage']
                        estimate = _native_price(item, inp, out, cached, models, exchange)
                        if estimate is not None and math.isfinite(estimate):
                            entry['estimate'] = estimate
            except (CredentialError, ValueError, AttributeError, TypeError):
                pass  # Tokens remain valid when the independent price lookup fails.
        last_day = date.fromisoformat(end) if period == 'custom' else stop.date()
        result.update(_analysis(entries, first, last_day))
    except (CredentialError, OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        result['note'] = '用量暂不可用，请稍后重试或缩小时间范围。'
    return result
