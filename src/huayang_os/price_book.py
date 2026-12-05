"""Public API display price book. Never changes gateway accounting or routes."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from html.parser import HTMLParser
import math
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import uuid

from .credentials import CredentialError

MODELS_URL = 'https://models.dev/api.json'
MIMO_URL = 'https://mimo.mi.com/docs/zh-CN/price/pay-as-you-go'
MAX_FEED_BYTES = 8 * 1024 * 1024
MAX_BOOK_BYTES = 2 * 1024 * 1024
MAX_MODELS = 500
FIELDS = ('input', 'output', 'cache_read', 'cache_write')
_LOCKS = {}
_LOCKS_GUARD = threading.Lock()


def _number(value):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 1_000_000


def _now():
    return datetime.now(timezone.utc).isoformat()


def _rate(value):
    if not isinstance(value, dict) or value.get('currency') not in ('CNY', 'USD'):
        raise ValueError('Invalid price')
    if any(value.get(key) is not None and not _number(value[key]) for key in FIELDS):
        raise ValueError('Invalid price')
    return {'currency': value['currency'], **{key: value.get(key) for key in FIELDS},
            'source': str(value.get('source') or '')[:300]}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Public source redirected')


def _public_get(url):
    """Only fixed public endpoints; bounded size, socket time and elapsed time."""
    if url not in (MODELS_URL, MIMO_URL):
        raise ValueError('Unsupported public source')
    limit = 512 * 1024 if url == MIMO_URL else MAX_FEED_BYTES
    request = Request(url, headers={'User-Agent': 'Mozilla/5.0 HuayangOS-DisplayPricing/1.0',
                                   'Accept': 'application/json,text/html'})
    # The documentation HTML can arrive slowly even after a healthy connection.
    deadline = time.monotonic() + (20 if url == MIMO_URL else 8)
    with build_opener(_NoRedirect).open(request, timeout=5) as response:
        size = response.headers.get('Content-Length')
        if size is not None and int(size) > limit:
            raise ValueError('Public source too large')
        chunks, total = [], 0
        while True:
            if time.monotonic() >= deadline:
                raise ValueError('Public source timed out')
            chunk = response.read1(min(65536, limit + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError('Public source too large')
            chunks.append(chunk)
    return b''.join(chunks).decode('utf-8')


class _Table(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self.row, self.cell = [], None, None

    def handle_starttag(self, tag, attrs):
        if tag == 'tr':
            self.row = []
        elif tag in ('td', 'th') and self.row is not None:
            span = dict(attrs).get('rowspan', '1')
            if not span.isdecimal() or not 1 <= int(span) <= 30:
                raise ValueError('Invalid table span')
            self.cell = [int(span), []]

    def handle_data(self, data):
        if self.cell is not None:
            self.cell[1].append(data)

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self.cell is not None:
            self.row.append((self.cell[0], ''.join(self.cell[1]).strip()))
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            self.rows.append(self.row)
            self.row = None


def _mimo_prices(html):
    """Parse the current domestic real-time table, including inherited cells."""
    text = re.sub(r'<[^>]*>', '', html)
    if not re.search(r'国内[：:]\s*元\s*/\s*百万\s*tokens', text) or not re.search(r'更新时间\s*20[0-9]{2}\s*年\s*[0-9]{1,2}\s*月\s*[0-9]{1,2}\s*日', text):
        raise ValueError('Domestic price unit or date missing')
    section = re.search(r'<h3[^>]+id="模型国内定价"[^>]*>.*?(?=<h3|$)', html, re.S)
    table = re.search(r'<table\b.*?</table>', section.group(0), re.S) if section else None
    if not table:
        raise ValueError('Domestic price table missing')
    parser = _Table()
    parser.feed(table.group(0))
    if not parser.rows or len(parser.rows) > 30:
        raise ValueError('Invalid domestic price table')
    headers = [text for span, text in parser.rows[0]]
    if headers != ['推理类型', '模型名称', '输入（命中缓存）', '输入（未命中缓存）', '输出']:
        raise ValueError('Domestic price columns changed')
    carry, prices = {}, {}
    for cells in parser.rows[1:]:
        row, upcoming = {}, {}
        for col, (left, text) in carry.items():
            row[col] = text
            if left > 1:
                upcoming[col] = (left-1, text)
        col = 0
        for span, text in cells:
            while col in row:
                col += 1
            if col >= 5:
                raise ValueError('Invalid domestic price row')
            row[col] = text
            if span > 1:
                upcoming[col] = (span-1, text)
            col += 1
        carry = upcoming
        if set(row) != set(range(5)):
            raise ValueError('Incomplete domestic price row')
        if row[0] != '实时推理':
            continue
        name = re.match(r'(mimo-[a-z0-9.\-]+)(?:（即将下线）)?$', row[1])
        numbers = [re.fullmatch(r'¥([0-9]+(?:\.[0-9]+)?)', row[col]) for col in (2, 3, 4)]
        if not name or not all(numbers):
            raise ValueError('Unsupported domestic price format')
        cached, inp, out = [float(match.group(1)) for match in numbers]
        if name[1] in prices:
            raise ValueError('Duplicate domestic model')
        prices[name[1]] = _rate({'currency': 'CNY', 'input': inp, 'output': out,
                               'cache_read': cached, 'cache_write': None, 'source': MIMO_URL})
    if not prices:
        raise ValueError('Domestic prices missing')
    return prices


class _FetchedPrices(dict):
    def __init__(self):
        super().__init__()
        self.failed_hosts = set()
        self.checked_hosts = set()


def _fetch_automatic(models):
    """Sources fail independently; exact provider and upstream model match only."""
    result = _FetchedPrices()
    eligible = [item for item in models if item.get('automatic_allowed', True)]
    mimo_hosts = {item['host'] for item in eligible} & {'api.xiaomimimo.com', 'token-plan-cn.xiaomimimo.com'}
    if mimo_hosts:
        try:
            prices = _mimo_prices(_public_get(MIMO_URL))
            for item in eligible:
                if item['host'] in mimo_hosts and item['model'] in prices:
                    result[item['key']] = prices[item['model']]
            result.checked_hosts.update(mimo_hosts)
        except (OSError, ValueError, TypeError, UnicodeError):
            result.failed_hosts.update(mimo_hosts)
    associations = {'dashscope.aliyuncs.com': 'alibaba-cn',
                    'api.openai.com': 'openai', 'api.anthropic.com': 'anthropic',
                    'openrouter.ai': 'openrouter'}
    feed_hosts = {item['host'] for item in eligible} & set(associations)
    if feed_hosts:
        try:
            data = json.loads(_public_get(MODELS_URL))
            if not isinstance(data, dict) or len(data) > 1000:
                raise ValueError('Invalid public price feed')
            for item in eligible:
                provider = associations.get(item['host'])
                catalog = data.get(provider, {}) if provider else {}
                catalog = catalog.get('models', {}) if isinstance(catalog, dict) else {}
                match = catalog.get(item['model']) if isinstance(catalog, dict) else None
                cost = match.get('cost') if isinstance(match, dict) else None
                if not isinstance(cost, dict) or set(cost) - set(FIELDS):
                    continue
                try:
                    value = _rate({'currency': 'USD', **{field: cost.get(field) for field in FIELDS}, 'source': MODELS_URL})
                except ValueError:
                    continue
                if value['input'] is not None and value['output'] is not None:
                    result[item['key']] = value
            result.checked_hosts.update(feed_hosts)
        except (OSError, ValueError, TypeError, UnicodeError):
            result.failed_hosts.update(feed_hosts)
    return result


def _models(gateway):
    response = gateway.request('/model/info')
    rows = response.get('data') if isinstance(response, dict) else None
    if not isinstance(rows, list) or len(rows) > MAX_MODELS:
        raise CredentialError('模型价格暂不可用', 503)
    found = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        params, info = row.get('litellm_params'), row.get('model_info')
        if not isinstance(params, dict):
            continue
        name, base = params.get('model'), params.get('api_base')
        if not isinstance(name, str) or not isinstance(base, str):
            continue
        name = name.removeprefix('openai/')
        try:
            parsed = urlsplit(base)
            host = parsed.hostname
        except ValueError:
            continue
        if (not host or parsed.scheme not in ('https', 'http') or len(host) > 253 or
                not re.fullmatch(r'[a-zA-Z0-9_.:/+-]{1,200}', name)):
            continue
        key = host + '|' + name
        provider = ('MiMo' if host in ('api.xiaomimimo.com', 'token-plan-cn.xiaomimimo.com') else
                    '百炼' if host == 'dashscope.aliyuncs.com' else host)
        path = parsed.path.rstrip('/')
        expected = '/compatible-mode/v1' if host == 'dashscope.aliyuncs.com' else '/v1'
        try:
            allowed = parsed.scheme == 'https' and parsed.port in (None, 443) and path == expected and not parsed.query and not parsed.fragment
        except ValueError:
            allowed = False
        safe = {'key': key, 'host': host, 'model': name, 'provider': provider, 'automatic_allowed': allowed}
        fallback = _native(info)
        if key in found and found[key].get('fallback') != fallback:
            found[key]['fallback'] = None
        elif key not in found:
            found[key] = {**safe, 'fallback': fallback}
    return list(found.values())


def _native(info):
    if not isinstance(info, dict):
        return None
    allowed = {'input_cost_per_token', 'output_cost_per_token',
               'cache_read_input_token_cost', 'cache_creation_input_token_cost'}
    if any('cost' in key and key not in allowed and value not in (None, 0) for key, value in info.items()):
        return None
    raw = [info.get(key) for key in ('input_cost_per_token', 'output_cost_per_token',
                                   'cache_read_input_token_cost', 'cache_creation_input_token_cost')]
    if not all(value is None or _number(value) for value in raw):
        return None
    if raw[0] is None or raw[1] is None or raw[0] + raw[1] <= 0:
        return None
    # Embeddings have no generated/cache-token accounting in the native log.
    # Equal input/cache rates make an omitted cache count immaterial to the total.
    if info.get('mode') == 'embedding' and raw[2] is None:
        raw[2] = raw[0]
    try:
        return _rate({'currency': 'USD', **{key: value * 1_000_000 if value is not None else None
                                         for key, value in zip(FIELDS, raw)},
                      'source': 'LiteLLM 配置价格（非官方实时价格）'})
    except ValueError:
        return None


class PriceBook:
    def __init__(self, path: Path):
        self.path = Path(path).absolute()
        with _LOCKS_GUARD:
            self._lock = _LOCKS.setdefault(str(self.path).casefold(), threading.RLock())
        self._status = None

    @contextmanager
    def _locked(self):
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.with_suffix(self.path.suffix + '.lock').open('a+b') as handle:
                handle.seek(0)
                if os.name == 'nt':
                    import msvcrt
                    if not handle.read(1):
                        handle.write(b'0'); handle.flush()
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    if os.name == 'nt':
                        handle.seek(0); msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(handle, fcntl.LOCK_UN)

    def _load(self):
        if not self.path.exists():
            return {'schema_version': 1, 'revision': '0', 'checked_at': None,
                    'exchange_rate_cny_per_usd': 7., 'automatic': {}, 'manual': {}, 'models': []}
        try:
            with self.path.open('rb') as handle:
                raw = handle.read(MAX_BOOK_BYTES + 1)
            if len(raw) > MAX_BOOK_BYTES:
                raise ValueError()
            state = json.loads(raw)
            if (state.get('schema_version') != 1 or not isinstance(state.get('revision'), str) or
                    not _number(state.get('exchange_rate_cny_per_usd')) or state['exchange_rate_cny_per_usd'] <= 0 or
                    not isinstance(state.get('models'), list) or len(state['models']) > MAX_MODELS):
                raise ValueError()
            allowed = {'schema_version','revision','checked_at','exchange_rate_cny_per_usd',
                       'automatic','manual','models','refresh_status'}
            if set(state) - allowed or state.get('refresh_status') not in (None,'ok','stale','unavailable'):
                raise ValueError()
            timestamp = state.get('checked_at')
            if timestamp is not None:
                if not isinstance(timestamp,str) or datetime.fromisoformat(timestamp).tzinfo is None:
                    raise ValueError()
            for item in state['models']:
                if not isinstance(item,dict) or set(item) != {'key','provider','model'}:
                    raise ValueError()
                if not all(isinstance(item[key],str) and 0 < len(item[key]) <= 500 for key in item):
                    raise ValueError()
                if item['key'].count('|') != 1 or item['key'].split('|')[1] != item['model']:
                    raise ValueError()
            for section in ('automatic', 'manual'):
                if not isinstance(state.get(section), dict) or len(state[section]) > MAX_MODELS:
                    raise ValueError()
                for key, value in state[section].items():
                    if not isinstance(key, str) or len(key) > 500:
                        raise ValueError()
                    safe = _rate(value)
                    if set(value) - {*FIELDS,'currency','source','checked_at'}:
                        raise ValueError()
                    stamp = value.get('checked_at')
                    if stamp is not None and (not isinstance(stamp,str) or len(stamp)>50):
                        raise ValueError()
                    state[section][key] = {**safe, 'checked_at':stamp}
            return state
        except (OSError, ValueError, TypeError, AttributeError):
            raise CredentialError('价格文件暂不可用，请检查后重试', 503) from None

    def _save(self, state, *, bump=True):
        if bump:
            state['revision'] = uuid.uuid4().hex
        temp_path = None
        try:
            raw = json.dumps(state, ensure_ascii=False, allow_nan=False).encode('utf-8')
            if len(raw) > MAX_BOOK_BYTES:
                raise ValueError()
            with tempfile.NamedTemporaryFile(dir=self.path.parent, prefix='.price-', suffix='.tmp', delete=False) as handle:
                temp_path = Path(handle.name)
                handle.write(raw); handle.flush(); os.fsync(handle.fileno())
            os.replace(temp_path, self.path)
        except (OSError, ValueError):
            raise CredentialError('价格保存失败，请稍后重试', 503) from None
        finally:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink()

    def _view(self, state):
        entries = []
        for model in state['models']:
            key = model['key']
            manual = key in state['manual']
            value = state['manual'].get(key) or state['automatic'].get(key) or {}
            entries.append({**{name: model[name] for name in ('key', 'provider', 'model')},
                            'currency': value.get('currency', 'CNY'),
                            **{name: value.get(name) for name in FIELDS},
                            'source': value.get('source', ''), 'checked_at': value.get('checked_at'),
                            'mode': 'manual' if manual else 'automatic',
                            'status': 'priced' if value.get('input') is not None and value.get('output') is not None else 'unpriced'})
        return {'revision': state['revision'], 'checked_at': state['checked_at'],
                'refresh_status': self._status or state.get('refresh_status') or ('ok' if state['checked_at'] else 'unavailable'),
                'exchange_rate_cny_per_usd': state['exchange_rate_cny_per_usd'], 'entries': entries,
                'note': '每百万 Tokens 的公开 API 展示估价；非账单，不改变套餐、预算或网关计费。美元汇率为手动配置估值。'}

    def snapshot(self, gateway, refresh=False, auto_refresh=True):
        # Network calls do not hold the file lock: usage and manual saves stay fast.
        try:
            with self._locked():
                initial = self._load()
            try:
                models = _models(gateway)
            except (CredentialError, ValueError, TypeError, AttributeError, OSError):
                self._status = 'stale' if initial['checked_at'] else 'unavailable'
                return self._view(initial)
            try:
                last = datetime.fromisoformat(initial['checked_at']) if initial['checked_at'] else None
                due = last is None or datetime.now(timezone.utc) - last >= timedelta(hours=24)
            except (ValueError, TypeError):
                due = True
            values, failed = None, False
            identities = [{name: item[name] for name in ('key', 'provider', 'model')} for item in models]
            due = due or identities != initial['models']
            if refresh or (auto_refresh and due):
                try:
                    values = _fetch_automatic(models)
                    if not isinstance(values, dict):
                        raise ValueError()
                    # Validate the entire result before any mutation.
                    values = self._validated_fetch(values, models)
                except (OSError, ValueError, TypeError, KeyError, UnicodeError):
                    values = None
                    failed = True
            with self._locked():
                # A concurrent override/exchange wins over every automatic refresh.
                state = self._load()
                timestamp = _now()
                identities = [{name: item[name] for name in ('key', 'provider', 'model')} for item in models]
                changed = identities != state['models']
                state['models'] = identities
                if values is not None:
                    failed_hosts = getattr(values, 'failed_hosts', set())
                    checked_hosts = getattr(values, 'checked_hosts', {item['host'] for item in models})
                    failed = bool(failed_hosts)
                    automatic = dict(state['automatic'])
                    for item in models:
                        key = item['key']
                        if item['host'] in failed_hosts:
                            continue
                        if key in values:
                            automatic[key] = {**values[key], 'checked_at': timestamp}
                        elif key not in automatic and item.get('fallback'):
                            automatic[key] = {**item['fallback'], 'checked_at': None}
                    if automatic != state['automatic']:
                        changed = True
                    state['automatic'] = automatic
                    if checked_hosts:
                        state['checked_at'] = timestamp
                        changed = True
                # Existing bundled MiMo prices are a dated fallback, never a fresh check.
                if failed:
                    with Path(__file__).with_name('usage_prices.json').open(encoding='utf-8') as handle:
                        seed = json.load(handle)
                    for item in models:
                        value = seed.get('cny_per_million', {}).get(item['model']) if item['host'] in seed.get('mimo_hosts', []) else None
                        if item['key'] not in state['automatic'] and value:
                            state['automatic'][item['key']] = {**_rate({**value, 'currency':'CNY',
                                'source':seed['source'] + '（内置已核价格）'}), 'checked_at': seed.get('checked_at')}
                            changed = True
                # Persist discoverable identities and native fallbacks even offline.
                for item in models:
                    if item['key'] not in state['automatic'] and item.get('fallback'):
                        state['automatic'][item['key']] = {**item['fallback'], 'checked_at': None}
                        changed = True
                prior_status = state.get('refresh_status')
                if values is None and not failed:
                    self._status = prior_status or ('ok' if state['checked_at'] else 'unavailable')
                    if due and state['checked_at']:
                        self._status = 'stale'
                else:
                    self._status = ('stale' if state['automatic'] or state['checked_at'] else 'unavailable') if failed else (
                        'ok' if state['checked_at'] else 'unavailable')
                state['refresh_status'] = self._status
                if changed or prior_status != self._status:
                    self._save(state, bump=changed)
                return self._view(state)
        except OSError:
            raise CredentialError('价格文件暂不可用', 503) from None

    @staticmethod
    def _validated_fetch(values, models):
        valid = _FetchedPrices() if isinstance(values, _FetchedPrices) else {}
        if isinstance(values, _FetchedPrices):
            valid.failed_hosts = set(values.failed_hosts)
            valid.checked_hosts = set(values.checked_hosts)
        keys = {item['key'] for item in models}
        for key, value in values.items():
            if key not in keys:
                raise ValueError('Unknown price identity')
            valid[key] = _rate(value)
        return valid

    def update(self, payload, gateway):
        if not isinstance(payload, dict):
            raise CredentialError('价格参数无效', 400)
        action = payload.get('action')
        allowed = {'revision', 'action'} | ({'exchange_rate_cny_per_usd'} if action == 'exchange' else
                  {'key', 'currency', *FIELDS} if action == 'override' else {'key'} if action == 'restore' else set())
        if action not in ('override', 'restore', 'exchange') or set(payload) != allowed or not isinstance(payload.get('revision'),str) or (action != 'exchange' and not isinstance(payload.get('key'),str)):
            raise CredentialError('价格参数无效', 400)
        try:
            value = _rate({**payload, 'source': '手动设置'}) if action == 'override' else None
            if action == 'exchange' and (not _number(payload['exchange_rate_cny_per_usd']) or not 0 < payload['exchange_rate_cny_per_usd'] <= 1000):
                raise ValueError()
        except (ValueError, TypeError):
            raise CredentialError('请输入有效币种及非负价格', 400) from None
        try:
            with self._locked():
                state = self._load()
                if payload['revision'] != state['revision']:
                    raise CredentialError('价格已更新，请刷新后重试', 409)
                if action == 'exchange':
                    state['exchange_rate_cny_per_usd'] = payload['exchange_rate_cny_per_usd']
                else:
                    models = _models(gateway)
                    if payload['key'] not in {item['key'] for item in models}:
                        raise CredentialError('模型价格条目无效', 400)
                    if action == 'override':
                        state['manual'][payload['key']] = {**value, 'checked_at': _now()}
                    else:
                        state['manual'].pop(payload['key'], None)
                self._save(state)
                return self._view(state)
        except OSError:
            raise CredentialError('价格保存失败，请稍后重试', 503) from None

    def usage_prices(self):
        try:
            with self._locked():
                state = self._load()
                values = {**state['automatic'], **state['manual']}
                with Path(__file__).with_name('usage_prices.json').open(encoding='utf-8') as handle:
                    seed = json.load(handle)
                return {**seed, 'schema_version': 1, 'exchange_rate_cny_per_usd': state['exchange_rate_cny_per_usd'],
                        'effective_rates': values}
        except (OSError, ValueError):
            raise CredentialError('价格文件暂不可用',503) from None
