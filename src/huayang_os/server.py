"""Single-owner workbench API with independent local sessions and native bridges."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape
import json
import hmac
import hashlib
import os
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit, parse_qs, quote
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta

from .credentials import CredentialError, Vault
from .locking import LockBusy
from .gateway import Gateway, request_json
from .workbench_overview import read_overview, probe_health, refresh_cash_budget
from .knowledge_lock import stalled_owner_publication
from .workbench_usage import read_usage, usage_window
from .workbench_login import model_session, session_cookie, knowledge_session
from .workbench_auth import OwnerSessions
from .workbench_maintenance import preview_factory
from .flow_state import redact
from .background_tasks import BackgroundPayloadTooLarge
from .background_status import read_background_status
from .scheduler_activity import (WorkbenchSchedulerReads, public_receipt_list, read_model_receipts,
                                 read_scheduler_activity, valid_model_receipt_selector)
from .usage_cache import UsageCache


def maintenance_summary(value):
    """Keep the workbench contract bounded and exclude original content."""
    def text(value):
        if not isinstance(value, str) or len(value) > 200:
            raise ValueError()
        return redact(value)

    def texts(value, limit=100):
        if not isinstance(value, list) or len(value) > limit:
            raise ValueError()
        return [text(item) for item in value]

    if not isinstance(value, dict) or value.get('read_only') is not True or value.get('model_calls') != 0:
        raise ValueError()
    libraries = value.get('libraries')
    if not isinstance(libraries, list) or len(libraries) > 3:
        raise ValueError()
    result = {'read_only': True, 'model_calls': 0, 'libraries': [], 'checked_at': text(value.get('checked_at', ''))}
    for library in libraries:
        if library.get('complete') is not True or library.get('read_only') is not True:
            raise ValueError()
        items = library.get('items')
        aliases = library.get('tag_alias_candidates', [])
        if not isinstance(items, list) or len(items) > 100 or not isinstance(aliases, list) or len(aliases) > 100:
            raise ValueError()
        summary = {'knowledge_base_id': text(library['knowledge_base_id']), 'complete': True,
                   'read_only': True, 'items': [], 'tag_alias_candidates': []}
        for item in items:
            count = item['source_count']
            if type(count) is not int or not 0 <= count <= 1000:
                raise ValueError()
            summary['items'].append({key: text(item[key]) for key in ('id', 'title', 'version', 'status')} |
                                    {'tags': texts(item['tags']), 'source_count': count,
                                     'issues': texts(item['issues'], 32)})
        for alias in aliases:
            summary['tag_alias_candidates'].append({'canonical': text(alias['canonical']), 'names': texts(alias['names'])})
        result['libraries'].append(summary)
    return result


class Application:
    def __init__(self, vault, gateway, auth_url, static_root, origins, resolve_token="", *,
                 frontend_url=None, gateway_url=None, overview_path=None, health_urls=None,
                 models_credential_id=None, maintenance=None, owner_binding=None, price_book=None, personas=None, background=None, scheduler=None, knowledge_page=None, model_settings=None, native_knowledge=None):
        self.vault, self.gateway = vault, gateway
        self.background = background
        self.scheduler = scheduler
        self.sync_worker = None
        self.knowledge_page = knowledge_page
        self.auth_url, self.static_root = auth_url, Path(static_root)
        self.origins = set(origins)
        self.resolve_token = resolve_token
        self.frontend_url = frontend_url
        self.gateway_url = gateway_url
        self.overview_path = overview_path
        self.health_urls = dict(health_urls or {})
        self.models_credential_id = models_credential_id
        self.owner_binding = owner_binding or {}
        self.sessions = OwnerSessions(vault, frontend_url)
        self.mutation_lock = threading.Lock()
        self.maintenance = maintenance
        self.maintenance_lock = threading.Lock()
        self.usage_cache = UsageCache()
        self.scheduler_reads = WorkbenchSchedulerReads()
        self.price_book = price_book
        self.personas = personas
        self.model_settings = model_settings
        self.native_knowledge = native_knowledge

    def model_settings_call(self, action, *args, **kwargs):
        if self.model_settings is None:
            raise CredentialError('后台模型配置尚未启用', 503)
        try:
            return getattr(self.model_settings, action)(*args, **kwargs)
        except Exception as exc:
            from .workbench_models import public_error
            raise public_error(exc) from None

    def persona_call(self, action, *args, **kwargs):
        if self.personas is None:
            raise CredentialError('人物分析尚未配置', 503)
        try:
            return getattr(self.personas, action)(*args, **kwargs)
        except Exception as exc:
            # Only the typed application error can select an HTTP status. Its
            # text may contain upstream details, so use a public message here.
            from .persona_jobs import PersonaJobError
            status = exc.status if isinstance(exc, PersonaJobError) else 503
            if status not in (400, 403, 404, 409, 422, 503):
                status = 503
            messages = {400:'人物分析请求无效，请刷新后重试',403:'当前操作不可用',
                        404:'分析任务不存在，请刷新任务列表',409:'任务状态已变化，请刷新后重试',
                        422:'所选人物暂时无法分析，请检查来源与身份',503:'人物分析暂时无法读取，请稍后重试'}
            raise CredentialError(messages[status], status) from None

    def prices(self, *, refresh=False, payload=None):
        if self.price_book is None:
            raise CredentialError('模型定价尚未配置', 503)
        if payload is not None:
            result = self.price_book.update(payload, self.gateway)
            self.usage_cache.invalidate()
            return result
        if refresh:
            result = self.price_book.snapshot(self.gateway, refresh=True)
            self.usage_cache.invalidate()
            return result
        return self.price_book.snapshot(self.gateway)

    def usage(self, query):
        try:
            values = parse_qs(query, keep_blank_values=True, max_num_fields=4)
            if set(values) - {'period', 'start', 'end', 'refresh'} or any(len(v) != 1 for v in values.values()):
                raise ValueError()
            if 'refresh' in values and values['refresh'] != ['1']:
                raise ValueError()
        except ValueError:
            raise CredentialError('用量查询参数无效', 400) from None
        period = values.get('period', ['30d'])[0]
        start, end = values.get('start', [None])[0], values.get('end', [None])[0]
        if period != 'custom' and (start is not None or end is not None):
            raise CredentialError('用量查询参数无效', 400)
        usage_window(period, start, end)
        prices = self.price_book.usage_prices() if self.price_book is not None else None
        pricing_key = hashlib.sha256(json.dumps(prices, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()
        day = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
        key = (period, start, end, day, pricing_key)

        def load():
            if prices is not None:
                return read_usage(self.gateway, period, start, end, prices=prices)
            return read_usage(self.gateway, period, start, end)

        return self.usage_cache.get(key, load, force='refresh' in values)

    def scheduler_status(self, query='', *, actor=None):
        try:
            values = parse_qs(query, keep_blank_values=True, max_num_fields=3)
            if set(values) - {'offset', 'limit', 'receipt', 'view'} or any(len(v) != 1 for v in values.values()):
                raise ValueError()
            offset = values.get('offset', ['0'])[0]
            receipt = values.get('receipt', [None])[0]
            view = values.get('view', [None])[0]
            if (not 1 <= len(offset) <= 7 or not offset.isascii() or not offset.isdecimal()
                    or int(offset) > 1000000 or values.get('limit', ['20']) != ['20']):
                raise ValueError()
            offset = int(offset)
            if (view not in (None, 'tasks', 'activity') or view == 'tasks' and offset or
                    receipt is not None and (view is not None or not valid_model_receipt_selector(receipt)
                                             or receipt != 'all' and offset)):
                raise ValueError()
        except ValueError:
            raise CredentialError('任务列表查询参数无效', 400) from None
        cache = self.scheduler_reads if actor == 'workbench-owner' else None
        if receipt is not None:
            def load():
                return read_model_receipts(self.background, receipt, offset=offset,
                    native_queue=getattr(getattr(self, 'native_knowledge', None), 'queue', None))
            return {'model_receipts': cache.read((actor, 'receipt', receipt, offset), load,
                    lambda value:value.get('available') is True) if cache is not None else load()}
        if view == 'activity':
            runtime = self.scheduler.status_runtime() if self.scheduler is not None else {'service_state':'unconfigured'}
            def load():
                return read_scheduler_activity(self.background, runtime, offset=offset, limit=20)
            return {'activity': cache.activity((actor, 'activity', offset), load)
                    if cache is not None and runtime.get('worker_alive') is True else load()}
        try:
            status = self.scheduler.status() if self.scheduler is not None else {
                'schema_version': 1, 'service_state': 'unconfigured', 'tasks': []}
        except Exception:
            status = {'schema_version': 1, 'service_state': 'unavailable', 'tasks': [],
                      'message': '调度状态暂不可用，请稍后查看'}
        if view == 'tasks':
            return {'scheduler': status}
        return {'scheduler': status, 'knowledge_background': read_background_status(self.background),
                'activity': read_scheduler_activity(self.background, status, offset=offset, limit=20)}

    def scheduler_retry(self, payload):
        if (not isinstance(payload, dict) or set(payload) != {'run_id'}
                or not isinstance(payload['run_id'], str)
                or not 1 <= len(payload['run_id']) <= 200):
            raise CredentialError('原任务恢复参数无效',400)
        if self.scheduler is None:
            raise CredentialError('系统调度尚未配置',503)
        try:
            return self.scheduler.retry_run(payload['run_id'])
        except LockBusy:
            raise CredentialError('任务正在处理，请稍后恢复原运行',503) from None
        except ValueError:
            raise CredentialError('原任务仍在运行、需要核对回执或不支持定向恢复',409) from None

    def knowledge_call(self, action, *args):
        if self.knowledge_page is None:
            raise CredentialError('知识中心尚未配置', 503)
        try:
            if action == 'organize':
                if self.scheduler is None:
                    raise CredentialError('知识整理调度尚未配置', 503)
                payload, = args
                request = {}
                if isinstance(payload, dict) and 'request_id' in payload:
                    request_id = payload['request_id']
                    if not isinstance(request_id, str) or not re.fullmatch('[0-9a-f]{32}', request_id):
                        raise CredentialError('整理提交编号无效', 400)
                    payload = {key: value for key, value in payload.items() if key != 'request_id'}
                    request = {'request_id': request_id, 'request_intent': payload}
                try:
                    resolve_options = lambda: self._knowledge_view().organize_options(payload)
                    return self.scheduler.request_run('knowledge-organization',
                        payload=resolve_options if request else resolve_options(), **request)
                except BackgroundPayloadTooLarge:
                    raise CredentialError('本次整理未受理。当前整理范围超过单次请求上限。', 409) from None
                except ValueError:
                    raise CredentialError('本次整理未受理。请在调度中心检查已有整理请求、运行状态或暂停设置。', 409) from None
            return getattr(self._knowledge_view(), action)(*args)
        except CredentialError:
            raise
        except Exception:
            raise CredentialError('知识内容暂时无法读取，请稍后重试', 503) from None

    def _knowledge_view(self):
        return self.knowledge_page() if callable(self.knowledge_page) else self.knowledge_page

    def preview_maintenance(self):
        if self.maintenance is None:
            raise CredentialError('知识整理尚未配置', 503)
        if not self.maintenance_lock.acquire(blocking=False):
            raise CredentialError('知识检查正在进行，请稍后再试', 409)
        try:
            return maintenance_summary(self.maintenance())
        except Exception:
            # Upstream details may contain original content or credential values.
            raise CredentialError('知识检查未完成：范围、来源或版本需核实，请稍后重试', 503) from None
        finally:
            self.maintenance_lock.release()

    def allows_host(self, host):
        # The configured origin supplies the scheme. Never trust forwarded headers.
        return bool(host) and any(host.lower() == urlsplit(origin).netloc.lower() for origin in self.origins)

    def credential_location(self, host):
        if not self.frontend_url or host.lower() == urlsplit(self.frontend_url).netloc.lower():
            return "/workbench/credentials"
        return self.frontend_url + "/workbench/credentials"

    def workbench_location(self, host):
        if not self.frontend_url or host.lower() == urlsplit(self.frontend_url).netloc.lower():
            return "/workbench/"
        return self.frontend_url + "/workbench/"

    def background_status(self, actor=None):
        if actor != 'workbench-owner' or not hasattr(self.background, 'directory'):
            return read_background_status(self.background)

        def publish_receipts(db, rows, observed):
            self.scheduler_reads.publish((actor, 'receipt', 'all', 0), public_receipt_list(db, rows, observed))

        return read_background_status(self.background, receipt_observer=publish_receipts)

    def flow_database_status(self):
        state = getattr(self.scheduler, 'state', None)
        if state is not None and (detail := stalled_owner_publication(state.path.with_suffix('.access.lock'))):
            return {'state': 'waiting_database', 'reason': 'unpublished_database_lock',
                    'detail': detail,
                    'checked_at': datetime.now(timezone.utc).isoformat()}
        return None

    def overview(self, actor=None):
        result = read_overview(self.overview_path)
        budget = {'budgets': result.pop('budgets')}
        waiting = self.flow_database_status()
        with ThreadPoolExecutor(max_workers=4) as readers:
            budget_read = readers.submit(refresh_cash_budget, budget, self.overview_path, self.vault, self.gateway)
            background_read = readers.submit(self.background_status, actor) if waiting is None else None
            health_reads = {name: readers.submit(probe_health, url) for name, url in self.health_urls.items()
                            if name in ('weknora', 'gateway')}
            budget_read.result()
            result['budgets'] = budget['budgets']
            if self.health_urls:
                for name, future in health_reads.items():
                    result['services'][name] = future.result()
                result['services']['workbench'] = {'status': 'online', 'checked_at': datetime.now(timezone.utc).isoformat()}
            if waiting is not None:
                result['services']['workbench'] = {'status': 'degraded', 'checked_at': waiting['checked_at']}
            result['knowledge_background'] = waiting if waiting is not None else background_read.result()
        return result

    def authorize(self, cookie):
        return self.sessions.authorize(cookie)['actor']

    def synchronize(self):
        with self.mutation_lock:
            self.gateway.sync(self.vault)


def handler_for(app):
    class Handler(BaseHTTPRequestHandler):
        server_version = "HuayangOS"

        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, format, *args):
            # Never log request bodies, Authorization headers, or secret-bearing responses.
            pass

        def send(self, status, value, content_type="application/json; charset=utf-8", *, extra_headers=None):
            # Recheck after slow upstream work, atomically with response issuance.
            # Logout cannot revoke between this check and emitting a bridge token.
            with app.sessions.lock:
                cookie = getattr(self, 'authorized_cookie', None)
                self.authorized_cookie = None
                if cookie is not None:
                    app.sessions.authorize(cookie)
                self.send_response_value(status, value, content_type, extra_headers=extra_headers)

        def send_response_value(self, status, value, content_type, *, extra_headers=None):
            raw = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for name, value in (extra_headers or {}).items():
                for item in value if isinstance(value, list) else [value]:
                    self.send_header(name, item)
            frames = " ".join(url for url in (app.frontend_url, app.gateway_url) if url)
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'self'; form-action 'self'; frame-src 'self' " + frames)
            self.end_headers()
            self.wfile.write(raw)

        def redirect(self, location):
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def body(self, max_bytes=32768):
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise CredentialError("请求格式应为 JSON", 415)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size <= 0 or size > max_bytes:
                    raise CredentialError("请求大小无效", 413)
                value = json.loads(self.rfile.read(size))
                if not isinstance(value, dict):
                    raise ValueError()
                return value
            except (ValueError, UnicodeDecodeError):
                raise CredentialError("请求内容无效") from None

        def run_request(self):
            path = urlsplit(self.path).path
            if path.startswith('/internal/codex-knowledge/v1/'):
                if app.native_knowledge is None:
                    raise CredentialError('本机知识模型尚未启用', 503)
                app.native_knowledge.handle(self, path)
                return
            if path == "/health" and self.command == "GET":
                worker = app.sync_worker
                sync = worker.snapshot() if worker is not None else None
                waiting = app.flow_database_status()
                healthy = waiting is None and (sync is None or (sync['worker_alive'] and sync['state'] != 'stalled'))
                # Gateway outages degrade synchronization, not local owner login.
                result = {"status": "ok" if healthy else "degraded", "credential_sync": sync}
                if waiting is not None:
                    result['knowledge_flow'] = waiting
                self.send(200 if healthy else 503, result)
                return
            if path.startswith("/internal/credentials/") and self.command == "GET":
                supplied = self.headers.get("Authorization", "").removeprefix("Bearer ")
                if not app.resolve_token or not hmac.compare_digest(supplied, app.resolve_token):
                    raise CredentialError("未授权", 401)
                identifier = path[len("/internal/credentials/"):]
                self.send(200, {"secret": app.vault.model_secret(identifier, actor="litellm-provider")})
                return
            if path == '/internal/knowledge/wake' and self.command == 'POST':
                from .background_bridge import TRIGGER_CREDENTIAL
                supplied = self.headers.get('Authorization', '').removeprefix('Bearer ')
                if not supplied:
                    raise CredentialError('未授权', 401)
                try:
                    row = app.vault.get(TRIGGER_CREDENTIAL)
                except CredentialError:
                    raise CredentialError('未授权', 401) from None
                if row.get('enabled') is not True or row.get('service') != 'Huayang Knowledge Trigger' or row.get('kind') != 'application' or row.get('address') not in app.origins:
                    raise CredentialError('未授权', 401)
                secret = app.vault.reveal(TRIGGER_CREDENTIAL, actor='knowledge-workbench-wake')
                if not hmac.compare_digest(supplied, secret) or app.vault.get(TRIGGER_CREDENTIAL) != row:
                    raise CredentialError('未授权', 401)
                if self.body() or app.background is None:
                    raise CredentialError('知识维护入口尚未启用', 503)
                self.send(202, app.background.wake())
                return
            host = self.headers.get("Host", "")
            if not app.allows_host(host):
                raise CredentialError("访问地址无效", 403)
            if self.command == "GET" and path in ("/", "/credential-center.html"):
                self.redirect(app.workbench_location(host) if path == "/" else app.credential_location(host))
                return
            if self.command == "GET" and path in ("/workbench", "/workbench/", "/workbench/login", "/workbench/credentials"):
                root = app.workbench_location(host)
                page = path.removeprefix("/workbench").strip("/")
                if path == "/workbench" or root != "/workbench/":
                    self.redirect(root + page)
                    return
                try:
                    app.sessions.authorize(self.headers.get("Cookie", ""))
                except CredentialError as error:
                    if error.status != 401:
                        raise
                    if page != "login":
                        self.redirect(root + "login" + ("#credentials" if page == "credentials" else ""))
                        return
                else:
                    if page == "login":
                        self.redirect(root)
                        return
            static = {"/workbench/theme.css": ("theme.css", "text/css; charset=utf-8"),
                      "/workbench/huayang-symbol.svg": ("assets/brand/huayang-symbol.svg", "image/svg+xml"),
                      "/workbench/": ("workbench.html", "text/html; charset=utf-8"),
                      "/workbench/login": ("login.html", "text/html; charset=utf-8"),
                      "/workbench/login.js": ("login.js", "text/javascript; charset=utf-8"),
                      "/workbench/workbench.js": ("workbench.js", "text/javascript; charset=utf-8"),
                      "/workbench/model-settings.css": ("model-settings.css", "text/css; charset=utf-8"),
                      "/workbench/model-settings.js": ("model-settings.js", "text/javascript; charset=utf-8"),
                      "/workbench/workbench.css": ("workbench.css", "text/css; charset=utf-8"),
                      "/workbench/knowledge.js": ("knowledge.js", "text/javascript; charset=utf-8"),
                      "/workbench/persona.js": ("persona.js", "text/javascript; charset=utf-8"),
                      "/workbench/persona.css": ("persona.css", "text/css; charset=utf-8"),
                      "/workbench/credentials": ("credentials.html", "text/html; charset=utf-8"),
                      "/workbench/credentials.js": ("credentials.js", "text/javascript; charset=utf-8"),
                      "/workbench/credentials.css": ("credentials.css", "text/css; charset=utf-8")}
            if self.command == "GET" and path in static:
                name, content_type = static[path]
                raw = (app.static_root / name).read_bytes()
                if name == "workbench.html":
                    if not app.frontend_url or not app.gateway_url:
                        raise CredentialError("工作台入口未配置", 503)
                    raw = raw.replace(b"{{knowledge_url}}", escape(app.frontend_url + "/platform/knowledge-bases", quote=True).encode())
                    raw = raw.replace(b"{{gateway_ui_url}}", escape(app.gateway_url + "/ui/models-and-endpoints/?from=workbench", quote=True).encode())
                if name == "credentials.html":
                    if not app.gateway_url:
                        raise CredentialError("模型管理入口未配置", 503)
                    raw = raw.replace(b"{{gateway_ui_url}}", escape(app.gateway_url + "/ui/models-and-endpoints/?from=workbench", quote=True).encode())
                self.send(200, raw, content_type)
                return
            if path == '/workbench/api/models/logout' and self.command == 'POST':
                if self.headers.get('Origin') not in app.origins:
                    raise CredentialError('请求来源无效', 403)
                self.body()
                self.send(200, {'logged_out': True}, extra_headers={
                    'Set-Cookie': session_cookie('', app.frontend_url or '', clear=True)})
                return
            cookie = self.headers.get('Cookie', '')
            if path in ('/workbench/api/session/login', '/workbench/api/session/logout') and self.command == 'POST':
                if self.headers.get('Origin') not in app.origins:
                    raise CredentialError('请求来源无效', 403)
                values = self.body()
                if path.endswith('/logout'):
                    app.sessions.logout(cookie)
                    self.send(200, {'logged_out':True}, extra_headers={'Set-Cookie':[
                        app.sessions.cookie(clear=True), session_cookie('', app.frontend_url, clear=True)]})
                else:
                    token, identity = app.sessions.login(values.get('account'), values.get('password'))
                    self.send(200, {'authenticated':True, 'account':identity['account'], 'generation':identity['generation']},
                              extra_headers={'Set-Cookie':app.sessions.cookie(token)})
                return
            actor = app.authorize(cookie)
            self.authorized_cookie = cookie
            if path == '/workbench/api/session' and self.command == 'GET':
                identity = app.sessions.authorize(cookie)
                self.send(200, {'authenticated':True, 'account':identity['account'], 'generation':identity['generation']})
                return
            if path == "/workbench/api/overview" and self.command == "GET":
                self.send(200, app.overview(actor))
                return
            if path == '/workbench/api/knowledge-background' and self.command == 'GET':
                self.send(200, app.background_status(actor))
                return
            if path == '/workbench/api/scheduler' and self.command == 'GET':
                self.send(200, app.scheduler_status(urlsplit(self.path).query, actor=actor))
                return
            if path == '/workbench/api/scheduler/retry' and self.command == 'POST':
                if self.headers.get('Origin') not in app.origins:
                    raise CredentialError('请求来源无效',403)
                self.send(202, app.scheduler_retry(self.body()))
                return
            if path == '/workbench/api/usage' and self.command == 'GET':
                self.send(200, app.usage(urlsplit(self.path).query))
                return
            if path == '/workbench/api/prices' and self.command == 'GET':
                self.send(200, app.prices())
                return
            if path == '/workbench/api/model-settings' and self.command == 'GET':
                self.send(200, app.model_settings_call('snapshot'))
                return
            if path == '/workbench/api/knowledge' and self.command == 'GET':
                self.send(200,app.knowledge_call('listing',urlsplit(self.path).query))
                return
            if path == '/workbench/api/knowledge/organize' and self.command == 'POST':
                if self.headers.get('Origin') not in app.origins:
                    raise CredentialError('请求来源无效',403)
                self.send(202,app.knowledge_call('organize',self.body()))
                return
            knowledge_prefix = '/workbench/api/knowledge/'
            knowledge_tail = path[len(knowledge_prefix):] if path.startswith(knowledge_prefix) else ''
            if self.command == 'GET' and knowledge_tail.endswith('/original') and knowledge_tail.count('/') == 1:
                raw, receipt = app.knowledge_call('original', knowledge_tail.split('/')[0], urlsplit(self.path).query)
                title = receipt.get('title', 'source')
                filename = ''.join(c for c in title if ord(c) >= 32 and c not in '/\\')[:180] or 'source'
                self.send(200, raw, 'application/octet-stream', extra_headers={
                    'Content-Disposition': "attachment; filename=source; filename*=UTF-8''" + quote(filename, safe='')})
                return
            if (path.startswith(knowledge_prefix) and self.command == 'GET'
                    and '/' not in path[len(knowledge_prefix):]):
                self.send(200,app.knowledge_call('detail',path[len(knowledge_prefix):],urlsplit(self.path).query))
                return
            if path == '/workbench/api/maintenance' and self.command == 'GET':
                self.send(200, app.preview_maintenance())
                return
            persona_prefix = '/workbench/api/persona/jobs/'
            persona_tail = path[len(persona_prefix):] if path.startswith(persona_prefix) else ''
            persona_parts = persona_tail.split('/')
            if path == '/workbench/api/people' and self.command == 'GET':
                self.send(200, app.persona_call('people'))
                return
            if path == '/workbench/api/persona/jobs' and self.command == 'GET':
                self.send(200, app.persona_call('jobs'))
                return
            if self.command == 'GET' and persona_tail and len(persona_parts) == 1:
                self.send(200, app.persona_call('get', persona_tail))
                return
            if self.command != "GET" and self.headers.get("Origin") not in app.origins:
                raise CredentialError("请求来源无效", 403)
            if path in ('/workbench/api/model-settings', '/workbench/api/model-settings/catalog',
                        '/workbench/api/model-settings/routes') and self.command in ('PUT', 'POST'):
                payload = self.body(max_bytes=131072 + 1024 if path == '/workbench/api/model-settings' and self.command == 'PUT' else 32768)
                actions = {('/workbench/api/model-settings', 'PUT'): 'save',
                           ('/workbench/api/model-settings/catalog', 'POST'): 'refresh',
                           ('/workbench/api/model-settings/routes', 'POST'): 'provision'}
                action = actions.get((path, self.command))
                if action is None or action == 'refresh' and payload:
                    raise CredentialError('模型配置请求无效', 400)
                # Resource owners acquire their locks/read preflight first.
                # Only a local commit or durable HTTP intent enters this gate.
                @contextmanager
                def mutation_guard():
                    with app.sessions.lock:
                        app.sessions.authorize(cookie)
                        yield
                app.sessions.authorize(cookie)
                result = (app.model_settings_call(action) if action == 'refresh' else
                          app.model_settings_call(action, payload, actor=actor, mutation_guard=mutation_guard))
                self.send(200, result)
                return
            if path == '/workbench/api/people/refresh' and self.command == 'POST':
                if self.body():
                    raise CredentialError('刷新联系人不接受额外参数', 400)
                with app.sessions.lock:
                    app.sessions.authorize(cookie)
                    result = app.persona_call('refresh_people')
                self.send(200, result)
                return
            if path == '/workbench/api/persona/jobs' and self.command == 'POST':
                payload = self.body()
                with app.sessions.lock:
                    app.sessions.authorize(cookie)
                    result = app.persona_call('create', payload, actor=actor)
                self.send(200, result)
                return
            if self.command == 'POST' and len(persona_parts) == 2 and persona_parts[0] and persona_parts[1] in ('stop', 'resume'):
                if self.body():
                    raise CredentialError('任务控制不接受额外参数', 400)
                with app.sessions.lock:
                    app.sessions.authorize(cookie)
                    result = app.persona_call('control', persona_parts[0], persona_parts[1], actor=actor)
                self.send(200, result)
                return
            if path == '/workbench/api/prices/refresh' and self.command == 'POST':
                if self.body():
                    raise CredentialError('价格刷新不接受额外参数', 400)
                self.send(200, app.prices(refresh=True))
                return
            if path == '/workbench/api/prices' and self.command == 'PUT':
                self.send(200, app.prices(payload=self.body()))
                return
            if path == '/workbench/api/knowledge/login' and self.command == 'POST':
                self.body()
                with app.mutation_lock:
                    result = knowledge_session(app, actor)
                self.send(200, result)
                return
            if path == '/workbench/api/models/login' and self.command == 'POST':
                self.body()
                # Serialize native login creation; a browser can issue concurrent frame requests.
                with app.mutation_lock:
                    cookie, reused = model_session(app, actor, self.headers.get('Cookie', ''))
                self.send(200, {'ready': True, 'reused': reused}, extra_headers={'Set-Cookie': cookie})
                return
            if path == "/workbench/api/credentials" and self.command == "GET":
                self.send(200, {"credentials": app.vault.list(include_usage=True)})
                return
            prefix = "/workbench/api/credentials/"
            if path.startswith(prefix) and path.endswith("/reveal") and self.command == "POST":
                identifier = path[len(prefix):-len("/reveal")]
                self.body()
                self.send(200, {"secret": app.vault.reveal(identifier, actor=actor)})
                return
            if (path == "/workbench/api/credentials" and self.command == "POST") or (path.startswith(prefix) and self.command == "PUT"):
                values = self.body()
                expected = values.pop("version", None)
                identifier = path[len(prefix):] if self.command == "PUT" else None
                with app.mutation_lock:
                    with app.sessions.lock:
                        app.sessions.authorize(cookie)
                        record = app.vault.save(values, identifier=identifier, expected_version=expected, actor=actor)
                    warning = None
                    try:
                        if record['version'] != expected:
                            app.gateway.sync(app.vault)
                    except CredentialError:
                        warning = "凭证已保存；模型服务暂时无法连接，凭证列表稍后自动更新。"
                self.send(200, {"credential": record, "warning": warning})
                return
            raise CredentialError("页面或接口不存在", 404)

        def handle_request(self):
            try:
                self.run_request()
            except CredentialError as exc:
                self.authorized_cookie = None
                self.send(exc.status, {"error": str(exc)})
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass
            except Exception:
                self.authorized_cookie = None
                self.send(500, {"error": "操作未完成，请稍后重试"})

        do_GET = do_POST = do_PUT = handle_request

    return Handler


def _maintenance_queue(state_directory, worker):
    from .background_tasks import BackgroundTasks

    # Match the registered maintenance lanes for coordinator reads before and
    # after claim. The scope changes the wait budget without acquiring a gate.
    wait_for_state = worker.state.database_wait(20)

    @wait_for_state
    def handler(payload):
        return worker(payload)

    handler.priority_event_keys = wait_for_state(worker.priority_event_keys)
    handler.continuation_scope = worker.continuation_scope
    return BackgroundTasks(Path(state_directory) / 'background', handler, batch_limit=1)


def main():
    vault = Vault(os.environ["HUAYANG_VAULT_DIR"], os.environ["HUAYANG_VAULT_KEY"])
    config_path, state_directory = os.environ.get('HUAYANG_KNOWLEDGE_CONFIG'), os.environ.get('HUAYANG_FLOW_STATE')
    maintenance = (preview_factory(config_path, state_directory, vault, os.environ['WEKNORA_AUTH_URL'],
                                   public_base_url=os.environ['HUAYANG_FRONTEND_URL'])
                   if config_path and state_directory else None)
    from .workbench_knowledge import knowledge_factory
    knowledge_page = (knowledge_factory(config_path,state_directory,vault,os.environ['WEKNORA_AUTH_URL'],
                        public_base_url=os.environ['HUAYANG_FRONTEND_URL']) if config_path and state_directory else None)
    binding_path = os.environ.get('HUAYANG_WORKBENCH_BINDING')
    owner_binding = json.loads(Path(binding_path).read_text(encoding='utf-8-sig')) if binding_path else {}
    price_path = os.environ.get('HUAYANG_PRICE_BOOK')
    price_book = None
    if price_path:
        from .price_book import PriceBook
        price_book = PriceBook(Path(price_path))
    personas = None
    background = scheduler = runtime_stamp = model_settings = native_knowledge = None
    if config_path and state_directory and os.environ.get('HUAYANG_KNOWLEDGE_BACKGROUND') == '1':
        from .background_runtime import WorkbenchRuntime
        from .background_maintenance import Maintenance
        from .background_tasks import MAINTENANCE_QUEUES
        from .system_scheduler import SystemScheduler
        runtime = WorkbenchRuntime(vault, config_path=config_path, work_root=Path(state_directory).parent,
                    public_knowledge=os.environ['HUAYANG_FRONTEND_URL'], public_gateway=os.environ['HUAYANG_GATEWAY_URL'],
                    internal_knowledge=os.environ['WEKNORA_AUTH_URL'].rsplit('/api/',1)[0], internal_gateway=os.environ['LITELLM_URL'])
        from .workbench_models import ModelSettings
        model_settings = ModelSettings(runtime)
        from .native_knowledge_http import NativeKnowledgeService
        native_knowledge = NativeKnowledgeService(runtime)
        maintenance_worker = Maintenance(runtime)
        background = _maintenance_queue(state_directory, maintenance_worker)
        drain_path = Path(state_directory)/'activation-drain.json'
        background.set_activation_drain(drain_path)
        scheduler = SystemScheduler(background, maintenance_worker.state, conclusion_runtime=runtime)
        from .knowledge_organization import KnowledgeOrganization
        from .engineering_rsi import EngineeringRsi
        scheduler.add_handler('knowledge-organization',KnowledgeOrganization(runtime,maintenance_worker.state).run)
        from .rsi_model import RsiProposer
        engineering = EngineeringRsi(runtime,maintenance_worker.state)
        def run_engineering(payload):
            engineering.proposer = RsiProposer(runtime,maintenance_worker.state,event_id=payload['event_id'])
            return engineering.run(payload)
        scheduler.add_handler('engineering-rsi',run_engineering,recovery_hint=engineering.recovery_hint)
        from .research_runtime import ResearchMaintenance,build_disposition,attach_targets
        from .knowledge_health import KnowledgeHealth
        def run_health(payload):
            disposition=build_disposition(runtime,maintenance_worker.state)
            return KnowledgeHealth(runtime,maintenance_worker.state,flow=disposition.flow,
                                   disposition=disposition).run(payload)
        scheduler.add_handler('knowledge-health',run_health)
        scheduler.add_handler('research-disposition',ResearchMaintenance(runtime,maintenance_worker.state).run)
        from .weknora_upgrade import WeKnoraUpgrade
        scheduler.add_handler('weknora-upgrade',WeKnoraUpgrade(runtime,maintenance_worker.state).run)
        for maintenance_task_id in MAINTENANCE_QUEUES:
            scheduler._queues[maintenance_task_id].set_activation_drain(drain_path)
        knowledge_page=knowledge_factory(config_path,state_directory,vault,os.environ['WEKNORA_AUTH_URL'],
            public_base_url=os.environ['HUAYANG_FRONTEND_URL'],configure_flow=lambda flow:attach_targets(runtime,flow),
            organization_libraries=scheduler.organization_libraries)
        from .runtime_activation import RuntimeStamp
        runtime_stamp = RuntimeStamp(runtime.root,runtime.work_root/'cli-worker')
    app = Application(vault,
                      Gateway(os.environ["LITELLM_URL"], os.environ["LITELLM_MASTER_KEY"]),
                      os.environ["WEKNORA_AUTH_URL"], os.environ["HUAYANG_STATIC_ROOT"],
                      json.loads(os.environ["HUAYANG_PUBLIC_ORIGINS"]), os.environ["HUAYANG_RESOLVE_TOKEN"],
                      frontend_url=os.environ["HUAYANG_FRONTEND_URL"], gateway_url=os.environ["HUAYANG_GATEWAY_URL"],
                      overview_path=os.environ.get("HUAYANG_OVERVIEW_PATH"),
                      models_credential_id=os.environ.get('HUAYANG_MODELS_CREDENTIAL_ID'),
                      owner_binding=owner_binding,
                      price_book=price_book,
                      personas=personas,
                      background=background,
                      scheduler=scheduler,
                      maintenance=maintenance,
                      knowledge_page=knowledge_page,
                      model_settings=model_settings,
                      native_knowledge=native_knowledge,
                      health_urls={"weknora": os.environ["WEKNORA_AUTH_URL"].rsplit("/api/", 1)[0] + "/health",
                                   "gateway": os.environ["LITELLM_URL"].rstrip("/") + "/health/liveliness"})
    stop = threading.Event()

    from .runtime_health import SyncWorker
    app.sync_worker = SyncWorker(app.synchronize, stamp=runtime_stamp)
    app.sync_worker.start()
    server = ThreadingHTTPServer(("0.0.0.0", 8080), handler_for(app))
    if scheduler is not None:
        scheduler.start()
    try:
        server.serve_forever()
    finally:
        stop.set()
        app.sync_worker.close()
        if runtime_stamp is not None:
            runtime_stamp.stop()
        if scheduler is not None:
            scheduler.close()
        if background is not None:
            background.close()
        server.server_close()


if __name__ == "__main__":
    main()
