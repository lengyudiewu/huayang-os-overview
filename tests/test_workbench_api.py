from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from huayang_os.credentials import Vault
from huayang_os.server import Application, handler_for
from huayang_os import server as server_module


class WorkbenchAPITests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        (root / ".build").mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="credentials-api-", dir=root / ".build")
        self.addCleanup(self.temp.cleanup)
        directory = Path(self.temp.name)
        self.vault = Vault(directory / "vault", directory / "key", initialize=True)
        self.record = self.vault.save({"name": "Fixture", "kind": "model_api", "secret": "synthetic-api-secret"}, actor="fixture")

        class AuthHandler(BaseHTTPRequestHandler):
            def do_GET(handler):
                token = handler.headers.get("Authorization")
                if token not in ("Bearer admin", "Bearer member"):
                    handler.send_response(401); handler.end_headers(); return
                raw = json.dumps({"data": {"user": {"id": "fixture-user", "is_system_admin": token == "Bearer admin"}}}).encode()
                handler.send_response(200); handler.end_headers(); handler.wfile.write(raw)

            def log_message(self, *args):
                pass

        auth = ThreadingHTTPServer(("127.0.0.1", 0), AuthHandler)
        self.start_server(auth)

        class Gateway:
            def sync(self, vault):
                pass

        app = Application(self.vault, Gateway(), f"http://127.0.0.1:{auth.server_port}", root / "src/huayang_os/web", [], "fixture-resolver-token",
                          frontend_url="https://work.example:28443", gateway_url="https://models.example:29443")
        self.vault.import_once('workbench-owner', {'name':'Workbench', 'kind':'application',
            'service':'Huayang Workbench', 'account':'owner', 'address':app.frontend_url, 'secret':'fixture-password'})
        self.cookie = app.sessions.cookie(app.sessions.login('owner', 'fixture-password')[0]).split(';')[0]
        self.app = app
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(app))
        self.base = f"http://127.0.0.1:{server.server_port}"
        app.origins.add(self.base)
        self.start_server(server)
        self.server_port = server.server_port

    def start_server(self, server):
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def finish():
            server.shutdown(); server.server_close(); thread.join(2)
        self.addCleanup(finish)

    def test_usage_is_owner_only_bounded_and_validates_date_query(self):
        host = self.base.split('://')[1]
        path = '/workbench/api/usage?period=today'
        code, _, _ = self.raw_request(path, host)
        self.assertEqual(code, 401)
        with patch('huayang_os.server.read_usage', return_value={'status':'ok','total_tokens':7}) as read:
            code, raw, headers = self.raw_request(path, host, Cookie=self.cookie)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)['total_tokens'], 7)
            self.assertEqual(headers['Cache-Control'], 'no-store')
            read.assert_called_once_with(self.app.gateway, 'today', None, None)
        for query in ('period=unknown', 'period=today&period=30d', 'secret=unexpected',
                      'period=today&refresh=0', 'period=today&refresh=1&refresh=1',
                      'period=custom&start=2026-10-09&end=2026-10-08'):
            code, raw, _ = self.raw_request('/workbench/api/usage?'+query, host, Cookie=self.cookie)
            self.assertEqual(code, 400)
            self.assertNotIn(b'synthetic-api-secret', raw)

    def test_usage_cache_reuses_results_and_refresh_and_prices_invalidate(self):
        class Book:
            rate = 1
            def usage_prices(book):
                return {'rate': book.rate}
            def update(book, body, gateway):
                book.rate = body['rate']
                return {'revision': str(book.rate)}
        self.app.price_book = Book()
        host = self.base.split('://')[1]
        path = '/workbench/api/usage?period=today'
        with patch('huayang_os.server.read_usage', return_value={'status':'ok','total_tokens':7}) as read:
            for _ in range(2):
                self.assertEqual(self.raw_request(path, host, Cookie=self.cookie)[0], 200)
            self.assertEqual(read.call_count, 1)
            self.assertEqual(self.raw_request(path, host)[0], 401)
            self.assertEqual(read.call_count, 1)
            self.assertEqual(self.raw_request(path + '&refresh=1', host, Cookie=self.cookie)[0], 200)
            self.assertEqual(read.call_count, 2)
            self.assertEqual(self.prices_request('', 'PUT', {'rate': 2})[0], 200)
            self.assertEqual(self.raw_request(path, host, Cookie=self.cookie)[0], 200)
            self.assertEqual(read.call_count, 3)
            self.assertEqual(read.call_args.kwargs['prices'], {'rate':2})

    def test_scheduler_is_authenticated_read_only_and_reports_unavailable(self):
        class Scheduler:
            calls = 0
            def status(scheduler):
                scheduler.calls += 1
                return {'schema_version':1,'service_state':'running','tasks':[
                    {'id':'knowledge-maintenance','scope':'system','state':'waiting'}]}
        self.app.scheduler = Scheduler()
        host = self.base.split('://')[1]
        path = '/workbench/api/scheduler'
        self.assertEqual(self.raw_request(path, host)[0], 401)
        self.assertEqual(self.app.scheduler.calls, 0)
        with patch('huayang_os.server.read_background_status', return_value={'status':'ok'}) as status:
            code, raw, headers = self.raw_request(path, host, Cookie=self.cookie)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)['scheduler']['tasks'][0]['scope'], 'system')
            self.assertEqual(headers['Cache-Control'], 'no-store')
            status.assert_called_once_with(self.app.background)
        with patch.object(self.app.scheduler, 'status', side_effect=OSError('private-path')):
            code, raw, _ = self.raw_request(path, host, Cookie=self.cookie)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw)['scheduler']['service_state'], 'unavailable')
            self.assertNotIn(b'private-path', raw)

    def test_scheduler_activity_validates_pagination_and_reads_business_units_only(self):
        from types import SimpleNamespace
        from huayang_os.flow_state import FlowState, canonical
        state = FlowState(Path(self.temp.name) / 'flow')
        rows = {f'unit-{n:02d}': {'descriptor': {'unit_id': f'unit-{n:02d}', 'revision': 1,
                    'payload_sha256': 'a' * 64, 'state': 'active'}, 'pending': True,
                    'prepared': None, 'binding': None, 'blocked': False} for n in range(25)}
        with state.db() as db:
            db.execute('INSERT INTO meta VALUES (?,?)', ('published-units:registry', canonical({'rows': rows})))
            db.execute('INSERT INTO meta VALUES (?,?)', ('background-maintenance:control',
                       canonical({'enabled': True, 'status': 'running'})))
            db.execute('''CREATE TABLE system_tasks (task_id TEXT PRIMARY KEY,event_payload TEXT)''')
            db.execute('INSERT INTO system_tasks VALUES (?,?)', ('knowledge-maintenance', canonical({'session': 'owner'})))
        self.app.background = SimpleNamespace(directory=state.directory / 'background')
        self.app.scheduler = SimpleNamespace(status=lambda: {'service_state': 'running', 'worker_alive': True, 'tasks': []})
        host = self.base.split('://')[1]
        path = '/workbench/api/scheduler'
        self.assertEqual(self.raw_request(path + '?offset=20&limit=20', host)[0], 401)
        code, raw, headers = self.raw_request(path + '?offset=20&limit=20', host, Cookie=self.cookie)
        self.assertEqual(code, 200)
        activity = json.loads(raw)['activity']
        self.assertEqual((activity['offset'], activity['limit'], activity['total']), (20, 20, 25))
        self.assertEqual(len(activity['items']), 5)
        self.assertFalse(activity['has_more'])
        self.assertEqual(activity['counts']['queued'], 25)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        for query in ('offset=-1', 'offset=1000001', 'offset=abc', 'offset=', 'offset=1&offset=2',
                      'limit=0', 'limit=21', 'limit=', 'limit=20&limit=20', 'secret=unexpected', 'offset=1.0'):
            with self.subTest(query=query):
                code, raw, _ = self.raw_request(path + '?' + query, host, Cookie=self.cookie)
                self.assertEqual(code, 400)
                self.assertNotIn(b'synthetic-api-secret', raw)

    def test_scheduler_sections_do_not_wait_for_the_unrelated_projection(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        ready = {'schema_version':1,'service_state':'running','tasks':[],'runs':[]}
        self.app.scheduler = SimpleNamespace(status=Mock(return_value=ready),
                                              status_runtime=Mock(return_value={'service_state':'running'}))
        host = self.base.split('://')[1]
        route = '/workbench/api/scheduler'
        self.assertEqual(self.raw_request(route+'?view=tasks', host)[0], 401)
        with patch('huayang_os.server.read_background_status') as background, \
             patch('huayang_os.server.read_scheduler_activity', return_value={'available':False}) as activity:
            code, raw, _ = self.raw_request(route+'?view=tasks', host, Cookie=self.cookie)
            self.assertEqual((code, json.loads(raw)), (200, {'scheduler':ready}))
            activity.assert_not_called()
            self.app.scheduler.status.reset_mock()
            code, raw, _ = self.raw_request(route+'?view=activity&offset=20', host, Cookie=self.cookie)
            self.assertEqual((code, json.loads(raw)), (200, {'activity':{'available':False}}))
            activity.assert_called_once_with(self.app.background, {'service_state':'running'}, offset=20, limit=20)
            self.app.scheduler.status.assert_not_called()
            background.assert_not_called()
        for query in ('view=tasks&offset=1', 'view=tasks&receipt=all', 'view=bad'):
            self.assertEqual(self.raw_request(route+'?'+query, host, Cookie=self.cookie)[0], 400)

    def request(self, path="", method="GET", body=None, token="admin", origin=None):
        headers = {"Cookie": self.cookie if token == "admin" else "", "Content-Type": "application/json", "Origin": origin or self.base}
        request = Request(self.base + "/workbench/api/credentials" + path,
                          data=None if body is None else json.dumps(body).encode(), headers=headers, method=method)
        try:
            with urlopen(request) as response:
                return response.status, response.read(), response.headers
        except HTTPError as error:
            with error:
                return error.code, error.read(), error.headers

    def prices_request(self, suffix='', method='GET', body=None, *, authenticated=True, origin=None):
        request = Request(self.base + '/workbench/api/prices' + suffix, method=method,
                          data=None if body is None else json.dumps(body).encode(),
                          headers={'Cookie': self.cookie if authenticated else '',
                                   'Content-Type': 'application/json', 'Origin': origin or self.base})
        try:
            with urlopen(request) as response:
                return response.status, json.loads(response.read()), response.headers
        except HTTPError as error:
            with error:
                return error.code, json.loads(error.read()), error.headers

    def test_price_maintenance_requires_owner_origin_and_explicit_refresh(self):
        calls = []
        class Book:
            def snapshot(book, gateway, **kwargs):
                calls.append(('read', kwargs))
                return {'revision': 'one', 'entries': []}
            def update(book, body, gateway):
                calls.append(('write', body))
                return {'revision': 'two', 'entries': []}
        self.app.price_book = Book()
        for suffix, method, body in (('', 'GET', None), ('', 'PUT', {}), ('/refresh', 'POST', {})):
            self.assertEqual(self.prices_request(suffix, method, body, authenticated=False)[0], 401)
        self.assertEqual(calls, [])
        code, result, headers = self.prices_request()
        self.assertEqual(code, 200)
        self.assertEqual(result['revision'], 'one')
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(calls[-1], ('read', {}))
        self.assertEqual(self.prices_request('/refresh', 'POST', {}, origin='https://other.example')[0], 403)
        self.assertEqual(self.prices_request('', 'PUT', {}, origin='https://other.example')[0], 403)
        self.assertEqual(self.prices_request('/refresh', 'POST', {'url': 'https://other.example'})[0], 400)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.prices_request('/refresh', 'POST', {})[0], 200)
        self.assertEqual(calls[-1], ('read', {'refresh': True}))
        payload = {'revision': 'one', 'action': 'restore', 'key': 'model.example|model'}
        self.assertEqual(self.prices_request('', 'PUT', payload)[1]['revision'], 'two')
        self.assertEqual(calls[-1], ('write', payload))

    def test_usage_uses_display_prices_without_fetching_or_changing_native_costs(self):
        class Book:
            def usage_prices(book):
                return {'schema_version': 1, 'effective_rates': {}}
            def snapshot(book, *args, **kwargs):
                raise AssertionError('Usage must not trigger a public price download')
        self.app.price_book = Book()
        host = self.base.split('://')[1]
        with patch('huayang_os.server.read_usage', return_value={'status': 'ok'}) as read:
            self.assertEqual(self.raw_request('/workbench/api/usage?period=today', host, Cookie=self.cookie)[0], 200)
            read.assert_called_once_with(self.app.gateway, 'today', None, None,
                                         prices={'schema_version': 1, 'effective_rates': {}})

    def test_prices_unconfigured_is_explicit(self):
        self.assertEqual(self.prices_request()[0], 503)

    def test_administrator_only_and_origin_check(self):
        for token, expected in (("unknown", 401), ("member", 401)):
            code, raw, _ = self.request("/" + self.record["id"] + "/reveal", "POST", {}, token=token)
            self.assertEqual(code, expected)
            self.assertNotIn(b"synthetic-api-secret", raw)
        code, _, _ = self.request("/" + self.record["id"], "PUT", {"version": 1, "enabled": False}, origin="https://other.example")
        self.assertEqual(code, 403)
        self.assertTrue(self.vault.get(self.record["id"])["enabled"])

    def test_list_redaction_explicit_reveal_and_blank_edit(self):
        code, raw, headers = self.request()
        self.assertEqual(code, 200)
        self.assertNotIn(b"synthetic-api-secret", raw)
        self.assertEqual(headers["Cache-Control"], "no-store")
        code, raw, _ = self.request("/" + self.record["id"] + "/reveal", "POST", {})
        self.assertEqual(json.loads(raw)["secret"], "synthetic-api-secret")
        code, _, _ = self.request("/" + self.record["id"], "PUT", {"version": 1, "name": "Renamed", "secret": ""})
        self.assertEqual(code, 200)
        self.assertEqual(self.vault.model_secret(self.record["id"]), "synthetic-api-secret")

    def test_invalid_payload_does_not_modify_store(self):
        before = self.vault.list()
        for value in ([], {"unexpected": "field"}, {"name": "x", "kind": "invalid", "secret": "x"}):
            self.assertEqual(self.request(method="POST", body=value)[0], 400)
        self.assertEqual(self.vault.list(), before)

    def test_internal_resolution_needs_own_token_and_allowed_model_credential(self):
        self.vault.import_once("coding", {"name": "Coding", "secret": "synthetic-coding"}, usage="coding")
        website = self.vault.save({"name": "Website", "kind": "website", "secret": "synthetic-password"}, actor="fixture")
        def resolve(identifier, token):
            request = Request(self.base + "/internal/credentials/" + identifier,
                              headers={"Authorization": "Bearer " + token})
            try:
                with urlopen(request) as response:
                    return response.status, response.read(), response.headers
            except HTTPError as error:
                with error:
                    return error.code, error.read(), error.headers
        for token in ("", "admin", "wrong-resolver-token"):
            code, raw, _ = resolve(self.record["id"], token)
            self.assertEqual(code, 401)
            self.assertNotIn(b"synthetic-api-secret", raw)
        code, raw, headers = resolve(self.record["id"], "fixture-resolver-token")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["secret"], "synthetic-api-secret")
        self.assertEqual(headers["Cache-Control"], "no-store")
        for identifier in ("coding", website["id"]):
            code, raw, _ = resolve(identifier, "fixture-resolver-token")
            self.assertEqual(code, 409)
            self.assertNotIn(b"synthetic-", raw)
        self.vault.save({"enabled": False}, identifier=self.record["id"], expected_version=1, actor="fixture")
        self.assertEqual(resolve(self.record["id"], "fixture-resolver-token")[0], 409)

    def raw_request(self, path, host, **extra):
        connection = HTTPConnection("127.0.0.1", self.server_port, timeout=5)
        try:
            connection.request("GET", path, headers={"Host": host, **extra})
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            connection.close()

    def test_configured_https_host_and_shell_navigation_without_default_ports(self):
        self.app.origins.add("https://work.example:28443")
        code, raw, _ = self.raw_request("/workbench/credentials", "work.example:28443", Cookie=self.cookie)
        self.assertEqual(code, 200)
        self.assertIn(b'href="/workbench/#models"', raw)
        self.assertNotIn(b"{{gateway_ui_url}}", raw)
        self.assertNotIn(b":17862", raw)
        code, _, _ = self.raw_request("/workbench/credentials", "other.example",
                                       **{"X-Forwarded-Host": "work.example:28443"})
        self.assertEqual(code, 403)

    def test_redirect_uses_relative_same_origin_or_configured_frontend(self):
        self.app.origins.add("https://work.example:28443")
        code, _, headers = self.raw_request("/", "work.example:28443")
        self.assertEqual(code, 302)
        self.assertEqual(headers["Location"], "/workbench/")
        code, _, headers = self.raw_request("/credential-center.html", self.base.split("://")[1])
        self.assertEqual(code, 302)
        self.assertEqual(headers["Location"], "https://work.example:28443/workbench/credentials")

    def test_shell_embeds_configured_native_apps_and_keeps_csp_restricted(self):
        self.app.origins.add("https://work.example:28443")
        code, raw, headers = self.raw_request("/workbench/", "work.example:28443", Cookie=self.cookie)
        self.assertEqual(code, 200)
        self.assertIn(b'data-src="https://work.example:28443/platform/knowledge-bases"', raw)
        self.assertIn(b'data-src="https://models.example:29443/ui/models-and-endpoints/?from=workbench"', raw)
        self.assertIn(b'data-src="/workbench/credentials?embedded=1"', raw)
        self.assertNotIn(b"synthetic-api-secret", raw)
        self.assertIn("frame-src 'self' https://work.example:28443 https://models.example:29443", headers['Content-Security-Policy'])
        self.assertNotIn("unsafe-inline", headers['Content-Security-Policy'])
        code, _, headers = self.raw_request("/workbench/", self.base.split("://")[1])
        self.assertEqual(code, 302)
        self.assertEqual(headers['Location'], 'https://work.example:28443/workbench/')

    def test_shell_allows_same_origin_logo_and_keeps_images_restricted(self):
        self.app.origins.add("https://work.example:28443")
        host = "work.example:28443"
        code, _, headers = self.raw_request("/workbench/", host, Cookie=self.cookie)
        self.assertEqual(code, 200)
        directives = {parts[0]: parts[1:] for item in headers['Content-Security-Policy'].split(';')
                      if (parts := item.split())}
        self.assertEqual(directives['img-src'], ["'self'", 'data:'])
        self.assertEqual(directives['default-src'], ["'none'"])
        self.assertEqual(directives['script-src'], ["'self'"])
        self.assertEqual(directives['style-src'], ["'self'"])
        self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
        code, raw, headers = self.raw_request("/workbench/huayang-symbol.svg", host)
        self.assertEqual(code, 200)
        self.assertEqual(headers['Content-Type'], 'image/svg+xml')
        self.assertEqual(raw, (self.app.static_root / 'assets/brand/huayang-symbol.svg').read_bytes())

    def test_overview_requires_independent_owner_session(self):
        host = self.base.split("://")[1]
        for token, expected in (("", 401), ("member", 401), ("admin", 200)):
            code, raw, headers = self.raw_request('/workbench/api/overview', host, Cookie=self.cookie if token == 'admin' else '')
            self.assertEqual(code, expected)
            self.assertNotIn(b"synthetic-api-secret", raw)
            self.assertEqual(headers['Cache-Control'], 'no-store')

    def maintenance_request(self, token='admin', method='GET'):
        request = Request(self.base + '/workbench/api/maintenance', method=method,
                          headers={'Cookie':self.cookie if token == 'admin' else '', 'Origin': self.base})
        try:
            with urlopen(request) as response:
                return response.status, json.loads(response.read()), response.headers
        except HTTPError as error:
            with error:
                return error.code, json.loads(error.read()), error.headers

    def test_maintenance_is_manual_admin_only_and_returns_summary_fields(self):
        calls = []
        result = {'read_only': True, 'model_calls': 0, 'checked_at': '2026-10-09T00:00:00Z',
                  'libraries': [{'knowledge_base_id': 'formal', 'complete': True, 'read_only': True,
                                 'items': [{'id': 'one', 'title': '标题', 'version': 'v1', 'status': 'adopted',
                                            'tags': [], 'source_count': 0, 'issues': ['missing_tags'],
                                            'content': 'synthetic-private-body'}]}]}
        self.app.maintenance = lambda: (calls.append(True) or result)
        for token, expected in (('', 401), ('member', 401)):
            self.assertEqual(self.maintenance_request(token)[0], expected)
        self.assertEqual(calls, [])
        self.assertEqual(self.maintenance_request(method='POST')[0], 404)
        code, data, headers = self.maintenance_request()
        self.assertEqual(code, 200)
        self.assertEqual(calls, [True])
        self.assertEqual(data['libraries'][0]['items'][0]['issues'], ['missing_tags'])
        self.assertNotIn('synthetic-private-body', json.dumps(data))
        self.assertEqual(headers['Cache-Control'], 'no-store')

    def test_maintenance_unconfigured_incomplete_and_failure_are_safe(self):
        self.assertEqual(self.maintenance_request()[0], 503)
        self.app.maintenance = lambda: {'read_only': True, 'model_calls': 0,
                                       'libraries': [dict(complete=True, read_only=True, items=[{}] * 101)]}
        self.assertEqual(self.maintenance_request()[0], 503)
        self.app.maintenance = lambda: {'read_only': True, 'model_calls': 0,
                                       'libraries': [{'complete': False, 'items': []}]}
        self.assertEqual(self.maintenance_request()[0], 503)
        def fail():
            raise RuntimeError('synthetic-private-body')
        self.app.maintenance = fail
        code, data, _ = self.maintenance_request()
        self.assertEqual(code, 503)
        self.assertNotIn('synthetic-private-body', json.dumps(data))

    def test_concurrent_maintenance_is_rejected_and_lock_released_after_failure(self):
        entered, release = threading.Event(), threading.Event()
        def preview():
            entered.set()
            release.wait(3)
            raise RuntimeError('fixture')
        self.app.maintenance = preview
        results = []
        thread = threading.Thread(target=lambda: results.append(self.maintenance_request()[0]))
        thread.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.maintenance_request()[0], 409)
        finally:
            release.set()
            thread.join(3)
        self.assertEqual(results, [503])
        self.assertEqual(self.maintenance_request()[0], 503)

    def test_credentials_login_returns_to_shell_and_embedded_route_remains_available(self):
        host = 'work.example:28443'
        self.app.origins.add('https://' + host)
        for path, target in [('/workbench/', '/workbench/login'), ('/workbench/credentials?embedded=1', '/workbench/login#credentials')]:
            code, _, headers = self.raw_request(path, host)
            self.assertEqual((code, headers['Location']), (302, target))
            self.assertEqual(headers['Cache-Control'], 'no-store')
        code, raw, _ = self.raw_request('/workbench/login', host)
        self.assertEqual(code, 200)
        self.assertIn(b'id="login-form"', raw)
        self.assertNotIn(b'<iframe', raw)
        self.assertNotIn(b'<nav', raw)
        code, _, headers = self.raw_request('/workbench/login', host, Cookie=self.cookie)
        self.assertEqual((code, headers['Location']), (302, '/workbench/'))
        code, raw, _ = self.raw_request('/workbench/credentials?embedded=1', host, Cookie=self.cookie)
        self.assertEqual(code, 200)
        self.assertIn(b'href="/workbench/#home"', raw)


class WorkbenchMaintenanceConfigurationTests(unittest.TestCase):
    def test_main_only_configures_preview_with_both_explicit_paths(self):
        environment = {'HUAYANG_VAULT_DIR': 'vault', 'HUAYANG_VAULT_KEY': 'key',
                       'LITELLM_URL': 'http://gateway', 'LITELLM_MASTER_KEY': 'fixture',
                       'WEKNORA_AUTH_URL': 'http://weknora/api/v1/auth/me', 'HUAYANG_STATIC_ROOT': 'web',
                       'HUAYANG_PUBLIC_ORIGINS': '["https://work.example"]', 'HUAYANG_RESOLVE_TOKEN': 'fixture',
                       'HUAYANG_FRONTEND_URL': 'https://work.example', 'HUAYANG_GATEWAY_URL': 'https://models.example'}
        for configured in (False, True):
            values = dict(environment, HUAYANG_KNOWLEDGE_CONFIG='/readonly/knowledge.json')
            if configured:
                values['HUAYANG_FLOW_STATE'] = '/readonly/knowledge-flow'
            with self.subTest(configured=configured), patch.dict(os.environ, values, clear=True), \
                    patch.object(server_module, 'Vault') as vault, patch.object(server_module, 'Gateway'), \
                    patch.object(server_module, 'Application') as application, \
                    patch.object(server_module, 'handler_for'), patch.object(server_module, 'ThreadingHTTPServer'), \
                    patch.object(server_module.threading, 'Thread'), patch.object(server_module, 'preview_factory') as factory:
                server_module.main()
                if configured:
                    factory.assert_called_once_with('/readonly/knowledge.json', '/readonly/knowledge-flow',
                                                    vault.return_value, environment['WEKNORA_AUTH_URL'],
                                                    public_base_url=environment['HUAYANG_FRONTEND_URL'])
                    self.assertIs(application.call_args.kwargs['maintenance'], factory.return_value)
                else:
                    factory.assert_not_called()
                    self.assertIsNone(application.call_args.kwargs['maintenance'])


if __name__ == "__main__":
    unittest.main()
