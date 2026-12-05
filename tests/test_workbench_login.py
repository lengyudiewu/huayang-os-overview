"""Real HTTP checks for the workbench -> native LiteLLM login boundary."""
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from huayang_os.credentials import Vault
from huayang_os.gateway import Gateway
from huayang_os.server import Application, handler_for


class WorkbenchLoginTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.tmp = tempfile.TemporaryDirectory(dir=root / '.build', prefix='login-fixture-')
        self.addCleanup(self.tmp.cleanup)
        p = Path(self.tmp.name)
        self.vault = Vault(p / 'vault', p / 'key', initialize=True)
        self.calls = []
        self.native_failure = False
        self.native_gate = None
        self.reuse_gate = None
        self.native_key = 'sk-synthetic-ui-key'
        self.master = 'sk-synthetic-master'
        part = lambda x: base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b'=').decode()
        unsigned = part({'alg': 'HS256'}) + '.' + part({'key': self.native_key, 'user_role': 'proxy_admin', 'exp': int(time.time()) + 3600})
        self.jwt = unsigned + '.' + base64.urlsafe_b64encode(hmac.new(self.master.encode(), unsigned.encode(), hashlib.sha256).digest()).rstrip(b'=').decode()
        fixture = self

        class Native(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_GET(self):
                if self.path == '/me':
                    auth = self.headers.get('Authorization')
                    code = 200 if auth in ('Bearer admin', 'Bearer member') else 401
                    value = {'data': {'user': {'id': 'owner', 'is_system_admin': auth == 'Bearer admin'}}}
                elif self.path == '/key/info':
                    if fixture.reuse_gate:
                        entered, release = fixture.reuse_gate
                        entered.set(); release.wait(4)
                    code = 200 if self.headers.get('Authorization') == 'Bearer ' + fixture.native_key else 401
                    value = {'info': {'blocked': None}}
                else: code, value = 404, {}
                self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(value).encode())
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                fixture.calls.append((self.path, body))
                if fixture.native_gate:
                    entered, release = fixture.native_gate
                    entered.set(); release.wait(4)
                okay = self.path == '/v2/login' and body == {'username': 'fixture-admin', 'password': 'synthetic-password'} and not fixture.native_failure
                self.send_response(200 if okay else 401); self.end_headers()
                self.wfile.write(json.dumps({'token': fixture.jwt, 'redirect_url': 'http://untrusted.example/ignored'} if okay else {'error': 'synthetic-password must not leak'}).encode())

        native = ThreadingHTTPServer(('127.0.0.1', 0), Native)
        self.start_server(native)
        native_url = f'http://127.0.0.1:{native.server_port}'
        self.record = self.vault.save({'name': 'Models', 'kind': 'application', 'service': 'LiteLLM',
            'account': 'fixture-admin', 'address': native_url + '/ui', 'secret': 'synthetic-password'}, actor='fixture')
        self.app = Application(self.vault, Gateway(native_url, self.master), native_url + '/me', root / 'src/huayang_os/web', [],
                               frontend_url=native_url, gateway_url=native_url)
        self.app.models_credential_id = self.record['id']
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler_for(self.app))
        self.start_server(server)
        self.base = f'http://127.0.0.1:{server.server_port}'
        self.app.origins.add(self.base)
        self.app.frontend_url = self.base
        self.app.sessions.frontend_url = self.base
        self.vault.import_once('workbench-owner', {'name':'Workbench', 'kind':'application',
            'service':'Huayang Workbench', 'account':'owner', 'address':self.base, 'secret':'fixture-password'})
        self.cookie = self.app.sessions.cookie(self.app.sessions.login('owner','fixture-password')[0]).split(';')[0]

    def start_server(self, server):
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join(2)))

    def call(self, suffix='login', *, token='admin', origin=None, cookie=None):
        headers = {'Cookie':self.cookie if token == 'admin' else '', 'Origin': origin or self.base, 'Content-Type': 'application/json'}
        if cookie: headers['Cookie'] = headers['Cookie'] + '; ' + cookie
        req = Request(self.base + '/workbench/api/models/' + suffix, data=b'{}', headers=headers, method='POST')
        try: response = urlopen(req)
        except HTTPError as exc: response = exc
        with response: return response.status, response.read(), response.headers

    def test_admin_gets_native_cookie_without_password_or_token_in_body(self):
        code, raw, headers = self.call()
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)['ready'], True)
        self.assertNotIn(self.jwt.encode(), raw)
        self.assertNotIn(b'synthetic-password', raw)
        self.assertIn('token=' + self.jwt, headers['Set-Cookie'])
        self.assertIn('SameSite=Lax', headers['Set-Cookie'])
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(len(self.calls), 1)

    def test_reselect_reuses_valid_native_session_without_creating_more_keys(self):
        self.assertEqual(self.call()[0], 200)
        code, raw, _ = self.call(cookie='token=' + self.jwt)
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)['reused'])
        self.assertEqual(len(self.calls), 1)

    def test_unauthenticated_member_and_foreign_origin_never_read_credentials(self):
        for options, expected in [({'token': 'missing'}, 401), ({'token': 'member'}, 401), ({'origin': 'https://foreign.example'}, 403)]:
            self.assertEqual(self.call(**options)[0], expected)
        self.assertEqual(self.calls, [])

    def test_disabled_or_wrong_destination_credentials_stop_before_upstream_login(self):
        self.vault.save({'enabled': False}, identifier=self.record['id'], expected_version=1, actor='fixture')
        self.assertEqual(self.call()[0], 409)
        self.assertEqual(self.calls, [])

    def test_upstream_failure_is_bounded_and_redacted(self):
        self.native_failure = True
        code, raw, headers = self.call()
        self.assertEqual(code, 503)
        self.assertNotIn(b'synthetic-password', raw)
        self.assertNotIn('Set-Cookie', headers)
        self.assertEqual(len(self.calls), 1)

    def test_logout_clears_cookie_even_after_workbench_token_expired(self):
        code, _, headers = self.call('logout', token='expired')
        self.assertEqual(code, 200)
        self.assertIn('Max-Age=0', headers['Set-Cookie'])
        self.assertEqual(self.call('logout', token='expired', origin='https://foreign.example')[0], 403)
        self.assertEqual(self.calls, [])

    def test_cross_host_or_forged_session_cannot_be_reused(self):
        code, raw, _ = self.call(cookie='token=' + self.jwt[:-8] + 'forgedxx')
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)['reused'])
        self.assertEqual(len(self.calls), 1)
        self.app.gateway_url = 'http://different.example:4000'
        self.assertEqual(self.call()[0], 409)
        self.assertEqual(len(self.calls), 1)

    def test_logout_during_slow_model_bridge_never_issues_native_cookie(self):
        entered, release = threading.Event(), threading.Event()
        self.native_gate = (entered, release)
        results = []
        worker = threading.Thread(target=lambda:results.append(self.call()))
        worker.start()
        try:
            self.assertTrue(entered.wait(2))
            self.app.sessions.logout(self.cookie)
        finally:
            release.set(); worker.join(4)
        self.assertEqual(results[0][0], 401)
        self.assertNotIn('Set-Cookie', results[0][2])

    def test_credential_disabled_during_native_login_or_reuse_never_issues_cookie(self):
        for reuse in (False, True):
            with self.subTest(reuse=reuse):
                row = self.vault.get(self.record['id'])
                if row['enabled'] is not True:
                    row = self.vault.save({'enabled':True},identifier=row['id'],expected_version=row['version'],actor='fixture')
                entered, release = threading.Event(), threading.Event()
                self.native_gate = None if reuse else (entered,release)
                self.reuse_gate = (entered,release) if reuse else None
                results=[]
                worker=threading.Thread(target=lambda:results.append(self.call(cookie='token='+self.jwt if reuse else None)))
                worker.start()
                try:
                    self.assertTrue(entered.wait(2))
                    self.vault.save({'enabled':False},identifier=row['id'],expected_version=row['version'],actor='fixture')
                finally:
                    release.set();worker.join(4)
                self.assertEqual(results[0][0],409)
                self.assertNotIn('Set-Cookie',results[0][2])


if __name__ == '__main__': unittest.main()
