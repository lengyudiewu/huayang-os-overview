import json
from concurrent.futures import ThreadPoolExecutor
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from huayang_os.credentials import CredentialError
from huayang_os.model_bindings import BindingError
from huayang_os.workbench_models import ModelSettings, public_error
import test_workbench_api as workbench_fixture


class ModelSettingsAPITests(unittest.TestCase):
    setUp = workbench_fixture.WorkbenchAPITests.setUp
    start_server = workbench_fixture.WorkbenchAPITests.start_server

    def call(self, suffix='', method='GET', body=None, authenticated=True, origin=None):
        request = Request(self.base + '/workbench/api/model-settings' + suffix, method=method,
                          data=None if body is None else json.dumps(body).encode(),
                          headers={'Cookie': self.cookie if authenticated else '',
                                   'Content-Type': 'application/json', 'Origin': origin or self.base})
        try:
            response = urlopen(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read()), response.headers

    def test_owner_origin_and_no_store(self):
        facade = Mock()
        facade.snapshot.return_value = {'configuration': {'revision': 1}}
        facade.save.return_value = {'configuration': {'revision': 2}}
        facade.refresh.return_value = {'catalog': {}}
        facade.provision.return_value = {'state': 'ready'}
        self.app.model_settings = facade
        self.assertEqual(self.call(authenticated=False)[0], 401)
        facade.snapshot.assert_not_called()
        status, data, headers = self.call()
        self.assertEqual(status, 200)
        self.assertEqual(data['configuration']['revision'], 1)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        for suffix, method in [('', 'PUT'), ('/catalog', 'POST'), ('/routes', 'POST')]:
            self.assertEqual(self.call(suffix, method, {}, origin='http://untrusted.test')[0], 403)
            self.assertEqual(self.call(suffix, method, {}, authenticated=False)[0], 401)
        facade.save.assert_not_called()
        facade.refresh.assert_not_called()
        facade.provision.assert_not_called()
        self.assertEqual(self.call('', 'PUT', {'configuration': {}, 'expected_revision': 1})[0], 200)
        self.assertTrue(facade.save.call_args.kwargs['actor'])
        self.assertEqual(self.call('/catalog', 'POST', {})[0], 200)
        self.assertEqual(self.call('/catalog', 'POST', {'unexpected': True})[0], 400)
        self.assertEqual(facade.refresh.call_count, 1)
        self.assertEqual(self.call('/routes', 'POST', {'connection_id': 'test'})[0], 200)

    def test_errors_are_redacted_and_conflict_keeps_http_semantics(self):
        self.app.model_settings = Mock()
        self.app.model_settings.save.side_effect = CredentialError('synthetic-secret private/path', 409)
        code, data, _ = self.call('', 'PUT', {})
        self.assertEqual(code, 409)
        self.assertNotIn('synthetic-secret', json.dumps(data))
        self.app.model_settings.snapshot.side_effect = RuntimeError('Bearer synthetic-secret')
        code, data, _ = self.call()
        self.assertEqual(code, 503)
        self.assertNotIn('synthetic-secret', json.dumps(data))

    def test_slow_catalog_does_not_hold_shared_session_gate(self):
        entered, release = threading.Event(), threading.Event()
        def refresh():
            entered.set()
            if not release.wait(4):
                raise RuntimeError('fixture did not release catalog')
            return {'catalog': {}}
        self.app.model_settings = Mock(refresh=refresh)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.call, '/catalog', 'POST', {})
            try:
                self.assertTrue(entered.wait(2))
                request = Request(self.base + '/workbench/api/session', headers={'Cookie': self.cookie})
                with urlopen(request, timeout=1) as response:
                    self.assertEqual(response.status, 200)
                    self.assertTrue(json.loads(response.read())['authenticated'])
            finally:
                release.set()
            self.assertEqual(future.result(timeout=2)[0], 200)


class ModelSettingsFacadeTests(unittest.TestCase):
    def test_snapshot_reveals_only_credential_references(self):
        from huayang_os.native_knowledge_queue import EFFORT, MODEL, PURPOSES
        vault = Mock()
        vault.list.return_value = [
            {'id': 'provider', 'kind': 'model_api', 'name': 'Provider', 'enabled': True,
             'version': 2, 'secret': 'synthetic-secret', 'api_base': 'https://private.test'},
            {'id': 'ssh', 'kind': 'application', 'secret': 'synthetic-other-secret'},
        ]
        runtime = SimpleNamespace(vault=lambda: vault)
        with patch('huayang_os.model_bindings.load_config', return_value={'revision': 1, 'connections': {}}), \
                patch('huayang_os.model_bindings.configuration_installed', return_value=True), \
                patch('huayang_os.model_bindings.catalog', return_value={'connections': {}}):
            result = ModelSettings(runtime).snapshot()
        self.assertEqual(len(result['credentials']), 1)
        self.assertEqual(set(result['credentials'][0]), {'id', 'kind', 'name', 'enabled', 'version'})
        self.assertEqual(result['native_knowledge'], {'model_id': MODEL, 'reasoning_effort': EFFORT,
                                                       'purposes': sorted(PURPOSES)})
        self.assertNotIn('native_knowledge', result['configuration'])
        self.assertNotIn('synthetic-', json.dumps(result))
        vault.reveal.assert_not_called()

    def test_save_is_cas_only_no_remote_refresh_and_validates_shape(self):
        facade = ModelSettings(object())
        with patch('huayang_os.model_bindings.save_config', return_value={'revision': 2, 'connections': {}}) as save, \
                patch('huayang_os.model_bindings.catalog') as catalog:
            for payload in ([], {}, {'configuration': {}, 'expected_revision': True},
                            {'configuration': {}, 'expected_revision': 1, 'secret': 'not-allowed'}):
                with self.assertRaises(CredentialError):
                    facade.save(payload, actor='test-owner')
            save.assert_not_called()
            result = facade.save({'configuration': {'revision': 1}, 'expected_revision': 1}, actor='test-owner')
            self.assertEqual(result['configuration']['revision'], 2)
            self.assertEqual(save.call_args.kwargs['expected_revision'], 1)
            catalog.assert_not_called()
        self.assertEqual(public_error(BindingError('configuration_revision_conflict')).status, 409)

    def test_route_uses_exact_public_fields_and_actor(self):
        facade = ModelSettings(object())
        payload = {'connection_id': 'mimo-token-plan', 'provider_model': 'openai/mimo-v2.5-pro',
                   'gateway_model': 'mimo-v2.5-pro', 'expected_connection_sha256': 'c' * 64}
        with patch('huayang_os.model_bindings.ensure_api_route', return_value={'state': 'ready'}) as route:
            with self.assertRaises(CredentialError):
                facade.provision(dict(payload, secret='reject'), actor='owner')
            with self.assertRaises(CredentialError):
                facade.provision(dict(payload, expected_connection_sha256='wrong'), actor='owner')
            route.assert_not_called()
            self.assertEqual(facade.provision(payload, actor='owner')['state'], 'ready')
            self.assertEqual(route.call_args.kwargs, dict(payload, actor='owner'))


if __name__ == '__main__':
    unittest.main()
