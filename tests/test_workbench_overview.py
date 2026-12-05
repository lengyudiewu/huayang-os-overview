from datetime import datetime, timedelta, timezone
from contextlib import closing
import json
from pathlib import Path
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

from huayang_os.server import Application
from huayang_os.credentials import Vault
from huayang_os.gateway import Gateway


class OverviewConcurrencyTests(unittest.TestCase):
    def test_independent_status_reads_overlap_and_return_in_one_overview(self):
        from unittest.mock import patch

        app = Application(None, None, '', '.', [])
        app.health_urls = {'weknora': 'fixture-weknora', 'gateway': 'fixture-gateway',
                           'unrelated': 'fixture-out-of-scope'}
        base = {'services': {'weknora': {'status': 'unknown'}, 'gateway': {'status': 'unknown'}},
                'budgets': [{'id': 'cash_monthly', 'used': None}]}
        background_failure = {'schema_version': 1, 'state': 'unavailable'}
        simultaneous = threading.Barrier(4, timeout=2)

        def budget(target, *args):
            simultaneous.wait()
            self.assertEqual(set(target), {'budgets'})
            target['budgets'][0]['used'] = 3

        def probe(url):
            simultaneous.wait()
            return {'status': 'online' if url == 'fixture-weknora' else 'offline'}

        def background(queue):
            simultaneous.wait()
            return background_failure

        with (patch('huayang_os.server.read_overview', return_value=base) as read,
              patch('huayang_os.server.refresh_cash_budget', side_effect=budget) as cash,
              patch('huayang_os.server.probe_health', side_effect=probe) as health,
              patch('huayang_os.server.read_background_status', side_effect=background) as status):
            value = app.overview()
        read.assert_called_once_with(app.overview_path)
        cash.assert_called_once()
        status.assert_called_once_with(app.background)
        self.assertCountEqual([call.args[0] for call in health.call_args_list], ['fixture-weknora', 'fixture-gateway'])
        self.assertEqual(value['budgets'], [{'id': 'cash_monthly', 'used': 3}])
        self.assertEqual(value['services']['weknora']['status'], 'online')
        self.assertEqual(value['services']['gateway']['status'], 'offline')
        self.assertEqual(value['services']['workbench']['status'], 'online')
        self.assertEqual(value['knowledge_background'], background_failure)


class OverviewTests(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[1] / '.build'
        build.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='overview-', dir=build)
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'overview.json'
        self.app = Application(None, None, '', '.', [])
        self.app.overview_path = self.path
        self.now = datetime.now(timezone.utc).isoformat()

    def write(self, value):
        self.path.write_text(json.dumps(value), encoding='utf-8')

    def test_missing_snapshot_is_unknown_without_invented_measurement(self):
        self.assertTrue(callable(getattr(self.app, 'overview', None)), 'overview must return safe unknown measurements')
        value = self.app.overview()
        self.assertEqual(value['services']['weknora'], {'status': 'unknown', 'checked_at': None})
        self.assertEqual(value['budgets'], [])

    def test_stale_and_future_observations_never_claim_online_or_remaining_budget(self):
        for checked in ((datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
                        (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()):
            self.write({'schema_version': 1, 'services': {'weknora': {'status': 'online', 'checked_at': checked}},
                        'budgets': [{'id': 'cash_testing', 'unit': 'CNY', 'used': 1, 'limit': 20, 'checked_at': checked}]})
            value = self.app.overview()
            self.assertEqual(value['services']['weknora']['status'], 'unknown')
            self.assertEqual(value['services']['weknora']['checked_at'], checked)
            self.assertEqual(value['budgets'][0]['status'], 'unknown')
            self.assertEqual(value['budgets'][0]['used'], 1)
            self.assertEqual(value['budgets'][0]['limit'], 20)

    def test_budget_boundaries_are_computed_and_unknown_secrets_are_discarded(self):
        for used, limit, expected in ((15.99, 20, 'normal'), (16, 20, 'near_limit'),
                                       (20, 20, 'stopped'), (21, 20, 'stopped'),
                                       (0, 0, 'stopped'), (None, 20, 'unknown'),
                                       (-1, 20, 'unknown'), (True, 20, 'unknown'),
                                       (10 ** 400, 20, 'unknown')):
            self.write({'schema_version': 1, 'secret': 'synthetic-secret',
                        'services': {'gateway': {'status': 'offline', 'checked_at': self.now, 'token': 'synthetic-secret'}},
                        'budgets': [{'id': 'cash_testing', 'unit': 'CNY', 'used': used, 'limit': limit,
                                     'checked_at': self.now, 'status': 'normal', 'key': 'synthetic-secret'}]})
            value = self.app.overview()
            self.assertEqual(value['budgets'][0]['status'], expected)
            self.assertEqual(value['services']['gateway']['status'], 'offline')
            self.assertNotIn('synthetic-secret', json.dumps(value))

    def test_malformed_snapshot_fails_closed(self):
        for value in ([], {'schema_version': 99}, {'schema_version': 1, 'services': []},
                      {'schema_version': 1, 'budgets': 'secret'}):
            self.write(value)
            self.assertEqual(self.app.overview()['services']['gateway']['status'], 'unknown')

    def test_invalid_nested_fields_do_not_break_status_page(self):
        self.write({'schema_version': 1, 'budgets': [{'id': {}, 'unit': 'CNY'},
                                                     {'id': 'gateway', 'unit': []}]})
        self.assertEqual(self.app.overview()['budgets'], [])

    def test_current_readonly_health_probe_overrides_old_snapshot_without_credentials(self):
        class HealthHandler(BaseHTTPRequestHandler):
            def do_GET(handler):
                # A health request with a bearer token is a programming error.
                if handler.headers.get('Authorization'):
                    handler.send_response(403)
                else:
                    handler.send_response({'/native-health': 200, '/unavailable': 503, '/missing': 404}.get(handler.path, 404))
                handler.end_headers()
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), HealthHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def finish():
            server.shutdown(); server.server_close(); thread.join(2)
        self.addCleanup(finish)
        self.app.health_urls = {'weknora': f'http://127.0.0.1:{server.server_port}/native-health',
                                'gateway': f'http://127.0.0.1:{server.server_port}/unavailable'}
        value = self.app.overview()
        self.assertEqual(value['services']['weknora']['status'], 'online')
        self.assertEqual(value['services']['gateway']['status'], 'offline')
        self.assertEqual(value['services']['workbench']['status'], 'online')
        self.assertIsNotNone(value['services']['gateway']['checked_at'])
        self.app.health_urls['gateway'] = f'http://127.0.0.1:{server.server_port}/missing'
        self.assertEqual(self.app.overview()['services']['gateway']['status'], 'unknown')


class BudgetHTTPTests(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[1] / '.build'
        build.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='budget-overview-', dir=build)
        self.addCleanup(self.temp.cleanup)
        directory = Path(self.temp.name)
        self.path = directory / 'overview.json'
        self.vault = Vault(directory / 'vault', directory / 'key', initialize=True)
        self.vault.import_once('knowledge-cash-access', {'name': 'Cash key', 'kind': 'api',
                               'service': 'LiteLLM', 'secret': 'synthetic-cash-access'})
        self.status = 200
        self.response = {'key': 'synthetic-private-hash', 'info': {'spend': 2, 'max_budget': 99 / 7,
                         'blocked': False, 'token': 'synthetic-private-token', 'models': ['private-model']}}
        self.requests = []
        owner = self
        class BudgetHandler(BaseHTTPRequestHandler):
            def do_GET(handler):
                owner.requests.append((handler.path, handler.headers.get('Authorization')))
                raw = json.dumps(owner.response).encode()
                handler.send_response(owner.status); handler.end_headers(); handler.wfile.write(raw)
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), BudgetHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def finish():
            server.shutdown(); server.server_close(); thread.join(2)
        self.addCleanup(finish)
        self.app = Application(self.vault, Gateway(f'http://127.0.0.1:{server.server_port}', 'synthetic-master'),
                               '', '.', [], overview_path=self.path)
        self.old = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        self.snapshot = {'schema_version': 1,
                         'budget_access': {'credential_id': 'knowledge-cash-access',
                                           'exchange_rate_cny_per_usd': 7, 'approved_cap_cny': 100},
                         'budgets': [{'id': 'cash_monthly', 'unit': 'CNY', 'used': 3, 'limit': 99, 'checked_at': self.old},
                                     {'id': 'token_plan', 'unit': 'tokens', 'used': None, 'limit': None, 'checked_at': self.old}]}
        self.write()

    def write(self):
        self.path.write_text(json.dumps(self.snapshot), encoding='utf-8')

    def cash(self):
        return next(budget for budget in self.app.overview()['budgets'] if budget['id'] == 'cash_monthly')

    def test_live_key_info_refreshes_old_usage_at_configured_gateway_without_exposing_keys(self):
        result = self.app.overview()
        cash = result['budgets'][0]
        self.assertEqual(cash['status'], 'normal')
        self.assertEqual(cash['used'], 14)
        self.assertEqual(cash['limit'], 99)
        self.assertEqual(cash['approved_limit'], 100)
        self.assertTrue(cash['fresh'])
        self.assertNotEqual(cash['checked_at'], self.old)
        self.assertEqual(result['budgets'][1]['status'], 'unknown')
        self.assertEqual(self.requests, [('/key/info', 'Bearer synthetic-cash-access')])
        for secret in ('synthetic-cash-access', 'synthetic-master', 'synthetic-private', 'private-model', 'budget_access'):
            self.assertNotIn(secret, json.dumps(result))
        with closing(self.vault.connect()) as database:
            actor = database.execute("SELECT actor FROM audit WHERE action='reveal'").fetchone()[0]
        self.assertEqual(actor, 'workbench-budget-overview')

    def test_live_boundary_and_blocked_key_display_stop(self):
        for spend, blocked, expected in ((11.4, False, 'near_limit'), (99 / 7, False, 'stopped'),
                                          (0, True, 'stopped'), (0, None, 'normal')):
            self.response['info']['spend'] = spend
            self.response['info']['blocked'] = blocked
            self.assertEqual(self.cash()['status'], expected)

    def test_failed_or_malformed_live_read_keeps_historical_numbers_unknown(self):
        for status, response in ((503, {}), (200, {'info': {'spend': -1, 'max_budget': 1, 'blocked': False}}),
                                 (200, {'info': {'spend': 2, 'max_budget': None, 'blocked': False}}),
                                 (200, {'info': {'spend': True, 'max_budget': 1, 'blocked': False}}),
                                 (200, {'info': {'spend': 1, 'max_budget': 2, 'blocked': 'false'}}),
                                 (200, {'info': []})):
            self.status, self.response = status, response
            cash = self.cash()
            self.assertEqual((cash['used'], cash['limit'], cash['checked_at']), (3, 99, self.old))
            self.assertEqual(cash['status'], 'unknown')
            self.assertFalse(cash['fresh'])

    def test_live_failure_cannot_leave_a_recent_snapshot_looking_current(self):
        recent = datetime.now(timezone.utc).isoformat()
        self.snapshot['budgets'][0]['checked_at'] = recent
        self.write()
        self.status = 503
        cash = self.cash()
        self.assertEqual(cash['used'], 3)
        self.assertEqual(cash['checked_at'], recent)
        self.assertEqual(cash['status'], 'unknown')
        self.assertFalse(cash['fresh'])

    def test_missing_historical_usage_is_unknown_without_fabricated_zero(self):
        self.snapshot['budgets'] = []
        self.write()
        self.status = 503
        result = self.app.overview()
        self.assertEqual([budget['id'] for budget in result['budgets']], ['cash_monthly', 'token_plan'])
        for budget in result['budgets']:
            self.assertIsNone(budget['used'])
            self.assertIsNone(budget['limit'])
            self.assertEqual(budget['status'], 'unknown')

    def test_snapshot_address_cannot_redirect_native_budget_request(self):
        self.snapshot['budget_access']['url'] = 'https://other.invalid'
        self.write()
        self.assertEqual(self.cash()['status'], 'normal')
        self.assertEqual(self.requests, [('/key/info', 'Bearer synthetic-cash-access')])

    def test_disabled_wrong_kind_or_service_do_not_reveal_or_query(self):
        for update in ({'enabled': False}, {'enabled': True, 'kind': 'website'},
                       {'kind': 'api', 'service': 'Other'}):
            record = self.vault.get('knowledge-cash-access')
            self.vault.save(update, identifier=record['id'], expected_version=record['version'], actor='fixture')
            self.assertEqual(self.cash()['status'], 'unknown')
        self.assertEqual(self.requests, [])
        with closing(self.vault.connect()) as database:
            self.assertEqual(database.execute("SELECT count(*) FROM audit WHERE action='reveal'").fetchone()[0], 0)

    def test_access_reference_cannot_select_other_keys_or_redirect_requests(self):
        for invalid in ({'credential_id': 'other-key'}, {'exchange_rate_cny_per_usd': 0},
                        {'exchange_rate_cny_per_usd': True}, {'approved_cap_cny': None}):
            self.snapshot['budget_access'] = {'credential_id': 'knowledge-cash-access',
                                             'exchange_rate_cny_per_usd': 7, 'approved_cap_cny': 100}
            self.snapshot['budget_access'].update(invalid)
            self.write()
            self.assertEqual(self.cash()['status'], 'unknown')
        self.assertEqual(self.requests, [])


if __name__ == '__main__':
    unittest.main()
