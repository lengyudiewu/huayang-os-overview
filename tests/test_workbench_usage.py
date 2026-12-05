from datetime import datetime, timezone
import json
import unittest
import threading
from urllib.parse import parse_qs, urlsplit

from huayang_os.credentials import CredentialError
from huayang_os.workbench_usage import read_usage, usage_window


NOW = datetime(2026, 10, 10, 4, 0, tzinfo=timezone.utc)


def row(identifier='a', model='openai/mimo-v2.6-flash', **changes):
    result = {'request_id': identifier, 'startTime': '2026-10-10T01:00:00Z',
              'model': model, 'api_base': 'https://token-plan-cn.xiaomimimo.com/v1/',
              'prompt_tokens': 1000, 'completion_tokens': 100, 'total_tokens': 1100,
              'spend': 0, 'status': 'success',
              'metadata': {'usage_object': {'prompt_tokens': 1000, 'completion_tokens': 100,
                           'prompt_tokens_details': {'cached_tokens': 400}}}}
    result.update(changes)
    return result


class FakeGateway:
    def __init__(self, rows=(), *, fail=False, capped=False, page_size=None, models=()):
        self.rows, self.fail, self.capped = list(rows), fail, capped
        self.calls = []
        self.page_size = page_size
        self.models = list(models)

    def request(self, path):
        self.calls.append(path)
        if self.fail:
            raise CredentialError('secret upstream detail', 503)
        if path == '/model/info':
            return {'data': self.models}
        q = parse_qs(urlsplit(path).query)
        p, size = int(q['page'][0]), self.page_size or int(q['page_size'][0])
        return {'data': self.rows[(p-1)*size:p*size], 'total': len(self.rows),
                'page': p, 'page_size': size, 'total_pages': (len(self.rows)+size-1)//size,
                'total_is_capped': self.capped}


class UsageTests(unittest.TestCase):
    def test_large_fixed_window_reads_are_bounded_parallel_and_keep_exact_totals(self):
        barrier=threading.Barrier(4)
        class ConcurrentGateway(FakeGateway):
            active=0
            peak=0
            guard=threading.Lock()
            def request(gateway,path):
                page=int(parse_qs(urlsplit(path).query).get('page',['1'])[0])
                with gateway.guard:
                    gateway.active+=1;gateway.peak=max(gateway.peak,gateway.active)
                try:
                    if 2<=page<=5:barrier.wait(timeout=2)
                    return super().request(path)
                finally:
                    with gateway.guard:gateway.active-=1
        gateway=ConcurrentGateway([row(str(index)) for index in range(126)])
        result=read_usage(gateway,'today',now=NOW)
        self.assertEqual(result['request_count'],126)
        self.assertEqual(result['total_tokens'],126*1100)
        self.assertEqual(gateway.peak,4)

    def test_shanghai_calendar_and_inclusive_custom_end(self):
        start, end = usage_window('today', now=NOW)
        self.assertEqual(start.isoformat(), '2026-10-10T00:00:00+08:00')
        self.assertEqual(end, NOW)
        start, end = usage_window('custom', '2026-10-08', '2026-10-09', now=NOW)
        self.assertEqual(end.isoformat(), '2026-10-10T00:00:00+08:00')
        for args in [('bad', None, None), ('custom','2026-10-09','2026-10-08'),
                     ('custom','2026-02-30','2026-10-09'), ('custom','2025-01-01','2026-10-09')]:
            with self.assertRaises(CredentialError):
                usage_window(*args, now=NOW)

    def test_plan_api_equivalent_and_cache_subset_no_double_count(self):
        g = FakeGateway([row()])
        r = read_usage(g, 'today', now=NOW)
        self.assertEqual(r['total_tokens'], 1100)
        self.assertEqual(r['cache_read_tokens'], 400)
        self.assertAlmostEqual(r['estimated_cost_cny'], .000808)
        self.assertEqual(r['pricing_status'], 'complete')
        self.assertNotIn('metadata', json.dumps(r))
        q = parse_qs(urlsplit(g.calls[0]).query)
        self.assertEqual(q['start_date'], ['2026-10-09 16:00:00'])

    def test_cash_and_future_provider_use_recorded_native_estimate(self):
        r = read_usage(FakeGateway([row(model='future-model', api_base='https://example.test/v1', spend=.2)]), now=NOW)
        self.assertAlmostEqual(r['estimated_cost_cny'], 1.4)

    def test_zero_tokens_does_not_erase_recorded_non_token_charge(self):
        r = read_usage(FakeGateway([row(model='search-service', prompt_tokens=0, completion_tokens=0,
                                      spend=.2, api_base='https://search.test')]), now=NOW)
        self.assertAlmostEqual(r['estimated_cost_cny'], 1.4)

    def test_missing_price_is_partial_not_free(self):
        r = read_usage(FakeGateway([row(), row('b',model='future-model',api_base='https://other.test/v1')]), now=NOW)
        self.assertEqual(r['status'], 'partial')
        self.assertEqual(r['unpriced_requests'], 1)
        self.assertEqual(r['pricing_status'], 'partial')
        r = read_usage(FakeGateway([row(model='future-model')]), now=NOW)
        self.assertIsNone(r['estimated_cost_cny'])
        self.assertEqual(r['pricing_status'], 'unpriced')

    def test_provider_host_and_missing_cache_do_not_invent_prices(self):
        for change in [{'api_base':'https://other.test/v1'}, {'metadata':{}},
                       {'metadata':{'usage_object':{'prompt_tokens':1000,'completion_tokens':100,
                         'prompt_tokens_details':{'cached_tokens':1001}}}}]:
            r = read_usage(FakeGateway([row(**change)]), now=NOW)
            self.assertIsNone(r['estimated_cost_cny'])

    def test_native_failure_estimate_is_not_actual_usage(self):
        r = read_usage(FakeGateway([row(status='failure', prompt_tokens=14, completion_tokens=0,
                     metadata={'usage_object':{'prompt_tokens':0,'completion_tokens':0,'total_tokens':0}})]), now=NOW)
        self.assertEqual(r['total_tokens'], 0)
        self.assertEqual(r['estimated_cost_cny'], 0)

    def test_all_pages_and_half_open_end(self):
        rows = [row(str(i)) for i in range(28)] + [row('boundary',startTime='2026-10-10T04:00:00Z')]
        r = read_usage(FakeGateway(rows), 'today', now=NOW)
        self.assertEqual(r['request_count'], 28)
        self.assertEqual(r['total_tokens'], 28*1100)

    def test_upstream_failure_and_capped_or_duplicate_pages_never_show_zero(self):
        for g in [FakeGateway(fail=True), FakeGateway([row()],capped=True), FakeGateway([row(),row()])]:
            r = read_usage(g, now=NOW)
            self.assertEqual(r['status'], 'unavailable')
            self.assertIsNone(r['total_tokens'])
            self.assertIsNone(r['estimated_cost_cny'])
            self.assertNotIn('secret', json.dumps(r))

    def test_empty_window_is_known_zero(self):
        r = read_usage(FakeGateway(), now=NOW)
        self.assertEqual(r['status'], 'ok')
        self.assertEqual(r['estimated_cost_cny'], 0)
        self.assertEqual(r['total_tokens'], 0)

    def test_native_positive_model_price_resolves_zero_spend_but_plan_zero_does_not(self):
        item = row(model='openai/new-embedding', model_id='native-id', api_base='https://embed.test/v1',
                   metadata={'usage_object': {'prompt_tokens':1000,'completion_tokens':100}})
        models = [{'model_name':'new-embedding','litellm_params':{'model':'openai/new-embedding'},
                   'model_info':{'id':'native-id','mode':'embedding',
                                 'input_cost_per_token':.000001,'output_cost_per_token':0}}]
        r = read_usage(FakeGateway([item],models=models), now=NOW)
        self.assertEqual(r['pricing_status'], 'complete')
        self.assertAlmostEqual(r['estimated_cost_cny'], .007)
        models[0]['model_info']['input_cost_per_token'] = 0
        r = read_usage(FakeGateway([item],models=models), now=NOW)
        self.assertIsNone(r['estimated_cost_cny'])


if __name__ == '__main__':
    unittest.main()

class EffectivePriceTests(unittest.TestCase):
    def rates(self, **rate):
        return {'schema_version': 1, 'exchange_rate_cny_per_usd': 7,
                'effective_rates': {'token-plan-cn.xiaomimimo.com|mimo-v2.6-flash':
                   {'currency': 'CNY', 'input': 9, 'output': 8, 'cache_read': .5,
                    'cache_write': None, 'mode': 'manual', **rate}}}

    def test_manual_host_model_rate_wins_over_historical_native_spend(self):
        result = read_usage(FakeGateway([row(spend=10)]), now=NOW, prices=self.rates())
        self.assertAlmostEqual(result['estimated_cost_cny'], .0064)

    def test_effective_usd_rate_exchange_and_cache_write_are_not_double_counted(self):
        item = row(metadata={'usage_object': {'prompt_tokens':1000,'completion_tokens':100,
                    'prompt_tokens_details': {'cached_tokens':400}, 'cache_creation_input_tokens':100}})
        result = read_usage(FakeGateway([item]), now=NOW,
                            prices=self.rates(currency='USD', cache_write=4))
        self.assertAlmostEqual(result['estimated_cost_cny'], .0413)

    def test_unpriced_override_stays_unknown_and_missing_cache_is_not_assumed_free(self):
        for item, rate in [(row(spend=10), {'input':None}), (row(metadata={}), {})]:
            result = read_usage(FakeGateway([item]), now=NOW, prices=self.rates(**rate))
            self.assertIsNone(result['estimated_cost_cny'])
            self.assertEqual(result['unpriced_requests'], 1)

    def test_zero_token_positive_native_charge_still_survives_override(self):
        result = read_usage(FakeGateway([row(prompt_tokens=0, completion_tokens=0, spend=.2)]),
                            now=NOW, prices=self.rates(input=0,output=0,cache_read=0))
        self.assertAlmostEqual(result['estimated_cost_cny'], 1.4)

    def test_tiny_positive_manual_price_remains_positive_for_display(self):
        item = row(prompt_tokens=1, completion_tokens=0,
                   metadata={'usage_object': {'prompt_tokens':1,'completion_tokens':0,
                       'prompt_tokens_details':{'cached_tokens':0}}})
        result = read_usage(FakeGateway([item]), now=NOW,
                            prices=self.rates(input=.0001,output=0,cache_read=0))
        self.assertGreater(result['estimated_cost_cny'], 0)
        self.assertAlmostEqual(result['estimated_cost_cny'], 1e-10, places=15)
