import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from huayang_os.knowledge import KnowledgeClient, KnowledgeError

KB = '11111111-1111-4111-8111-111111111111'
RESEARCH = '22222222-2222-4222-8222-222222222222'
SOURCE = '33333333-3333-4333-8333-333333333333'
DOC = '44444444-4444-4444-8444-444444444444'
ENDPOINT = '55555555-5555-4555-8555-555555555555'


class KnowledgeScopeTests(unittest.TestCase):
    def config(self, **extra):
        return {'base_url': 'https://knowledge.synthetic', 'mcp_endpoint_id': ENDPOINT,
                'mcp_credential_id': 'fixture', 'api_credential_id': 'fixture',
                'knowledge_base_ids': [KB], **extra}

    def split(self, **extra):
        return KnowledgeClient(self.config(knowledge_base_ids=[KB, RESEARCH],
            source_knowledge_base_ids=[SOURCE], default_search_knowledge_base_ids=[KB],
            mcp_knowledge_base_ids=[KB], research_knowledge_base_ids=[RESEARCH], **extra), None)

    def test_legacy_scope_defaults_preserve_old_behavior(self):
        client = KnowledgeClient(self.config(), None)
        self.assertEqual(client.default_search_kb_ids, client.kb_ids)
        self.assertEqual(client.mcp_kb_ids, client.kb_ids)
        self.assertEqual(client.scope_status()['research_knowledge_base_ids'], [])

    def test_roles_are_explicit_subsets_and_reference_never_defaults(self):
        for extra in ({'default_search_knowledge_base_ids': [SOURCE]},
                      {'mcp_knowledge_base_ids': [SOURCE]},
                      {'research_knowledge_base_ids': [SOURCE]},
                      {'research_knowledge_base_ids': [KB]},
                      {'default_search_knowledge_base_ids': []},
                      {'mcp_knowledge_base_ids': [KB, KB]}):
            with self.subTest(extra=extra), self.assertRaises(KnowledgeError):
                KnowledgeClient(self.config(**extra), None)
        client = self.split()
        self.assertNotIn(RESEARCH, client.default_search_kb_ids)

    def test_mcp_drift_is_checked_against_exposed_scope_not_access_scope(self):
        client = self.split()
        with patch.object(client, '_call', return_value={'knowledge_bases': [{'id': KB}], 'total': 1}), \
                patch.object(client, 'library_info', return_value={'id': RESEARCH, 'type': 'document', 'capabilities': ['keyword']}):
            data = client.libraries()
        self.assertEqual({r['id'] for r in data['knowledge_bases']}, {KB, RESEARCH})
        with patch.object(client, '_call', return_value={'knowledge_bases': [{'id': KB}, {'id': RESEARCH}]}), self.assertRaises(KnowledgeError):
            client.libraries()

    def test_default_search_stays_mcp_work_scope(self):
        client = self.split()
        libraries = {'knowledge_bases': [{'id': KB, 'type': 'document', 'capabilities': ['keyword']}]}
        with patch.object(client, 'libraries', return_value=libraries), \
                patch.object(client, '_call', return_value={'results': []}) as call:
            result = client.search('topic')
        self.assertEqual(call.call_args.args[1]['knowledge_base_ids'], [KB])
        self.assertTrue(result['candidates_only'])

    def test_explicit_research_search_uses_rest_without_expanding_mcp(self):
        client = self.split()
        data = {'success': True, 'data': [{'id': 'chunk-1', 'knowledge_id': DOC, 'content': 'reference', 'score': 0.8}]}
        with patch.object(client, 'libraries', return_value={'knowledge_bases': [
                {'id': RESEARCH, 'type': 'document', 'capabilities': ['keyword']}]}), \
                patch.object(client, '_call') as call, \
                patch.object(client, '_request', return_value=(json.dumps(data), 'application/json')) as request:
            result = client.search('topic', knowledge_base_ids=[RESEARCH])
        call.assert_not_called()
        self.assertEqual(result['results'][0]['knowledge_base_id'], RESEARCH)
        self.assertTrue(request.call_args.args[0].endswith('/knowledge-bases/' + RESEARCH + '/hybrid-search'))
        self.assertTrue(request.call_args.kwargs['body']['disable_vector_match'])
        self.assertEqual(client.mcp_kb_ids, frozenset([KB]))

    def test_research_directory_uses_rest_and_validates_scope(self):
        client = self.split()
        row = {'id': DOC, 'knowledge_base_id': RESEARCH, 'title': 'Reference', 'updated_at': 'v1'}
        with patch.object(client, '_request', return_value=(json.dumps({'success': True, 'data': [row], 'total': 1}), 'application/json')), \
                patch.object(client, '_call') as call:
            result = client.documents(RESEARCH, keyword='Reference')
        call.assert_not_called()
        self.assertEqual(result['documents'][0], row)
        with patch.object(client, '_request') as request, self.assertRaises(KnowledgeError):
            client.documents(DOC)
        request.assert_not_called()

    def test_library_info_does_not_invent_summary_success(self):
        client = self.split()
        with patch.object(client, '_request', return_value=(json.dumps({'success': True, 'data': {'id': RESEARCH, 'type': 'document'}}), 'application/json')):
            info = client.library_info(RESEARCH)
        self.assertEqual(info['summary_state']['status'], 'unknown')
        self.assertNotIn('generated_profile', info)

    def test_rest_keyword_capability_uses_native_indexing_strategy_fields(self):
        client = self.split()
        data = {'success': True, 'data': {'id': RESEARCH, 'type': 'document',
                'indexing_strategy': {'keyword_enabled': True, 'vector_enabled': True, 'wiki_enabled': False}}}
        with patch.object(client, '_request', return_value=(json.dumps(data), 'application/json')):
            self.assertIn('keyword', client.library_info(RESEARCH)['capabilities'])

    def test_profile_role_label_does_not_allow_rest_read(self):
        client = self.split(profile_knowledge_base_ids=[DOC])
        self.assertEqual(client.scope_status()['profile_knowledge_base_ids'], [DOC])
        with patch.object(client, '_request') as request, self.assertRaises(KnowledgeError):
            client.library_info(DOC)
        request.assert_not_called()

    def test_direct_mcp_writer_rejects_rest_only_target_before_dispatch(self):
        from huayang_os.knowledge import WriteNotSent
        client = self.split(write_enabled=True)
        with patch.object(client, '_call') as call, self.assertRaises(WriteNotSent):
            client._mutate('add_document', {'knowledge_base_id': RESEARCH, 'content': 'fixture', 'publish': True})
        call.assert_not_called()

    def test_every_rest_library_is_validated_before_global_truncation(self):
        client = self.split()
        valid = {'success': True, 'data': [{'knowledge_id': DOC, 'content': 'current', 'score': 1}]}
        invalid = {'success': True, 'data': [{'knowledge_id': 'invalid-id', 'content': 'hidden below cutoff', 'score': 0}]}
        with patch.object(client, '_request', side_effect=[(json.dumps(valid), 'application/json'),
                (json.dumps(invalid), 'application/json')]), self.assertRaises(KnowledgeError):
            client._rest_search('topic', [KB, RESEARCH], mode='keyword', limit=1)

    @staticmethod
    def native_rows(count, kb=RESEARCH):
        return [{'id': f'chunk-{i:03}', 'knowledge_id': DOC,
                 'knowledge_base_id': kb, 'content': 'synthetic candidate', 'score': i / 1000}
                for i in range(count)]

    def rest_result(self, rows, *, limit=30, scope=None):
        client = self.split()
        with patch.object(client, '_request', return_value=(
                json.dumps({'success': True, 'data': rows}), 'application/json')):
            return client._rest_search('topic', scope or [RESEARCH], mode='keyword', limit=limit)

    def test_native_72_candidates_are_validated_sorted_and_limited(self):
        result = self.rest_result(self.native_rows(72))
        self.assertEqual(result['count'], 30)
        self.assertEqual([row['score'] for row in result['results']],
                         [i / 1000 for i in reversed(range(42, 72))])
        self.assertEqual(result['native_count'], 72)
        self.assertTrue(result['native_truncated'])
        self.assertFalse(result['recall_complete'])

    def test_native_candidate_cap_is_per_library_and_global_order_is_preserved(self):
        client = self.split()
        rows = [self.native_rows(300, KB), self.native_rows(300)]
        with patch.object(client, '_request', side_effect=[(
                json.dumps({'success': True, 'data': r}), 'application/json') for r in rows]):
            result = client._rest_search('topic', [KB, RESEARCH], mode='keyword', limit=2)
        self.assertEqual(result['native_count'], 600)
        self.assertEqual([row['score'] for row in result['results']], [.299, .299])
        self.assertTrue(result['native_truncated'])
        with self.assertRaises(KnowledgeError) as caught:
            self.rest_result(self.native_rows(301))
        self.assertEqual(caught.exception.category, 'protocol_invalid')

    def test_native_tail_rows_are_checked_before_limiting(self):
        for changes in ({'knowledge_base_id': SOURCE}, {'knowledge_id': 'invalid-id'},
                        {'content': None}, {'score': float('nan')}, {'score': float('inf')},
                        {'score': True}, {'score': '0.1'}, {'score': 10 ** 400}):
            rows = self.native_rows(72)
            rows[-1].update(changes)
            with self.subTest(changes=changes), self.assertRaises(KnowledgeError) as caught:
                self.rest_result(rows, limit=1)
            self.assertEqual(caught.exception.category, 'protocol_invalid')

    def test_native_empty_and_small_results_report_actual_counts(self):
        for count in (0, 1, 30):
            with self.subTest(count=count):
                result = self.rest_result(self.native_rows(count))
                self.assertEqual(result['count'], count)
                self.assertEqual(result['native_count'], count)
                self.assertFalse(result['native_truncated'])

    def test_native_omitted_score_and_kb_keep_existing_endpoint_defaults(self):
        result = self.rest_result([{'knowledge_id': DOC, 'content': 'synthetic candidate'}])
        self.assertEqual(result['results'][0]['score'], 0)
        self.assertEqual(result['results'][0]['knowledge_base_id'], RESEARCH)
        self.assertEqual(result['native_count'], 1)
        self.assertFalse(result['native_truncated'])

    def test_current_search_empty_results_remain_explicitly_incomplete(self):
        from huayang_os.knowledge_maintenance import KnowledgeMaintenance
        client = self.split()
        maintenance = KnowledgeMaintenance(SimpleNamespace(client=client))
        with patch.object(client, 'search', return_value={'results': []}):
            result = maintenance.search_current('topic', knowledge_base_ids=[RESEARCH], purpose='reference')
        self.assertEqual((result['native_count'], result['scanned'], result['count']), (0, 0, 0))
        self.assertFalse(result['native_truncated'])
        self.assertFalse(result['result_limited'])
        self.assertFalse(result['recall_complete'])
        self.assertEqual(result['retrieval_status'], 'no_current_candidates')

    def test_native_invalid_response_shapes_are_rejected(self):
        client = self.split()
        for response in (None, [], {}, {'success': False, 'data': []},
                         {'success': True}, {'success': True, 'data': {}},
                         {'success': True, 'data': [None]}):
            with self.subTest(response=response), patch.object(client, '_request', return_value=(
                    json.dumps(response), 'application/json')), self.assertRaises(KnowledgeError) as caught:
                client._rest_search('topic', [RESEARCH], mode='keyword', limit=30)
            self.assertEqual(caught.exception.category, 'protocol_invalid')

    def test_current_search_preserves_native_counts_and_reports_both_limits(self):
        from huayang_os.knowledge_maintenance import KnowledgeMaintenance
        client = self.split()
        detail = {'knowledge_base_id': RESEARCH, 'content': 'synthetic original',
                  'eligible': False, 'reference_eligible': True, 'status': 'reference',
                  'version': 'synthetic-v1', 'content_hash': 'synthetic-hash'}
        maintenance = KnowledgeMaintenance(SimpleNamespace(client=client))
        with patch.object(client, 'libraries', return_value={'knowledge_bases': [
                {'id': RESEARCH, 'type': 'document', 'capabilities': ['keyword']}]}), \
                patch.object(client, '_request', return_value=(json.dumps({
                    'success': True, 'data': self.native_rows(72)}), 'application/json')), \
                patch.object(maintenance, 'record_detail', return_value=detail) as read:
            result = maintenance.search_current('topic', limit=4,
                        knowledge_base_ids=[RESEARCH], purpose='reference')
        self.assertEqual((result['native_count'], result['scanned'], result['count']), (72, 30, 4))
        self.assertTrue(result['native_truncated'])
        self.assertTrue(result['result_limited'])
        self.assertFalse(result['recall_complete'])
        read.assert_called_once_with(DOC)

    def test_keyword_and_model_permissions_are_unchanged(self):
        client = self.split()
        with patch.object(client, '_request') as request:
            with self.assertRaises(KnowledgeError):
                client.search('topic', mode='semantic', knowledge_base_ids=[RESEARCH])
            with patch.object(client, 'libraries', return_value={'knowledge_bases': [
                    {'id': RESEARCH, 'type': 'document', 'capabilities': ['vector']}]}), \
                    self.assertRaises(KnowledgeError):
                client.search('topic', knowledge_base_ids=[RESEARCH])
        request.assert_not_called()
        with patch.object(client, 'libraries', return_value={'knowledge_bases': [
                {'id': KB, 'type': 'document', 'capabilities': ['keyword']}]}), \
                patch.object(client, '_call', return_value={'results': [], 'mode_fallbacks': ['semantic']}), \
                self.assertRaises(KnowledgeError):
            client.search('topic')


if __name__ == '__main__':
    unittest.main()
