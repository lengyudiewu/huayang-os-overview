import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from huayang_os.flow_state import FlowState, FlowError
from huayang_os.knowledge_lock import shared_database_lock
from huayang_os.locking import file_lock, LockBusy


class FlowStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.now = 1791468000.0
        self.state = FlowState(self.root, clock=lambda: self.now)

    def event(self, **extra):
        return dict(hook_event_name='UserPromptSubmit', session_id='s1', turn_id='t1',
                    cwd='D:/demo', prompt='修复空日期导入', **extra)

    def test_capture_is_durable_and_duplicate_does_not_reset_work(self):
        first = self.state.capture(self.event())
        self.state.settle(first['id'], 'work', summary='空日期导入', evidence=[])
        again = FlowState(self.root).capture(self.event())
        self.assertEqual(first['id'], again['id'])
        self.assertEqual(again['state'], 'work')
        self.assertEqual(len(self.state.pending()), 1)

    def test_single_deadline_is_opt_in_and_is_reset_after_a_read(self):
        time_since_start = [100.0]
        with (patch('huayang_os.flow_state.time', SimpleNamespace(monotonic=lambda: time_since_start[0])),
              patch('huayang_os.flow_state.shared_database_lock', wraps=shared_database_lock) as gate):
            with self.state.database_wait(8, cumulative=True):
                for offset in (1, 5, 9):
                    time_since_start[0] = 100 + offset
                    with self.state.db() as db:
                        self.assertEqual(1, db.execute('SELECT 1').fetchone()[0])
            with self.state.db() as db:
                self.assertEqual(1, db.execute('SELECT 1').fetchone()[0])
        self.assertEqual([7, 3, 0, 2], [call.kwargs['timeout'] for call in gate.call_args_list])

    def test_secrets_not_persisted_and_large_prompt_not_claimed_complete(self):
        secret = 'sk-' + 'FAKEFORUNITTEST' * 4
        value = self.event()
        value['prompt'] = 'API_KEY=' + secret + '\n' + '长' * 4000
        item = self.state.capture(value)
        self.assertFalse(item['evidence_complete'])
        self.assertNotIn(secret, (self.root / 'state.sqlite3').read_bytes().decode('utf8', errors='ignore'))
        self.assertLessEqual(len(item['excerpt'].encode('utf8')), 8192)

    def test_casual_clears_excerpt_immediately_and_expires_after_seven_days(self):
        event = self.state.capture(self.event())
        self.state.settle(event['id'], 'casual', summary='', evidence=[])
        self.assertEqual(self.state.get_event(event['id'])['excerpt'], '')
        self.now += 6 * 86400
        self.state.cleanup()
        self.assertIsNotNone(self.state.get_event(event['id']))
        self.now += 2 * 86400
        self.state.cleanup()
        self.assertIsNone(self.state.get_event(event['id']))

    def test_unknown_and_active_jobs_survive_cleanup(self):
        event = self.state.capture(self.event())
        job = self.state.settle(event['id'], 'work', summary='需要继续', evidence=[])
        self.state.update_job(job['id'], stage='submission_unknown')
        self.now += 150 * 86400
        self.state.cleanup()
        self.assertEqual(self.state.get_job(job['id'])['stage'], 'submission_unknown')
        self.assertTrue(self.state.pending()[0]['needs_review'])
        with self.assertRaises(FlowError):
            self.state.finish(job['id'], 'cancelled', reason='用户取消任务')

    def test_review_shows_unjudged_feedback_only_in_its_own_session(self):
        def failed(session, turn, reason):
            event = self.state.capture(dict(self.event(), session_id=session, turn_id=turn), create_pending=False)
            record = {'event_id': event['id'], 'state': 'invalid', 'reason': reason}
            with self.state.db() as db:
                db.execute('INSERT INTO meta VALUES (?,?)', ('feedback-fallback:'+event['id'], json.dumps(record)))
            return event['id']

        local = failed('s1', 'a', 'native_cli_exited_unsuccessfully')
        untrusted = failed('s1', 'b', 'free-form diagnostic')
        failed('other', 'c', 'native_cli_exited_unsuccessfully')
        review = self.state.review('s1', 'now')
        self.assertEqual(review['pending_total'], 0)
        self.assertEqual({row['event_id']: row['reason'] for row in review['feedback_without_verdict']}, {
            local: 'native_cli_exited_unsuccessfully', untrusted: 'native_cli_original_receipt_required'})
        self.assertNotIn('excerpt', str(review['feedback_without_verdict']))
        self.state.settle(local, 'work', summary='Needs a carrier', evidence=[])
        self.assertEqual(len(self.state.review('s1', 'now')['feedback_without_verdict']), 2)
        self.state.settle(local, 'work', summary='Author reviewed this event', evidence=[],
                          consumption={'decision':'no_capture', 'reason':'One-time change'})
        self.assertEqual([row['event_id'] for row in self.state.review('s1', 'now')['feedback_without_verdict']], [untrusted])

    def test_registered_system_authority_survives_event_cleanup_without_prompt(self):
        from huayang_os.background_tasks import BackgroundTasks
        from huayang_os.system_scheduler import SystemScheduler
        event = self.state.capture(self.event())
        self.state.settle(event['id'], 'no_capture')
        other = self.state.capture({**self.event(), 'turn_id':'ordinary-chat'})
        self.state.settle(other['id'], 'casual')
        queue = BackgroundTasks(self.root/'background', lambda _: {'status':'completed'})
        self.addCleanup(queue.close)
        scheduler = SystemScheduler(queue, self.state, authorizing_event_id=event['id'])
        self.addCleanup(scheduler.close)
        self.now += 120 * 86400
        self.state.cleanup()
        self.assertIsNone(self.state.get_event(other['id']))
        self.assertEqual(self.state.get_event(event['id'])['excerpt'], '')
        self.assertEqual(scheduler.status()['tasks'][0]['authorizing_event_id'], event['id'])

    def test_unfinished_backlog_remains_reviewable_after_old_events_expire(self):
        event = self.state.capture(self.event())
        job = self.state.settle(event['id'], 'work', summary='仍需整理的结论', evidence=[])
        stop = self.state.capture({'hook_event_name':'Stop','session_id':'s1','turn_id':'t1'})
        self.now += 31 * 86400
        self.state.cleanup()
        self.assertEqual(self.state.review('other', 'new')['pending'][0]['id'], job['id'])
        self.assertIsNotNone(self.state.get_event(stop['id']))
        self.state.finish(job['id'], 'no_capture', reason='复核后无需沉淀')
        self.now += 31 * 86400
        self.state.cleanup()
        self.assertIsNone(self.state.get_event(stop['id']))

    def test_cleanup_keeps_an_open_jobs_only_turn_end_witness_without_its_excerpt(self):
        from huayang_os.turn_completion import ready_turn

        event = self.state.capture(self.event())
        job = self.state.settle(event['id'], 'work', summary='保留原事项', evidence=[])
        self.now += 1
        next_prompt = self.state.capture({**self.event(), 'turn_id':'t2', 'prompt':'Synthetic end witness'})
        self.state.settle(next_prompt['id'], 'no_capture')
        self.assertTrue(ready_turn(self.state, 's1', 't1'))

        self.now += 8 * 86400
        self.state.cleanup()
        reopened = FlowState(self.root, clock=lambda: self.now)
        self.assertTrue(ready_turn(reopened, 's1', 't1'))
        self.assertEqual(reopened.get_event(next_prompt['id'])['excerpt'], '')

        reopened.finish(job['id'], 'no_capture', reason='原事项已处理')
        reopened.cleanup()
        self.assertIsNone(reopened.get_event(next_prompt['id']))

    def test_completed_payload_expires_without_deleting_identity(self):
        event = self.state.capture(self.event())
        job = self.state.settle(event['id'], 'work', summary='工作摘要', evidence=[])
        self.state.finish(job['id'], 'no_capture', reason='没有可复用的新结论')
        self.now += 8 * 86400
        self.state.cleanup()
        self.assertEqual(self.state.get_event(event['id'])['excerpt'], '')
        self.assertEqual(self.state.get_job(job['id'])['summary'], '工作摘要')
        self.now += 23 * 86400
        self.state.cleanup()
        self.assertIsNone(self.state.get_job(job['id']))

    def test_local_feedback_preserves_pending_submission_and_deduplicates(self):
        event = self.state.capture(self.event())
        job = self.state.settle(event['id'], 'work', summary='原工作结论', evidence=['原依据'])
        for stage in ('proposal', 'ambiguous', 'not_sent', 'submit_intent', 'submission_unknown', 'submitted', 'tags_pending'):
            with self.subTest(stage=stage):
                self.state.update_job(job['id'], stage=stage)
                before = self.state.get_job(job['id'])
                self.state.note(job['id'], text='用户暂停，先保留纠正', evidence=['message:actual-correction'])
                after = self.state.note(job['id'], text='用户暂停，先保留纠正', evidence=['message:actual-correction'])
                for key in ('stage', 'summary', 'current_proposal', 'closed', 'attempts'):
                    self.assertEqual(after[key], before[key])
                self.assertEqual(len(after['evidence']), 2)
                self.assertEqual(after['evidence'][0], '原依据')
        with self.assertRaises(FlowError):
            self.state.settle(event['id'], 'no_capture')

    def test_full_evidence_keeps_new_correction_in_linked_open_work(self):
        cases = ([f'evidence-{i}' for i in range(30)], ['x' * (8192 - 4)])
        for index, full in enumerate(cases):
            with self.subTest(index=index):
                event = self.state.capture({**self.event(),'turn_id':f'full-{index}'})
                prior = self.state.settle(event['id'],'work',summary='Original work',evidence=full)
                correction = self.state.note(prior['id'],text='Current synthetic correction',evidence=[])
                self.assertNotEqual(correction['id'],prior['id'])
                self.assertEqual(correction['event_id'],prior['event_id'])
                self.assertEqual(correction['evidence'],[{'job_id':prior['id'],'role':'correction_of'},
                    {'feedback':'Current synthetic correction','sources':[]}])
                self.assertEqual(correction['consumption']['status'],'local_only')
                self.assertEqual(self.state.get_job(prior['id'])['evidence'],full)
                duplicate = self.state.note(prior['id'],text='Current synthetic correction',evidence=[])
                self.assertEqual(duplicate['id'],correction['id'])
                self.state.finish(prior['id'],'no_capture',reason='Only the earlier material was addressed')
                self.assertIsNone(self.state.get_job(correction['id'])['closed'])

    def test_distinct_tool_events_not_deduped_by_equal_output(self):
        p = self.event()
        p.update(hook_event_name='PostToolUse', tool_name='Bash', tool_response={'exit_code':0})
        p['tool_use_id'] = 'one'
        a = self.state.capture(p)
        p['tool_use_id'] = 'two'
        b = self.state.capture(p)
        self.assertNotEqual(a['id'], b['id'])
        self.assertEqual(a['excerpt'], '')

    def test_summary_limit_rejects_without_truncation(self):
        event = self.state.capture(self.event())
        with self.assertRaises(FlowError):
            self.state.settle(event['id'], 'work', summary='字' * 700, evidence=[])

    def test_json_secret_redaction_preserves_readable_evidence(self):
        payload=self.event()
        payload['prompt']='{"password":"SYNTHETIC_SECRET_ONLY"}'
        event=self.state.capture(payload)
        self.assertNotIn('SYNTHETIC_SECRET_ONLY',event['excerpt'])
        self.assertFalse(event['evidence_complete'])
        self.state.settle(event['id'],'work',summary='check',evidence=['password=SYNTHETIC_SECRET_ONLY',{'password':'ANOTHER_SYNTHETIC'}])
        pending=self.state.pending()
        self.assertNotIn('SYNTHETIC_SECRET_ONLY',str(pending))
        self.assertNotIn('ANOTHER_SYNTHETIC',str(pending))

    def test_open_job_pins_completed_job_and_event_transitively(self):
        event=self.state.capture(self.event())
        first=self.state.settle(event['id'],'work',summary='first',evidence=[])
        self.state.finish(first['id'],'no_capture',reason='archive')
        p=self.event(); p['turn_id']='second'
        second_event=self.state.capture(p)
        self.state.settle(second_event['id'],'work',summary='uses first',evidence=[{'event_id':event['id'],'job_id':first['id']}])
        self.now+=100*86400
        self.state.cleanup()
        self.assertIsNotNone(self.state.get_job(first['id']))
        self.assertTrue(self.state.get_event(event['id'])['excerpt'])

    def test_os_lock_releases_after_abrupt_child_exit(self):
        marker = self.root / 'ready'
        lock = self.root / 'test.lock'
        code = ('from pathlib import Path; from huayang_os.locking import file_lock; import time; '
                'ctx=file_lock(Path(__import__("sys").argv[1])); ctx.__enter__(); '
                'Path(__import__("sys").argv[2]).write_text("ready"); time.sleep(30)')
        # Windows venv python.exe can be a launcher; kill the interpreter owning the lock.
        child = subprocess.Popen([getattr(sys, '_base_executable', sys.executable), '-c', code, str(lock), str(marker)],
                                 env={**os.environ, 'PYTHONPATH':str(Path(__file__).resolve().parents[1]/'src')})
        try:
            deadline = time.monotonic() + 5
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(.03)
            self.assertTrue(marker.exists())
            with self.assertRaises(LockBusy):
                with file_lock(lock):
                    pass
        finally:
            child.kill()
            child.wait(timeout=5)
        with file_lock(lock):
            pass


class PagingTests(unittest.TestCase):
    def test_missing_turn_stop_is_not_proof_that_later_work_finished(self):
        with tempfile.TemporaryDirectory() as directory:
            state = FlowState(Path(directory))
            state.capture({'hook_event_name':'Stop','session_id':'source'})
            state.capture({'hook_event_name':'UserPromptSubmit','session_id':'source','prompt':'still active'})
            self.assertEqual(state.review('other', 'new')['pending_total'], 0)
            self.assertEqual(state.pending_count('source'), 1)

    def test_review_includes_ended_sources_preserves_ids_and_keeps_current_first(self):
        with tempfile.TemporaryDirectory() as directory:
            state=FlowState(Path(directory))
            for i in range(102):
                state.capture({'hook_event_name':'UserPromptSubmit','session_id':'old','turn_id':str(i),'prompt':'fixture'})
                state.capture({'hook_event_name':'Stop','session_id':'old','turn_id':str(i)})
            current=state.capture({'hook_event_name':'UserPromptSubmit','session_id':'now','turn_id':'live','prompt':'fixture'})
            state.capture({'hook_event_name':'UserPromptSubmit','session_id':'active-other','turn_id':'live','prompt':'fixture'})
            page=state.review('now','live')
            self.assertEqual(page['pending_total'],103)
            self.assertEqual(page['pending'][0]['event_id'],current['id'])
            self.assertEqual(page['next_offset'],100)
            tail=state.review('now','live',offset=100)
            self.assertEqual(len(tail['pending']),3)
            self.assertIsNone(tail['next_offset'])
            self.assertEqual(len({x['id'] for x in page['pending']+tail['pending']}),103)

    def test_current_turn_remains_visible_behind_a_backlog(self):
        with tempfile.TemporaryDirectory() as directory:
            state=FlowState(Path(directory))
            for i in range(102):
                state.capture({'hook_event_name':'UserPromptSubmit','session_id':'s','turn_id':str(i),'prompt':'fixture'})
            self.assertEqual(state.pending_count('s'),102)
            self.assertEqual(len(state.pending('s',offset=100)),2)
            self.assertEqual(state.pending('s',turn='101')[0]['turn'],'101')


if __name__ == '__main__':
    unittest.main()
