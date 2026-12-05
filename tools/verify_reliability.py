"""Bounded cross-process acceptance at the real CLI and public queue boundaries.

No provider or native-service writes. All state is synthetic and confined to an
explicit experiment output directory. Sender/classifier/source are I/O fakes;
the production deduplication, event consumer and durable receipts remain real.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import time
import traceback
import uuid


def output_path(root, value):
    """Inspect the supplied ancestry before resolve can hide a junction."""
    path = Path(value).absolute()
    for ancestor in [path,*path.parents]:
        try:
            attributes = ancestor.lstat()
        except FileNotFoundError:
            continue
        if (ancestor.is_symlink() or getattr(attributes,'st_file_attributes',0) &
                getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0)):
            raise ValueError('linked output paths are not allowed')
    resolved = path.resolve()
    if root/'.build/experiments' not in resolved.parents:
        raise ValueError('an explicit output directory inside framework/.build/experiments is required')
    return resolved


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def append(path, value):
    # One small append per call; fsync makes abrupt process-exit evidence durable.
    with path.open('a', encoding='utf8') as stream:
        stream.write(canonical(value) + '\n')
        stream.flush()
        os.fsync(stream.fileno())


def journal(path):
    return [json.loads(line) for line in path.read_text(encoding='utf8').splitlines()] if path.exists() else []


def worker(root, folder, request):
    sys.path.insert(0, str(root / 'src'))
    from huayang_os.config import RuntimeConfig
    from huayang_os.flow_state import FlowState
    runtime = RuntimeConfig.load(root)
    if runtime.work_root != folder / 'work':
        raise AssertionError('Worker did not resolve the isolated instance')
    state = FlowState(runtime.work_root / 'knowledge-flow')
    ledger = folder / 'calls.jsonl'
    operation = request['op']
    if operation == 'model':
        from huayang_os.background_model import ModelReview, ReviewDeferred
        def sender(subject):
            append(ledger, {'kind':'model_send', 'identity':subject['identity'], 'pid':os.getpid(), 'at':time.time()})
            if request.get('crash'):
                os._exit(17)
            if request.get('unknown'):
                raise OSError('synthetic transport interruption')
            time.sleep(request.get('delay', 0))
            return {'input_sha256':hashlib.sha256(canonical(subject).encode()).hexdigest(),
                    'decision':'no_value', 'reason':'Synthetic one-time observation'}
        model = ModelReview(runtime, state, sender=sender,
                            budget_check=lambda:{'mimo':'existing_token_plan_no_cash_cap'})
        try:
            result = model.review({'kind':'fixture', 'identity':request['identity']}, guard=lambda _:None)
            return {'state':'completed', 'result':result}
        except ReviewDeferred as error:
            return {'state':'deferred', 'reason':str(error)}
    if operation == 'feedback':
        from huayang_os.feedback_cli import FeedbackCLI, PROMPT
        from huayang_os.feedback_fallback import FeedbackFallback
        from huayang_os.hook_inbox import drain
        def invoker(folder, prompt, schema, label):
            fragment = json.loads(prompt[len(PROMPT):])
            append(ledger, {'kind':'feedback_invoke', 'label':label, 'event_id':fragment['id'],
                            'session':fragment['session'], 'pid':os.getpid()})
            if request.get('unknown') or fragment['session'] == request.get('unknown_session'):
                raise OSError('synthetic CLI interruption')
            return {'decision':'no_capture', 'privacy':'public', 'summary':'',
                    'reason':'One-time synthetic request', 'sources':[], 'target_id':''}
        classifier = FeedbackCLI(folder/'fc',
            {'model':'gpt-6-astra', 'reasoning_effort':'max', 'timeout_seconds':5}, invoker=invoker)
        fallback = FeedbackFallback(state, classifier, knowledge_config={'knowledge_base_ids':[]}, since_created=0)
        drain(state, limit=100)
        return fallback.run_ready(limit=3)
    if operation == 'maintenance':
        from huayang_os.background_maintenance import Maintenance
        from huayang_os.background_sources import SourceUnavailable
        class Source:
            def snapshot(self):
                append(ledger, {'kind':'source_read', 'pid':os.getpid(), 'at':time.time()})
                (folder/'source-entered').write_text('entered', encoding='utf8')
                time.sleep(request.get('delay', 0))
                raise SourceUnavailable('public_source_read_unavailable')
        event = state.get_event(request['event_id'])
        payload = {key:event[key] for key in ('session','turn','kind')} | {'event_id':event['id']}
        return Maintenance(runtime, source=Source())(payload)
    if operation.startswith('queue_'):
        from huayang_os.background_tasks import BackgroundTasks
        def handler(payload):
            append(ledger, {'kind':'queue_enter', 'identity':payload['identity'], 'pid':os.getpid(),
                            'recovery':payload.get('_background_recovery')})
            if request.get('crash'):
                os._exit(17)
            if payload.get('_background_recovery'):
                return {'status':'blocked', 'reason':'original_receipt_required'}
            if payload.get('fail'):
                raise RuntimeError('fixture-sensitive-detail')
            time.sleep(payload.get('delay', 0))
            return {'status':'completed'}
        queue = BackgroundTasks(folder/'queue', handler, batch_limit=3)
        try:
            if operation == 'queue_enqueue':
                return queue.enqueue(request['identity'], request['payload'])
            if operation == 'queue_status':
                return {'status':queue.status(), 'receipt':queue.receipt(request['identity'])}
            if operation == 'queue_run':
                queue.wake(retry=False)
                end = time.monotonic() + 8
                while time.monotonic() < end:
                    statuses = [queue.receipt(key) for key in request['keys']]
                    if all(row and row['status'] in ('completed','failed','blocked') for row in statuses):
                        return {'receipts':statuses, 'status':queue.status()}
                    time.sleep(.02)
                raise AssertionError('queue did not finish within 8 seconds')
        finally:
            queue.close()
    raise AssertionError('Unknown acceptance adapter operation')


class Acceptance:
    def __init__(self, root, output):
        self.root, self.output = root, output
        self.output.mkdir(parents=True, exist_ok=False)
        self.rows = []
        self.processes = []

    def fixture(self, name):
        folder = self.output / name
        (folder/'work/config').mkdir(parents=True)
        (folder/'codex').mkdir()
        (folder/'instance.json').write_text(canonical({'work_root':str(folder/'work')}), encoding='utf8')
        (folder/'work/config/knowledge.json').write_text(canonical({'knowledge_base_ids':[], 'write_enabled':False}), encoding='utf8')
        (folder/'sitecustomize.py').write_text(
            "import sys\ndef deny(event, args):\n if event == 'socket.connect': raise RuntimeError('network forbidden in acceptance child')\nsys.addaudithook(deny)\n", encoding='utf8')
        return folder

    def env(self, folder):
        return {**os.environ, 'HUAYANG_INSTANCE_FILE':str(folder/'instance.json'),
                'CODEX_HOME':str(folder/'codex'), 'USERPROFILE':str(folder/'profile'),
                'PYTHONPATH':str(folder)+os.pathsep+str(self.root/'src'), 'PYTHONDONTWRITEBYTECODE':'1'}

    def argv(self, folder, request):
        return [sys.executable, '-B', '-X', 'utf8', str(Path(__file__).resolve()),
                '--framework-root',str(self.root), '--worker',str(folder), '--request',canonical(request)]

    def start(self, folder, request):
        process = subprocess.Popen(self.argv(folder,request), cwd=folder, env=self.env(folder),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf8',
            creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
        self.processes.append(process)
        return process

    def collect(self, process, expected=0):
        stdout, stderr = process.communicate(timeout=12)
        assert process.returncode == expected, (process.returncode, stderr[-2000:])
        return json.loads(stdout) if expected == 0 else {'exit_code':process.returncode}

    def call(self, folder, request):
        return self.collect(self.start(folder,request))

    def cli(self, folder, command, request=None, *, hook=False, arguments=(), expected=0):
        completed = subprocess.run([sys.executable,'-B','-X','utf8',str(self.root/'tools'/
            ('knowledge_hook.py' if hook else 'knowledge_flow.py')), *([] if hook else [command]),*arguments],
            input=canonical(request) if request is not None else '', cwd=folder, env=self.env(folder),
            capture_output=True, text=True, encoding='utf8', timeout=8,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
        assert completed.returncode == expected, completed.stderr[-2000:]
        value = json.loads(completed.stdout if expected == 0 else completed.stderr)
        assert 'systemMessage' not in value, value
        return value

    @staticmethod
    def payload(session='synthetic-session', turn='turn-1', kind='UserPromptSubmit', **extra):
        return {'session_id':session,'turn_id':turn,'hook_event_name':kind,
                'prompt':'一次性合成请求，无需长期保存。', **extra}

    def check(self, name, inputs, procedure):
        started = time.monotonic()
        try:
            observed = procedure()
            row = {'name':name,'result':'PASS','input':inputs,'observed':observed}
        except Exception as error:
            row = {'name':name,'result':'FAIL','input':inputs,'error_type':type(error).__name__,
                   'error':str(error),'traceback':traceback.format_exc()[-5000:]}
        row['elapsed_seconds'] = round(time.monotonic()-started,4)
        self.rows.append(row)
        (self.output/'results.json').write_text(json.dumps(self.report(),ensure_ascii=False,indent=2),encoding='utf8')
        print(canonical({'name':name,'result':row['result'],'elapsed_seconds':row['elapsed_seconds']}),flush=True)

    def report(self):
        files = ['tools/knowledge_flow.py','tools/knowledge_hook.py','src/huayang_os/background_tasks.py',
                 'src/huayang_os/background_model.py','src/huayang_os/feedback_cli.py',
                 'src/huayang_os/feedback_fallback.py','src/huayang_os/background_maintenance.py',
                 'src/huayang_os/flow_state.py','src/huayang_os/turn_completion.py']
        return {'scope':'local synthetic cross-process acceptance; no paid calls or native writes',
                'framework_root':str(self.root),'max_concurrent_children':3,
                'fingerprints':{name:hashlib.sha256((self.root/name).read_bytes()).hexdigest() for name in files},
                'cases':self.rows}

    def smoke(self):
        folder = self.fixture('cli-smoke')
        status = self.cli(folder,'status')
        assert status['pending'] == [] and Path(status['directory']) == folder/'work/knowledge-flow'
        bad = self.cli(folder,'capture',[],expected=1)
        assert bad['automatic_retry'] is False
        good = self.cli(folder,'capture',self.payload())
        again = self.cli(folder,'capture',self.payload())
        assert good['id'] == again['id'] and len(self.cli(folder,'status')['pending']) == 1
        return {'fresh_instance':True,'bad_input_rejected':True,'duplicate_event_ids':[good['id'],again['id']]}

    def feedback(self):
        folder = self.fixture('f')
        self.cli(folder,'',self.payload(),hook=True)
        self.call(folder,{'op':'feedback'})
        assert journal(folder/'calls.jsonl') == []
        assert self.cli(folder,'status')['pending'] == [], 'Hook must only register local event'
        self.cli(folder,'',self.payload(kind='Stop'),hook=True)
        self.call(folder,{'op':'feedback'})
        self.call(folder,{'op':'feedback'})
        rows = journal(folder/'calls.jsonl')
        assert len(rows) == 1 and rows[0]['kind'] == 'feedback_invoke'
        # Same-session next real turn, without a Stop, also ends its predecessor.
        self.cli(folder,'',self.payload(turn='turn-2'),hook=True)
        self.call(folder,{'op':'feedback'})
        assert len(journal(folder/'calls.jsonl')) == 1
        self.cli(folder,'',self.payload(turn='turn-3'),hook=True)
        self.call(folder,{'op':'feedback'})
        # A persistent bounded catalogue cursor may first visit the new active
        # turn; the following scan wraps to the newly ended previous turn.
        self.call(folder,{'op':'feedback'})
        assert len(journal(folder/'calls.jsonl')) == 2
        with sqlite3.connect(folder/'work/knowledge-flow/state.sqlite3') as db:
            states = [json.loads(row[0])['state'] for row in db.execute("SELECT value FROM meta WHERE key LIKE 'feedback-fallback:evt-%'")]
        assert states == ['no_capture','no_capture'], states
        return {'classification_before_end':0,'after_stop_once':1,'after_next_turn_total':2,
                'durable_consumer_states':states,'network_denied':True}

    def concurrent(self):
        folder = self.fixture('concurrency')
        timings = []
        for concurrency, identities in [(1,['baseline']), (3,['independent-a','independent-b','independent-c']),
                                        (3,['duplicate','duplicate','duplicate'])]:
            start = time.monotonic()
            def invoke(identity):
                one_start = time.monotonic()
                response = self.call(folder,{'op':'model','identity':identity,'delay':.25})
                return {'response':response,'seconds':round(time.monotonic()-one_start,4)}
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                results = list(pool.map(invoke,identities))
            timings.append({'concurrency':concurrency,'seconds':round(time.monotonic()-start,4),
                            'max_response_seconds':max(row['seconds'] for row in results),
                            'outcomes':[row['response']['state'] for row in results]})
        rows = journal(folder/'calls.jsonl')
        assert len(rows) == 5, rows
        for identity in ('baseline','independent-a','independent-b','independent-c','duplicate'):
            assert sum(row['identity']==identity for row in rows) == 1, rows
        self.call(folder,{'op':'model','identity':'duplicate'})
        assert len(journal(folder/'calls.jsonl')) == 5
        return {'dispatches_per_identity':{identity:1 for identity in sorted({row['identity'] for row in rows})},
                'measurements':timings,'same_identity_reopen_reused':True,
                'note':'Separate process admission; synthetic sender, no throughput claim about live provider'}

    def feedback_unknown_isolation(self):
        folder = self.fixture('fu')
        for kind in ('UserPromptSubmit','Stop'):
            self.cli(folder,'',self.payload(session='unknown-session',kind=kind),hook=True)
        first = self.call(folder,{'op':'feedback','unknown_session':'unknown-session'})
        assert any(row['state']=='unknown' for row in first['items']), first
        for kind in ('UserPromptSubmit','Stop'):
            self.cli(folder,'',self.payload(session='independent-session',kind=kind),hook=True)
        for _ in range(2):
            self.call(folder,{'op':'feedback','unknown_session':'unknown-session'})
        calls = journal(folder/'calls.jsonl')
        assert sorted(row['session'] for row in calls) == ['independent-session','unknown-session'], calls
        with sqlite3.connect(folder/'work/knowledge-flow/state.sqlite3') as db:
            states = sorted(json.loads(row[0])['state'] for row in db.execute(
                "SELECT value FROM meta WHERE key LIKE 'feedback-fallback:evt-%'"))
        assert states == ['no_capture','unknown'], states
        return {'invocations_per_session':{row['session']:1 for row in calls},
                'consumer_states':states,'unknown_recovery_used_original_receipt':True,
                'independent_fragment_finished':True}

    def queue_fault(self):
        folder = self.fixture('queue-fault')
        for identity, fail in [('bad',True),('independent-good',False)]:
            self.call(folder,{'op':'queue_enqueue','identity':identity,'payload':{'identity':identity,'fail':fail}})
        result = self.call(folder,{'op':'queue_run','keys':['bad','independent-good']})
        assert [row['status'] for row in result['receipts']] == ['failed','completed'], result
        assert result['receipts'][0]['reason'] == 'handler_error'
        assert 'fixture-sensitive-detail' not in canonical(result)
        duplicate = self.call(folder,{'op':'queue_enqueue','identity':'independent-good',
            'payload':{'identity':'replacement'}})
        assert duplicate['duplicate'] is True
        assert [row['identity'] for row in journal(folder/'calls.jsonl')] == ['bad','independent-good']
        return {'receipts':result['receipts'],'other_identity_completed':True,'completed_identity_not_requeued':True}

    def queue_crash(self):
        folder = self.fixture('queue-crash')
        self.call(folder,{'op':'queue_enqueue','identity':'original-key','payload':{'identity':'original-key'}})
        self.collect(self.start(folder,{'op':'queue_run','keys':['original-key'],'crash':True}),expected=17)
        original = self.call(folder,{'op':'queue_status','identity':'original-key'})['receipt']
        assert original['status'] == 'running', original
        result = self.call(folder,{'op':'queue_run','keys':['original-key']})
        calls = journal(folder/'calls.jsonl')
        assert len(calls) == 2 and calls[1]['recovery'] == {
            'key':'original-key','previous_status':'running','action':'reconcile'}, calls
        assert result['receipts'][0]['status'] == 'blocked'
        return {'crash_exit':17,'before_reopen':original['status'],
                'recovery_marker':calls[1]['recovery'],'final':result['receipts'][0],
                'note':'Queue delegates reconciliation; synthetic recovery handler blocks external work'}

    def unknown(self):
        folder = self.fixture('model-unknown')
        first = self.call(folder,{'op':'model','identity':'transport-unknown','unknown':True})
        second = self.call(folder,{'op':'model','identity':'transport-unknown'})
        assert first['state'] == second['state'] == 'deferred'
        self.collect(self.start(folder,{'op':'model','identity':'process-crash','crash':True}),expected=17)
        after_crash = self.call(folder,{'op':'model','identity':'process-crash'})
        assert after_crash['state'] == 'deferred'
        assert len(journal(folder/'calls.jsonl')) == 2
        with sqlite3.connect(folder/'work/knowledge-flow/state.sqlite3') as db:
            receipts = [json.loads(row[0]) for row in db.execute("SELECT value FROM meta WHERE key LIKE 'background-model:%'")]
        assert sorted(row['state'] for row in receipts) == ['intent','unknown'], receipts
        return {'sender_calls':2,'identities':2,'reopen_outcomes':[second,after_crash],
                'durable_states':sorted(row['state'] for row in receipts),'new_requests_on_reopen':0}

    def pause_slow(self):
        folder = self.fixture('pause-and-slow')
        event = self.cli(folder,'capture',self.payload())
        self.cli(folder,'settle',{'event_id':event['id'],'decision':'casual'})
        self.cli(folder,'background-control',{'event_id':event['id'],'status':'paused'})
        result = self.call(folder,{'op':'maintenance','event_id':event['id']})
        assert result['reason'] == 'background_maintenance_paused', result
        assert journal(folder/'calls.jsonl') == []
        self.cli(folder,'background-control',{'event_id':event['id'],'status':'running'})
        process = self.start(folder,{'op':'maintenance','event_id':event['id'],'delay':2.5})
        end = time.monotonic()+5
        while not (folder/'source-entered').exists():
            assert process.poll() is None and time.monotonic()<end, 'slow source was not entered'
            time.sleep(.02)
        responses = []
        with ThreadPoolExecutor(max_workers=3) as pool:
            def read(_):
                start = time.monotonic()
                value = self.cli(folder,'status')
                return {'seconds':time.monotonic()-start,'pending':len(value['pending'])}
            responses = list(pool.map(read,range(3)))
        assert process.poll() is None, 'source finished before foreground read oracle'
        assert max(row['seconds'] for row in responses)<1.5, responses
        self.collect(process)
        assert len(journal(folder/'calls.jsonl')) == 1
        return {'source_calls_while_paused':0,'source_calls_after_resume':1,
                'slow_source_seconds':2.5,'foreground_reads':responses,
                'note':'Actual Maintenance source boundary with synthetic delay; native HTTP lock regression reused separately'}

    def run(self, selected=None):
        groups = [
            ('cli-start-smoke','Fresh explicit instance; malformed request; identical event twice',self.smoke),
            ('real-end-feedback','Hook prompt; consumer before/after Stop; repeated scan; same-session next turn',self.feedback),
            ('independent-and-same-identity-concurrency','1 then 3 child processes; 5 unique inputs total; duplicate retries',self.concurrent),
            ('feedback-unknown-isolation','Ended unknown native feedback; ended independent fragment; reopen and bounded scans',self.feedback_unknown_isolation),
            ('queue-failure-isolation','One failing and one independent good queue item',self.queue_fault),
            ('abrupt-queue-reopen','Abrupt exit 17 after handler entry; same persisted key',self.queue_crash),
            ('unknown-no-resend','Lost sender response and abrupt exit after send entry; reopen exact input',self.unknown),
            ('pause-resume-foreground-latency','Persisted CLI pause/resume; real Maintenance slow source; 3 simultaneous CLI reads',self.pause_slow),
        ]
        unknown = set(selected or ()) - {name for name,_,_ in groups}
        if unknown:
            raise ValueError('Unknown acceptance group: ' + ', '.join(sorted(unknown)))
        try:
            for name, inputs, procedure in groups:
                if not selected or name in selected:
                    self.check(name,inputs,procedure)
        finally:
            for process in self.processes:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=3)
        return 1 if any(row['result']!='PASS' for row in self.rows) else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework-root',type=Path,required=True)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--case',action='append',help='Run only a named acceptance group; repeat to select several')
    parser.add_argument('--worker',type=Path,help=argparse.SUPPRESS)
    parser.add_argument('--request',help=argparse.SUPPRESS)
    args = parser.parse_args()
    root = args.framework_root.resolve()
    if not (root/'src/huayang_os/background_tasks.py').is_file():
        parser.error('framework-root must identify the existing framework')
    raw_path = args.worker or args.output
    if raw_path is None:
        parser.error('an explicit output directory inside framework/.build/experiments is required')
    try:
        path = output_path(root,raw_path)
    except ValueError as error:
        parser.error(str(error))
    if args.worker:
        print(canonical(worker(root,path,json.loads(args.request))))
        return 0
    return Acceptance(root,path).run(args.case)


if __name__ == '__main__':
    raise SystemExit(main())
