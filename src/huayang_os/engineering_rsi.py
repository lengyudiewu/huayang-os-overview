"""Container discovery and host inbox bridge for explicitly authorized policies.

Inbox files carry identities only. Host-owned policies freeze objectives, files
and checks. No model or host process is started by the discovery handler.
"""
import ast
from contextlib import contextmanager
import json
from pathlib import Path
import re
import sqlite3
import time

from .cli_executor import canonical, digest, real_path, save_json, read_status as cli_status, QueueAdmissionConfigChanged
from .improvements import _relative
from .knowledge_lock import writer_lock, shared_database_lock


LEDGER = 'engineering-rsi:requests'
REQUEST_FIELDS = {'schema_version', 'policy_id', 'template_id', 'authorizing_event_id', 'source_signal'}
FAILURES = {'failed', 'conflict', 'unsupported_route', 'cancelled', 'rejected', 'unknown'}


def _json(path, maximum=262144):
    path = real_path(path)
    if not path.is_file() or path.stat().st_size > maximum:
        raise ValueError('Missing or oversized engineering policy/receipt')
    value = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(value, dict):
        raise ValueError('Engineering policy/receipt must be an object')
    return value


def _request_id(request):
    return 'rsi-' + digest(canonical(request).encode())


def _running(db, event_id):
    event = db.execute('SELECT session,turn,kind FROM events WHERE id=?', (event_id,)).fetchone()
    if not event or event['kind'] != 'UserPromptSubmit' or not event['session'] or not event['turn']:
        return False
    for key in ('background-maintenance:control', 'background-maintenance:session:' + event['session']):
        row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        if not row:
            if key == 'background-maintenance:control':
                return False
            continue
        control = json.loads(row[0])
        if (control.get('status') in ('paused', 'cancelled', 'disabled', 'stopped')
                or control.get('enabled') is False or control.get('paused') or control.get('cancelled')):
            return False
    return True


def _signal(root, detector, db):
    if not isinstance(detector, dict):
        raise ValueError('Signal detector requires a frozen policy')
    if detector.get('kind') == 'literal_drift':
        if set(detector) != {'kind', 'path', 'contains'} or not isinstance(detector['contains'], str) or not 1 <= len(detector['contains']) <= 500:
            raise ValueError('Invalid literal detector')
        relative = _relative(detector['path'])
        source = real_path(root / relative)
        if root not in source.parents or not source.is_file() or source.stat().st_size > 1048576:
            raise ValueError('Detector source outside authorized framework')
        raw = source.read_bytes()
        if detector['contains'] not in raw.decode('utf-8-sig'):
            return None
        return {'kind': 'literal_drift', 'source_key': relative, 'version': digest(raw)}
    if detector.get('kind') == 'system_task_failure':
        if (set(detector) != {'kind', 'task_id'} or detector['task_id'] == 'engineering-rsi'
                or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}', str(detector['task_id']))):
            raise ValueError('Invalid failure detector')
        row = db.execute("SELECT run_id,status,updated,result FROM system_task_runs WHERE task_id=? AND status IN ('failed','needs_attention') ORDER BY updated DESC LIMIT 1", (detector['task_id'],)).fetchone()
        if not row:
            return None
        return {'kind': 'system_task_failure', 'source_key': row['run_id'],
                'version': digest(canonical({key: row[key] for key in ('run_id', 'status', 'result')}).encode())}
    raise ValueError('Signal needs an authorized detector and trusted checks')


class EngineeringRsi:
    def recovery_hint(self, payload):
        """Local read-only readiness for this original scheduler run."""
        from .rsi_discovery import PersistentRsiDiscovery
        return PersistentRsiDiscovery(self.runtime, self.state).recovery_hint(payload)

    def __init__(self, runtime, state):
        self.runtime, self.state = runtime, state
        self.root = real_path(runtime.root)
        self.queue_root = real_path(runtime.work_root / 'cli-worker')
        self.config_path = runtime.work_root / 'config/engineering-rsi.json'

    def read_status(self, payload=None):
        result = cli_status(self.queue_root, limit=500)
        if self.config_path.is_file() and _json(self.config_path).get('discovery', {}).get('enabled') is True:
            from .rsi_discovery import PersistentRsiDiscovery
            dynamic = PersistentRsiDiscovery(self.runtime, self.state).read_status()
            items = [row | {'phase': row['state'], 'template_id': row['objective'],
                            'effective': row['state'] == 'effective'} for row in dynamic['items']]
            return result | dynamic | {'items': items}
        with self.state.db() as db:
            row = db.execute('SELECT value FROM meta WHERE key=?', (LEDGER,)).fetchone()
        requests = json.loads(row[0]) if row else {}
        tasks = {task['request_id']: task for task in result['tasks']}
        items = []
        for identifier, entry in requests.items():
            receipt = self.queue_root / 'receipts' / (identifier + '.json')
            phase = 'queued'
            if identifier in tasks:
                phase = tasks[identifier]['phase']
            elif receipt.is_file():
                phase = _json(receipt, 8192).get('phase', 'unknown')
            items.append({'request_id': identifier, 'template_id': entry['request']['template_id'],
                          'phase': phase, 'effective': phase == 'effective',
                          'task_id': tasks.get(identifier, {}).get('id'),
                          'updated_at': tasks.get(identifier, {}).get('updated_at'),
                          'source_signal': entry['request']['source_signal']})
        return {**result, 'items': items}

    def _result(self, payload, items, stage, *, status='deferred', reason='cli_worker_pending'):
        result = {'status': status, 'reason': reason, 'stage': stage, 'items': items,
                  'effective': bool(items) and all(item['phase'] == 'effective' for item in items)}
        if stage in ('queued', 'running'):
            result['continuation'] = {'scope': 'engineering-rsi', 'mode': 'native_wait',
                'fingerprint': digest(canonical([[item['request_id'], item['phase'], item.get('updated_at')] for item in items]).encode())}
            if '_background_recovery' in payload:
                result['recovery_continuation'] = True
        if '_system_run' in payload:
            from .system_scheduler import report_system_progress
            report_system_progress(self.state, payload, stage=stage,
                completed=sum(item['phase'] == 'effective' for item in items), total=len(items))
        return result

    def run(self, payload):
        if not self.config_path.is_file():
            return self._result(payload, [], 'unconfigured', status='blocked', reason='engineering_policy_not_configured')
        config = _json(self.config_path)
        if config.get('discovery', {}).get('enabled') is True:
            from .rsi_discovery import PersistentRsiDiscovery
            return PersistentRsiDiscovery(self.runtime, self.state, getattr(self, 'proposer', None)).run(payload)
        if config.get('enabled') is not True:
            return self._result(payload, [], 'disabled', status='blocked', reason='engineering_policy_not_enabled')
        event = self.state.get_event(config.get('authorizing_event_id'))
        if (not event or payload.get('event_id') != event['id'] or event['kind'] != 'UserPromptSubmit'
                or any(payload.get(key) != event[key] for key in ('session', 'turn', 'kind'))):
            return self._result(payload, [], 'needs_policy', status='blocked', reason='engineering_authorization_invalid')
        if '_system_run' in payload:
            from .system_scheduler import validate_system_run
            if not validate_system_run(self.state, payload):
                return {'status': 'blocked', 'reason': 'engineering_authorization_invalid', 'stage': 'needs_policy'}
        with self.state.db() as db:
            if not _running(db, event['id']):
                return self._result(payload, [], 'paused', reason='background_maintenance_paused')
        templates = config.get('templates', {})
        options = payload.get('task_options', {})
        selected = options.get('template_ids', list(templates)) if isinstance(options, dict) else []
        if (not isinstance(templates, dict) or not templates or len(templates) > 20
                or not isinstance(options, dict) or set(options) - {'template_ids'}
                or not isinstance(selected, list) or any(name not in templates for name in selected)):
            return self._result(payload, [], 'needs_policy', status='blocked', reason='engineering_template_requires_policy')
        maximum = config.get('max_per_run', 1)
        if type(maximum) is not int or not 1 <= maximum <= 3:
            raise ValueError('Engineering dispatch batch must be 1 through 3')
        with writer_lock(self.state.directory / 'engineering-rsi.lock'):
            observed = set()
            with self.state.db() as db:
                row = db.execute('SELECT value FROM meta WHERE key=?', (LEDGER,)).fetchone()
                ledger = json.loads(row[0]) if row else {}
                created = 0
                for name in selected:
                    try:
                        signal = _signal(self.root, templates[name]['signal'], db)
                    except (OSError, ValueError, KeyError, sqlite3.Error):
                        return self._result(payload, self.read_status()['items'], 'needs_policy', status='blocked', reason='engineering_signal_requires_policy')
                    if signal is None:
                        continue
                    request = {'schema_version': 1, 'policy_id': config['policy_id'], 'template_id': name,
                               'authorizing_event_id': event['id'], 'source_signal': signal}
                    identifier = _request_id(request)
                    observed.add(identifier)
                    if identifier not in ledger:
                        if created >= maximum:
                            break
                        if len(ledger) >= 500:
                            return self._result(payload, self.read_status()['items'], 'needs_policy', status='blocked', reason='engineering_history_capacity_reached')
                        ledger[identifier] = {'request': request, 'created': self.state.clock()}
                        created += 1
                db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (LEDGER, canonical(ledger)))
            # Persist exact intent before file dispatch; restart restores only
            # that same request identity, never an expanded specification.
            for identifier, entry in ledger.items():
                target = self.queue_root / 'inbox' / (identifier + '.json')
                receipt = self.queue_root / 'receipts' / (identifier + '.json')
                if not target.exists() and not receipt.exists():
                    with self.state.db() as db:
                        if not _running(db, event['id']):
                            return self._result(payload, [], 'paused', reason='background_maintenance_paused')
                    target.parent.mkdir(parents=True, exist_ok=True)
                    save_json(target, entry['request'] | {'request_id': identifier})
        history = self.read_status()['items']
        terminal = FAILURES | {'effective', 'adopted'}
        items = [item for item in history if item['request_id'] in observed
                 or item['phase'] not in terminal or item['phase'] in {'adopted', 'unknown'}]
        if not items and history and all(item['phase'] == 'effective' for item in history):
            items = history
        if not items:
            return self._result(payload, [], 'idle', status='completed', reason='no_actionable_engineering_signal')
        phases = {item['phase'] for item in items}
        if 'unknown' in phases:
            return self._result(payload, items, 'unknown', status='blocked', reason='cli_receipt_unknown')
        active = phases - terminal
        if active:
            stage = 'queued' if active <= {'queued'} else 'running'
            return self._result(payload, items, stage)
        if phases == {'effective'}:
            return self._result(payload, items, 'effective', status='completed', reason='engineering_effective_verified')
        if phases & FAILURES:
            stage = 'failed' if phases & (FAILURES - {'unknown'}) else 'unknown'
            return self._result(payload, items, stage, status='blocked', reason='engineering_same_version_stopped')
        if phases == {'adopted'}:
            return self._result(payload, items, 'adopted', status='blocked', reason='engineering_activation_not_verified')
        stage = 'queued' if phases <= {'queued'} else 'running'
        return self._result(payload, items, stage)


DOCSTRING_VALIDATOR = '''import ast, hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
contract = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf8"))
tree = ast.parse((root / contract["path"]).read_text(encoding="utf8"))
doc = ast.get_docstring(tree) or ""
assert all(term in doc for term in contract["required_terms"])
assert not any(term in doc for term in contract["forbidden_terms"])
if tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant) and isinstance(tree.body[0].value.value, str):
    tree.body = tree.body[1:]
actual = hashlib.sha256(ast.dump(tree, include_attributes=False).encode()).hexdigest()
assert actual == contract["code_ast_sha256"], "Only module docstring may change"
print(sys.argv[3])
'''


class _AdmissionPaused(ValueError):
    pass


class EngineeringInbox:
    """Called only on the host; never trusts executable input from inbox files."""
    def __init__(self, worker):
        self.worker, self.queue = worker, worker.queue
        self.config = worker.config.get('engineering_bridge', {})

    def _policy(self):
        if self.config.get('enabled') is not True:
            return None
        path = real_path(self.config['policy_file'])
        if digest(path.read_bytes()) != self.config.get('policy_sha256'):
            raise ValueError('Host engineering policy fingerprint changed')
        policy = _json(path)
        if policy.get('schema_version') != 1 or policy.get('target_id') != 'framework' or 'framework' not in self.queue.repositories:
            raise ValueError('This bridge only authorizes the current framework')
        return policy

    @contextmanager
    def _db(self):
        database = real_path(Path(self.config['flow_state_dir']) / 'state.sqlite3')
        if not database.is_file():
            raise ValueError('Original maintenance authorization state is unavailable')
        # Match FlowState's cross-OS gate for the entire connection lifetime.
        # Windows SQLite file locks alone do not coordinate the container mount.
        # Host-only background admission/control reads may wait for a busy local gate.
        with shared_database_lock(database.parent / 'state.access.lock', timeout=20):
            db = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, timeout=1)
            try:
                db.row_factory = sqlite3.Row
                yield db
            finally:
                db.close()

    def running(self):
        policy = self._policy()
        if policy is None:
            return True  # Existing manually submitted CLI behavior is unchanged.
        with self._db() as db:
            return _running(db, policy['authorizing_event_id'])

    def _snapshot(self, db, policy, request, *, guard=False):
        """Only explicit authorization, candidate/activity and failure fields."""
        from .rsi_discovery import REGISTRY, ACTIVITY, under
        event = db.execute('SELECT id,session,turn,kind FROM events WHERE id=?', (policy['authorizing_event_id'],)).fetchone()
        event = dict(event) if event else None
        keys = ['background-maintenance:control']
        if event and isinstance(event['session'],str):keys.append('background-maintenance:session:'+event['session'])
        meta = {}
        for key in keys:
            row = db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
            meta[key] = row[0] if row else None
        task_id = None
        if request.get('schema_version') == 2:
            row = db.execute('SELECT value FROM meta WHERE key=?',(REGISTRY,)).fetchone()
            ledger = json.loads(row[0]) if row else {}
            candidate = json.loads(canonical(ledger['candidates'][request['candidate_id']]))
            entry = ledger['signals'][candidate['signal_id']]
            paths = set(candidate['allowed_paths'])
            candidates = {identity:{'execution_phase':'effective','adopted_versions':{
                name:version for name,version in value.get('adopted_versions',{}).items() if name in paths}}
                for identity,value in ledger['candidates'].items() if value.get('execution_phase')=='effective'
                and any(name in paths for name in value.get('adopted_versions',{}))}
            if guard:
                # Workbench may mirror this same task's normal execution phase
                # while files are checked. Immutable identity/scope and allowed
                # disposition remain pinned; cancellation/regression still differ.
                if candidate['state'] in {'queued','waiting_target','preparing','baseline','model_running','applying','checking','adopting','unknown'}:
                    candidate['state']='guard_eligible'
                for name in ('task_id','execution_phase','activation_pending'):candidate.pop(name,None)
            candidates[request['candidate_id']] = candidate
            meta[REGISTRY] = canonical({'signals':{candidate['signal_id']:entry},'candidates':candidates,'cursors':{}})
            row = db.execute('SELECT value FROM meta WHERE key=?',(ACTIVITY,)).fetchone()
            claims=json.loads(row[0]) if row else []
            meta[ACTIVITY]=canonical([claim for claim in claims
                if any(under(name,prefix) for name in paths for prefix in claim['paths'])])
            signal = entry['signal']
            if signal.get('kind') == 'concrete_failure':
                binding = signal.get('failure_binding') or next((item for item in signal.get('evidence',[]) if isinstance(item,dict) and item.get('task_id')), {})
                task_id = binding.get('task_id')
        else:
            detector = policy['templates'][request['template_id']]['signal']
            if detector.get('kind') == 'system_task_failure':task_id=detector['task_id']
        failure = {}
        if task_id:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'system_task_runs' in tables:
                columns = [row[1] for row in db.execute('PRAGMA table_info(system_task_runs)')]
                fields = ['run_id','task_id','status','result'] + [name for name in ('updated','created') if name in columns]
                order = 'created' if 'created' in columns else 'updated'
                rows = [db.execute('SELECT '+','.join(fields)+' FROM system_task_runs WHERE task_id=? ORDER BY '+order+' DESC,run_id DESC LIMIT 1',(task_id,)).fetchone(),
                        db.execute('SELECT '+','.join(fields)+" FROM system_task_runs WHERE task_id=? AND status IN ('failed','needs_attention') ORDER BY "+('updated' if 'updated' in columns else order)+' DESC LIMIT 1',(task_id,)).fetchone()]
                failure['system_task_runs'] = {'columns':fields,'rows':list({row['run_id']:dict(row) for row in rows if row}.values())}
            if 'system_tasks' in tables:
                row=db.execute('SELECT task_id,status,active_run_id FROM system_tasks WHERE task_id=?',(task_id,)).fetchone()
                failure['system_tasks']={'columns':['task_id','status','active_run_id'],'rows':[dict(row)] if row else []}
        return {'event':event,'meta':meta,'failure':failure}

    @contextmanager
    def _view(self, snapshot):
        """A fixed in-memory view lets existing policy validation run off-gate."""
        db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row
        try:
            db.execute('CREATE TABLE events(id,session,turn,kind)')
            if snapshot['event']:
                row=snapshot['event'];db.execute('INSERT INTO events VALUES (?,?,?,?)',tuple(row[key] for key in ('id','session','turn','kind')))
            db.execute('CREATE TABLE meta(key,value)')
            db.executemany('INSERT INTO meta VALUES (?,?)',[(key,value) for key,value in snapshot['meta'].items() if value is not None])
            for table,value in snapshot['failure'].items():
                columns=value['columns'];db.execute('CREATE TABLE '+table+' ('+','.join(columns)+')')
                db.executemany('INSERT INTO '+table+' VALUES ('+','.join('?' for _ in columns)+')',[tuple(row[key] for key in columns) for row in value['rows']])
            yield db
        finally:db.close()

    def _check_snapshot(self, db, policy, request, snapshot, *, guard=False):
        if not _running(db,policy['authorizing_event_id']):raise _AdmissionPaused('Automatic engineering maintenance is paused')
        fresh=self._snapshot(db,policy,request,guard=guard)
        if fresh!=snapshot:
            from .rsi_discovery import ACTIVITY,TargetBusy
            if fresh['meta'].get(ACTIVITY)!=snapshot['meta'].get(ACTIVITY):raise TargetBusy('Target activity changed during host preparation')
            raise ValueError('Original host candidate or authorization changed during preparation')

    @contextmanager
    def _admission(self, policy, request, snapshot, expected_versions, actual_versions):
        if actual_versions != expected_versions:raise ValueError('Target files changed during host preparation')
        if self._policy()!=policy:raise ValueError('Host policy changed during preparation')
        with self._db() as db:
            self._check_snapshot(db,policy,request,snapshot)
            yield

    def _spec(self, request, policy, db):
        if request.get('schema_version') == 2:
            from .rsi_discovery import freeze_host_spec
            repo = real_path(self.queue.repositories['framework'])
            return freeze_host_spec(request, policy, db, repo, time.time(), queue_root=self.queue.root)
        if (set(request) != REQUEST_FIELDS | {'request_id'} or request.get('schema_version') != 1
                or request['policy_id'] != policy['policy_id'] or request['authorizing_event_id'] != policy['authorizing_event_id']
                or request['request_id'] != _request_id({key: request[key] for key in REQUEST_FIELDS})):
            raise ValueError('Inbox request identity or fields do not match frozen policy')
        template = policy['templates'][request['template_id']]
        repo = real_path(self.queue.repositories['framework'])
        if _signal(repo, template['signal'], db) != request['source_signal']:
            raise ValueError('Source signal changed; do not overwrite or rerun old input')
        paths = template['allowed_paths']
        spec = {'request_id': request['request_id'], 'target_id': 'framework', 'objective': template['objective'],
                'route': template.get('route', 'bounded_edit'), 'allowed_paths': paths}
        if template.get('check', {}).get('kind') == 'module_docstring':
            if paths != [template['signal'].get('path')]:
                raise ValueError('Docstring template must freeze one matching source file')
            tree = ast.parse((repo / paths[0]).read_text(encoding='utf-8-sig'))
            if ast.get_docstring(tree) is not None:
                tree.body = tree.body[1:]
            contract = {'path': paths[0], 'required_terms': template['check']['required_terms'],
                        'forbidden_terms': template['check']['forbidden_terms'],
                        'code_ast_sha256': digest(ast.dump(tree, include_attributes=False).encode())}
            checks = self.queue.root / 'trusted-checks' / request['request_id']
            checks.mkdir(parents=True, exist_ok=True)
            validator, frozen = checks / 'verify.py', checks / 'contract.json'
            if not validator.exists():
                validator.write_text(DOCSTRING_VALIDATOR, encoding='utf8')
                save_json(frozen, contract)
            elif validator.read_text(encoding='utf8') != DOCSTRING_VALIDATOR or _json(frozen) != contract:
                raise ValueError('Existing frozen checks differ; original request requires review')
            python = str(real_path(self.config['python_executable']))
            spec['improvement_spec'] = {'allowed_paths': paths, 'validation': {
                'argv': [python, '-B', '{checks}/verify.py', '{candidate}', '{checks}/contract.json', 'VERIFIED'],
                'files': {'verify.py': str(validator), 'contract.json': str(frozen)}, 'cwd': '.',
                'timeout_seconds': 30, 'expected_exit_code': 0, 'stdout_contains': ['VERIFIED']}}
            spec['activation'] = {'argv': [python, '-B', str(validator), '{repo}', str(frozen), 'LIVE_VERIFIED'],
                                  'timeout_seconds': 30, 'stdout_contains': ['LIVE_VERIFIED']}
        elif isinstance(template.get('improvement_spec'), dict):
            spec['improvement_spec'] = template['improvement_spec']
            if 'activation' in template:
                spec['activation'] = template['activation']
        else:
            raise ValueError('Template needs frozen trusted validation')
        return spec

    def guard(self, task, *, adopting=False):
        """Repeat dynamic target/activity checks immediately before execution/adopt."""
        binding = task['spec'].get('rsi_candidate')
        if not binding:
            return
        from .rsi_discovery import load_registry, candidate_request, freeze_host_spec, assert_target_available
        policy = self._policy()
        if policy is None:
            raise ValueError('Automatic engineering policy is disabled')
        with self._db() as db:
            if not _running(db, policy['authorizing_event_id']):
                raise ValueError('Automatic engineering maintenance is paused')
            candidate = load_registry(db)['candidates'][binding['candidate_id']]
            request = candidate_request(candidate, policy['authorizing_event_id'])
            # Queued/executing are both the same frozen request; observation may
            # stop a version but cannot expand it. Host spec validates identity.
            if candidate['state'] not in {'queued', 'waiting_target', 'preparing', 'baseline', 'model_running', 'applying', 'checking', 'adopting', 'unknown'}:
                raise ValueError('Candidate is no longer eligible for adoption')
            snapshot = self._snapshot(db,policy,request,guard=True)
        with self._view(snapshot) as view:
            frozen = freeze_host_spec(request, policy, view, real_path(task['repo']), time.time(), require_queued=False,
                                      check_sources=not adopting, queue_root=self.queue.root)
            self.worker.validate_native_admission(task['spec'],task['spec'].get('native_execution'))
            if canonical(frozen) != canonical({k:v for k,v in task['spec'].items() if k!='native_execution'}):
                raise ValueError('Frozen CLI specification differs from authorized candidate')
            if not adopting:
                assert_target_available(real_path(task['repo']),policy['discovery']['target_policy'],candidate['source_versions'],view,time.time())
        if self._policy()!=policy:raise ValueError('Host policy changed during guard preparation')
        with self._db() as db:self._check_snapshot(db,policy,request,snapshot,guard=True)

    def consume(self):
        policy = self._policy()
        result = {'submitted': 0, 'rejected': 0, 'deferred': 0, 'paused': False}
        if policy is None:
            return result
        with self._db() as db:
            if not _running(db, policy['authorizing_event_id']):
                return result | {'paused': True}
        inbox = self.queue.root / 'inbox'
        if not inbox.is_dir():return result
        existing = {task['request_id']: task for task in self.queue.status(limit=500)}
        receipts = self.queue.root / 'receipts'
        receipts.mkdir(exist_ok=True)
        pending = [path for path in sorted(inbox.glob('rsi-*.json')) if not (receipts / path.name).exists()]
        cursor_file = self.queue.root / 'inbox-cursor.json'
        after = _json(cursor_file, 4096).get('after', '') if cursor_file.is_file() else ''
        pending = [path for path in pending if path.name > after] + [path for path in pending if path.name <= after]
        for path in pending[:30]:
            if result['submitted'] + result['rejected'] >= 3:break
            save_json(cursor_file, {'after': path.name})
            if not re.fullmatch(r'rsi-[a-f0-9]{64}\.json', path.name):continue
            identifier = path.stem
            receipt = receipts / path.name
            if identifier in existing:
                save_json(receipt, {'request_id': identifier, 'task_id': existing[identifier]['id'], 'phase': existing[identifier]['phase']})
                continue
            try:
                request = _json(path, 4096)
                if request.get('request_id') != identifier:raise ValueError('Filename and identity differ')
                approved = policy.get('discovery', {}).get('approved_signal_ids')
                if approved is not None and request.get('source_signal') not in approved:
                    result['deferred'] += 1
                    continue  # Preserve unrelated original inboxes, not reject under a new policy.
                with self._db() as db:
                    if not _running(db, policy['authorizing_event_id']):raise _AdmissionPaused('Automatic engineering maintenance is paused')
                    snapshot=self._snapshot(db,policy,request)
                from .rsi_discovery import REGISTRY, versions, assert_target_available
                repo=real_path(self.queue.repositories['framework'])
                with self._view(snapshot) as view:
                    candidate=(json.loads(snapshot['meta'][REGISTRY])['candidates'][request['candidate_id']]
                               if request.get('schema_version')==2 else None)
                    paths=candidate['allowed_paths'] if candidate else policy['templates'][request['template_id']]['allowed_paths']
                    expected=versions(repo,paths)
                    spec=self._spec(request,policy,view)
                    if versions(repo,paths)!=expected:raise ValueError('Target files changed during host preparation')
                    if candidate:assert_target_available(repo,policy['discovery']['target_policy'],candidate['source_versions'],view,time.time())
                if _json(path,4096)!=request:raise ValueError('Original inbox request changed during preparation')
                execution=self.worker.prepare_admission(spec)
                expected = expected if spec['route']=='bounded_edit' or execution is not None else {}
                task=self.worker.submit(spec,native_execution=execution,
                    admission=lambda actual:self._admission(policy,request,snapshot,expected,actual))
                save_json(receipt, {'request_id': identifier, 'task_id': task['id'], 'phase': task['phase']})
                result['submitted'] += 1
            except _AdmissionPaused:
                result['paused']=True
                break
            except QueueAdmissionConfigChanged:
                # No queue transaction began. Keep the same inbox identity and
                # prepare the current selection on the next bounded pass.
                result['deferred'] += 1
                continue
            except (ValueError, OSError, KeyError, TypeError, SyntaxError) as exc:
                from .rsi_discovery import TargetBusy
                if isinstance(exc, TargetBusy):
                    result['deferred'] += 1
                    continue
                save_json(receipt, {'request_id': identifier, 'phase': 'rejected', 'reason': 'host_policy_or_source_validation_failed'})
                result['rejected'] += 1
        return result
