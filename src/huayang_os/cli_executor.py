"""Durable, bounded dispatch to the existing deterministic improvement chain.

The local caller is trusted to authorize the specification and validation argv.
This queue is not an authentication boundary. Model output is untrusted data.
"""
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
import uuid

from .improvements import ImprovementError, _relative


TERMINAL = {"effective", "adopted", "failed", "conflict", "unsupported_route", "cancelled"}
ACTIVE = {"preparing", "baseline", "model_running", "applying", "checking", "adopting", "activating", "unknown"}
FEEDBACK_RULES_REPOSITORY = 'feedback-global-rules'
FEEDBACK_RULES_FILE = 'AGENTS.md'


class QueueAdmissionNotSent(sqlite3.OperationalError):
    """This submit failed before its first write transaction began."""
    def __init__(self,request_id,spec_sha256,sqlite_errorcode=getattr(sqlite3,"SQLITE_BUSY",5)):
        super().__init__('queue_begin_not_admitted')
        self.request_id,self.spec_sha256=request_id,spec_sha256
        self.sqlite_errorcode=sqlite_errorcode


class QueueAdmissionConfigChanged(ValueError):
    """Settings CAS rejected this request before queue BEGIN; not a DB retry."""
    def __init__(self):
        super().__init__('config_changed_prepare_again')
        self.request_id = self.spec_sha256 = None


@contextmanager
def _admission_proof(admission, versions, request_id, spec_sha256):
    entered = False
    try:
        with admission(versions) if admission is not None else nullcontext():
            entered = True
            yield
    except QueueAdmissionConfigChanged as exc:
        if not entered:
            # The gate did not yield: submit has not called BEGIN or INSERT.
            exc.request_id, exc.spec_sha256 = request_id, spec_sha256
        raise


def now():
    return datetime.now(timezone.utc).isoformat()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def real_path(value):
    path = Path(value).absolute()
    for item in [path, *path.parents]:
        if item.exists() and (item.is_symlink() or getattr(item.lstat(), "st_file_attributes", 0) &
                              getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise ValueError("Redirected paths are not permitted")
    return path.resolve()


def save_json(path, value):
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    with temporary.open("x", encoding="utf-8") as stream:
        stream.write(canonical(value))
        stream.flush()
        os.fsync(stream.fileno())
    # A Windows shared reader can briefly deny replacement. Retry only this
    # already-fsynced temporary file; callers retain their identity/write gates.
    delays = (.01, .025, .05, .1, .2)
    for attempt in range(len(delays) + 1):
        try:
            os.replace(temporary, path)
            return
        except OSError as exc:
            if (os.name != 'nt' or getattr(exc, 'winerror', None) not in {5, 32, 33}
                    or attempt == len(delays)):
                raise
            time.sleep(delays[attempt])


def read_status(state_dir, limit=100):
    """Read-only container/workbench view; no host path mapping or queue creation."""
    root = Path(state_dir)
    database = root / "queue.sqlite3"
    if not database.is_file():
        return {"tasks": [], "worker": None, "available": False}
    db = sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        tasks = [CliExecutor._public(row) for row in db.execute("SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (max(1, min(int(limit), 500)),))]
    finally:
        db.close()
    heartbeat = root / "worker.json"
    worker = json.loads(heartbeat.read_text(encoding="utf-8")) if heartbeat.is_file() else None
    if worker:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(worker["at"])).total_seconds()
        worker["heartbeat_fresh"] = 0 <= age <= 45 and worker["phase"] in {'idle', 'running'}
    return {"tasks": tasks, "worker": worker, "available": True}


class CliExecutor:
    """One durable local queue; paths and checks originate from authorized callers."""

    def __init__(self, state_dir, authorized_repositories):
        self.root = real_path(state_dir)
        self.repositories = {key: str(real_path(value)) for key, value in authorized_repositories.items()}
        self.feedback_rules_source = None
        self.feedback_rules_blocks = ()
        if not self.repositories:
            raise ValueError("Declare at least one authorized target repository")
        for repo in self.repositories.values():
            if self.root == Path(repo) or Path(repo) in self.root.parents or self.root in Path(repo).parents:
                raise ValueError("Queue and RSI state must be outside target repositories")
        self.root.mkdir(parents=True, exist_ok=True)
        self.database = self.root / "queue.sqlite3"
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, repo TEXT NOT NULL, spec TEXT NOT NULL, fingerprint TEXT NOT NULL, phase TEXT NOT NULL, details TEXT NOT NULL, worker_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")

    def bind_feedback_rules(self, source, block_sets):
        """Bind the logical global rule target under the frozen feedback-host policy."""
        from .global_agents import linked_global_agents
        repo = Path(self.repositories[FEEDBACK_RULES_REPOSITORY])
        entry = repo / FEEDBACK_RULES_FILE
        physical = real_path(source)
        block_sets=tuple(sorted({tuple(names) for names in block_sets}))
        if not entry.is_symlink() or (linked_global_agents(entry) if physical.exists()
                                      else self._missing_feedback_source(entry, physical)) != physical:
            raise ValueError('Feedback rule target must match the direct global AGENTS link')
        if self.feedback_rules_source is not None and (self.feedback_rules_source!=physical
                or self.feedback_rules_blocks!=block_sets):
            raise ValueError('Feedback rule target changed in the running host')
        self.feedback_rules_source = physical
        self.feedback_rules_blocks = block_sets

    @staticmethod
    def _missing_feedback_source(entry, physical):
        from .global_agents import SHARED_GLOBAL_AGENTS
        if physical!=SHARED_GLOBAL_AGENTS or not entry.is_symlink():
            raise ValueError('Only the direct shared AGENTS link can recover a missing active file')
        destination=Path(os.readlink(entry).removeprefix('\\\\?\\'))
        if destination.is_absolute() and destination==physical:
            return physical
        raise ValueError('Only the direct shared AGENTS link can recover a missing active file')

    def _retained_feedback_original(self, task, source):
        if (not re.fullmatch('[0-9a-f]{32}', task['id']) or task['phase'] not in ('adopting','unknown')
                or task['details'].get('feedback_rules_source') != str(source)
                or task['spec']['allowed_paths'] != [FEEDBACK_RULES_FILE] or task['spec']['route'] != 'bounded_edit'
                or task['details'].get('checked') is not True or task['details'].get('reviewed') is not True):
            return None
        original = real_path(source.with_name(source.name+'.huayang-'+task['id']+'.original'))
        journal = real_path(self.root/task['id']/'adoption.json')
        expected = task['details'].get('source_versions', {}).get(FEEDBACK_RULES_FILE)
        if (not isinstance(expected,str) or not re.fullmatch('[0-9a-f]{64}',expected)
                or not original.is_file() or original.stat().st_size > 1048576 or not journal.is_file()
                or journal.stat().st_size > 4096):
            return None
        versions = json.loads(journal.read_bytes()).get('files', {}).get(FEEDBACK_RULES_FILE, {})
        if versions.get('phase') == 'pending' and versions.get('before') == expected and digest(original.read_bytes()) == expected:
            return original
        return None

    def feedback_rules_baseline(self, source):
        """Use the exact journaled original if the live file is between renames."""
        source = real_path(source)
        if source.is_file():
            return source
        repo = self.repositories[FEEDBACK_RULES_REPOSITORY]
        self._missing_feedback_source(Path(repo)/FEEDBACK_RULES_FILE, source)
        with self.connect() as db:
            rows = db.execute("SELECT * FROM tasks WHERE repo=? AND phase IN ('adopting','unknown')",(repo,)).fetchall()
        originals = []
        for row in rows:
            task = self._public(row)
            task['spec'] = json.loads(row['spec'])
            if task['spec']['target_id']==FEEDBACK_RULES_REPOSITORY and (original:=self._retained_feedback_original(task,source)):
                originals.append(original)
        if len(originals)!=1:
            raise ValueError('No single original reviewed global rule adoption can be recovered')
        return originals[0]

    def task_source(self, task, name):
        """Resolve the exact frozen rule file without following a general repository link."""
        repo = Path(task['repo'])
        frozen = task['details'].get('feedback_rules_source')
        if frozen is None:
            return real_path(repo / name)
        from .global_agents import linked_global_agents
        if (task['spec']['target_id'] != FEEDBACK_RULES_REPOSITORY
                or self.repositories.get(FEEDBACK_RULES_REPOSITORY) != str(repo)
                or task['spec']['route'] != 'bounded_edit' or task['spec']['allowed_paths'] != [FEEDBACK_RULES_FILE]
                or name != FEEDBACK_RULES_FILE or self.feedback_rules_source is None
                or frozen != str(self.feedback_rules_source)):
            raise ValueError('Frozen feedback rule file is outside its verified host binding')
        source = real_path(self.feedback_rules_source)
        entry = repo / FEEDBACK_RULES_FILE
        if source.exists():
            if not entry.is_symlink() or linked_global_agents(entry)!=source:
                raise ValueError('Global AGENTS entry changed since authorization')
        elif self._missing_feedback_source(entry,source)!=source or not self._retained_feedback_original(task,source):
            raise ValueError('Original global rule publication is unavailable')
        return source

    def _validate_feedback_rules(self, spec):
        """The relocated file accepts only the existing trusted feedback rule checks."""
        from . import feedback_validation
        request_id = spec['request_id']
        checks = spec['improvement_spec']
        if (not re.fullmatch(r'feedback-[0-9a-f]{64}', request_id)
                or spec['route'] != 'bounded_edit' or spec['allowed_paths'] != [FEEDBACK_RULES_FILE]
                or any(key in spec for key in ('activation', 'rsi_candidate'))
                or set(checks) != {'allowed_paths', 'validation'}):
            raise ValueError('Relocated AGENTS only accepts exact feedback rule maintenance')
        base = self.root / 'feedback-checks' / request_id
        files = {name: str(base / name) for name in ('verify.py', 'original.md', 'contract.json')}
        expected = {'argv': [sys.executable, '-B', '-X', 'utf8', '{checks}/verify.py', '--candidate', '{candidate}',
                    '--contract', '{checks}/contract.json'], 'files': files, 'cwd': '.', 'timeout_seconds': 30,
                    'expected_exit_code': 0, 'stdout_contains': ['FEEDBACK_CHECKS_PASSED']}
        if checks['validation'] != expected:
            raise ValueError('Relocated AGENTS requires the trusted bounded rule validator')
        source = self.task_source({'repo': self.repositories[spec['target_id']], 'spec': spec,
                                   'details': {'feedback_rules_source': str(self.feedback_rules_source)}}, FEEDBACK_RULES_FILE)
        contract_path = real_path(files['contract.json'])
        if (not source.is_file() or source.stat().st_size > 1048576 or not contract_path.is_file()
                or contract_path.stat().st_size > 4096):
            raise ValueError('Relocated AGENTS source or frozen contract unavailable')
        contract = json.loads(contract_path.read_bytes())
        allowed = contract.get('allowed_blocks')
        if (not isinstance(allowed,list) or tuple(allowed) not in self.feedback_rules_blocks
                or contract != {'kind': 'rule', 'path': FEEDBACK_RULES_FILE, 'skill_name': None,
                               'allowed_blocks': allowed, 'original_sha256': digest(source.read_bytes())}
                or any(real_path(files[name]).stat().st_size>1048576 for name in ('verify.py','original.md'))
                or digest(real_path(files['verify.py']).read_bytes()) != digest(Path(feedback_validation.__file__).read_bytes())
                or digest(real_path(files['original.md']).read_bytes()) != contract['original_sha256']):
            raise ValueError('Relocated AGENTS frozen rule checks differ from the current source')
        return contract['original_sha256']

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        try:
            with db:
                yield db
        finally:
            db.close()

    def original_request(self, request_id):
        with self.connect() as db:
            row=db.execute('SELECT id FROM tasks WHERE request_id=?',(request_id,)).fetchone()
        return self.load(row['id']) if row else None

    def submit(self, specification, *, admission=None, native_execution=None):
        spec = json.loads(canonical(specification))
        if 'native_execution' in spec:
            raise ValueError('Execution selection must originate from the trusted host resolver')
        if native_execution is not None:
            spec['native_execution']=json.loads(canonical(native_execution))
        required = {"request_id", "target_id", "objective", "allowed_paths", "improvement_spec"}
        if not required <= spec.keys() or spec.keys() - required - {"route", "activation", "rsi_candidate", "native_execution"}:
            raise ValueError("Invalid task specification")
        if 'rsi_candidate' in spec:
            binding = spec['rsi_candidate']
            if (not isinstance(binding, dict) or set(binding) != {'candidate_id', 'policy_id'}
                    or not all(isinstance(v, str) and 1 <= len(v) <= 200 for v in binding.values())
                    or not spec['request_id'].startswith('rsi-')):
                raise ValueError('RSI candidate binding is invalid')
        if spec["target_id"] not in self.repositories:
            raise ValueError("Target is not authorized")
        if not isinstance(spec["request_id"], str) or not 1 <= len(spec["request_id"]) <= 200:
            raise ValueError("A bounded stable request identity is required")
        if not isinstance(spec["objective"], str) or not 1 <= len(spec["objective"]) <= 16000:
            raise ValueError("A bounded objective is required")
        paths = spec["allowed_paths"]
        if not isinstance(paths, list) or not 1 <= len(paths) <= 100:
            raise ValueError("Declare exact allowed file paths")
        paths = sorted(set(_relative(item) for item in paths))
        if paths != sorted(spec["improvement_spec"].get("allowed_paths", [])):
            raise ValueError("Task paths must equal the frozen improvement paths")
        spec["allowed_paths"] = paths
        spec.setdefault("route", "defect")
        if spec["route"] not in {"defect", "bounded_edit"}:
            raise ValueError("Unknown improvement route")
        feedback_rules = spec['target_id'] == FEEDBACK_RULES_REPOSITORY and self.feedback_rules_source is not None
        if "activation" in spec:
            activation = spec["activation"]
            if set(activation) != {"argv", "timeout_seconds", "stdout_contains"}:
                raise ValueError("Activation must specify a trusted, read-only verification command")
            argv = activation["argv"]
            if (not isinstance(argv, list) or not argv or len(argv) > 100 or
                    not all(isinstance(arg, str) and arg and "\x00" not in arg for arg in argv) or
                    not Path(argv[0]).is_absolute() or not Path(argv[0]).is_file() or
                    Path(argv[0]).suffix.lower() in {".cmd", ".bat"}):
                raise ValueError("Use an absolute verification executable and argument array")
            if not 0 < activation["timeout_seconds"] <= 300:
                raise ValueError("Activation timeout must be bounded")
            if not isinstance(activation["stdout_contains"], list) or not all(isinstance(x, str) for x in activation["stdout_contains"]):
                raise ValueError("Invalid activation output criteria")
        payload = canonical(spec)
        if len(payload.encode()) > 131072:
            raise ValueError("Task specification exceeds bound")
        fingerprint = digest(payload.encode())
        task_id = uuid.uuid4().hex
        with self.connect() as db:
            def begin():
                try:
                    db.execute("BEGIN IMMEDIATE")
                except sqlite3.OperationalError as exc:
                    # No statement in this submit's transaction has run. Do not
                    # extend this proof to commit or the post-commit status read.
                    code=getattr(exc,'sqlite_errorcode',None)
                    if type(code) is int and code&255 in (getattr(sqlite3,'SQLITE_BUSY',5),getattr(sqlite3,'SQLITE_LOCKED',6)):
                        raise QueueAdmissionNotSent(spec["request_id"],fingerprint,exc.sqlite_errorcode) from None
                    raise
            if admission is None:
                begin()
            previous = db.execute("SELECT * FROM tasks WHERE request_id=?", (spec["request_id"],)).fetchone()
            if previous:
                if previous["fingerprint"] != fingerprint:
                    raise ValueError("Request identity already has a different frozen specification")
                return self._public(previous)
            versions = {}
            if feedback_rules:
                versions[FEEDBACK_RULES_FILE] = self._validate_feedback_rules(spec)
            elif spec["route"] == "bounded_edit" or native_execution is not None:
                repo = Path(self.repositories[spec["target_id"]])
                for name in paths:
                    source = real_path(repo / name)
                    if repo not in source.parents or not source.is_file() or source.stat().st_size > 1048576:
                        raise ValueError("Bounded edits require existing authorized regular files within size limit")
                    versions[name] = digest(source.read_bytes())
            validation = spec["improvement_spec"]["validation"]
            protected = {}
            activation_versions = {}
            inputs = list(validation["files"].values()) + [validation["argv"][0]]
            inputs += [arg for arg in spec.get("activation", {}).get("argv", []) if Path(arg).is_absolute() and Path(arg).is_file()]
            for value in inputs:
                path = real_path(value)
                if not path.is_file() or path.stat().st_size > 67108864:
                    raise ValueError("Trusted check input is missing or exceeds size limit")
                protected[str(path)] = digest(path.read_bytes())
            for arg in spec.get('activation', {}).get('argv', []):
                if Path(arg).is_absolute() and Path(arg).is_file():
                    path = str(real_path(arg))
                    activation_versions[path] = protected[path]
            context = validation.get('context_versions', {})
            if not isinstance(context, dict) or len(context) > 1000:
                raise ValueError('Trusted read-only source context exceeds bound')
            for name, expected in context.items():
                path = real_path(name)
                if (not Path(name).is_absolute() or not path.is_file() or path.stat().st_size > 1048576
                        or digest(path.read_bytes()) != expected):
                    raise ValueError('Trusted read-only source context changed before submit')
                protected[str(path)] = expected
            # Trusted optional admission protects only the final insertion.
            # Prepare/hash inputs before taking either its state gate or a queue
            # write transaction; a competing queue writer must fail immediately.
            with _admission_proof(admission, versions, spec['request_id'], fingerprint):
                if admission is not None:
                    db.execute('PRAGMA busy_timeout=0')
                    begin()
                    previous = db.execute('SELECT * FROM tasks WHERE request_id=?', (spec['request_id'],)).fetchone()
                    if previous:
                        if previous['fingerprint'] != fingerprint:
                            raise ValueError('Request identity already has a different frozen specification')
                        return self._public(previous)
                details = {"source_versions": versions, "check_versions": protected, "activation_versions": activation_versions}
                if feedback_rules:
                    details['feedback_rules_source'] = str(self.feedback_rules_source)
                db.execute("INSERT INTO tasks VALUES (?,?,?,?,?,?,?,?,?,?)", (task_id, spec["request_id"],
                           self.repositories[spec["target_id"]], payload, fingerprint, "queued", canonical(details), None, now(), now()))
                if admission is not None:
                    db.commit()  # The state CAS gate covers this short commit too.
        return self.status(task_id)

    @staticmethod
    def _public(row):
        spec = json.loads(row["spec"])
        return {key: row[key] for key in ("id", "request_id", "phase", "worker_id", "created_at", "updated_at")} | {
            "target_id": spec["target_id"], "objective": spec["objective"], "details": json.loads(row["details"])}

    def status(self, task_id=None, limit=100):
        with self.connect() as db:
            if task_id is not None:
                row = db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                if row is None:
                    raise KeyError("Unknown CLI task")
                return self._public(row)
            return [self._public(row) for row in db.execute("SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (max(1, min(int(limit), 500)),))]

    def load(self, task_id):
        with self.connect() as db:
            row = db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise KeyError("Unknown CLI task")
        spec = json.loads(row["spec"])
        if digest(canonical(spec).encode()) != row["fingerprint"]:
            raise ValueError("Task specification integrity failure")
        if self.repositories.get(spec["target_id"]) != row["repo"]:
            raise ValueError("Authorized target mapping changed")
        return dict(row) | {"spec": spec, "details": json.loads(row["details"])}

    def claim(self, worker_id, *, allow_rsi=True):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            unfinished = list(self._unfinished_rows(db))
            def overlaps(row):
                spec = json.loads(row['spec'])
                files = {os.path.normcase(name) for name in spec['allowed_paths']}
                for active in unfinished:
                    if os.path.normcase(active['repo']) != os.path.normcase(row['repo']):
                        continue
                    previous = json.loads(active['spec'])
                    # Defect adopts a Git commit and owns its repository. Exact
                    # bounded edits own their files, so an independent target can
                    # progress while another request awaits an unknown receipt.
                    if (spec.get('route') != 'bounded_edit' or previous.get('route') != 'bounded_edit'
                            or files.intersection(map(os.path.normcase, previous['allowed_paths']))):
                        return True
                return False
            eligible = "" if allow_rsi else " AND request_id NOT GLOB 'rsi-*'"
            row = next((row for row in db.execute("SELECT * FROM tasks WHERE phase='queued'" + eligible + " ORDER BY created_at")
                        if not overlaps(row)), None)
            if row is None:
                return None
            db.execute("UPDATE tasks SET phase='preparing', worker_id=?, updated_at=? WHERE id=?", (worker_id, now(), row["id"]))
        return self.load(row["id"])

    def update(self, task_id, phase, **details):
        if phase not in ACTIVE | TERMINAL | {"queued"}:
            raise ValueError("Unknown phase")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT details FROM tasks WHERE id=?", (task_id,)).fetchone()
            if row is None:
                raise KeyError("Unknown CLI task")
            merged = json.loads(row["details"]) | details
            db.execute("UPDATE tasks SET phase=?, details=?, updated_at=? WHERE id=?", (phase, canonical(merged), now(), task_id))
        return self.status(task_id)

    def unfinished(self):
        with self.connect() as db:
            return [row['id'] for row in self._unfinished_rows(db)]

    @staticmethod
    def _unfinished_rows(db):
        phases = ACTIVE | {'adopted'}
        placeholders = ','.join('?' for _ in phases)
        for row in db.execute(f'SELECT * FROM tasks WHERE phase IN ({placeholders})', tuple(phases)):
            # A recorded unsuccessful verification is a result, not a crash.
            # Only the missing result for an authorized activation needs resume.
            if row['phase'] != 'adopted' or (json.loads(row['spec']).get('activation')
                    and ('activation_verified' not in json.loads(row['details'])
                         or json.loads(row['details']).get('activation_pending') is True)):
                yield row

    def requeue_unstarted(self, task_id):
        """Recover only the claim-before-execute window, under the worker lock.

        Any execution artifact makes this proof insufficient. In particular an
        absent model receipt alone is never evidence that a request was unsent.
        """
        task = self.load(task_id)
        root = real_path(self.root / task_id)
        if task['phase'] != 'preparing' or root.exists() and (not root.is_dir() or any(root.iterdir())):
            return False
        try:
            checks = task['details']['check_versions']
            sources = {str(Path(task['repo']) / name): value
                       for name, value in task['details']['source_versions'].items()}
            for name, expected in (checks | sources).items():
                path = real_path(name)
                if not path.is_file() or path.stat().st_size > 67108864 or digest(path.read_bytes()) != expected:
                    raise ValueError('Frozen authorized input changed before unsent task recovery')
        except (OSError, ValueError) as exc:
            self.update(task_id, 'conflict', reason=str(exc)[:1000], recovered_unsent=True)
            return True
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("UPDATE tasks SET phase='queued',worker_id=NULL,updated_at=? WHERE id=? AND phase='preparing'",
                       (now(), task_id))
        return True


@contextmanager
def worker_lock(root):
    """OS-released lock; no stale PID guessing and no takeover of a live worker."""
    path = real_path(root) / "worker.lock"
    with path.open("a+b") as stream:
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                raise RuntimeError("Another CLI worker holds this queue") from None
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
