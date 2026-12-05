"""Bounded Git improvement: frozen checks, one candidate, adoption and revert.

Validation argv is trusted caller input, never supplied by the candidate. Cwd,
hashes and path checks are integrity guards, NOT an operating-system sandbox.
Use an appropriate sandbox for untrusted code. A validator must not access
secrets, change authorization/budgets, or mutate its input/source/receipts.
No model, scheduler, task database or service deployment is provided here.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import signal
import stat
import subprocess
import threading
import time
from uuid import uuid4


MAX_FILES = 10000
MAX_BYTES = 64 * 1024 * 1024
MAX_DOCUMENT = 4 * 1024 * 1024
GIT_TIMEOUT = 60
ACTIVE_PHASES = frozenset({"preparing", "baseline_running", "checking", "adopting", "rolling_back", "unknown"})


class ImprovementError(Exception):
    pass


def _require(condition, message):
    if not condition:
        raise ImprovementError(message)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _now():
    return datetime.now(timezone.utc).isoformat()


def _read(path, limit=MAX_DOCUMENT):
    _require(path.is_file() and not _redirected(path), f"Expected a regular file: {path.name}")
    with path.open("rb") as stream, io.BytesIO() as result:
        remaining = limit
        while True:
            block = stream.read(min(64 * 1024, remaining + 1))
            if not block:
                return result.getvalue()
            _require(len(block) <= remaining, f"File exceeds the permitted size: {path.name}")
            result.write(block)
            remaining -= len(block)


def _save(path, value):
    raw = _canonical(value) + b"\n"
    temporary = path.with_name(path.name + ".writing")
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def _relative(value, *, directory=False):
    _require(isinstance(value, str) and value and "\\" not in value and "\x00" not in value,
             "Use an explicit repository-relative POSIX path")
    _require(not value.startswith("/") and ":" not in value and not value.startswith("-"), "Absolute/option paths are forbidden")
    parts = value.rstrip("/").split("/")
    _require(all(part not in ("", ".", "..") and part.lower() != ".git" for part in parts), "Path escapes or Git internals are forbidden")
    _require(directory or not value.endswith("/"), "Expected a file path")
    return PurePosixPath(*parts).as_posix() + ("/" if value.endswith("/") else "")


def _inside(path, parent):
    return path == parent or parent in path.parents


def _redirected(path):
    attributes = getattr(path.lstat(), "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _environment(cwd=None):
    # Do not pass API keys or model credentials into verification by default.
    names = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT"}
    result = {key: value for key, value in os.environ.items() if key.upper() in names}
    result.update(PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", PYTHONUTF8="1", NO_COLOR="1")
    if cwd is not None:
        # The trusted caller already binds cwd to its authorized repository or
        # candidate. Reject redirected parents before creating any scratch path.
        folder = Path(cwd).absolute()
        for item in (folder, *folder.parents):
            _require(not (item.exists() and _redirected(item)), "Redirected execution path")
        temporary = folder / '.build' / 'tmp'
        for item in (temporary.parent, temporary):
            _require(not (item.exists() and _redirected(item)), "Redirected temporary path")
        temporary.mkdir(parents=True, exist_ok=True)
        result.update(TEMP=str(temporary), TMP=str(temporary), TMPDIR=str(temporary))
    return result


def _run(argv, cwd, timeout, log_limit, *, env=None):
    """Drain output while retaining only a bounded prefix; never use a shell."""
    output = bytearray()
    total = 0
    started = time.monotonic()
    kwargs = {"start_new_session": True} if os.name != "nt" else {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW}
    environment = _environment(cwd)
    if env:
        temporary = {key: environment[key] for key in ('TEMP','TMP','TMPDIR')}
        environment.update(env)
        # A trusted supplemental environment must not accidentally restore the
        # host's TEMP/TMP after the execution directory was bound.
        environment.update(temporary)
    process = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, shell=False, **kwargs)

    def drain():
        nonlocal total
        while chunk := process.stdout.read(8192):
            total += len(chunk)
            if len(output) < log_limit:
                output.extend(chunk[:log_limit - len(output)])

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        if os.name == "nt":
            subprocess.run([str(Path(os.environ.get("SYSTEMROOT", "C:/Windows")) / "System32/taskkill.exe"),
                            "/PID", str(process.pid), "/T", "/F"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10, check=False, shell=False,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        else:
            os.killpg(process.pid, signal.SIGKILL)
        if process.poll() is None:
            process.kill()
        process.wait(timeout=10)
    reader.join(timeout=2)
    _require(not reader.is_alive(), "Validation left a process holding its output; outcome unknown")
    process.stdout.close()
    decoded = output.decode("utf-8", errors="replace")
    saved_output = decoded
    # Control characters/invalid UTF-8 can expand when written into JSON. Bound
    # the stored representation too, so ten checks cannot exhaust the receipt.
    while len(_canonical(saved_output)) > log_limit:
        saved_output = saved_output[:max(0, len(saved_output) * log_limit // len(_canonical(saved_output)) - 1)]
    return {"exit_code": process.returncode, "timed_out": timed_out,
            "seconds": round(time.monotonic() - started, 3), "output": saved_output,
            "output_bytes": total, "output_truncated": total > log_limit or saved_output != decoded}


def _git(repo, *args, env=None):
    git = shutil.which("git")
    _require(git is not None, "Git is required")
    values = _environment(repo)
    values.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                  GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_NAME="Huayang OS", GIT_AUTHOR_EMAIL="improve@localhost",
                  GIT_COMMITTER_NAME="Huayang OS", GIT_COMMITTER_EMAIL="improve@localhost")
    if env:
        values.update(env)
    command = [git, "-c", "core.hooksPath=" + os.devnull, "-c", "core.autocrlf=false",
               "-c", "core.fsmonitor=false", "-c", "commit.gpgSign=false", "-C", str(repo), *args]
    result = subprocess.run(command, env=values, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=GIT_TIMEOUT, check=False, shell=False,
                            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
    _require(result.returncode == 0, "Git operation failed: " + " ".join(args[:2]) + "; inspect repository before retrying")
    _require(len(result.stdout) <= MAX_DOCUMENT and len(result.stderr) <= MAX_DOCUMENT, "Git output exceeds bound")
    return result.stdout


def _head(repo):
    return _git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()


def _clean(repo):
    return not _git(repo, "status", "--porcelain=v1", "--untracked-files=all")


def _repository(repo):
    _require(repo.is_dir() and not _redirected(repo), "Repository must be a real directory")
    top = Path(_git(repo, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    _require(top == repo, "Specify the repository root, not a nested/ancestor directory")
    _require(not any(line.startswith(b"160000 ") for line in _git(repo, "ls-files", "--stage").splitlines()), "Submodules are not supported")
    _require(all(not item or item.startswith(b"H ") for item in _git(repo, "ls-files", "-v", "-z").split(b"\0")),
             "Hidden index changes (assume-unchanged/skip-worktree) are not supported")
    git_dir = Path(_git(repo, "rev-parse", "--absolute-git-dir").decode().strip())
    _require(not any((git_dir / name).exists() for name in
                     ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply", "sequencer", "index.lock")),
             "An existing Git operation is in progress; preserve and resolve it first")
    common = Path(_git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip())
    return common.resolve()


@contextmanager
def _lock(path, owner):
    try:
        with path.open("xb") as stream:
            stream.write(_canonical({"pid": os.getpid(), "owner": owner, "created_at": _now()}))
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise ImprovementError(f"Operation locked ({path.name}); inspect the owner/outcome, do not remove or retry blindly") from None
    try:
        yield
    finally:
        path.unlink()


def _snapshot(root):
    files = {}
    total = 0
    for directory, dirs, names in os.walk(root, followlinks=False):
        folder = Path(directory)
        if folder == root:
            dirs[:] = [name for name in dirs if name != ".git"]
        for name in dirs:
            child = folder / name
            _require(not _redirected(child), "Candidate links/junctions are forbidden")
            _require(name.lower() != ".git", "Embedded Git repositories are forbidden")
        for name in sorted(names):
            path = folder / name
            _require(not _redirected(path) and stat.S_ISREG(path.stat().st_mode), "Candidate special files are forbidden")
            relative = path.relative_to(root).as_posix()
            _relative(relative)
            raw = _read(path, MAX_BYTES)
            total += len(raw)
            _require(len(files) < MAX_FILES and total <= MAX_BYTES, "Candidate exceeds the small-project bound")
            blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0")
            blob.update(raw)
            files[relative] = {"sha256": _digest(raw), "bytes": len(raw),
                               "executable": os.name != "nt" and bool(path.stat().st_mode & stat.S_IXUSR),
                               "blob": blob.hexdigest()}
    return files


def _changes(before, after):
    return sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))


class Improvement:
    """One explicit state directory owns one bounded candidate lifecycle."""

    def __init__(self, repo, state_dir):
        self.repo = Path(repo).resolve()
        self.root = Path(state_dir).resolve()
        _require(not _inside(self.root, self.repo) and not _inside(self.repo, self.root),
                 "State directory must be outside, and must not contain, the source repository")
        self.candidate = self.root / "candidate"
        self.receipt_path = self.root / "receipt.json"

    @contextmanager
    def _locked(self):
        common = _repository(self.repo)
        with _lock(self.root / "operation.lock", str(self.root)):
            with _lock(common / "huayang-improvement.lock", str(self.root)):
                yield

    def _save_receipt(self, receipt):
        receipt["updated_at"] = _now()
        payload = dict(receipt)
        payload.pop("receipt_sha256", None)
        receipt["receipt_sha256"] = _digest(_canonical(payload))
        _save(self.receipt_path, receipt)

    def _load(self, *, mutate=False):
        try:
            policy = json.loads(_read(self.root / "policy.json"))
            receipt = json.loads(_read(self.receipt_path))
            payload = dict(receipt)
            signature = payload.pop("receipt_sha256")
            _require(_digest(_canonical(payload)) == signature, "Receipt integrity failed")
            _require(receipt["policy_sha256"] == _digest(_canonical(policy)), "Frozen policy has changed")
            _require(policy["repo"] == str(self.repo), "This state belongs to a different repository")
            _require(policy["candidate"] == str(self.candidate), "Candidate path has changed")
            for name, digest in policy["protected_files"].items():
                _require(_digest(_read(self.root / name)) == digest, f"Frozen input has changed: {name}")
            _require(_digest(_read(Path(policy["validation"]["argv"][0]), MAX_BYTES)) == policy["executable_sha256"],
                     "Validation executable has changed")
            if mutate:
                _require(receipt["phase"] not in ACTIVE_PHASES, "Previous operation has an unknown/in-progress result; inspect status before recovery")
            return policy, receipt
        except (OSError, ValueError, KeyError, TypeError):
            raise ImprovementError("Missing or invalid frozen policy/receipt; do not reconstruct results by guessing") from None

    def prepare(self, specification):
        """Freeze caller-provided policy and external validators; no validation yet.

        Required keys: baseline_commit, allowed_paths, validation, max_checks.
        validation: argv (absolute executable; {candidate}/{checks} placeholders),
        cwd (relative to candidate, '.' allowed), files ({name: external path}),
        timeout_seconds, expected_exit_code, stdout_contains (optional strings).
        """
        _require(not self.root.exists(), "State directory already exists; use its status, never overwrite it")
        common = _repository(self.repo)
        with _lock(common / "huayang-improvement.lock", str(self.root)):
            _require(_clean(self.repo), "Source repository is dirty; preserve/commit user changes first")
            _require(isinstance(specification, dict) and set(specification) == {"baseline_commit", "allowed_paths", "validation", "max_checks"}, "Unexpected/missing policy fields")
            base = specification["baseline_commit"]
            _require(isinstance(base, str) and len(base) == 40 and all(c in "0123456789abcdef" for c in base), "Specify a full SHA-1 baseline commit")
            _require(_head(self.repo) == base, "Source HEAD differs from the specified baseline")
            allowed = specification["allowed_paths"]
            _require(isinstance(allowed, list) and 0 < len(allowed) <= 100, "Declare a small explicit set of allowed paths")
            allowed = sorted(set(_relative(value, directory=True) for value in allowed))
            count = specification["max_checks"]
            _require(type(count) is int and 1 <= count <= 10, "max_checks must be between 1 and 10")
            check = specification["validation"]
            required = {"argv", "cwd", "files", "timeout_seconds", "expected_exit_code"}
            _require(isinstance(check, dict) and required <= check.keys() and not check.keys() - required - {"stdout_contains", "max_log_bytes"}, "Invalid validation contract")
            argv = check["argv"]
            _require(isinstance(argv, list) and 1 <= len(argv) <= 100 and all(isinstance(arg, str) and arg and "\x00" not in arg for arg in argv), "Validation argv must be a nonempty argument array")
            executable = Path(argv[0])
            _require(executable.is_absolute() and executable.is_file() and executable.suffix.lower() not in {".bat", ".cmd"}, "Use an absolute executable, not a shell/batch command string")
            executable = executable.resolve()
            _require(not _inside(executable, self.repo) and not _inside(executable, self.root), "Validation executable must be outside source/candidate")
            cwd = check["cwd"]
            _require(isinstance(cwd, str), "cwd must be candidate-relative")
            if cwd != ".":
                cwd = _relative(cwd).rstrip("/")
            timeout = check["timeout_seconds"]
            _require(type(timeout) in (int, float) and 0 < timeout <= 300, "Validation timeout must be within 300 seconds")
            _require(type(check["expected_exit_code"]) is int and check["expected_exit_code"] == 0, "The success standard requires exit code zero")
            contains = check.get("stdout_contains", [])
            _require(isinstance(contains, list) and len(contains) <= 20 and all(isinstance(x, str) and 0 < len(x) <= 1000 for x in contains), "Invalid success output criteria")
            log_limit = check.get("max_log_bytes", 32768)
            _require(type(log_limit) is int and 1024 <= log_limit <= 262144, "Log bound must be 1024..262144 bytes")
            inputs = check["files"]
            _require(isinstance(inputs, dict) and 0 < len(inputs) <= 32, "Freeze at least one external validation file")
            frozen = {}
            for name, source in inputs.items():
                _require(_relative(name) == name and "/" not in name, "Validation file names must be plain file names")
                path = Path(source).resolve()
                _require(not _inside(path, self.repo) and not _inside(path, self.root), "Validation files must originate outside the project and state directory")
                frozen[name] = _read(path)
            _require(any("{checks}/" + name in arg for name in frozen for arg in argv), "argv must use a frozen external validation file via {checks}/name")
            self.root.mkdir(parents=True)
            (self.root / "checks").mkdir()
            for name, raw in frozen.items():
                (self.root / "checks" / name).write_bytes(raw)
            receipt = {"format": 1, "id": uuid4().hex, "phase": "preparing", "created_at": _now(), "checks": [], "baseline": None}
            # A failed prepare leaves its state intact; it is never silently recycled.
            self._save_receipt(receipt)
            _git(self.repo, "clone", "--no-local", "--no-hardlinks", "--depth=1", "--single-branch", "--no-tags", "--no-checkout", "--", str(self.repo), str(self.candidate))
            _git(self.candidate, "checkout", "--detach", base)
            _require(_repository(self.candidate) == self.candidate / ".git", "Candidate must be an independent Git copy")
            inventory = _snapshot(self.candidate)
            _save(self.root / "baseline-files.json", inventory)
            protected = {"baseline-files.json": _digest(_read(self.root / "baseline-files.json"))}
            self._source_at(base)
            source_files = {name: _digest(_read(self.repo / name, MAX_BYTES)) for name in inventory}
            _save(self.root / "source-files.json", source_files)
            protected["source-files.json"] = _digest(_read(self.root / "source-files.json"))
            self._source_at(base)
            protected.update({"checks/" + name: _digest(raw) for name, raw in frozen.items()})
            validation = {"argv": [str(executable), *argv[1:]], "cwd": cwd, "timeout_seconds": timeout,
                          "expected_exit_code": 0, "stdout_contains": contains, "max_log_bytes": log_limit}
            policy = {"format": 1, "repo": str(self.repo), "candidate": str(self.candidate), "baseline_commit": base,
                      "baseline_tree": _git(self.repo, "rev-parse", base + "^{tree}").decode().strip(),
                      "allowed_paths": allowed, "max_checks": count, "validation": validation,
                      "executable_sha256": _digest(_read(executable, MAX_BYTES)), "protected_files": protected,
                      "candidate_config_sha256": _digest(_read(self.candidate / ".git/config")),
                      "execution_boundary": "Trusted local command; cwd/hash checks are not an OS sandbox; no model calls."}
            _save(self.root / "policy.json", policy)
            receipt.update(phase="prepared", policy_sha256=_digest(_canonical(policy)))
            self._save_receipt(receipt)
            return self.status()

    def _source_at(self, commit):
        _require(_head(self.repo) == commit, "Source HEAD changed; refusing to overwrite another change")
        _require(_clean(self.repo), "Source repository is dirty; refusing to modify user changes")

    def _frozen_source_files(self, policy):
        if "source-files.json" in policy["protected_files"]:
            return json.loads(_read(self.root / "source-files.json"))
        return None  # Legacy states predate source-worktree fingerprints.

    def _verify_source_baseline(self, policy):
        source_files = self._frozen_source_files(policy)
        if source_files is not None:
            for name, digest in source_files.items():
                _require(_digest(_read(self.repo / name, MAX_BYTES)) == digest,
                         "Source working file changed since prepare: " + name)

    def _legacy_lf_representation(self, policy, name, actual, expected):
        # Old receipts did not record source bytes. Permit only Git's explicit
        # LF text representation for unchanged files, never arbitrary filters.
        if b"\0" in actual or b"\0" in expected or actual.replace(b"\r\n", b"\n") != expected:
            return False
        fields = _git(self.candidate, "check-attr", "--source=" + policy["baseline_commit"],
                      "-z", "text", "eol", "filter", "working-tree-encoding", "--", name).split(b"\0")
        attributes = {fields[index + 1].decode(): fields[index + 2].decode()
                      for index in range(0, len(fields) - 1, 3)}
        return (attributes.get("text") in {"set", "auto"} and attributes.get("eol") == "lf"
                and attributes.get("filter") in {"unspecified", "unset"}
                and attributes.get("working-tree-encoding") in {"unspecified", "unset"})

    def _verify_adopted_files(self, policy, inventory):
        baseline = json.loads(_read(self.root / "baseline-files.json"))
        changed = set(_changes(baseline, inventory))
        source_files = self._frozen_source_files(policy)
        legacy_eol_paths = []
        for name, value in inventory.items():
            actual = _read(self.repo / name, MAX_BYTES)
            if name in changed:
                _require(_digest(actual) == value["sha256"],
                         "Adopted working file differs from the checked candidate: " + name)
            elif source_files is not None:
                _require(_digest(actual) == source_files.get(name),
                         "Unchanged source working file differs from its frozen representation: " + name)
            elif _digest(actual) != value["sha256"]:
                expected = _read(self.candidate / name, MAX_BYTES)
                _require(self._legacy_lf_representation(policy, name, actual, expected),
                         "Legacy unchanged source file differs beyond explicit LF/CRLF representation: " + name)
                legacy_eol_paths.append(name)
        for name in baseline.keys() - inventory.keys():
            _require(not (self.repo / name).exists() and not (self.repo / name).is_symlink(),
                     "Deleted candidate path remains in the adopted worktree: " + name)
        return {"changed_paths": sorted(changed), "unchanged_basis": "frozen-source" if source_files is not None else "legacy-baseline",
                "legacy_eol_paths": sorted(legacy_eol_paths)}

    def _protect_existing_paths(self, inventory, *, prior_paths=None):
        if prior_paths is None:
            prior_paths = json.loads(_read(self.root / "baseline-files.json"))
        for name in inventory.keys() - set(prior_paths):
            destination = self.repo / name
            _require(_inside(destination.resolve(), self.repo), "Destination leaves the source repository")
            _require(not destination.exists() and not destination.is_symlink(),
                     "Restored or new path collides with an existing source path: " + name)

    def _candidate_snapshot(self, policy):
        _require(self.candidate.is_dir() and not _redirected(self.candidate), "Candidate directory is missing or redirected")
        _require((self.candidate / ".git").is_dir() and not _redirected(self.candidate / ".git"), "Candidate Git directory was redirected")
        _require(_digest(_read(self.candidate / ".git/config")) == policy["candidate_config_sha256"], "Candidate Git configuration changed")
        _require(not (self.candidate / ".git/info/attributes").exists(), "Candidate Git attributes override is forbidden")
        _require(_head(self.candidate) == policy["baseline_commit"], "Candidate HEAD changed; edit files without committing or switching branches")
        _require(_repository(self.candidate) == self.candidate / ".git", "Candidate Git ownership changed")
        result = _snapshot(self.candidate)
        before = json.loads(_read(self.root / "baseline-files.json"))
        changed = _changes(before, result)
        for name in changed:
            _require(any(name == allowed or (allowed.endswith("/") and name.startswith(allowed)) for allowed in policy["allowed_paths"]), "Candidate changed an unapproved path: " + name)
        return result, changed

    def _guard(self, policy):
        paths = [self.root / "policy.json", self.receipt_path, *(self.root / name for name in policy["protected_files"])]
        return {str(path): _digest(_read(path)) for path in paths}

    def _validate(self, policy, receipt, kind, inventory):
        receipt["phase"] = "baseline_running" if kind == "baseline" else "checking"
        self._save_receipt(receipt)
        guarded = self._guard(policy)
        validation = policy["validation"]
        argv = [value.replace("{candidate}", str(self.candidate)).replace("{checks}", str(self.root / "checks")) for value in validation["argv"]]
        cwd = (self.candidate / validation["cwd"]).resolve()
        _require(_inside(cwd, self.candidate) and cwd.is_dir(), "Validation cwd must exist within the candidate")
        try:
            result = _run(argv, cwd, validation["timeout_seconds"], validation["max_log_bytes"])
            _require(guarded == self._guard(policy), "Validator changed protected policy, input or receipt")
            self._load()
            after, _ = self._candidate_snapshot(policy)
            _require(after == inventory, "Validation modified candidate inputs; its result is invalid")
            self._source_at(policy["baseline_commit"])
        except Exception:
            receipt["phase"] = "unknown"
            self._save_receipt(receipt)
            raise
        result.update(at=_now(), candidate_sha256=_digest(_canonical(inventory)), policy_sha256=receipt["policy_sha256"])
        result["passed"] = (not result["timed_out"] and result["exit_code"] == 0
                            and all(text in result["output"] for text in validation["stdout_contains"]))
        return result

    def baseline(self):
        with self._locked():
            policy, receipt = self._load(mutate=True)
            _require(receipt["phase"] == "prepared", "Baseline can only run before candidate checks")
            self._source_at(policy["baseline_commit"])
            inventory, changes = self._candidate_snapshot(policy)
            _require(not changes, "Run the baseline before editing the candidate")
            result = self._validate(policy, receipt, "baseline", inventory)
            receipt.update(baseline=result, phase="baseline_recorded")
            self._save_receipt(receipt)
            return result

    def check(self):
        with self._locked():
            policy, receipt = self._load(mutate=True)
            _require(receipt["phase"] in {"baseline_recorded", "checked"}, "A recorded baseline is required")
            _require(receipt["baseline"] and not receipt["baseline"]["timed_out"] and not receipt["baseline"]["passed"], "This defect-fix profile requires a completed failing baseline")
            _require(len(receipt["checks"]) < policy["max_checks"], "Frozen candidate-check budget exhausted")
            self._source_at(policy["baseline_commit"])
            inventory, changes = self._candidate_snapshot(policy)
            _require(changes, "Candidate has no changes")
            result = self._validate(policy, receipt, "check", inventory)
            result["changed_paths"] = changes
            receipt["checks"].append(result)
            receipt["phase"] = "checked"
            self._save_receipt(receipt)
            return result

    def _candidate_tree(self, policy, inventory):
        # Use our own temporary index; never trust a candidate-prepared index.
        index = self.root / "adoption.index"
        _require(not index.exists(), "An unfinished adoption index exists; inspect the previous operation")
        environment = {"GIT_INDEX_FILE": str(index)}
        try:
            _git(self.candidate, "read-tree", policy["baseline_commit"], env=environment)
            _git(self.candidate, "add", "--all", "--force", "--", ".", env=environment)
            tree = _git(self.candidate, "write-tree", env=environment).decode().strip()
            self._verify_tree(self.candidate, tree, inventory)
            after, _ = self._candidate_snapshot(policy)
            _require(after == inventory, "Candidate changed while preparing adoption")
            return tree
        finally:
            if index.exists():
                index.unlink()

    def _verify_tree(self, repo, tree, inventory):
        entries = {}
        for item in _git(repo, "ls-tree", "-r", "-z", tree).split(b"\0"):
            if item:
                description, name = item.split(b"\t", 1)
                mode, kind, oid = description.decode().split()
                _require(kind == "blob" and mode in {"100644", "100755"}, "Only regular candidate files may be adopted")
                entries[name.decode("utf-8")] = oid
        _require(entries == {name: value["blob"] for name, value in inventory.items()},
                 "Git filters/staging changed the checked bytes; refusing adoption")

    def _verify_adopted_commit(self, policy, receipt, inventory):
        commit = receipt["intended_commit"]
        self._source_at(commit)
        parents = _git(self.repo, "rev-list", "--parents", "-n", "1", commit).decode().split()
        _require(parents == [commit, policy["baseline_commit"]], "Adoption does not have the frozen baseline as its sole parent")
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}").decode().strip()
        _require(tree == receipt["adopted_tree"], "Adopted tree does not match the recorded candidate")
        self._verify_tree(self.repo, tree, inventory)
        verified = self._verify_adopted_files(policy, inventory)
        self._source_at(commit)
        return verified

    def adopt(self):
        with self._locked():
            policy, receipt = self._load(mutate=True)
            _require(receipt["phase"] == "checked" and receipt["checks"] and receipt["checks"][-1]["passed"], "Latest candidate check has not passed")
            self._source_at(policy["baseline_commit"])
            inventory, _ = self._candidate_snapshot(policy)
            check = receipt["checks"][-1]
            _require(check["candidate_sha256"] == _digest(_canonical(inventory)) and check["policy_sha256"] == receipt["policy_sha256"], "Candidate or validation inputs changed after the passing check")
            self._verify_source_baseline(policy)
            tree = self._candidate_tree(policy, inventory)
            self._protect_existing_paths(inventory)
            commit = _git(self.candidate, "commit-tree", tree, "-p", policy["baseline_commit"], "-m", "Huayang improvement " + receipt["id"]).decode().strip()
            receipt.update(phase="adopting", intended_commit=commit, adopted_tree=tree)
            self._save_receipt(receipt)
            try:
                self._source_at(policy["baseline_commit"])
                _git(self.repo, "fetch", "--no-tags", "--no-write-fetch-head", "--", str(self.candidate), commit)
                self._source_at(policy["baseline_commit"])
                self._protect_existing_paths(inventory)
                self._verify_source_baseline(policy)
                _git(self.repo, "merge", "--ff-only", "--no-edit", "--no-autostash", "--no-overwrite-ignore", commit)
                verified = self._verify_adopted_commit(policy, receipt, inventory)
            except Exception:
                receipt["phase"] = "unknown"
                self._save_receipt(receipt)
                raise
            receipt.update(phase="adopted", adopted_commit=commit, adopted_at=_now(), adoption_verification=verified)
            self._save_receipt(receipt)
            return {"phase": "adopted", "commit": commit, "tree": tree,
                    "activation": "Git working tree adopted; service reload/deployment is not performed or claimed"}

    def reconcile(self):
        """Confirm an already-applied adoption; never merge, validate or retry it."""
        with self._locked():
            policy, receipt = self._load()
            _require(receipt["phase"] in {"unknown", "adopting"} and "adopted_commit" not in receipt
                     and "intended_commit" in receipt and "adopted_tree" in receipt,
                     "Only an unresolved initial adoption can be reconciled")
            _require(receipt["checks"] and receipt["checks"][-1]["passed"], "No passing candidate check is recorded")
            inventory, _ = self._candidate_snapshot(policy)
            check = receipt["checks"][-1]
            _require(check["candidate_sha256"] == _digest(_canonical(inventory))
                     and check["policy_sha256"] == receipt["policy_sha256"],
                     "Candidate or validation inputs changed after the passing check")
            verified = self._verify_adopted_commit(policy, receipt, inventory)
            self._load()  # Frozen standards and protected inputs must still match.
            previous = receipt["phase"]
            commit = receipt["intended_commit"]
            receipt.update(phase="adopted", adopted_commit=commit, adopted_at=_now(), adoption_verification=verified,
                           reconciliation={"at": _now(), "from_phase": previous,
                                           "previous_receipt_sha256": receipt["receipt_sha256"],
                                           "method": "verified-existing-commit-without-replay"})
            self._save_receipt(receipt)
            return {"phase": "adopted", "commit": commit, "reconciled": True, "verification": verified,
                    "activation": "Existing Git adoption verified; no merge, validation, reload or deployment was repeated"}

    def rollback(self):
        with self._locked():
            policy, receipt = self._load(mutate=True)
            _require(receipt["phase"] == "adopted", "Only this tool's completed adoption may be reverted")
            adopted = receipt["adopted_commit"]
            self._source_at(adopted)
            baseline_files = json.loads(_read(self.root / "baseline-files.json"))
            adopted_paths = {name.decode("utf-8") for name in
                             _git(self.repo, "ls-tree", "-r", "--name-only", "-z", adopted).split(b"\0") if name}
            # A deleted tracked file may still match .gitignore. Git revert can
            # overwrite a new ignored user file despite a clean porcelain status.
            # Use the actual adopted commit, never the mutable candidate copy.
            self._protect_existing_paths(baseline_files, prior_paths=adopted_paths)
            receipt["phase"] = "rolling_back"
            self._save_receipt(receipt)
            try:
                self._source_at(adopted)
                self._protect_existing_paths(baseline_files, prior_paths=adopted_paths)
                _git(self.repo, "revert", "--no-edit", "--no-gpg-sign", adopted)
                restored = _head(self.repo)
                _require(_clean(self.repo) and _git(self.repo, "rev-parse", "HEAD^{tree}").decode().strip() == policy["baseline_tree"], "Revert did not restore the baseline tree")
                _require(_git(self.repo, "rev-parse", "HEAD^").decode().strip() == adopted, "Unexpected changes occurred during revert")
            except Exception:
                receipt["phase"] = "unknown"
                self._save_receipt(receipt)
                raise
            receipt.update(phase="rolled_back", rollback_commit=restored, rolled_back_at=_now())
            self._save_receipt(receipt)
            return {"phase": "rolled_back", "commit": restored, "restored_tree": policy["baseline_tree"],
                    "scope": "Versioned files only; no database or external side effects restored"}

    def status(self):
        policy, receipt = self._load()
        result = {"phase": receipt["phase"], "id": receipt["id"], "repo": str(self.repo), "candidate": str(self.candidate),
                  "policy_sha256": receipt["policy_sha256"], "baseline_commit": policy["baseline_commit"],
                  "baseline": receipt["baseline"], "checks": receipt["checks"],
                  "source_head": _head(self.repo), "source_clean": _clean(self.repo),
                  "remaining_checks": policy["max_checks"] - len(receipt["checks"]),
                  "execution_boundary": policy["execution_boundary"]}
        for key in ("intended_commit", "adopted_commit", "rollback_commit", "adoption_verification", "reconciliation"):
            if key in receipt:
                result[key] = receipt[key]
        try:
            inventory, paths = self._candidate_snapshot(policy)
            result["candidate_sha256"] = _digest(_canonical(inventory))
            result["changed_paths"] = paths
            result["passing_check_current"] = bool(receipt["checks"] and receipt["checks"][-1]["passed"]
                                                     and receipt["checks"][-1]["candidate_sha256"] == result["candidate_sha256"])
        except ImprovementError as exc:
            result.update(passing_check_current=False, candidate_error=str(exc))
        return result
