"""Local CLI queue and host worker. Start explicitly; no OS scheduling/install."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid
import threading
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from huayang_os.cli_worker import CliWorker, request_stop
from huayang_os.cli_executor import worker_lock, real_path, save_json, now
from huayang_os.locking import file_lock, LockBusy


RESTART_DELAYS = (1, 2, 4)
POLL_SECONDS = .1
HEALTHY_RESET_SECONDS = 300


def _object(path, maximum=65536):
    try:
        with path.open("rb") as stream:
            raw = stream.read(maximum + 1)
    except FileNotFoundError:
        return None
    if len(raw) > maximum:
        raise ValueError("Oversized local lifecycle receipt")
    value = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("Invalid local lifecycle receipt")
    return value


def automatic_stop_requested(root):
    for state, request, key in (
        ("worker.json", "stop-request.json", "worker_id"),
        ("supervisor.json", "supervisor-stop-request.json", "supervisor_id"),
    ):
        owner = _object(root / state, 4096)
        intent = _object(root / request, 4096)
        if owner and owner.get(key) and intent and intent.get(key) == owner[key]:
            return True
    return False


def _hidden_flags():
    return subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def _owner_stop(worker, previous):
    if previous:
        stop = _object(worker.queue.root / "stop-request.json", 4096)
        if stop and stop.get("worker_id") == previous.get("worker_id"):
            return "owner_stop_requested"
    return None


def _launch_gate(worker, previous=None):
    """Read existing authorization only; never claim tasks or change controls."""
    reason = _owner_stop(worker, previous)
    if reason:
        return reason
    # Maintenance/session authorization belongs to the existing business lanes.
    # Keeping their host alive lets an authorized independent lane progress and
    # lets a paused lane observe resume without a new Ensure invocation.
    from huayang_os.background_tasks import MaintenanceDrain
    for lane in ("engineering_bridge", "feedback_bridge"):
        bridge = worker.config.get(lane, {})
        if bridge.get("enabled") is True:
            flow = real_path(bridge["flow_state_dir"])
            if MaintenanceDrain(flow).active():
                return "activation_draining"
    return None


class _ChildJob:
    """Windows job owned solely by this supervisor; no unrelated PID is killed."""
    def __init__(self):
        if os.name != "nt":
            raise RuntimeError("Host supervision requires verified Windows job support")
        import ctypes
        from ctypes import wintypes as wt
        class Basic(ctypes.Structure):
            _fields_ = [("ProcessTime", ctypes.c_longlong), ("JobTime", ctypes.c_longlong),
                ("Flags", wt.DWORD), ("MinWorkingSet", ctypes.c_size_t),
                ("MaxWorkingSet", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t), ("Priority", wt.DWORD), ("Scheduling", wt.DWORD)]
        class IO(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                ("ReadOps", "WriteOps", "OtherOps", "ReadBytes", "WriteBytes", "OtherBytes")]
        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("IO", IO), ("ProcessMemory", ctypes.c_size_t),
                ("JobMemory", ctypes.c_size_t), ("PeakProcess", ctypes.c_size_t), ("PeakJob", ctypes.c_size_t)]
        self.ctypes = ctypes
        self.kernel = kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
        kernel.CreateJobObjectW.restype = wt.HANDLE
        kernel.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
        kernel.SetInformationJobObject.restype = wt.BOOL
        kernel.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
        kernel.AssignProcessToJobObject.restype = wt.BOOL
        kernel.CloseHandle.argtypes = [wt.HANDLE]
        kernel.CloseHandle.restype = wt.BOOL
        self.handle = kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = Extended()
        limits.Basic.Flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def assign(self, process):
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise self.ctypes.WinError(self.ctypes.get_last_error())

    def resume(self, process):
        """Resume only the single initial thread of our suspended child."""
        from ctypes import wintypes as wt
        ctypes, kernel = self.ctypes, self.kernel
        class ThreadEntry(ctypes.Structure):
            _fields_ = [("size", wt.DWORD), ("usage", wt.DWORD),
                ("thread_id", wt.DWORD), ("owner_pid", wt.DWORD),
                ("base_priority", wt.LONG), ("delta_priority", wt.LONG), ("flags", wt.DWORD)]
        kernel.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        kernel.CreateToolhelp32Snapshot.restype = wt.HANDLE
        for name in ("Thread32First", "Thread32Next"):
            function = getattr(kernel, name)
            function.argtypes = [wt.HANDLE, ctypes.POINTER(ThreadEntry)]
            function.restype = wt.BOOL
        kernel.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        kernel.OpenThread.restype = wt.HANDLE
        kernel.GetProcessIdOfThread.argtypes = [wt.HANDLE]
        kernel.GetProcessIdOfThread.restype = wt.DWORD
        kernel.ResumeThread.argtypes = [wt.HANDLE]
        kernel.ResumeThread.restype = wt.DWORD
        snapshot = kernel.CreateToolhelp32Snapshot(4, 0)  # TH32CS_SNAPTHREAD
        if snapshot == wt.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = ThreadEntry(); entry.size = ctypes.sizeof(entry)
            present = kernel.Thread32First(snapshot, ctypes.byref(entry))
            owned = []
            while present:
                if entry.owner_pid == process.pid:
                    owned.append(entry.thread_id)
                present = kernel.Thread32Next(snapshot, ctypes.byref(entry))
            if len(owned) != 1:
                raise RuntimeError("Suspended child's initial thread is not unique")
            thread = kernel.OpenThread(0x0802, False, owned[0])
            if not thread:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if kernel.GetProcessIdOfThread(thread) != process.pid:
                    raise RuntimeError("Suspended child identity changed")
                if kernel.ResumeThread(thread) != 1:
                    raise RuntimeError("Unexpected suspended child thread state")
            finally:
                kernel.CloseHandle(thread)
        finally:
            kernel.CloseHandle(snapshot)

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


class HostSupervisor:
    def __init__(self, worker, config_path, *, identity=None, entry=None, delays=RESTART_DELAYS):
        self.worker = worker
        self.root = worker.queue.root
        self.config_path = Path(config_path)
        self.entry = Path(entry or __file__).resolve()
        self.identity = identity or uuid.uuid4().hex
        self.delays = tuple(delays)
        self.stopping = threading.Event()
        self.previous = None
        self.child = None
        self.launch_id = None
        self.state = {"schema_version": 1, "supervisor_id": self.identity, "pid": os.getpid(),
            "started_at": now(), "child_pid": None, "worker_id": None, "restart_count": 0,
            "last_exit_code": None, "exited_at": None}

    def publish(self, status, **details):
        self.state.update(status=status, at=now(), **details)
        save_json(self.root / "supervisor.json", self.state)

    def observe_owner(self):
        try:
            heartbeat = _object(self.root / "worker.json", 4096)
            bootstrap = _object(self.root / "supervised-child.json", 4096)
        except (OSError, ValueError, MemoryError):
            return None  # A bad heartbeat is not evidence that the child exited.
        if (heartbeat and bootstrap and bootstrap.get("launch_id") == self.launch_id
                and heartbeat.get("pid") == bootstrap.get("pid")
                and heartbeat.get("worker_id") == bootstrap.get("worker_id")
                and isinstance(heartbeat.get("worker_id"), str)):
            self.previous = {"worker_id": heartbeat["worker_id"], "pid": heartbeat["pid"]}
            self.state["worker_id"] = heartbeat["worker_id"]
        return heartbeat

    def control_stop(self):
        try:
            request = _object(self.root / "supervisor-stop-request.json", 4096)
        except (OSError, ValueError, MemoryError):
            request = None
        if request and request.get("supervisor_id") == self.identity:
            self.stopping.set()
        return self.stopping.is_set()

    def gate(self):
        if self.control_stop():
            return "supervisor_stop_requested"
        return _launch_gate(self.worker, self.previous)

    def publish_running(self, **details):
        try:
            self.publish("running", **details)
        except (OSError, MemoryError):
            pass  # A temporary status write failure cannot terminate the owned job.

    def run(self):
        # The same queue root identifies ownership for all lifecycle paths.
        with file_lock(self.root / "supervisor.lock"):
            self.publish("starting")
            try:
                while True:
                    reason = self.gate()
                    if reason:
                        self.publish("stopped", reason=reason)
                        return 0
                    # A separately launched run/once still owns its worker lock.
                    # Never compete with it, even if its heartbeat is stale.
                    try:
                        with worker_lock(self.root):
                            pass
                    except (RuntimeError, OSError):
                        self.publish("blocked", reason="worker_lock_owned")
                        return 1
                    job = _ChildJob()  # Failure is explicit, never an unsupervised fallback.
                    try:
                        self.launch_id = uuid.uuid4().hex
                        self.child = subprocess.Popen([sys.executable, "-B", "-X", "utf8", str(self.entry),
                            "--config", str(self.config_path), "run-supervised", "--supervisor-id", self.launch_id],
                            cwd=self.entry.parents[1], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, close_fds=True, creationflags=_hidden_flags() | 4)
                        try:
                            job.assign(self.child)
                            job.resume(self.child)
                            self.child.stdin.write(b"1")
                            self.child.stdin.flush()
                        except BaseException:
                            # This exact Popen handle is ours, even if assignment failed.
                            self.child.kill()
                            self.child.wait(timeout=5)
                            raise
                        finally:
                            self.child.stdin.close()
                        self.publish_running(child_pid=self.child.pid, worker_id=None,
                                             worker_heartbeat_fresh=False)
                        refreshed = time.monotonic()
                        healthy_since = None
                        upgrade_polled = 0.0
                        stop_sent = None
                        while self.child.poll() is None:
                            heartbeat = self.observe_owner()
                            if time.monotonic() - upgrade_polled >= 5 and not self.control_stop():
                                # The supervisor is outside _ChildJob. This only
                                # hands off to a one-shot host process; maintenance
                                # may gracefully stop this supervisor afterwards.
                                try:
                                    from huayang_os.weknora_upgrade_host import poll
                                    poll(self.worker.runtime, supervisor_id=self.identity)
                                except Exception:
                                    pass  # Upgrade failure must not interrupt other lanes.
                                upgrade_polled = time.monotonic()
                            if time.monotonic()-refreshed >= 5:
                                fresh = False
                                if heartbeat and self.previous and heartbeat.get("worker_id") == self.previous["worker_id"]:
                                    try:
                                        age = (datetime.now(timezone.utc)-datetime.fromisoformat(heartbeat["at"])).total_seconds()
                                        fresh = 0 <= age <= 45
                                    except (KeyError, TypeError, ValueError):
                                        pass
                                if fresh and heartbeat.get("phase") in {"idle", "running", "recovering"}:
                                    if healthy_since is None:
                                        healthy_since = time.monotonic()
                                    if time.monotonic() - healthy_since >= HEALTHY_RESET_SECONDS:
                                        self.state["restart_count"] = 0
                                else:
                                    healthy_since = None
                                self.publish_running(worker_heartbeat_fresh=fresh)
                                refreshed = time.monotonic()
                            self.control_stop()  # A maintenance/drain read never interrupts the live child.
                            if (self.stopping.is_set() and self.previous
                                    and stop_sent != self.previous["worker_id"]):
                                try:
                                    result = request_stop(self.root, self.previous["worker_id"])
                                    if result.get("status") in {"stop_requested", "stopped"}:
                                        stop_sent = self.previous["worker_id"]
                                except (OSError, ValueError, MemoryError):
                                    pass  # Wait for the exact owner; malformed metadata never kills a live child.
                            time.sleep(POLL_SECONDS)
                        code = self.child.wait()
                        self.observe_owner()
                        self.publish("child_exited", last_exit_code=code, exited_at=now())
                    finally:
                        # During normal/maintenance stops the child already exited.
                        # If the parent dies abruptly, Windows closes this handle and
                        # terminates only this job, preserving original unknown receipts.
                        job.close()
                        if self.child is not None:
                            self.child.wait(timeout=5)
                    reason = self.gate()
                    if reason:
                        self.publish("stopped", reason=reason)
                        return 0
                    count = self.state["restart_count"]
                    if count >= len(self.delays):
                        self.publish("failed", reason="restart_limit_exhausted")
                        return 1
                    self.publish("backoff", restart_count=count+1)
                    deadline = time.monotonic()+self.delays[count]
                    while time.monotonic() < deadline:
                        # Persistent maintenance/drain is checked again before launch;
                        # polling the database during backoff adds no authorization.
                        reason = ("supervisor_stop_requested" if self.control_stop()
                                  else _owner_stop(self.worker, self.previous))
                        if reason:
                            self.publish("stopped", reason=reason)
                            return 0
                        self.stopping.wait(min(POLL_SECONDS, max(0, deadline-time.monotonic())))
            except Exception as exc:
                self.publish("failed", reason="supervisor_error", exception_type=type(exc).__name__)
                return 1


@contextmanager
def _start_lock(root):
    deadline = time.monotonic()+5
    with ExitStack() as stack:
        while True:
            try:
                stack.enter_context(file_lock(root / "supervisor-start.lock"))
                break
            except LockBusy:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Concurrent supervisor startup did not finish within bound") from None
                time.sleep(POLL_SECONDS)
        yield


def request_supervisor_stop(root, identity):
    current = _object(root / "supervisor.json", 4096)
    if not current or current.get("supervisor_id") != identity:
        return {"status": "supervisor_changed"}
    if current.get("status") == "stopped":
        return {"status": "stopped", "supervisor_id": identity}
    save_json(root / "supervisor-stop-request.json", {"supervisor_id": identity, "requested_at": now()})
    return {"status": "stop_requested", "supervisor_id": identity}


def start_supervisor(worker, config_path, *, automatic=False):
    root = worker.queue.root
    # Concurrent Ensure callers serialize just the spawn/receipt handshake.
    with _start_lock(root):
        try:
            with file_lock(root / "supervisor.lock"):
                pass
        except LockBusy:
            current = _object(root / "supervisor.json")
            return {"pid": current.get("pid") if current else None,
                "status": "supervisor already owns this queue; confirm live heartbeat", "supervisor": current}
        if automatic:
            try:
                with worker_lock(root):
                    if automatic_stop_requested(root):
                        return {"status": "automatic_recovery_stopped"}
            except RuntimeError:
                return {"status": "automatic_recovery_deferred"}
        identity = uuid.uuid4().hex
        process = subprocess.Popen([sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()),
            "--config", str(config_path), "supervise", "--supervisor-id", identity],
            cwd=Path(__file__).resolve().parents[1], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=_hidden_flags(), close_fds=True)
        deadline = time.monotonic()+5
        while time.monotonic() < deadline:
            current = _object(root / "supervisor.json")
            if current and current.get("supervisor_id") == identity:
                return {"pid": process.pid, "status": "supervisor spawned; confirm live heartbeat", "supervisor": current}
            if process.poll() is not None:
                raise RuntimeError("Host supervisor exited before publishing its identity")
            time.sleep(POLL_SECONDS)
        raise RuntimeError("Host supervisor identity was not confirmed within startup bound")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("action", choices=["submit", "status", "stop", "inbox", "once", "run", "start", "recover", "cleanup", "supervise", "run-supervised"])
    parser.add_argument("--spec")
    parser.add_argument("--task-id")
    parser.add_argument('--worker-id')
    parser.add_argument("--supervisor-id")
    parser.add_argument("--automatic", action="store_true")
    args = parser.parse_args(argv)
    if args.action == "run-supervised" and sys.stdin.buffer.read(1) != b"1":
        return 1  # Parent must assign the job before any worker initialization.
    config_path = Path(args.config).resolve()
    worker = CliWorker(json.loads(config_path.read_text(encoding="utf-8-sig")))
    if args.action == "run-supervised":
        if not args.supervisor_id or len(args.supervisor_id) != 32:
            return 1
        save_json(worker.queue.root / "supervised-child.json", {"launch_id": args.supervisor_id,
            "pid": os.getpid(), "worker_id": worker.worker_id, "at": now()})
    if args.action == "submit":
        if not args.spec:
            parser.error("submit requires --spec")
        result = worker.submit(json.loads(Path(args.spec).read_text(encoding="utf-8-sig")))
    elif args.action == "status":
        result = {"tasks": worker.queue.status(args.task_id)}
        heartbeat = worker.queue.root / "worker.json"
        result["worker"] = json.loads(heartbeat.read_text(encoding="utf-8")) if heartbeat.exists() else None
        result["supervisor"] = _object(worker.queue.root / "supervisor.json")
    elif args.action == 'stop':
        if args.supervisor_id:
            result = request_supervisor_stop(worker.queue.root, args.supervisor_id)
        elif args.worker_id:
            result = request_stop(worker.queue.root, args.worker_id)
        else:
            parser.error('stop requires the current --worker-id or --supervisor-id')
    elif args.action == 'cleanup':
        if not args.task_id:
            parser.error('cleanup requires one explicit --task-id')
        result = worker.cleanup_completed([args.task_id])
    elif args.action == "start":
        result = (start_supervisor(worker, config_path, automatic=True) if args.automatic
                  else start_supervisor(worker, config_path))
    elif args.action == "supervise":
        supervisor = HostSupervisor(worker, config_path, identity=args.supervisor_id)
        signal.signal(signal.SIGTERM, lambda *_: supervisor.stopping.set())
        signal.signal(signal.SIGINT, lambda *_: supervisor.stopping.set())
        return supervisor.run()
    elif args.action == 'inbox':
        from huayang_os.engineering_rsi import EngineeringInbox
        with worker_lock(worker.queue.root):
            result = EngineeringInbox(worker).consume()
    elif args.action in {"once", "recover"}:
        from huayang_os.policy_event_retention import publish_host_references
        try:
            publish_host_references(config_path, worker.runtime.work_root)
        except (OSError, ValueError):
            pass  # A transient config read cannot revoke the last verified IDs.
        with worker_lock(worker.queue.root):
            result = worker.run_once() if args.action == "once" else worker.recover([args.task_id] if args.task_id else None)
    else:
        signal.signal(signal.SIGTERM, lambda *_: worker.stop.set())
        signal.signal(signal.SIGINT, lambda *_: worker.stop.set())
        from huayang_os.policy_event_retention import host_retention_references
        with host_retention_references(config_path, worker.runtime.work_root):
            worker.run_forever()
        result = {"status": "stopped"}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
