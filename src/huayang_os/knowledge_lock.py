"""Shared host/container writer gate; unknown owners are never force-unlocked."""
from contextlib import contextmanager, ExitStack, suppress
import errno
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import threading
import time
import uuid

from .locking import file_lock, LockBusy


_database_mutexes = {}
_database_mutexes_guard = threading.Lock()
_database_owners = threading.local()
_released_gates = {}
_LINUX_START_IDENTITY = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}:[0-9]+')


class _OwnerReplaceDenied(Exception):
    def __init__(self,error):
        self.error = error


class _OwnerPublicationRetry(LockBusy):
    def __init__(self,error):
        super().__init__('知识写入口身份发布暂受阻，稍后重试')
        self.error = error


@contextmanager
def shared_database_lock(path, *, timeout=2, defer_publication_retry=False):
    """Serialize connection lifetimes across host/container SQLite users.

    SQLite's platform file locks are not sufficient on the shared mount. The
    atomic directory gate is common to both OSes; short local reads use it too.
    Reentrant calls in one thread keep the same gate. A caller acquiring several
    gates can defer a proven retryable publication failure to its outer deadline.
    """
    path = Path(path).resolve()
    key = (os.getpid(), os.path.normcase(str(path)))
    deadline = time.monotonic() + max(0, timeout)
    with _database_mutexes_guard:
        mutex = _database_mutexes.setdefault(key, threading.RLock())
    if not mutex.acquire(timeout=max(0, deadline-time.monotonic())):
        raise LockBusy('流程数据库正在使用，稍后重试')
    try:
        owned = getattr(_database_owners, 'paths', None)
        if owned is None:
            owned = _database_owners.paths = set()
        if key in owned:
            yield
            return
        with ExitStack() as stack:
            while True:
                try:
                    stack.enter_context(writer_lock(path,_retry_owner_publication=True))
                    break
                except LockBusy as error:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        if isinstance(error,_OwnerPublicationRetry) and not defer_publication_retry:
                            raise error.error from None
                        raise
                    time.sleep(min(.01, remaining))
            owned.add(key)
            try:
                yield
            finally:
                owned.remove(key)
    finally:
        mutex.release()


def _scope():
    return os.environ.get('HUAYANG_KNOWLEDGE_LOCK_SCOPE', socket.gethostname())


def _start(pid):
    if sys.platform == 'linux':
        try:
            return Path('/proc/sys/kernel/random/boot_id').read_text().strip() + ':' + Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        except (OSError, IndexError):
            return None
    return None


def _dead(owner):
    if owner.get('platform') != sys.platform or owner.get('scope') != _scope():
        return False
    pid = owner.get('pid')
    if type(pid) is not int or not 0 < pid < 2**32:
        return False
    if sys.platform == 'linux':
        start = owner.get('start')
        if pid >= 2**31 or not isinstance(start, str) or not _LINUX_START_IDENTITY.fullmatch(start):
            return False
        current = _start(pid)
        if current is not None:
            return bool(_LINUX_START_IDENTITY.fullmatch(current) and current != start)
        # A failed /proc read is neither proof of death nor a new identity.
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            pass
        return False
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = ctypes.c_void_p
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return ctypes.get_last_error() == 87
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        kernel.GetExitCodeProcess.restype = wintypes.BOOL
        try:
            exit_code = wintypes.DWORD()
            return bool(kernel.GetExitCodeProcess(handle, ctypes.byref(exit_code))) and exit_code.value != 259
        finally:
            kernel.CloseHandle(handle)
    return False


def _plain_file_status(status, test_mode):
    return test_mode(status.st_mode) and not (
        getattr(status, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _abandoned_publication_token(gate, *, released_token=None):
    """Identify an unpublished owner proven dead or finished by this process."""
    directory = gate.lstat()
    if not _plain_file_status(directory, stat.S_ISDIR):
        raise ValueError('invalid owner directory')
    entries = list(gate.iterdir())
    if not entries:
        raise LockBusy('知识写入口锁目录为空，无法核实持有者，保留原锁')
    temporary, = entries
    match = re.fullmatch(r'owner-([a-f0-9]{32})\.tmp', temporary.name)
    status = temporary.lstat()
    if not match or not _plain_file_status(status, stat.S_ISREG) or status.st_nlink != 1:
        raise ValueError('invalid temporary owner file')
    with temporary.open('rb') as stream:
        if not os.path.samestat(status, os.fstat(stream.fileno())):
            raise ValueError('temporary owner file changed')
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('invalid temporary owner size')
    owner = json.loads(raw)
    if (not isinstance(owner, dict) or set(owner) != {'token','platform','scope','pid','start'}
            or json.dumps(owner).encode('utf8') != raw or owner['token'] != match[1]
            or owner['platform'] != sys.platform or owner['scope'] != _scope()
            or type(owner['pid']) is not int or not 0 < owner['pid'] < 2**32):
        raise ValueError('invalid temporary owner identity')
    start = owner['start']
    if sys.platform == 'linux':
        if (owner['pid'] >= 2**31 or not isinstance(start, str) or not _LINUX_START_IDENTITY.fullmatch(start)):
            raise ValueError('invalid temporary owner start')
    elif os.name != 'nt' or start is not None:
        raise ValueError('invalid temporary owner start')
    released_here = (released_token == owner['token'] and owner['pid'] == os.getpid()
                     and start == _start(owner['pid']))
    if not released_here and not _dead(owner):
        raise ValueError('temporary owner may still be active')
    if (not os.path.samestat(directory, gate.lstat()) or list(gate.iterdir()) != [temporary]
            or not os.path.samestat(status, temporary.lstat())):
        raise ValueError('temporary owner changed during inspection')
    return match[1]


def _publish_owner(gate, owner):
    temporary = _windows_io_path(gate / ('owner-' + owner['token'] + '.tmp'))
    published = False
    try:
        with temporary.open('x', encoding='utf8') as stream:
            json.dump(owner, stream)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            temporary.replace(_windows_io_path(gate / 'owner.json'))
            published = True
        except PermissionError as error:
            if sys.platform == 'linux' and error.errno in (errno.EACCES,errno.EPERM):
                error.knowledge_lock_owner_replace = True
                raise _OwnerReplaceDenied(error) from None
            raise
    finally:
        # A successful rename already consumed this path. Shared Windows/Linux
        # mounts can deny even a missing-source lookup; it must not turn a
        # completed owner publication into a lock failure.
        if not published:
            # Keep the original publication error if the mount also denies cleanup.
            with suppress(OSError):
                temporary.unlink(missing_ok=True)


def _windows_io_path(target):
    path = str(target)
    if os.name != 'nt' or path.startswith('\\\\?\\') or len(path.encode('utf-16-le'))//2 < 240:
        return target
    # Keep the exact on-disk protocol names shared with Linux.
    if path.startswith('\\\\'):
        return Path('\\\\?\\UNC\\' + path[2:])
    return Path('\\\\?\\' + path)


def stalled_owner_publication(path):
    """Identify a stalled publication for health reporting, never for retirement."""
    gate = _windows_io_path(path.with_name(path.name + '.exclusive'))
    try:
        status = gate.lstat()
        if not _plain_file_status(status, stat.S_ISDIR) or time.time() - status.st_mtime < 60:
            return None
        with os.scandir(gate) as entries:
            entry = next(entries, None)
            if entry is None:
                return 'empty_database_lock_owner_unknown'
            if (entry.is_file(follow_symlinks=False)
                    and re.fullmatch(r'owner-[a-f0-9]{32}\.tmp', entry.name)
                    and next(entries, None) is None):
                return 'temporary_database_lock_owner_unpublished'
    except OSError:
        return None


@contextmanager
def _prepare_gate(gate, owner):
    """On Windows, atomically publish an already complete directory."""
    if os.name != 'nt':
        yield gate.mkdir
        return
    # Keep the sibling name independent of a potentially long canonical lock.
    staged = _windows_io_path(gate.with_name('.owner-stage-' + owner['token']))
    created = False
    prepared = False
    published = False

    def publish():
        nonlocal created, prepared, published
        try:
            gate.lstat()
        except FileNotFoundError:
            pass
        else:
            # Avoid preparing a sibling for each retry behind an existing gate.
            raise FileExistsError(errno.EEXIST, 'lock gate exists', gate)
        if not created:
            staged.mkdir()
            created = True
        if not prepared:
            _publish_owner(staged, owner)
            prepared = True
        # Windows rename refuses any existing target, including an empty gate.
        staged.rename(gate)
        published = True

    try:
        yield publish
    finally:
        if created and not published:
            with suppress(OSError):
                _windows_io_path(staged / 'owner.json').unlink(missing_ok=True)
                staged.rmdir()


@contextmanager
def writer_lock(path, *, _retry_owner_publication=False):
    path = Path(path).resolve()
    gate = _windows_io_path(path.with_name(path.name + '.exclusive'))
    local_key = (os.getpid(), str(path))
    token = uuid.uuid4().hex
    start = _start(os.getpid())
    if sys.platform == 'linux' and (start is None or not _LINUX_START_IDENTITY.fullmatch(start)):
        raise LockBusy('当前进程的锁身份不可核实，稍后重试')
    owner = {'token': token, 'platform': sys.platform, 'scope': _scope(), 'pid': os.getpid(), 'start': start}
    with file_lock(_windows_io_path(path)), _prepare_gate(gate, owner) as publish:
        publication_error = None
        original_gate = None
        try:
            publish()
        except FileExistsError:
            # A release that this process completed is also provable. A file
            # reader on the Windows mount may briefly prevent Linux unlink.
            # Unknown/foreign owners are still never force-unlocked.
            try:
                owner_path = _windows_io_path(gate / 'owner.json')
                try:
                    previous = json.loads(owner_path.read_text())
                except FileNotFoundError:
                    previous_token = _abandoned_publication_token(
                        gate, released_token=_released_gates.get(local_key))
                else:
                    if (not isinstance(previous, dict) or set(previous) != {'token','platform','scope','pid','start'}
                            or type(previous.get('pid')) is not int or previous['pid'] < 1
                            or not isinstance(previous.get('platform'), str) or not previous['platform']
                            or not isinstance(previous.get('scope'), str) or not previous['scope']):
                        raise LockBusy('知识写入口持有者身份待核，不自动清锁')
                    released = (local_key in _released_gates and previous
                                and previous.get('token') == _released_gates[local_key]
                                and previous.get('platform') == sys.platform
                                and previous.get('scope') == _scope()
                                and previous.get('pid') == os.getpid())
                    proof_path = _windows_io_path(gate / 'release.json')
                    proof = json.loads(proof_path.read_text()) if proof_path.exists() else None
                    durable_release = (isinstance(proof, dict) and proof.get('state') == 'released'
                                       and proof.get('owner') == previous)
                    if not (_dead(previous) or released or durable_release):
                        raise LockBusy('知识写入口正在使用或持有者待核，不抢占')
                    previous_token = previous.get('token')
                    if not isinstance(previous_token, str) or not re.fullmatch(r'[a-f0-9]{32}', previous_token):
                        raise LockBusy('知识写入口持有者身份待核，不自动清锁')
                # Keep this token's nonempty tombstone: a late reader of the old
                # owner must fail rather than rename a newly-created live gate.
                gate.rename(_windows_io_path(gate.with_name(gate.name + '.released-' + previous_token)))
                publish()
            except (OSError, ValueError):
                raise LockBusy('知识写入口持有者待核，不自动清锁') from None
        except OSError as error:
            # A shared mount can report a transient lookup failure even while
            # the parent remains accessible. Only classify it as contention
            # after an independent stat proves the parent is still a directory;
            # a missing/unverifiable parent and other failures remain errors.
            if error.errno in (errno.ENOENT, errno.ESTALE):
                try:
                    parent_is_directory = stat.S_ISDIR(gate.parent.stat().st_mode)
                except OSError:
                    raise error from None
                if parent_is_directory:
                    # shared_database_lock already applies a bounded deadline
                    # and backoff; direct writers receive its normal busy signal.
                    raise LockBusy('知识写入口目录暂不可用，稍后重试') from None
            raise
        try:
            # Publish only fully flushed owner bytes. A power loss must not
            # leave the canonical identity as a zero-filled partial write.
            if os.name != 'nt':
                if sys.platform == 'linux' and _retry_owner_publication:
                    original_gate = gate.lstat()
                try:
                    _publish_owner(gate, owner)
                except _OwnerReplaceDenied as failure:
                    if original_gate is None:
                        raise failure.error from None
                    publication_error = failure.error
            if publication_error is None:
                yield
        finally:
            # This token's protected operation has ended. Keep that proof if
            # detaching fails, so a later call in this process can finish release
            # without mistaking a live PID for a live database connection.
            _released_gates[local_key] = token
            retired = _windows_io_path(gate.with_name(gate.name + '.released-' + token))
            detached = False
            own_temporary = False
            deadline = time.monotonic() + .25
            while True:
                try:
                    if not detached:
                        if publication_error is not None:
                            current = gate.lstat()
                            if (not _plain_file_status(current,stat.S_ISDIR)
                                    or not os.path.samestat(original_gate,current)):
                                break
                            if any(gate.iterdir()):
                                # A denied unlink may leave the flushed temporary
                                # record behind. This attempt never entered the
                                # protected operation and may retire only itself.
                                own_temporary = _abandoned_publication_token(
                                    gate, released_token=token) == token
                                if not own_temporary:
                                    break
                        owner_path = _windows_io_path(gate / 'owner.json')
                        if owner_path.exists() and json.loads(owner_path.read_text()).get('token') != token:
                            break
                        # Publish release with the owner still intact. A crash
                        # during subsequent cleanup can leave only this token's
                        # disposable sibling, never an empty canonical gate.
                        gate.rename(retired)
                        detached = True
                        _released_gates.pop(local_key, None)
                    if own_temporary:
                        _windows_io_path(retired / ('owner-' + token + '.tmp')).unlink(missing_ok=True)
                    _windows_io_path(retired / 'owner.json').unlink(missing_ok=True)
                    retired.rmdir()
                    break
                except (OSError, ValueError):
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(.01)
            if not detached:
                # Publish only after ALL canonical-gate release attempts ended.
                # A peer can then recover this exact owner even across OSes;
                # neither owner liveness nor elapsed time grants that right.
                try:
                    if json.loads(_windows_io_path(gate / 'owner.json').read_text()) == owner:
                        temporary = _windows_io_path(gate / ('release-' + token + '.tmp'))
                        with temporary.open('x', encoding='utf8') as stream:
                            json.dump({'state': 'released', 'owner': owner}, stream)
                            stream.flush()
                            os.fsync(stream.fileno())
                        temporary.replace(_windows_io_path(gate / 'release.json'))
                except (OSError, ValueError):
                    pass  # Unproven release remains protected, never time-reclaimed.
        if publication_error is not None:
            if detached:
                # Only an exact, retired pre-operation gate can be retried.
                raise _OwnerPublicationRetry(publication_error) from None
            raise publication_error from None
