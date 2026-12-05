"""Publish one checked source and retain the exact displaced filesystem object."""
import ctypes
import errno
import os
import re
import shutil
import stat
import sys
import uuid

from .cli_cleanup import plain
from .cli_executor import digest
from .improvements import _read


class PublicationConflict(ValueError):
    REASONS = {
        'source_publication_1177_capture_restored',
        'source_publication_1177_existing_target_preserved',
        'source_publication_exchange_conflict',
        'source_publication_backup_conflict',
        'source_publication_existing_target_preserved',
    }

    def __init__(self, reason, evidence):
        super().__init__(reason)
        self.evidence = {'reason': reason, **evidence}


class PublicationRepairPending(ValueError):
    def __init__(self):
        super().__init__('source_publication_capture_restore_pending')


def identity(path):
    info = path.stat()
    if not info.st_ino:
        raise ValueError('Source publication requires a filesystem file identity')
    return [info.st_dev, info.st_ino]


def revision(path):
    if not os.path.lexists(path):
        return None
    path = plain(path)
    with path.open('rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not info.st_ino:
            raise ValueError('Source publication input requires a regular file identity')
        raw = stream.read(1048577)
        readback = os.fstat(stream.fileno())
    current = path.stat()
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns')
    if any(getattr(info, key) != getattr(readback, key) or getattr(info, key) != getattr(current, key)
           for key in fields):
        raise ValueError('Source publication input changed while reading')
    result = {'identity': [info.st_dev, info.st_ino], 'sha256': digest(raw)}
    if len(raw) > 1048576:
        # External saves may exceed the candidate limit. Preserve their exact
        # file object during a name repair, without treating it as checked source.
        result.update(sha256=None, size=info.st_size, modified_ns=info.st_mtime_ns)
    return result


def _sync_directory(path):
    if os.name != 'nt':
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _exchange(target, stage, backup):
    """On Windows the exchange retains the displaced target under backup."""
    if os.name == 'nt':
        from ctypes import wintypes
        replace = ctypes.WinDLL('kernel32', use_last_error=True).ReplaceFileW
        replace.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
                            wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID)
        replace.restype = wintypes.BOOL
        if not replace(str(target), str(stage), str(backup), 0, None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == 'linux' and hasattr(libc, 'renameat2'):
        exchange = libc.renameat2
        exchange.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        status = exchange(-100, os.fsencode(target), -100, os.fsencode(stage), 2)  # RENAME_EXCHANGE
    elif sys.platform == 'darwin':
        exchange = libc.renamex_np
        exchange.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        status = exchange(os.fsencode(target), os.fsencode(stage), 2)  # RENAME_SWAP
    else:
        raise OSError(errno.ENOTSUP, 'Atomic source exchange is unavailable')
    if status:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    _sync_directory(target.parent)


def prepare(target, candidate, before, after, previous):
    prefixed = target.name + '.huayang-' + uuid.uuid4().hex
    stage = target.with_name(prefixed + '.staged')
    raw = _read(candidate, 1048576)
    if digest(raw) != after:
        raise ValueError('Checked publication bytes changed')
    with stage.open('xb') as stream:
        shutil.copymode(target if before is not None else previous, stage)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        info = os.fstat(stream.fileno())
    published = [info.st_dev, info.st_ino]
    if revision(stage) != {'identity': published, 'sha256': after}:
        raise ValueError('Complete publication staging could not be verified')
    _sync_directory(stage.parent)
    return {'stage': stage.name, 'identity': published, 'original': before}


def _publication_paths(target, state):
    publication = state['publication']
    original = publication.get('original')
    stage = publication.get('stage')
    if (set(publication) != {'stage', 'identity', 'original'} or not isinstance(original, dict)
            or not isinstance(stage, str)
            or not re.fullmatch(re.escape(target.name) + r'\.huayang-[a-f0-9]{32}\.staged',
                                stage, re.IGNORECASE if os.name == 'nt' else 0)
            or set(original) != {'identity', 'sha256'} or original['sha256'] != state['before']
            or any(not isinstance(value, list) or len(value) != 2
                   or any(type(part) is not int for part in value) or value[1] <= 0
                   for value in (publication['identity'], original['identity']))):
        raise ValueError('Original publication identity binding changed')
    stage = target.with_name(stage)
    capture = stage.with_suffix('.captured') if os.name == 'nt' else stage
    expected = {'identity': publication['identity'], 'sha256': state['after']}
    return stage, capture, original, expected


def _conflict(reason, target, stage, capture, backup):
    # Keep paths in the local adoption journal, out of the public error.
    raise PublicationConflict(reason, {'target': str(target), 'stage': str(stage),
                                       'capture': str(capture), 'backup': str(backup)})


def _quarantine_candidate(target, stage, expected):
    """Move only our exact file, while Windows denies edits and link changes."""
    import msvcrt
    from ctypes import wintypes

    class RenameInfo(ctypes.Structure):
        _fields_ = [('flags', wintypes.DWORD), ('root', wintypes.HANDLE),
                    ('length', wintypes.DWORD), ('filename', wintypes.WCHAR * 1)]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                          wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    open_file.restype = wintypes.HANDLE
    handle = open_file(str(target), 0x80010000, 1, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(wintypes.HANDLE(handle))
        raise
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if ([info.st_dev, info.st_ino] != expected['identity']
                or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or digest(stream.read(1048577)) != expected['sha256']):
            return False
        name = str(stage).encode('utf-16-le')
        offset = RenameInfo.filename.offset
        buffer = ctypes.create_string_buffer(max(ctypes.sizeof(RenameInfo), offset + len(name) + 2))
        RenameInfo.from_buffer(buffer).length = len(name)
        ctypes.memmove(ctypes.addressof(buffer) + offset, name, len(name))
        rename = kernel.SetFileInformationByHandle
        rename.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
        rename.restype = wintypes.BOOL
        # FileRenameInfo (3), with zero flags, forbids replacing any staged name.
        if not rename(handle, 3, buffer, len(buffer)):
            raise ctypes.WinError(ctypes.get_last_error())
    return True


def repair(target, backup, state):
    """Restore a displaced live object from a journal-bound Windows exchange."""
    if os.name != 'nt' or state['phase'] != 'pending':
        return
    stage, capture, original, expected = _publication_paths(target, state)
    try:
        displaced = revision(capture)
        if (displaced is None or displaced['identity'][0] != expected['identity'][0]
                or displaced['identity'] == expected['identity']):
            return
        live, staged = revision(target), revision(stage)
        completed_exchange = staged is None and live == expected and displaced != original
        if completed_exchange:
            try:
                if not _quarantine_candidate(target, stage, expected):
                    _conflict('source_publication_exchange_conflict', target, stage, capture, backup)
            except FileNotFoundError:
                _conflict('source_publication_exchange_conflict', target, stage, capture, backup)
            live, staged = revision(target), revision(stage)
        if staged != expected:
            return
        if live is None:
            if revision(capture) != displaced:
                raise ValueError('source_publication_1177_capture_changed')
            try:
                os.link(capture, target)
            except FileExistsError:
                pass  # A newer save won the name. Preserve it.
            live = revision(target)
            if live is None:
                raise PublicationRepairPending()
    except OSError as exc:
        if getattr(exc, 'winerror', None) not in {5, 32, 33}:
            raise
        raise PublicationRepairPending() from exc
    reason = ('source_publication_exchange_conflict' if completed_exchange
              else 'source_publication_1177_capture_restored' if live == displaced
              else 'source_publication_1177_existing_target_preserved')
    _conflict(reason, target, stage, capture, backup)


def publish(target, backup, state):
    stage, capture, original, expected = _publication_paths(target, state)

    def observations():
        live, staged, retained = revision(target), revision(stage), revision(backup)
        displaced = staged if capture == stage else revision(capture)
        if displaced == expected:
            displaced = None
        return live, staged, retained, displaced

    repair(target, backup, state)
    live, staged, retained, displaced = observations()
    if state['phase'] == 'applied':
        if live != expected or retained != original or staged is not None or displaced is not None:
            raise ValueError('Adopted file or retained original changed externally')
        return
    if live is None or live['identity'] != expected['identity']:
        if staged != expected:
            raise ValueError('External writer changed target during adoption')
        if live is None and retained == original and displaced is None:
            # A historical move gap can only be filled into an absent name.
            try:
                os.link(stage, target)
            except FileExistsError:
                _conflict('source_publication_existing_target_preserved', target, stage, capture, backup)
        elif live == original and retained is None and displaced is None:
            try:
                _exchange(target, stage, capture)
            except OSError as exc:
                if getattr(exc, 'winerror', None) != 1177:
                    raise
                repair(target, backup, state)
                raise ValueError('source_publication_1177_layout_unverified') from exc
            repair(target, backup, state)
        else:
            raise ValueError('External writer changed target during adoption')
        live, staged, retained, displaced = observations()
    if live != expected or displaced not in (None, original):
        # A reverse exchange is another overwrite. There is no supported
        # compare-and-swap on the live pathname, so preserve all evidence.
        _conflict('source_publication_exchange_conflict', target, stage, capture, backup)
    if retained not in (None, original):
        _conflict('source_publication_backup_conflict', target, stage, capture, backup)
    if retained is None:
        if displaced is None:
            raise ValueError('Displaced source is unavailable')
        try:
            os.link(capture, backup)
        except FileExistsError:
            if revision(backup) != original:
                _conflict('source_publication_backup_conflict', target, stage, capture, backup)
        _sync_directory(backup.parent)
    parts = {stage: staged, capture: displaced if capture != stage else staged}
    for path, observed in parts.items():
        if observed is not None:
            if observed not in (original, expected) or revision(path) != observed:
                raise ValueError('Publication staging changed externally')
            path.unlink()
    _sync_directory(target.parent)
    if revision(target) != expected or revision(backup) != original:
        raise ValueError('Exact adopted source and retained original could not be verified')
