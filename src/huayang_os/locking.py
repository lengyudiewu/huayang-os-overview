"""Process-owned locks: a crashed owner never leaves a live lock behind."""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3


class LockBusy(RuntimeError):
    pass


def is_sqlite_busy(error):
    if not isinstance(error, sqlite3.OperationalError):
        return False
    code = getattr(error, 'sqlite_errorcode', None)
    if type(code) is int:
        return code & 255 in (5, 6)  # SQLite BUSY and LOCKED, including extended codes.
    # Python 3.10 exposes the SQLite message without a result code.
    return str(error).partition(':')[0] in (
        'database is locked', 'database table is locked', 'database schema is locked')


@contextmanager
def file_lock(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a+b') as stream:
        if path.stat().st_size == 0:
            stream.write(b'0')
            stream.flush()
        stream.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise LockBusy('已有操作持有此锁；稍后重试，不删除锁文件') from None
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == 'nt':
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        # Never unlink: deleting an unlocked inode races a new lock owner.
