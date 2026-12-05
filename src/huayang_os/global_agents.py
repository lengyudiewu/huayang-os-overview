"""The designated shared user-global rules file and its Windows replacement."""

import os
from pathlib import Path

SHARED_GLOBAL_AGENTS = Path(os.environ.get("HUAYANG_GLOBAL_AGENTS_PATH", "AGENTS.md"))


def linked_global_agents(path: Path) -> Path:
    """Resolve the explicitly designated shared global rules target."""
    target = path.resolve(strict=True)
    if not SHARED_GLOBAL_AGENTS.is_absolute() or target != SHARED_GLOBAL_AGENTS or not target.is_file():
        raise ValueError("Unexpected shared global rules target")
    return target


def replace_windows_policy(path: Path, temporary: Path) -> None:
    """Replace an existing rule file without discarding its Windows DACL."""
    import ctypes
    from ctypes import wintypes

    replace = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
    replace.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
                        wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID]
    replace.restype = wintypes.BOOL
    backup = temporary.with_suffix(".previous")
    # The original can be moved before Windows fails to install the replacement.
    # Keep its same-volume recovery name until the operation succeeds.
    if not replace(str(path), str(temporary), str(backup), 0, None, None):
        error = ctypes.get_last_error()
        if not path.exists() and backup.exists():
            backup.rename(path)
        raise ctypes.WinError(error)
    backup.unlink()
