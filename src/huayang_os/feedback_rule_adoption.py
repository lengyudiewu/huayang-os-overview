"""Windows publication of one already reviewed feedback rule file."""

import ctypes
from ctypes import wintypes
import os

from .cli_cleanup import plain
from .cli_executor import digest


def _access_descriptor(path):
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    get = security.GetFileSecurityW
    get.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                    ctypes.POINTER(wintypes.DWORD)]
    get.restype = wintypes.BOOL
    size = wintypes.DWORD()
    if get(str(path), 5, None, 0, ctypes.byref(size)) or ctypes.get_last_error() != 122:
        raise ctypes.WinError(ctypes.get_last_error())
    descriptor = ctypes.create_string_buffer(size.value)
    if not get(str(path), 5, descriptor, size.value, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    convert = security.ConvertSecurityDescriptorToStringSecurityDescriptorW
    convert.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                        ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]
    convert.restype = wintypes.BOOL
    result = wintypes.LPWSTR()
    if not convert(descriptor, 1, 5, ctypes.byref(result), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        prefix, opener, acl = result.value.partition('(')
        owner, _, controls = prefix.partition('D:')
        # AI and AR describe inheritance history. Preserve owner, protection
        # and every access entry (including any flags on individual ACEs).
        return descriptor, (owner, controls.replace('AI','').replace('AR','') + opener + acl)
    finally:
        local_free = ctypes.WinDLL('kernel32').LocalFree
        local_free.argtypes = [ctypes.c_void_p]
        local_free.restype = ctypes.c_void_p
        local_free(ctypes.cast(result, ctypes.c_void_p))


def _copy_protected_access(source, destination):
    descriptor, sddl = _access_descriptor(source)
    if not sddl[1].startswith('P'):
        raise ValueError('Relocated AGENTS must retain its explicit protected access list')
    set_security = ctypes.WinDLL('advapi32', use_last_error=True).SetFileSecurityW
    set_security.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    set_security.restype = wintypes.BOOL
    owner_changed = _access_descriptor(destination)[1][0] != sddl[0]
    if not set_security(str(destination), 0x80000004 | int(owner_changed), descriptor):
        raise ctypes.WinError(ctypes.get_last_error())
    if _access_descriptor(destination)[1] != sddl:
        raise ValueError('Reviewed global rule access list could not be preserved')
    return sddl


def adopt_feedback_rule(target, backup, staging, content, before, after):
    """Stage content and its protected ACL before capturing the live revision."""
    if os.name != 'nt':
        raise ValueError('The moved global rule uses a Windows file binding')
    target, backup, staging = map(plain, (target, backup, staging))
    if target.parent.stat().st_dev != staging.parent.stat().st_dev:
        raise ValueError('Reviewed global rule needs a same-volume publication area')
    if digest(content) != after:
        raise ValueError('Reviewed global rule candidate changed')
    if backup.exists() and target.exists():
        if digest(backup.read_bytes()) != before or digest(target.read_bytes()) != after:
            raise ValueError('Original global rule adoption has a revision conflict')
        if _access_descriptor(target)[1] != _access_descriptor(backup)[1]:
            raise ValueError('Adopted global rule access list changed')
        return
    original = backup if backup.exists() else target
    if not original.is_file() or original.stat().st_size > 1048576 or digest(original.read_bytes()) != before:
        raise ValueError('Global rules changed before publication')
    if staging.exists():
        if not staging.is_file() or staging.stat().st_size > 1048576 or digest(staging.read_bytes()) != after:
            raise ValueError('Original reviewed rule publication staging changed')
    else:
        with staging.open('xb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    expected_acl = _copy_protected_access(original, staging)
    try:
        if not backup.exists():
            # On Windows rename never overwrites. Capture the actual bytes at
            # the pathname before publishing, including a concurrent change.
            os.rename(target, backup)
        if (backup.stat().st_size > 1048576 or digest(backup.read_bytes()) != before
                or _access_descriptor(backup)[1] != expected_acl):
            raise ValueError('Global rules changed while capturing the original')
        os.rename(staging, target)
    except BaseException:
        if backup.is_file() and not os.path.lexists(target):
            os.rename(backup, target)
        raise
    if digest(target.read_bytes()) != after or _access_descriptor(target)[1] != expected_acl:
        raise ValueError('Exact global rule publication could not be verified')
