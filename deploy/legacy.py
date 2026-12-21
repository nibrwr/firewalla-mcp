"""macOS atomic legacy tools exchange. No command line or service control."""
import ctypes
import hashlib
import json
import os
import stat
from pathlib import Path


def digest(path: Path) -> str:
    """Reject linked or writable-by-others entries, including the directory."""
    inventory = {}
    for item in [path, *sorted(path.iterdir())]:
        entry = item.lstat()
        directory = item == path
        valid = (stat.S_ISDIR(entry.st_mode) if directory else
                 stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1)
        if (not valid or entry.st_uid != os.getuid() or entry.st_mode & 0o022
                or item.resolve() != item.absolute()):
            raise ValueError('Unsafe tool tree')
        inventory['.' if directory else item.name] = [
            entry.st_uid, entry.st_gid, entry.st_mode,
            None if directory else hashlib.sha256(item.read_bytes()).hexdigest()]
    return hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()


def exchange(current: Path, reserve: Path, expected: str, candidate: str):
    """The exact former directory becomes the reserve. Reversing swaps it back."""
    if (expected == candidate or current.stat().st_dev != reserve.stat().st_dev
            or digest(current) != expected or digest(reserve) != candidate):
        raise ValueError('Exchange precondition failed')
    swap = ctypes.CDLL(None, use_errno=True).renamex_np
    swap.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    swap.restype = ctypes.c_int
    if swap(os.fsencode(current), os.fsencode(reserve), 2):  # RENAME_SWAP
        raise OSError(ctypes.get_errno(), 'Check actual state before retrying')
    if digest(current) != candidate or digest(reserve) != expected:
        raise ValueError('Exchange drift, inspect both directories')
