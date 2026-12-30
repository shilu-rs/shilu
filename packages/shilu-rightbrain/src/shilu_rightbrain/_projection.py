"""Atomic private files and path identity for external native verification floors."""
import json, os, stat, tempfile
from contextlib import contextmanager
from pathlib import Path
from ._validation import invalid_if
def _lstat_same(a, b, *, missing=False):
    try: sa, sb = os.lstat(a), os.lstat(b)
    except OSError: return missing
    return not (stat.S_ISLNK(sa.st_mode) or stat.S_ISLNK(sb.st_mode)) and os.path.samestat(sa, sb)

def _case_insensitive(probe):
    if os.name == "nt": return True
    try:
        dev = os.lstat(probe).st_dev
        for node in (probe, *probe.parents):
            st = os.lstat(node)
            if st.st_dev != dev: break
            if not stat.S_ISLNK(st.st_mode) and (swapped := node.name.swapcase()) != node.name:
                return _lstat_same(node, node.with_name(swapped))
    except OSError: return False
    return False

def _same_target(path, target, database):
    if path == target: return True
    if (same := _lstat_same(path, target, missing=None)) is not None: return same
    if _lstat_same(path.parent, target.parent):
        return path.name == target.name or (path.name.casefold() == target.name.casefold() and _case_insensitive(target.parent))
    if (not target.parent.exists() and _lstat_same(path.parent.parent, target.parent.parent) and _case_insensitive(database)):
        return (path.parent.name.casefold() == target.parent.name.casefold() and path.name.casefold() == target.name.casefold())
    return False

@contextmanager
def file_lock(path):
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o600), "r+b") as lock:
        invalid_if(not stat.S_ISREG(os.fstat(lock.fileno()).st_mode), "invalid lock file")
        lock_fd(lock.fileno())
        yield

def save_json(path, state):
    """Durably replace private state while holding the caller's stable lock."""
    save_bytes(path, json.dumps(state, separators=(",", ":")).encode("ascii"))

def save_bytes(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)

def lock_fd(fd):
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX)
