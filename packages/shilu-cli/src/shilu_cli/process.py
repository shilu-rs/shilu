"""Safe subprocess and atomic-file helpers shared by the package."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import stat
from contextlib import contextmanager
from typing import Iterable


def discover_binary(explicit: str | None = None) -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("SHILU_BIN"):
        candidates.append(os.environ["SHILU_BIN"])
    exe = "shilu.exe" if os.name == "nt" else "shilu"
    candidates.extend([str(pathlib.Path.home() / ".local/bin" / exe), f"target/release/{exe}"])
    found = shutil.which("shilu")
    if found:
        candidates.append(found)
    for candidate in candidates:
        p = pathlib.Path(candidate).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    raise FileNotFoundError("No executable Shilu binary found. Use --binary or SHILU_BIN.")


def run_shilu(binary: str, db: pathlib.Path, trust: pathlib.Path, args: Iterable[str], *, input_text: str | None = None, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    command = [binary, "--db", str(db), "--trust", str(trust), *map(str, args)]
    env = {"PATH": os.defpath}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return subprocess.run(command, input=input_text, text=True, encoding="utf-8", errors="strict", capture_output=True, timeout=timeout, check=False, env=env)


def require_success(result: subprocess.CompletedProcess[str]) -> str:
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"Shilu command failed ({result.returncode}): {detail}")
    return result.stdout


def atomic_write(path: pathlib.Path, data: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            if os.name != "nt":
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def json_output(text: str) -> dict:
    for line in reversed(text.splitlines()):
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            continue
    return {}


@contextmanager
def writer_lock(db: pathlib.Path):
    """Serialize local UI and capture writers on a stable, private inode."""
    path = db.parent / ".writer.lock"
    if path.is_symlink():
        raise PermissionError("invalid writer lock")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (os.name != "nt" and info.st_mode & 0o022):
            raise PermissionError("invalid writer lock")
        try:
            from shilu_rightbrain.operators import lock_fd
        except ImportError:  # Standalone CLI also runs without the optional reader.
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            lock_fd(fd)
        if not os.path.samestat(info, path.lstat()):
            raise PermissionError("writer lock replaced")
        yield
    finally:
        os.close(fd)
