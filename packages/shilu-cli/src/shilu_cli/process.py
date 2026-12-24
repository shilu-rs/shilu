"""Safe subprocess and atomic-file helpers shared by the package."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
from typing import Iterable


def discover_binary(explicit: str | None = None) -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("SHILU_BIN"):
        candidates.append(os.environ["SHILU_BIN"])
    candidates.extend([str(pathlib.Path.home() / ".local/bin/shilu"), "target/release/shilu"])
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
    return subprocess.run(command, input=input_text, text=True, capture_output=True, timeout=timeout, check=False, env=env)


def require_success(result: subprocess.CompletedProcess[str]) -> str:
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"Shilu command failed ({result.returncode}): {detail}")
    return result.stdout


def atomic_write(path: pathlib.Path, data: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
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
