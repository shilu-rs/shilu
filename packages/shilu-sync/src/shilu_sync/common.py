import json
import os
import re
import sqlite3
import stat
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path


def require(condition):
    if not condition:
        raise ValueError("invalid sync input or state")


def token(value, length=64):
    require(isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{length}}}", value))
    return value


def number(value):
    require(type(value) is int and 0 <= value < 2**63)
    return value


def encode(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def digest(text):
    return sha256(text.encode()).hexdigest()


def check_operation(op):
    require(isinstance(op, dict))
    fields = {"action", "key", "op", "expected_head_w", "expected_sha256"}
    if op.get("action") == "put":
        fields.add("text")
        require(isinstance(op["text"], str) and 0 < len(op["text"].encode()) <= 4096)
    else:
        require(op["action"] == "forget")
    require(op.keys() == fields)
    token(op["op"], 32)
    token(op["key"], 32)
    if number(op["expected_head_w"]):
        token(op["expected_sha256"])
    else:
        require(op["action"] == "put" and op["expected_sha256"] is None)


def local(path, *, directory=False, optional=False, allow_hardlinks=False):
    """Restrict local files to direct paths, including on junction-aware hosts."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts)
    require(all(
        part.casefold() not in {"partner", "partner-data", "partner_data"}
        and not part.casefold().startswith("companion") for part in path.parts
    ))
    if os.name == "nt":
        require(
            len(path.drive) == 2 and all(":" not in part for part in path.parts[1:])
        )
    for part in (*reversed(path.parents), path):
        require(not part.is_symlink() and not part.is_junction())
    if optional and not path.exists():
        return path
    info = path.stat()
    if directory:
        require(stat.S_ISDIR(info.st_mode))
    else:
        require(stat.S_ISREG(info.st_mode) and (allow_hardlinks or info.st_nlink == 1))
    return path


@contextmanager
def transaction(path):
    local(path, optional=True)
    for suffix in ("-wal", "-shm", "-journal"):
        local(str(path) + suffix, optional=True)
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("PRAGMA secure_delete=ON")
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.commit()


def private_home(path):
    root = local(path, directory=True)
    require(os.name == "nt" or root.stat().st_mode & 0o077 == 0)
    return root
