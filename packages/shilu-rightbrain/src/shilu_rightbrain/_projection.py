"""Single-writer, authenticated replacements of disposable SQLite projections."""
import hashlib
import hmac
import os
import sqlite3
import stat
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path

from ._validation import decode_unique, require
from .operators import file_lock, save_bytes, save_json

class _Cache(sqlite3.Connection):
    def mac(self, value):
        return hmac.digest(self.key, b"calibration-topic\0" + value.encode(), "sha256").hex()

def anchor(path, floor):
    # The MAC key and generation pin belong to the independent floor, never
    # to the directory of caches restored from backup.
    suffix = hashlib.sha256(os.fsencode(path)).hexdigest()[:24]
    return floor.with_name(f"{floor.name}.{suffix}.auth")

def _lstat_same(a, b):
    try:
        sa, sb = os.lstat(a), os.lstat(b)
    except OSError:
        return False
    if stat.S_ISLNK(sa.st_mode) or stat.S_ISLNK(sb.st_mode):
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)

def _case_insensitive(probe):
    if os.name == "nt":
        return True
    try:
        dev = os.lstat(probe).st_dev
    except OSError:
        return False
    for node in (probe, *probe.parents):
        try:
            st = os.lstat(node)
        except OSError:
            return False
        if st.st_dev != dev:
            break
        if stat.S_ISLNK(st.st_mode):
            continue
        swapped = node.name.swapcase()
        if swapped != node.name:
            return _lstat_same(node, node.with_name(swapped))
    return False

def _same_target(path, target, database):
    if path == target:
        return True
    try:
        sp, st = os.lstat(path), os.lstat(target)
    except OSError:
        pass
    else:
        return (not stat.S_ISLNK(sp.st_mode) and not stat.S_ISLNK(st.st_mode)
                and (sp.st_dev, sp.st_ino) == (st.st_dev, st.st_ino))
    if _lstat_same(path.parent, target.parent):
        return path.name == target.name or (
            path.name.casefold() == target.name.casefold() and _case_insensitive(target.parent)
        )
    if (not target.parent.exists() and _lstat_same(path.parent.parent, target.parent.parent)
            and _case_insensitive(database)):
        return (path.parent.name.casefold() == target.parent.name.casefold()
                and path.name.casefold() == target.name.casefold())
    return False

def cache_path(database, floor, name, override):
    directory = Path(str(database) + ".read")
    current = (directory / f"shilu-{name}.db").resolve()
    old = (directory / f"{name}.db").resolve()
    path = Path(override).resolve() if override is not None else current
    if override is not None and _same_target(path, current, database):
        path = current
    if override is None and not anchor(current, floor).exists() and anchor(old, floor).exists():
        path = old
    return path, old if path == current else None

@contextmanager
def projection(path, floor, write, app_id, schema, rebuild=False, migrate_legacy=False, legacy=None):
    # A lock on the SQLite inode cannot serialize writers across rename.
    if write:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = Path(str(path) + ".lock")
    auth = anchor(path, floor)
    with (file_lock(lock) if write else nullcontext()), closing(sqlite3.connect(":memory:", factory=_Cache)) as db:
        require(path not in (auth, lock) and floor not in (auth, lock) and not auth.is_symlink()
                and not any(Path(str(path) + s).exists() for s in ("-journal", "-wal", "-shm")),
                "unsafe projection")
        require(write or path.is_file(), "missing projection")
        if legacy is not None and not rebuild and not path.exists() and floor.exists():
            require(not legacy.exists() and not anchor(legacy, floor).exists(),
                    "legacy database: full rebuild or explicit migration required")
        signature = decode_unique(auth.read_bytes()) if auth.exists() else None
        db.key = bytes.fromhex(signature["key"]) if signature is not None else os.urandom(32)
        require(len(db.key) == 32, "invalid projection key")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA secure_delete=ON")
        db.execute(f"PRAGMA application_id={app_id}")
        db.execute("PRAGMA user_version=1")
        db.execute(schema)
        db.legacy = False
        data, actual = None, ""
        if path.exists():
            # Never execute triggers or restore free pages from the prior file.
            data = path.read_bytes()
            actual = hmac.digest(db.key, data, "sha256").hex()
            if signature is not None:
                require(any(hmac.compare_digest(actual, signature.get(k, "")) for k in ("mac", "pending")),
                        "unsigned projection")
            with closing(sqlite3.connect(":memory:")) as src:
                src.deserialize(data)
                src.execute("PRAGMA trusted_schema=OFF")
                require(src.execute("PRAGMA application_id").fetchone() == (app_id,), "foreign database")
                db.legacy = src.execute("PRAGMA user_version").fetchone() == (0,)
                require(signature is not None or (db.legacy and write and migrate_legacy),
                        "unmanaged projection")
                require(db.legacy or src.execute("PRAGMA user_version").fetchone() == (1,),
                        "unknown projection format")
                table = schema.split()[2].split("(")[0]
                fields = "?,?,?"
                db.executemany(f"INSERT INTO {table} VALUES ({fields})", src.execute(f"SELECT * FROM {table}"))
        db.fresh = not signature or not signature["mac"]
        require(data is not None or db.fresh or rebuild, "projection missing: full rebuild required")
        if signature and "pending" in signature and data is not None:
            require(write, "pending projection")
            signature = dict(key=db.key.hex(), mac=actual)
            save_json(auth, signature)
            db.fresh = False
        before, migrate = db.total_changes, db.legacy

        yield db
        if write and (migrate or data is None or db.total_changes != before):
            db.commit()
            auth.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            db.execute("VACUUM")
            payload = db.serialize()
            mac = hmac.digest(db.key, payload, "sha256").hex()
            journal = dict(key=db.key.hex(), mac=actual or (signature or {}).get("mac", ""), pending=mac)
            save_json(auth, journal)
            save_bytes(path, payload)
            save_json(auth, dict(key=db.key.hex(), mac=mac))
