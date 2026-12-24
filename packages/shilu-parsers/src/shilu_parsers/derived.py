"""Disposable, single-domain derived indexes. Never persist source text or PNGs."""

import hashlib
from collections import OrderedDict
from contextlib import contextmanager
from threading import RLock


class DerivedIndex:
    """A coordinator owns one instance per domain and feeds verified withdrawals.

    No restore path or disk state. Bind opaque revision references before use.
    A withdrawn reference cannot repopulate an entry from a late worker.
    """

    def __init__(self, domain_id, max_bytes=4 << 20):
        if domain_id not in {"owner", "partner"}:
            raise ValueError("invalid domain")
        self.domain_id = domain_id
        self._lock = RLock()
        self._entries = OrderedDict()
        self._refs = {}
        self._withdrawn = set()
        self._limit = max_bytes
        self._size = 0

    def _key(self, domain_id, digest):
        if self.domain_id != domain_id:
            raise PermissionError("domain mismatch")
        return domain_id, digest

    def retain(self, ref, receipt):
        with self._lock:
            item = receipt.anchor
            key = self._key(item.domain_id, item.sha256_or_fast_sig)
            if ref in self._withdrawn or (ref in self._refs and self._refs[ref] != key):
                raise PermissionError("stale reference")
            blocks = receipt.derived
            if not blocks:
                return False
            if any(b.content_sha256 != key[1] or b.coordinate is None for b in blocks):
                raise ValueError("unbound derivative")
            size = sum(512 + len(b.text) * 4 + len(b.vector) * 32 for b in blocks)
            if size > self._limit:
                return False
            self._refs[ref] = key
            if key not in self._entries:
                while self._size + size > self._limit:
                    _, (_, n) = self._entries.popitem(last=False)
                    self._size -= n
                self._entries[key] = blocks, size
                self._size += size
            return True

    def lookup(self, domain_id, digest):
        with self._lock:
            key = self._key(domain_id, digest)
            if key in self._entries:
                self._entries.move_to_end(key)
                return self._entries[key][0]
            return ()

    def forget(self, domain_id, ref):
        with self._lock:
            self._key(domain_id, "")
            self._withdrawn.add(ref)
            key = self._refs.pop(ref, None)
            if key in self._entries and key not in self._refs.values():
                _, n = self._entries.pop(key)
                self._size -= n
                return True
            return False

    def for_reference(self, domain_id, ref):
        with self._lock:
            self._key(domain_id, "")
            key = self._refs.get(ref)
            return self.lookup(*key) if key else ()

    def has_reference(self, domain_id, predicate):
        with self._lock:
            self._key(domain_id, "")
            return any(predicate(ref) for ref in self._refs)

    def revoke_where(self, domain_id, denied):
        with self._lock:
            self._key(domain_id, "")
            return sum(self.forget(domain_id, ref) for ref in tuple(self._refs) if denied(ref))


def fence_key(kind, source):
    # Retain no filenames, plaintext or raw document identifiers after purge.
    return hashlib.sha256(kind.encode() + b"\0" + source.encode()).digest()


def withdrawn(db, kind, source):
    return db.execute(
        "SELECT 1 FROM cache_fence WHERE token=?", (fence_key(kind, source),)
    ).fetchone() is not None


@contextmanager
def cache_connection(path, domain_id, *, read=False):
    """Bind each disposable SQLite file to one domain and serialize purge with every insertion."""
    import sqlite3

    tags = {"owner": 0x53484C01, "partner": 0x53484C02}
    if domain_id not in tags:
        raise ValueError("unknown domain")
    db = sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True) if read else sqlite3.connect(path)
    try:
        db.execute("PRAGMA secure_delete=ON")
        db.execute("BEGIN" if read else "BEGIN IMMEDIATE")
        (tag,) = db.execute("PRAGMA application_id").fetchone()
        if not tag and not read:
            if db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                raise PermissionError("unbound cache requires rebuild")
            db.execute(f"PRAGMA application_id={tags[domain_id]}")
        elif tag != tags[domain_id]:
            raise PermissionError("domain mismatch")
        if not read:
            db.execute("""CREATE TABLE IF NOT EXISTS cache_fence(
                token BLOB PRIMARY KEY CHECK(length(token)=32), epoch INTEGER NOT NULL
            ) WITHOUT ROWID""")
        yield db
        db.commit()
    finally:
        db.close()
