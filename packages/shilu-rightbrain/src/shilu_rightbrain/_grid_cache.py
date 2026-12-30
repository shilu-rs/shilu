"""Disposable per-store cache, independent of the canonical store and its writers."""
import hmac, os, sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import RLock
from ._query_session import EvidenceChanged
from ._primitives import encode, sha
class GridCache:
    """One handle per service. Disk payloads are trusted only during this handle's lifetime."""
    def __init__(self, directory=None):
        self.path = None
        if directory is not None:
            root = Path(directory)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.path = root / "pdf-grid.sqlite"
            if root.is_symlink() or root.stat().st_mode & 0o077 or self.path.is_symlink():
                raise PermissionError("private cache directory required")
        self.lock, self._secret = RLock(), os.urandom(32)
        self.db = sqlite3.connect(self.path or ":memory:", check_same_thread=False)
        for option in ("journal_mode=delete", "secure_delete=on", "temp_store=memory"):
            self.db.execute("pragma " + option)
        self.db.execute("create table if not exists fence(store text primary key, epoch integer)")
        self.db.execute("create table if not exists entries(k text primary key, body blob, tag blob)")
    def __enter__(self): return self
    def __exit__(self, *_): self.db.close()
    @contextmanager
    def _transaction(self, pin, *, advance=False):
        store, epoch = pin
        with self.lock, self.db:
            self.db.execute("begin immediate")
            row = self.db.execute("select store,epoch from fence").fetchone()
            if row != pin:
                if not advance or row and (row[0] != store or row[1] > epoch):
                    raise EvidenceChanged("cache scope changed or rolled back")
                self.db.execute("delete from entries")
                self.db.execute("replace into fence values (?,?)", pin)
            yield
    def reconcile(self, pin):
        with self._transaction(pin, advance=True): pass
        with self.lock: self.db.execute("pragma shrink_memory")
    def _tag(self, k, body): return hmac.digest(self._secret, k.encode() + body, "sha256")
    def get(self, pin, kind, key):
        k = sha(encode([pin, kind, key]))
        with self._transaction(pin):
            row = self.db.execute("select body,tag from entries where k=?", (k,)).fetchone()
            if row and all(type(b) is bytes for b in row) and hmac.compare_digest(row[1], self._tag(k, row[0])):
                return row[0]
    def put(self, pin, kind, key, body):
        k = sha(encode([pin, kind, key]))
        with self._transaction(pin):
            self.db.execute("replace into entries values (?,?,?)", (k, body, self._tag(k, body)))
            self.db.execute("delete from entries where rowid in (select rowid from entries order by rowid desc limit -1 offset 96)")
