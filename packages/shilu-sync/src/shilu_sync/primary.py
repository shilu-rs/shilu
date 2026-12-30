"""Read-only projections over Rust's receipts. No canonical SQL writes."""

import json
import os
import re
import sqlite3
import stat
import subprocess
import time
from contextlib import closing, contextmanager
from contextvars import ContextVar
from hashlib import sha256

from .common import check_operation, digest, encode, local, number, require, token

NS = "shilu-sync"
ROWS = """
 SELECT w.w, w.s, r.version, lower(hex(u.logical_record)), k.destroyed_s
 FROM witness w JOIN revision r ON r.r=w.r JOIN unit u ON u.u=w.u
 JOIN unit_key k ON k.u=u.u WHERE r.namespace='shilu-sync'
"""
PAGE = 64
LOCK_TIMEOUT = 5
COMMAND_BUDGET = 20
_deadline = ContextVar("sync_deadline", default=None)


def _remaining():
    end = _deadline.get()
    if end is None:
        return 60  # Standalone startup verification.
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("sync command budget exhausted")
    return remaining


def _lock(file, mode):
    import fcntl

    deadline = time.monotonic() + min(LOCK_TIMEOUT, _remaining())
    while True:
        try:
            fcntl.flock(file, mode | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError("sync gate busy") from None
            time.sleep(0.025)


def readonly(path):
    local(path)
    for suffix in ("-wal", "-shm", "-journal"):
        local(str(path) + suffix, optional=True)
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, isolation_level=None)
    db.execute("PRAGMA trusted_schema=OFF")
    return closing(db)


def identity(db, table="store"):
    store, domain = db.execute(
        f"SELECT store_id,domain_id FROM {table} WHERE singleton=1"
    ).fetchone()
    return token(store.hex()) + token(domain.hex())


def anchor(db, seq=None):
    if seq is None:
        (seq,) = db.execute("SELECT coalesce(max(s),0) FROM batch").fetchone()
    row = (
        db.execute("SELECT chain_root FROM batch WHERE s=?", (number(seq),))
        if seq
        else db.execute("SELECT genesis FROM store WHERE singleton=1")
    ).fetchone()
    require(row)
    return {"committed_s": seq, "chain_root": token(row[0].hex())}


def epoch(db):
    return db.execute("SELECT coalesce(max(v),0) FROM revocation").fetchone()[0]


def parts(row):
    key, op, parent, guard = row[2].split(".")
    return token(key, 32), token(op, 32), number(int(parent)), token(guard)


def erased(db, after):
    # One revocation can destroy many units. Never advance past a partial page.
    seq, witness = map(number, after)
    current = epoch(db)
    require(seq <= current)
    if not current or (seq == current and witness == 2**63 - 1):
        return {"erased_tombstones": [], "more": False}
    rows = db.execute(
        """
        SELECT w.w,w.s,r.version,lower(hex(u.logical_record)),k.destroyed_s,v.v
        FROM revocation v JOIN unit_key k ON k.destroyed_s=v.s
        JOIN unit u ON u.u=k.u JOIN witness w ON w.u=u.u JOIN revision r ON r.r=w.r
        WHERE r.namespace='shilu-sync'
        AND (v.v, w.w) > (?,?) ORDER BY v.v,w.w LIMIT ?
        """,
        (seq, witness, PAGE + 1),
    ).fetchall()
    return {
        "erased_tombstones": [
            dict(key=parts(r)[0], w=r[0], epoch=r[5], **anchor(db, r[4])) for r in rows[:PAGE]
        ],
        "more": len(rows) > PAGE,
    }


class Primary:
    def __init__(self, binary, root, owner_id, trust=None):
        self.binary = local(binary, allow_hardlinks=True)
        self.root = local(root, directory=True)
        self.path = self.root / "canonical.db"
        self.trust = local(
            trust if trust is not None else self.root / "trust", directory=True
        )
        self.owner_id = token(owner_id, 128)
        with readonly(self.path) as db:
            require(identity(db) == self.owner_id)
        self.run("verify")

    @contextmanager
    def writer_gate(self):
        """Share the primary writer lock with canonical import and erasure."""
        import fcntl

        path = local(self.root / ".writer.lock", optional=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        # Bound the whole series of Rust subprocesses, including paged opens.
        budget = _deadline.set(time.monotonic() + COMMAND_BUDGET)
        try:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
            _lock(fd, fcntl.LOCK_EX)
            require(os.path.samestat(st, path.stat(follow_symlinks=False)))
            yield
        finally:
            _deadline.reset(budget)
            os.close(fd)

    @contextmanager
    def checked_head(self, db):
        """Rust verifies trust, checkpoint and journal on every response.

        Read and sign under the same shared journal gate as final_disclosure.
        Never hold it across a mutation that could require exclusive access.
        """
        import fcntl

        # Rust may need the projection lock before it can disclose evidence.
        # Forget takes projection then journal, so never run Rust under journal.
        if (self.trust / "intent").exists():
            raise RuntimeError("pending erasure")
        frame = json.loads(self.run("open", "0"))
        journal = local(self.trust / "journal")
        with journal.open("rb") as gate:
            _lock(gate, fcntl.LOCK_SH)
            require(
                os.path.samestat(
                    os.fstat(gate.fileno()), journal.stat(follow_symlinks=False)
                )
            )
            if (self.trust / "intent").exists():
                raise RuntimeError("pending erasure")
            head = anchor(db)
            if (
                frame["cursor"] != head["chain_root"]
                or frame["searchable_s"] != head["committed_s"]
                or frame["revocation_epoch"] != epoch(db)
            ):
                raise RuntimeError("unverified canonical head")
            yield head
            if (self.trust / "intent").exists() or anchor(db) != head:
                raise RuntimeError("head changed during response")

    def run(self, *args, payload=None):
        local(self.binary, allow_hardlinks=True)
        local(self.trust, directory=True)
        for name in ("blind", "checkpoint", "journal", "public", "seed", "waterline"):
            local(self.trust / name, optional=True)
        local(self.path)
        local(self.root / "memo.db", optional=True)
        local(self.root / "canonical.db.read", directory=True, optional=True)
        cmd = [
            self.binary,
            "--db",
            self.path,
            "--trust",
            self.trust,
            "--allow",
            NS,
            *args,
        ]
        proc = subprocess.run(
            cmd,
            input=encode(payload) if payload else b"",
            env={"PATH": os.defpath},
            capture_output=True,
            timeout=_remaining(),
            check=True,
        )
        return proc.stdout.decode()

    def evidence(self, w):
        offset = 0
        text = ""
        while True:
            (item,) = json.loads(
                self.run("open", str(w), "--offset", str(offset), "--length", "4096")
            )["evidence"]
            require(
                item["namespace"] == NS
                and item["w"] == w
                and item["offset"] == offset
                and item["text"]
                and item["total_bytes"] <= 4096
            )
            text += item["text"]
            offset = len(text.encode())
            if offset == item["total_bytes"]:
                require(digest(text) == item["quote_sha256"])
                return text
            require(offset < item["total_bytes"])

    def records(self, db, after):
        rows = db.execute(
            ROWS + " AND k.status=0 AND w.w>? ORDER BY w.w LIMIT ?",
            (number(after), PAGE + 1),
        ).fetchall()
        result = []
        for r in rows[:PAGE]:
            # Reserve time for final verification on slow stores. The client
            # can resume a short page from the last witness it received.
            if result and _remaining() < COMMAND_BUDGET / 2:
                break
            key, op, parent, _ = parts(r)
            text = self.evidence(r[0])
            result.append(
                dict(
                    key=key,
                    op=op,
                    parent=parent,
                    w=r[0],
                    text=text,
                    sha256=digest(text),
                    **anchor(db, r[1]),
                )
            )
        return {"records": result, "more": len(rows) > len(result)}

    def apply(self, db, op):
        check_operation(op)
        key, oid = op["key"], op["op"]
        expected = op["expected_head_w"], op["expected_sha256"]
        guard = digest(encode(expected).decode())
        head = db.execute(
            ROWS + " AND r.version GLOB ? ORDER BY w.w DESC LIMIT 1", (key + ".*",)
        ).fetchone()
        if head and head[4]:
            return dict(status="erased", **anchor(db, head[4]))
        if op["action"] == "forget":
            if not head or expected != (head[0], digest(self.evidence(head[0]))):
                return {"status": "conflict"}
            cmd = ("forget", "--logical", head[3])
            plan = token(self.run(*cmd).split("plan=")[1].strip())
            # Check again after planning. Rust rejects any subsequent head movement.
            latest = db.execute(
                ROWS + " AND r.version GLOB ? ORDER BY w.w DESC LIMIT 1", (key + ".*",)
            ).fetchone()
            if latest != head or expected != (head[0], digest(self.evidence(head[0]))):
                return {"status": "conflict"}
            result = self.run(*cmd, "--expected", plan)
            seq = int(re.search(r"revoked seq=(\d+)", result)[1])
            require(
                db.execute(
                    "SELECT destroyed_s FROM unit_key JOIN witness USING(u) WHERE w=?",
                    (head[0],),
                ).fetchone()
                == (seq,)
            )
            return dict(status="erased", **anchor(db, seq))

        prior = db.execute(
            ROWS + " AND r.version GLOB ?", ("*." + oid + ".*",)
        ).fetchone()
        if prior:
            old_key, _, _, old_guard = parts(prior)
            require(old_key == key and guard == old_guard and not prior[4])
            # A timeout can occur after commit. Recheck the original witness,
            # even if another writer has since moved this key's head.
            require(self.evidence(prior[0]) == op["text"])
            return dict(status="stored", w=prior[0], **anchor(db, prior[1]))
        actual = (head[0], digest(self.evidence(head[0]))) if head else (0, None)
        # Stale updates append an independent branch. Never overwrite the winner.
        parent = actual[0] if actual == expected else 0
        version = f"{key}.{oid}.{parent}.{guard}"
        payload = {
            "namespace": NS,
            "source": key,
            "logical": key,
            "version": version,
            "idempotency_key": oid,
            "text": op["text"],
        }
        receipt = json.loads(self.run("import", "--jsonl", "-", payload=payload))
        (w,) = receipt["witness_ids"]
        row = db.execute(ROWS + " AND w.w=?", (w,)).fetchone()
        require(
            row[1] == receipt["committed_s"]
            and row[2] == version
            and [row[3]] == receipt["logical_tags"]
            and not row[4]
        )
        return dict(status="stored", w=w, **anchor(db, row[1]))

    def memos(self, db, after, known):
        """Page opaque sealed rows. Nonces change even on in-place reseals."""
        path = local(self.root / "memo.db", optional=True)
        generation = sha256()
        if not path.exists():
            return {"generation": generation.hexdigest(), "sealed": [], "more": False}
        with readonly(path) as memo:
            memo.execute("BEGIN")
            tables = {
                r[0]
                for r in memo.execute(
                    "SELECT name FROM sqlite_schema WHERE type='table'"
                )
            }
            require(
                tables
                == {
                    "memo_manifest",
                    "sealed_memo",
                    "memo_dependency",
                    "memo_read_mark",
                    "memo_decision",
                }
            )
            require(identity(memo, "memo_manifest") == self.owner_id)
            # A restored memo file can still contain records revoked in the primary.
            generation.update(epoch(db).to_bytes(8))
            for mid, nonce in memo.execute(
                "SELECT memo_id,nonce FROM sealed_memo ORDER BY memo_id"
            ):
                generation.update(number(mid).to_bytes(8) + nonce)
            stamp = generation.hexdigest()
            if known == stamp:
                return {"generation": stamp, "unchanged": True}
            result = []
            for mid, theta, root, kind, nonce, ciphertext in memo.execute(
                "SELECT memo_id,theta,merkle_root,result_kind,nonce,ciphertext "
                "FROM sealed_memo WHERE memo_id>? ORDER BY memo_id",
                (number(after),),
            ):
                deps = list(
                    memo.execute(
                        "SELECT u,w FROM memo_dependency WHERE memo_id=? LIMIT 33",
                        (mid,),
                    )
                )
                if not 1 <= len(deps) <= 32:
                    continue
                if not all(
                    db.execute(
                        "SELECT 1 FROM witness JOIN unit_key USING(u) WHERE w=? AND u=? AND status=0",
                        (w, u),
                    ).fetchone()
                    for u, w in deps
                ):
                    continue
                if len(result) == 8:
                    return {"generation": stamp, "sealed": result, "more": True}
                require(
                    len(theta) == len(root) == 32
                    and len(nonce) == 12
                    and 1 <= number(kind) <= 10
                    and 16 <= len(ciphertext) <= 131072
                )
                result.append(
                    {
                        "memo_id": mid,
                        "theta": theta.hex(),
                        "merkle_root": root.hex(),
                        "result_kind": kind,
                        "nonce": nonce.hex(),
                        "ciphertext": ciphertext.hex(),
                    }
                )
            return {"generation": stamp, "sealed": result, "more": False}
