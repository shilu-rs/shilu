"""Durable encrypted outbox and rebuildable satellite projection."""

import http.client
import json
import logging
import secrets
import sqlite3
import time

from nacl.exceptions import CryptoError

from .common import (
    check_operation,
    digest,
    encode,
    number,
    require,
    token,
    transaction,
)
from .transport import Remote, endpoint, role_home
from .wire import Device, public_key

LOG = logging.getLogger(__name__)
RETRYABLE = (OSError, http.client.HTTPException, CryptoError, sqlite3.OperationalError)


def get(db, key, default=None):
    row = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return default if not row else json.loads(row[0])


def set_value(db, key, value):
    db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, encode(value)))


def purge(db, entry):
    key = token(entry["key"], 32)
    db.execute("DELETE FROM pending_outbox WHERE key=?", (key,))
    db.execute("DELETE FROM projection WHERE key=?", (key,))
    db.execute("DELETE FROM rejected WHERE key=?", (key,))
    db.execute(
        "INSERT OR REPLACE INTO erased_tombstones VALUES(?,?,?)",
        (key, entry["committed_s"], entry["chain_root"]),
    )
    invalidate_memos(db)


def invalidate_memos(db):
    db.execute("DELETE FROM sealed_cache")
    set_value(db, "generation", None)


class Satellite:
    def __init__(self, root, config):
        self.root = root = role_home(root, config, "satellite")
        endpoint(config["sync_url"])
        self.path = root / "satellite.sqlite"
        device = Device.load(root)
        self.vault = device.vault
        self.config = dict(config)
        self.owner = token(config["owner_id"], 128)
        binding = [device.public, public_key(config["primary"]), self.owner]
        require(binding[0] != binding[1])
        with transaction(self.path) as db:
            for ddl in (
                "meta(key PRIMARY KEY,value)",
                "pending_outbox(seq INTEGER PRIMARY KEY,op UNIQUE,key,cipher)",
                "projection(w INTEGER PRIMARY KEY,op UNIQUE,key,parent,cipher)",
                "erased_tombstones(key PRIMARY KEY,committed_s,chain_root)",
                "sealed_cache(memo_id INTEGER PRIMARY KEY,sealed)",
                "rejected(key PRIMARY KEY,op)",
            ):
                db.execute("CREATE TABLE IF NOT EXISTS " + ddl)
            db.execute("CREATE INDEX IF NOT EXISTS parent_w ON projection(parent)")
            require(get(db, "binding", binding) == binding)
            set_value(db, "binding", binding)

    def enqueue(self, action, key, expected_head_w, expected_sha256, **payload):
        op = dict(
            action=action,
            key=key,
            op=secrets.token_hex(16),
            expected_head_w=expected_head_w,
            expected_sha256=expected_sha256,
            **payload,
        )
        check_operation(op)
        with transaction(self.path) as db:
            require(
                not db.execute(
                    "SELECT 1 FROM erased_tombstones WHERE key=?", (key,)
                ).fetchone()
            )
            db.execute(
                "INSERT INTO pending_outbox(op,key,cipher) VALUES(?,?,?)",
                (op["op"], key, self.vault.encrypt(encode(op))),
            )
        return {"op": op["op"], "key": key}

    def query(self, query=""):
        # Return all siblings of matching leaves, even when their text differs.
        groups = {}
        with transaction(self.path) as db:
            rejected = {r[0] for r in db.execute("SELECT key FROM rejected")}
            for (cipher,) in db.execute("""
                SELECT cipher FROM projection p
                WHERE NOT EXISTS(SELECT 1 FROM projection child WHERE child.parent=p.w)
                ORDER BY w"""):
                item = json.loads(self.vault.decrypt(cipher))
                groups.setdefault(item["key"], []).append(item)
            for (cipher,) in db.execute(
                "SELECT cipher FROM pending_outbox ORDER BY seq"
            ):
                op = json.loads(self.vault.decrypt(cipher))
                rows = groups.setdefault(op["key"], [])
                if op["action"] == "put":
                    rows.append(
                        {
                            "key": op["key"],
                            "op": op["op"],
                            "text": op["text"],
                            "pending": True,
                        }
                    )
                else:
                    if any(
                        r.get("w") == op["expected_head_w"]
                        and r.get("sha256") == op["expected_sha256"]
                        for r in rows
                    ):
                        rows.clear()
        return [
            dict(
                r,
                conflict=len(rows) > 1 or key in rejected,
                forget_conflict=key in rejected,
                instruction_authority="none",
            )
            for key, rows in groups.items()
            if any(query.casefold() in r["text"].casefold() for r in rows)
            for r in rows
        ]

    def status(self):
        with transaction(self.path) as db:
            return dict(
                anchor=get(db, "anchor"),
                last_receipt=get(db, "receipt"),
                last_success=get(db, "last_success"),
                last_error=get(db, "last_error"),
                consecutive_failures=get(db, "consecutive_failures", 0),
                **{
                    name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                    for name in (
                        "pending_outbox",
                        "projection",
                        "erased_tombstones",
                        "sealed_cache",
                        "rejected",
                    )
                },
            )

    def cycle(self):
        # This separate lock never holds up local queries or enqueue during I/O.
        with transaction(self.root / "worker.sqlite") as worker:
            try:
                self.remote = Remote(self.root, self.config)
                self._cycle(worker)
            except RETRYABLE as exc:
                with transaction(self.path) as db:
                    failures = get(db, "consecutive_failures", 0) + 1
                    set_value(db, "consecutive_failures", failures)
                    error = dict(kind=type(exc).__name__, at=time.time())
                    set_value(db, "last_error", error)
                raise

    def call(self, action, **params):
        with transaction(self.path) as db:
            previous = get(db, "anchor")
        result = self.remote.call(
            dict(action=action, owner_id=self.owner, anchor=previous, **params)
        )
        require(self.owner == result["owner_id"])
        if result.get("retry"):
            raise ConnectionError("sync state changed")
        mark = result["anchor"]
        if previous:
            require(mark["committed_s"] > previous["committed_s"] or mark == previous)
        with transaction(self.path) as db:
            set_value(db, "anchor", mark)
        return result

    def _purge(self):
        while True:
            with transaction(self.path) as db:
                after = get(db, "after_erased", [0, 0])
            page = self.call("purge", after=after)
            with transaction(self.path) as db:
                for entry in page["erased_tombstones"]:
                    purge(db, entry)
                    set_value(db, "after_erased", [entry["committed_s"], entry["w"]])
                if not page["more"]:
                    if page["epoch"] != get(db, "epoch", 0):
                        invalidate_memos(db)
                    set_value(db, "epoch", page["epoch"])
                    # Only a complete pass may skip the rest of a revocation batch.
                    set_value(db, "after_erased", [page["epoch"], 2**63 - 1])
                    return page["epoch"], page["permit"]

    def _cycle(self, worker):
        # Bound work before a pull so a busy producer cannot starve readers.
        current, permit = self._purge()
        for _ in range(32):
            with transaction(self.path) as db:
                row = db.execute(
                    "SELECT cipher FROM pending_outbox ORDER BY seq LIMIT 1"
                ).fetchone()
            if not row:
                break
            op = json.loads(self.vault.decrypt(row[0]))
            ack = self.call("push", permit=permit, operation=op)
            with transaction(self.path) as db:
                status = ack["status"]
                if status == "erased":
                    purge(db, dict(key=op["key"], **ack))
                elif status == "conflict":
                    require(op["action"] == "forget")
                    db.execute(
                        "INSERT OR REPLACE INTO rejected VALUES(?,?)",
                        (op["key"], op["op"]),
                    )
                else:
                    require(status == "stored" and op["action"] == "put")
                    # Keep the local copy until the authenticated pull takes its place.
                if status == "stored":
                    db.execute("DELETE FROM rejected WHERE key=?", (op["key"],))
                set_value(db, "receipt", dict(op=op["op"], **ack))
                if status != "stored":
                    db.execute("DELETE FROM pending_outbox WHERE op=?", (op["op"],))
            current, permit = self._purge()
            if status == "stored":
                self._pull(current)
        self._pull(current)
        self._memos(current, worker)
        with transaction(self.path) as db:
            set_value(db, "last_success", time.time())
            set_value(db, "consecutive_failures", 0)

    def _pull(self, current):
        while True:
            with transaction(self.path) as db:
                after = get(db, "after_w", 0)
            page = self.call("pull", after=after, epoch=current)
            with transaction(self.path) as db:
                for record in page["records"]:
                    require(
                        digest(record["text"]) == record["sha256"]
                        and record["w"] > after
                    )
                    require(
                        not db.execute(
                            "SELECT 1 FROM erased_tombstones WHERE key=?",
                            (record["key"],),
                        ).fetchone()
                    )
                    db.execute(
                        "INSERT INTO projection VALUES(?,?,?,?,?)",
                        (
                            record["w"],
                            record["op"],
                            record["key"],
                            record["parent"],
                            self.vault.encrypt(encode(record)),
                        ),
                    )
                    db.execute("DELETE FROM pending_outbox WHERE op=?", (record["op"],))
                    set_value(db, "after_w", record["w"])
            if not page["more"]:
                break

    def _memos(self, current, worker):
        # The worker connection is private to this cycle. Stage only ciphertext,
        # without holding a satellite write transaction across network calls.
        with transaction(self.path) as db:
            known = get(db, "generation")
        worker.execute("CREATE TEMP TABLE incoming(memo_id INTEGER PRIMARY KEY,sealed)")
        after = 0
        stamp = None
        while True:
            page = self.call("memos", after=after, known=known, epoch=current)
            if page.get("unchanged"):
                require(not after and known is not None and page["generation"] == known)
                return
            if not after:
                known = None
                stamp = token(page["generation"])
            if stamp != page["generation"]:
                raise ConnectionError("memo generation changed")
            require(page["sealed"] or not page["more"])
            for item in page["sealed"]:
                require(number(item["memo_id"]) > after)
                after = item["memo_id"]
                worker.execute(
                    "INSERT INTO incoming VALUES(?,?)", (after, encode(item))
                )
            if not page["more"]:
                break
        with transaction(self.path) as db:
            require(current == get(db, "epoch", 0))
            db.execute("DELETE FROM sealed_cache")
            db.executemany(
                "INSERT INTO sealed_cache VALUES(?,?)",
                worker.execute("SELECT memo_id,sealed FROM incoming"),
            )
            set_value(db, "generation", stamp)

    def run(self):
        while True:
            try:
                self.cycle()
            except RETRYABLE as exc:
                # Neither network errors nor database errors are safe to print.
                LOG.warning("sync retry (%s)", type(exc).__name__)
            time.sleep(1)
