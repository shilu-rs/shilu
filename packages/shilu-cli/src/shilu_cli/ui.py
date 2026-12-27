"""Loopback evidence workbench. Only Rust opens quotes or changes the store."""

from __future__ import annotations

import json
import pathlib
import re
import sqlite3
import threading
from collections import deque
from contextlib import closing, contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from subprocess import SubprocessError
from time import time_ns

from ._ui_assets import HTML, SCRIPT_HASH
from .inbox import inbox
from .process import require_success, run_shilu, writer_lock

_FAILURES = (OSError, RuntimeError, SubprocessError, sqlite3.Error, ValueError,
             KeyError, TypeError, IndexError, OverflowError, RecursionError)


def _readonly(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("BEGIN")
    return closing(db)


def _head(db):
    row = db.execute("SELECT s,lower(hex(chain_root)) FROM batch ORDER BY s DESC LIMIT 1").fetchone()
    epoch = db.execute("SELECT coalesce(max(v),0) FROM revocation").fetchone()[0]
    return (row[0], row[1], epoch) if row else (0, None, epoch)


def _check(condition):
    if not condition:
        raise RuntimeError("inconsistent proof")


def _active(index, action, now):
    # Consult Rust's materialized valid-time slice, including surviving RETIRE edges.
    row = index.execute("""
        SELECT m.a,m.challenged FROM actions a JOIN state_slice x USING(scope,subject,key)
        LEFT JOIN state_member m ON m.bundle_id=x.bundle_id AND m.a=a.a
        WHERE a.a=? AND x.valid_from<=? AND (x.valid_to IS NULL OR x.valid_to>?)
    """, (action, now, now)).fetchone()
    _check(row is not None)
    return "inactive" if row[0] is None else "challenged" if row[1] else "active"


def _actions(db, index, w, now):
    actions = []
    for a in db.execute("""
        SELECT a,op,target_a,valid_from,valid_to FROM authority_action
        WHERE basis_w=? OR value_w=? ORDER BY a
    """, (w, w)):
        op = {1: "ASSERT", 2: "RETIRE", 3: "CHALLENGE", 4: "REINSTATE"}[a["op"]]
        state = None
        if a["valid_from"] > now:
            state = "scheduled"
        elif a["valid_to"] is not None and a["valid_to"] <= now:
            state = "expired"
        elif op == "ASSERT":
            state = _active(index, a["a"], now)
            if state == "inactive" and db.execute("""
                SELECT 1 FROM authority_action WHERE target_a=? AND op=2 AND valid_from<=?
            """, (a["a"], now)).fetchone():
                state = "retired"
        actions.append(dict(id=a["a"], op=op, target=a["target_a"], state=state))
    return actions


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


class Workbench:
    def __init__(self, binary: str, db: pathlib.Path, trust: pathlib.Path, namespaces: tuple[str, ...], signal_state=None):
        from shilu_rightbrain.memo import MemoClient

        self.binary, self.db, self.trust = binary, db, trust
        self.signal_state = pathlib.Path(signal_state).expanduser() if signal_state else db.parent / ".signal-feedback"
        self.client = MemoClient(binary, db, trust, namespaces)
        self.events: deque[dict] = deque(maxlen=200)
        self.lock = threading.Lock()

    def overview(self, query: str = "", limit: int = 20) -> dict:
        return self.client.view(query, limit)

    def mutes(self, restore=None):
        from shilu_rightbrain.signals import SignalEngine

        if not self.signal_state.exists() and restore is None:
            return {"muted": [], "backed_off": []}
        engine = SignalEngine(self.signal_state)
        if restore is not None:
            with self._writer():
                engine.unmute(restore, now_us=time_ns() // 1000)
        return engine.status()

    def inbox(self, query="", limit=20):
        if "inbox" not in self.client.namespaces:
            return dict(enabled=False, items=[])
        with self._writer():
            return dict(enabled=True, items=inbox(self.binary, self.db, self.trust, query, limit))

    def _command(self, *args: str, input_text=None) -> str:
        return require_success(
            run_shilu(
                self.binary,
                self.db,
                self.trust,
                ["--allow=" + ",".join(self.client.namespaces), *args], input_text=input_text,
            )
        )

    def _writer(self):
        if not self.client.namespaces:
            raise PermissionError("namespace required")
        return writer_lock(self.db)

    def status(self):
        with _readonly(self.db) as db:
            seq, _, epoch = _head(db)
            return dict(revocation_epoch=epoch, sequence=seq)

    def _frame(self, op, head, **request):
        data = self._command(op, "--json", "-", input_text=json.dumps(dict(request, cursor=head[1])))
        frame = json.loads(data, object_pairs_hook=_unique)
        _check((frame["searchable_s"], frame["cursor"], frame["revocation_epoch"]) == head)
        return frame

    @contextmanager
    def _projection(self, head):
        with _readonly(pathlib.Path(str(self.db) + ".read") / "read.db") as connection:
            stamp = connection.execute("SELECT s,lower(hex(root)),epoch FROM manifest").fetchone()
            _check(stamp and tuple(stamp) == head)
            yield connection

    def _quote(self, row, head):
        # Physical coordinates come from the witness. Open offsets are quote-relative.
        data = bytearray()
        digest = None
        length = row["end_byte"] - row["start_byte"]
        while len(data) < length:
            frame = self._frame("open", head, witness=row["w"], offset=len(data), length=2048)
            part, = frame["evidence"]
            digest = digest or part["quote_sha256"]
            _check(part["w"] == row["w"] and part["namespace"] == row["namespace"]
                   and part["source"] == row["source"] and part["kind"] == 1
                   and part["instruction_authority"] == "none" and not part["derived"]
                   and part["total_bytes"] == length and part["offset"] == len(data)
                   and part["quote_sha256"] == digest)
            chunk = part["text"].encode() if "text" in part else bytes.fromhex(part["bytes_hex"])
            _check(chunk and sha256(chunk).hexdigest() == part["range_sha256"])
            data.extend(chunk)
        _check(len(data) == length and sha256(data).hexdigest() == digest)
        return dict(row, text=data.decode(), quote_sha256=digest, observed_us=part["observed_us"],
                    head_erased=part.get("head_erased", False), is_latest=part.get("is_latest", True))

    def timeline(self, query="", limit=20, start=0):
        if (type(limit) is not int or not 1 <= limit <= 64 or type(start) is not int
                or not 0 <= start < 2**63 or not isinstance(query, str)
                or len(query.encode()) > 4096 or "\0" in query):
            raise ValueError("invalid timeline request")
        with self._writer(), _readonly(self.db) as db:
            head = _head(db)
            args = list(self.client.namespaces)
            where = "r.namespace IN (" + ",".join("?" for _ in args) + ")"
            more = None
            if query.strip() and head[0]:
                frame = self._frame("locate", head, query=query, kind=1, order="recent",
                                    fields="index", limit=limit, start=start)
                hits = [item["w"] for item in frame["evidence"]]
                where += " AND w.w IN (" + ",".join("?" for _ in hits) + ")"
                args.extend(hits)
                more = frame.get("next_start")
                if more is not None and not start < more <= 1024:
                    more = None
            elif start:
                where += " AND w.w < ?"
                args.append(start)
            rows = db.execute(f"""
                SELECT w.w,w.start_byte,w.end_byte,b.recorded_us,r.namespace,
                       lower(hex(r.source)) source,lower(hex(u.logical_record)) logical
                FROM witness w JOIN unit u ON w.u=u.u JOIN unit_key k ON k.u=u.u
                JOIN revision r ON w.r=r.r JOIN batch b ON w.s=b.s
                WHERE k.status=0 AND r.access_label='local' AND w.kind=1 AND {where}
                ORDER BY w.w DESC LIMIT ?
            """, [*args, limit + 1]).fetchall()
            if len(rows) > limit:
                more = rows[limit - 1]["w"]
            items = [self._quote(row, head) for row in rows[:limit]]
            if items:
                now = time_ns() // 1000
                with self._projection(head) as index:
                    for item in items:
                        item["actions"] = _actions(db, index, item["w"], now)
            return dict(items=items, revocation_epoch=head[2], next_start=more)

    def erase_preview(self, logical: str) -> dict:
        with self._writer():
            output = self._command("forget", "--logical", logical)
        match = re.fullmatch(r"targets=([1-9]\d*) plan=([a-f0-9]{64})", output.strip())
        _check(match)
        return {"logical": logical, "target_count": int(match[1]), "plan": match[2]}

    def _retired(self, db, index, seq):
        # Only consider chains touched by this erasure and visible to this reader.
        now = time_ns() // 1000
        rows = db.execute("""
            WITH affected AS (
                SELECT DISTINCT scope,subject,key FROM authority_action a
                JOIN witness w ON a.basis_w=w.w JOIN unit_key k ON k.u=w.u
                WHERE k.destroyed_s=?
            )
            SELECT DISTINCT a.a,r.namespace,r.access_label FROM affected
            JOIN authority_action a USING(scope,subject,key)
            JOIN authority_action t ON t.target_a=a.a AND t.op=2 AND t.valid_from<=?
            JOIN witness w ON w.w=a.value_w JOIN revision r ON r.r=w.r
            WHERE a.op=1 AND a.valid_from<=? AND (a.valid_to IS NULL OR a.valid_to>?)
              AND t.authority>=a.authority
              AND NOT EXISTS (
                SELECT 1 FROM authority_action q JOIN witness qw ON q.basis_w=qw.w
                JOIN unit_key qk ON qw.u=qk.u
                WHERE q.op=4 AND q.target_a=a.a AND q.authority>=a.authority AND qk.status=0
                  AND q.a>t.a AND q.valid_from<=? AND (q.valid_to IS NULL OR q.valid_to>?)
              )
            ORDER BY a.a
        """, (seq, now, now, now, now, now))
        retired = []
        for row in rows:
            if row["namespace"] in self.client.namespaces and row["access_label"] == "local":
                _check(_active(index, row["a"], now) == "inactive")
                retired.append(row["a"])
        return retired

    def _requery(self, logical, plan):
        verification = self._command("verify").strip()
        with _readonly(self.db) as db:
            head = _head(db)
            _check(verification.startswith(f"PASS seq={head[0]} root={head[1]} "))
            rev = db.execute("""
                SELECT s,v,lower(hex(journal_hash)) FROM revocation WHERE selector=? AND plan_hash=?
            """, (bytes.fromhex(logical), bytes.fromhex(plan))).fetchone()
            _check(rev is not None)
            seq, epoch, journal = rev
            rows = db.execute("""
                SELECT u.u,w.w,r.namespace,r.access_label,k.status FROM unit_key k
                JOIN unit u ON k.u=u.u JOIN revision r ON r.r=u.r LEFT JOIN witness w ON w.u=u.u
                WHERE k.destroyed_s=? ORDER BY w.w
            """, (seq,)).fetchall()
            _check(rows and all(r["status"] == 1 and r["namespace"] in self.client.namespaces
                                and r["access_label"] == "local" for r in rows))
            witnesses = [r["w"] for r in rows if r["w"] is not None]
            _check(witnesses)
            decrypted = 0
            for w in witnesses:
                frame = self._frame("open", head, witness=w, offset=0, length=4096)
                decrypted += frame["body_bytes_decrypted"]
                _check(frame["evidence"] == [] and decrypted == 0 and frame["pieces"] == 0
                       and frame["metadata_bytes_decrypted"] == 0)
            with self._projection(head) as index:
                retired = self._retired(db, index, seq)
            return dict(verify=verification, revocation_epoch=epoch, current_epoch=head[2],
                        erased_count=len({r["u"] for r in rows}), journal=journal, sequence=seq,
                        witnesses=witnesses, bytes_decryptable=decrypted, retired_actions=retired, verified=True)

    def erase_verify(self, logical, plan):
        with self._writer():
            return self._requery(logical, plan)

    def erase_confirm(self, logical: str, plan: str) -> dict:
        with self._writer():
            receipt = self._command("forget", "--logical", logical, "--expected", plan).strip()
            with self.lock:
                self.events.append({"type": "erasure"})
            # A failed follow-up must never lose an already committed receipt.
            result = dict(logical=logical, plan=plan, receipt=receipt, verify="", verified=False)
            try:
                proof = self._requery(logical, plan)
                _check(receipt == (f"targets={proof['erased_count']} plan={plan}\n"
                                   f"revoked seq={proof['sequence']} epoch={proof['revocation_epoch']} "
                                   f"journal={proof['journal']}"))
                result.update(proof)
            except _FAILURES:
                pass
            return result


def serve(
    binary: str,
    db: pathlib.Path,
    trust: pathlib.Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    namespaces: tuple[str, ...] = (),
    signal_state: pathlib.Path | None = None,
) -> ThreadingHTTPServer:
    if host != "127.0.0.1":
        raise ValueError("Shilu UI only accepts the loopback host")
    workbench = Workbench(binary, db, trust, namespaces, signal_state)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _allowed(self, *, post=False):
            authority = f"127.0.0.1:{self.server.server_port}"
            origin = self.headers.get("Origin")
            return (
                self.headers.get("Host") == authority
                and self.headers.get("Sec-Fetch-Site") in (None, "same-origin", "none")
                and (origin == f"http://{authority}" or (not post and origin is None))
            )

        def _send(self, status, body, content_type="application/json"):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'none'; connect-src 'self'; "
                             "style-src 'unsafe-inline'; script-src 'sha256-" + SCRIPT_HASH +
                             "'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self._allowed():
                return self._send(403, "{}")
            if self.path == "/":
                return self._send(200, HTML, "text/html; charset=utf-8")
            views = {"/api/status": workbench.status, "/api/timeline": workbench.timeline,
                     "/api/overview": workbench.overview, "/api/view": workbench.overview,
                     "/api/mutes": workbench.mutes, "/api/inbox": workbench.inbox}
            if self.path in views:
                try:
                    return self._send(200, json.dumps(views[self.path]()))
                except _FAILURES:
                    return self._send(502, '{"error":"view unavailable"}')
            if self.path == "/api/events":
                with workbench.lock:
                    events = list(workbench.events) or [{"type": "batch", "status": "ready"}]
                stream = "".join("data: " + json.dumps(event) + "\n\n" for event in events)
                return self._send(200, stream, "text/event-stream")
            self._send(404, "{}")

        def do_POST(self):
            if not self._allowed(post=True):
                return self._send(403, "{}")
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 65536:
                    raise ValueError
                payload = json.loads(self.rfile.read(length), object_pairs_hook=_unique)
                if not isinstance(payload, dict):
                    raise ValueError
                if self.path in ("/api/erase/preview", "/api/erase/confirm", "/api/erase/verify"):
                    fields = {"logical"} if self.path.endswith("/preview") else {"logical", "plan"}
                    if payload.keys() != fields or any(
                        not isinstance(value, str) or re.fullmatch(r"[0-9a-fA-F]{64}", value) is None
                        for value in payload.values()
                    ):
                        raise ValueError
                if self.path == "/api/mutes/restore":
                    if payload.keys() != {"kind"} or payload["kind"] not in ("all", "handoff", "commitment"):
                        raise ValueError
                    result = workbench.mutes(payload["kind"])
                elif self.path in ("/api/view", "/api/inbox"):
                    if payload.keys() - {"query", "limit"}:
                        raise ValueError
                    result = (workbench.inbox if self.path == "/api/inbox" else workbench.overview)(**payload)
                elif self.path == "/api/timeline":
                    if payload.keys() - {"query", "limit", "start"}:
                        raise ValueError
                    result = workbench.timeline(**payload)
                elif self.path == "/api/erase/verify":
                    result = workbench.erase_verify(**payload)
                elif self.path == "/api/erase/preview":
                    result = workbench.erase_preview(str(payload["logical"]))
                elif self.path == "/api/erase/confirm":
                    result = workbench.erase_confirm(str(payload["logical"]), str(payload["plan"]))
                else:
                    return self._send(404, "{}")
                self._send(200, json.dumps(result))
            except (ValueError, KeyError, RecursionError):
                self._send(400, '{"error":"invalid request"}')
            except _FAILURES:
                self._send(502, '{"error":"command unavailable"}')

    server = ThreadingHTTPServer((host, port), Handler)
    server.workbench = workbench
    return server
