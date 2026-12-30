"""One bounded, read-only native stdio process per investigation."""
import os
from pathlib import Path
from queue import Empty, Queue
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from threading import Lock, Thread
from ._query_session import EvidenceChanged, _Pinned, _Session, batch_prefix
from ._validation import witness_id, invalid_if, decode_unique, redact_quarantined
from ._primitives import encode
class NativeReader:
    batch_probes = True
    def __init__(self, binary, db, trust, namespaces, *, timeout=30):
        self.paths = tuple(Path(p).resolve(strict=True) for p in (binary, db, trust))
        self.namespaces = tuple(namespaces)
        if isinstance(namespaces, str) or not self.namespaces or any(not isinstance(n, str) or not n.strip() or "," in n for n in self.namespaces):
            raise ValueError("explicit grants required")
        self.timeout, self.lock, self.calls, self.sizes = timeout, Lock(), 0, {}
        self.process = None
        self.supports_outline = self.supports_scan = False
    def _pin(self): return tuple((st.st_dev, st.st_ino) for st in (p.stat() for p in self.paths))
    def __enter__(self):
        invalid_if(self.process is not None, "one investigation only", RuntimeError)
        self.pin = self._pin()
        binary, db, trust = self.paths
        env = {"PATH": os.defpath}
        if os.name == "nt": env["SystemRoot"] = os.environ["SystemRoot"]
        self.process = Popen(
            [binary, "--db", db, "--trust", trust, "--allow", ",".join(self.namespaces), "serve", "--stdio"], env=env, stdin=PIPE, stdout=PIPE, stderr=DEVNULL)
        self.responses, self.worker = Queue(), Thread(target=self._read, daemon=True)
        self.worker.start()
        self._negotiate_capabilities()
        return self
    def _exchange(self, method, params):
        self.calls += 1
        body = encode(dict(jsonrpc="2.0", id=self.calls, method=method, params=params)) + b"\n"
        invalid_if(len(body) > 6000, "native request exceeds wire limit")
        self.process.stdin.write(body)
        self.process.stdin.flush()
        response = decode_unique(self.responses.get(timeout=self.timeout))
        EvidenceChanged.when(response["id"] != self.calls or response["jsonrpc"] != "2.0" or "error" in response or self._pin() != self.pin, "unbound native response")
        return response["result"]
    def _negotiate_capabilities(self):
        with self.lock:
            try:
                tools = self._exchange("tools/list", {})["tools"]
                loc = next((t for t in tools if isinstance(t, dict) and t.get("name") == "locate"), None)
                props = ((loc or {}).get("inputSchema") or {}).get("properties") or {}
                self.supports_event_only = "event_only" in props
                self.supports_outline = "outline" in ((props.get("fields") or {}).get("enum") or ())
                self.supports_scan = "scan" in ((props.get("order") or {}).get("enum") or ())
            except (TypeError, KeyError, ValueError, Empty, OSError) as exc:
                self.__exit__()
                raise EvidenceChanged("native capability check failed") from exc
    def _read(self):
        with self.process.stdout as stream:
            while True:
                line = stream.readline(65537)
                if not line.endswith(b"\n") or len(line) > 65536:
                    self.responses.put(None)
                    return
                self.responses.put(line)
    def __exit__(self, *_):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=3)
        except (OSError, TimeoutExpired):
            self.process.kill()
            self.process.wait(timeout=3)
        self.worker.join(1)
    def open(self, witnesses, *, namespace, stamp=None):
        """Authenticate complete original turns, continuing ranges on a fresh read cache."""
        from ._originals import _Originals
        ids = list(witnesses)
        invalid_if(not ids or any(not witness_id(w) for w in ids), "invalid witness coordinates")
        session = _Originals(self, namespace, stamp)
        rows = session.read(ids)
        EvidenceChanged.when([r["w"] for r in rows] != ids, "incomplete original turns")
        return rows
    def internal(self, tool, **args):
        grants = args.get("namespaces", self.namespaces)
        if tool not in ("open", "locate", "collect", "resolve") or not isinstance(grants, (list, tuple)) or not grants or not set(grants) <= set(self.namespaces):
            raise PermissionError("invalid read")
        with self.lock:
            EvidenceChanged.when(self._pin() != self.pin or self.process.poll() is not None, "native session changed")
            # Shrink the next prefix before native overflow. _load drains and authenticates every remaining ID.
            if tool == "open" and args.get("length") == 4096 and args.get("witnesses") and len(args["witnesses"]) <= 6:
                args = dict(args, witnesses=batch_prefix(args["witnesses"], self.sizes, 4096))
            try:
                result = self._exchange("tools/call", dict(name=tool, arguments=args))
                invalid_if(result.get("isError"), "native call rejected")
                frame = (result["structuredContent"] if isinstance(result.get("structuredContent"), dict) else decode_unique(result["content"][0]["text"]))
                for row in frame["evidence"]:
                    EvidenceChanged.when("origin_channel" in row and type(row["origin_channel"]) is not str, "invalid origin channel")
                    if type(row.get("total_bytes")) is int: self.sizes[row["w"]] = row["total_bytes"]
                return redact_quarantined(frame)
            except (TypeError, KeyError, ValueError, Empty, OSError) as exc:
                self.process.kill()
                raise EvidenceChanged("native read failed") from exc

def open_verified(reader, witness: int, *, namespaces=None, known_at=None, quote_sha256=None, max_bytes=16 * 1024 * 1024):
    """Freshly verify an entire UTF-8 original within an optional existing scope."""
    if type(witness) is not int or witness <= 0: raise ValueError("positive witness required")
    if isinstance(reader, _Session):
        if namespaces is not None or known_at is not None: raise ValueError("session already scoped")
        class ScopedHost:
            def internal(self, op, **kwargs):
                frame = reader.request(op, **kwargs)
                EvidenceChanged.when(any(r["w"] in reader.excluded for r in frame["evidence"]), "excluded original")
                return frame
        session = _Pinned(ScopedHost(), None, None)
        session.max_bytes = min(max_bytes, reader.max_bytes)
        session.max_capture_parts = reader.max_capture_parts
    else:
        session = _Pinned(reader, namespaces, known_at)
        session.max_bytes = max_bytes
    session.require_progress, session.call_limit = True, session.max_bytes + session.max_capture_parts
    rows = session.open([witness])
    EvidenceChanged.when(len(rows) != 1 or session.conflict or session.unknown_after_erasure, "original unavailable or excluded")
    row = rows[0]
    EvidenceChanged.when(quote_sha256 is not None and row["quote_sha256"] != quote_sha256, "original commitment changed")
    return row
