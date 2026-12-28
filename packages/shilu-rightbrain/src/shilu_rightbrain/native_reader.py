"""One bounded, read-only native stdio process per investigation."""
import os
from pathlib import Path
from queue import Empty, Queue
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from threading import Lock, Thread
from ._query_session import EvidenceChanged, batch_prefix
from ._validation import invalid_if, decode_unique
from .read_first import encode

class NativeReader:
    batch_probes = True

    def __init__(self, binary, db, trust, namespaces, *, timeout=30):
        self.paths = tuple(Path(p).resolve(strict=True) for p in (binary, db, trust))
        self.namespaces = tuple(namespaces)
        if isinstance(namespaces, str) or not self.namespaces or any(not isinstance(n, str) or not n.strip() or "," in n for n in self.namespaces):
            raise ValueError("explicit grants required")
        self.timeout, self.lock = timeout, Lock()
        self.calls, self.sizes = 0, {}
        self.process = None
        self.supports_outline = self.supports_scan = False

    def _pin(self):
        return tuple((st.st_dev, st.st_ino) for st in (p.stat() for p in self.paths))

    def __enter__(self):
        invalid_if(self.process is not None, "one investigation only", RuntimeError)
        self.pin = self._pin()
        binary, db, trust = self.paths
        env = {"PATH": os.defpath}
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SystemRoot"]
        self.process = Popen(
            [binary, "--db", db, "--trust", trust, "--allow", ",".join(self.namespaces), "serve", "--stdio"],
            env=env, stdin=PIPE, stdout=PIPE, stderr=DEVNULL)
        self.responses = Queue()
        self.worker = Thread(target=self._read, daemon=True)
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
        EvidenceChanged.when(response["id"] != self.calls or response["jsonrpc"] != "2.0" or "error" in response
                             or self._pin() != self.pin, "unbound native response")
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
                frame = (
                    result["structuredContent"]
                    if isinstance(result.get("structuredContent"), dict)
                    else decode_unique(result["content"][0]["text"])
                )
                for row in frame["evidence"]:
                    if type(row.get("total_bytes")) is int:
                        self.sizes[row["w"]] = row["total_bytes"]
                return frame
            except (TypeError, KeyError, ValueError, Empty, OSError) as exc:
                self.process.kill()
                raise EvidenceChanged("native read failed") from exc
