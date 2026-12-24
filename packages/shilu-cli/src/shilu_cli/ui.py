"""A loopback-only, uncached view of scoped Rust memos."""

from __future__ import annotations

import fcntl
import os
import stat
from contextlib import contextmanager
import json
import pathlib
import re
from collections import deque
import threading
from subprocess import SubprocessError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .process import require_success, run_shilu

HTML = """<!doctype html><meta charset=utf-8><title>Shilu Workbench</title>
<style>
body{font:16px system-ui;margin:3rem auto;padding:0 1rem;max-width:52rem;color:#17202a}
input,button{padding:.5rem;font:inherit}input{width:60%}
article{border-top:1px solid #d6dbe1;padding:1rem 0}
pre{white-space:pre-wrap;overflow-wrap:anywhere}summary,button{cursor:pointer}
</style>
<h1>Shilu Workbench</h1>
<p>Derived memos · No instruction authority</p>
<form autocomplete="off">
<input type=search aria-label="Search memos" placeholder="Search memos" spellcheck=false>
<button>Search</button></form>
<main aria-live="polite"></main>
<script>
const main = document.querySelector('main'), input = document.querySelector('input');
let generation = 0;
function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}
async function load() {
  const current = ++generation;
  main.textContent = 'Loading…';
  try {
    const response = await fetch('/api/view', {
      method:'POST', cache:'no-store', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({query:input.value})
    });
    if (!response.ok) throw Error();
    const {items} = await response.json();
    if (current !== generation) return;
    main.textContent = items.length ? '' : 'No matching memos.';
    for (const {text, ...metadata} of items) {
      const article = document.createElement('article'), proof = document.createElement('details');
      proof.append(element('summary','Evidence'), element('pre', JSON.stringify(metadata,null,2)));
      article.append(element('strong',metadata.result_kind), element('pre',text), proof);
      main.append(article);
    }
  } catch {
    if (current === generation) main.textContent = 'Memo view unavailable.';
  }
}
document.querySelector('form').onsubmit = e => {e.preventDefault(); load()};
window.onpagehide = () => {++generation; main.replaceChildren(); input.value = ''};
window.onpageshow = load;
</script>"""


class Workbench:
    def __init__(self, binary: str, db: pathlib.Path, trust: pathlib.Path, namespaces: tuple[str, ...]):
        from shilu_rightbrain.memo import MemoClient

        self.binary, self.db, self.trust = binary, db, trust
        self.client = MemoClient(binary, db, trust, namespaces)
        self.events: deque[dict] = deque(maxlen=200)
        self.lock = threading.Lock()

    def overview(self, query: str = "", limit: int = 20) -> dict:
        return self.client.view(query, limit)

    def _command(self, *args: str) -> str:
        return require_success(
            run_shilu(
                self.binary,
                self.db,
                self.trust,
                ["--allow=" + ",".join(self.client.namespaces), *args],
            )
        )

    @contextmanager
    def _writer(self):
        if not self.client.namespaces:
            raise PermissionError("namespace required")
        path = self.db.parent / ".writer.lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o022:
                raise PermissionError("invalid writer lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            if not os.path.samestat(info, path.lstat()):
                raise PermissionError("writer lock replaced")
            yield
        finally:
            os.close(fd)

    def erase_preview(self, logical: str) -> dict:
        with self._writer():
            output = self._command("forget", "--logical", logical)
        line = output.strip().splitlines()[-1]
        parts = dict(item.split("=", 1) for item in line.split() if "=" in item)
        return {"logical": logical, "target_count": int(parts["targets"]), "plan": parts["plan"]}

    def erase_confirm(self, logical: str, plan: str) -> dict:
        with self._writer():
            receipt = self._command("forget", "--logical", logical, "--expected", plan)
            verification = self._command("verify")
        with self.lock:
            self.events.append({"type": "erasure"})
        return {"logical": logical, "plan": plan, "receipt": receipt.strip(), "verify": verification.strip()}


def serve(
    binary: str,
    db: pathlib.Path,
    trust: pathlib.Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    namespaces: tuple[str, ...] = (),
) -> ThreadingHTTPServer:
    if host != "127.0.0.1":
        raise ValueError("Shilu UI only accepts the loopback host")
    workbench = Workbench(binary, db, trust, namespaces)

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
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self._allowed():
                return self._send(403, "{}")
            if self.path == "/":
                return self._send(200, HTML, "text/html; charset=utf-8")
            if self.path in ("/api/overview", "/api/view"):
                try:
                    return self._send(200, json.dumps(workbench.overview()))
                except RuntimeError:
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
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError
                if self.path in ("/api/erase/preview", "/api/erase/confirm"):
                    fields = {"logical"} if self.path.endswith("/preview") else {"logical", "plan"}
                    if payload.keys() != fields or any(
                        not isinstance(value, str) or re.fullmatch(r"[0-9a-fA-F]{64}", value) is None
                        for value in payload.values()
                    ):
                        raise ValueError
                if self.path == "/api/view":
                    if payload.keys() - {"query", "limit"}:
                        raise ValueError
                    result = workbench.overview(**payload)
                elif self.path == "/api/erase/preview":
                    result = workbench.erase_preview(str(payload["logical"]))
                elif self.path == "/api/erase/confirm":
                    result = workbench.erase_confirm(str(payload["logical"]), str(payload["plan"]))
                else:
                    return self._send(404, "{}")
                self._send(200, json.dumps(result))
            except (ValueError, KeyError, RecursionError):
                self._send(400, '{"error":"invalid request"}')
            except (OSError, RuntimeError, SubprocessError):
                self._send(502, '{"error":"command unavailable"}')

    server = ThreadingHTTPServer((host, port), Handler)
    server.workbench = workbench
    return server
