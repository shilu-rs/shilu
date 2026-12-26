"""A loopback-only, uncached view of scoped Rust memos."""

from __future__ import annotations

from time import time_ns
import json
import sqlite3
import pathlib
import re
from collections import deque
import threading
from subprocess import SubprocessError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .inbox import inbox
from .process import require_success, run_shilu, writer_lock

HTML = """<!doctype html><meta charset=utf-8><title>Shilu Workbench</title>
<style>
body{font:16px system-ui;margin:3rem auto;padding:0 1rem;max-width:52rem;color:#17202a}
nav{display:flex;flex-wrap:wrap;gap:.4rem}
input,button{padding:.5rem .75rem;font:inherit;border:1px solid #a5b5bd;border-radius:5px}
button{background:#f6f9fa;color:#163846}button[aria-pressed=true]{background:#163846;color:white}
input{width:60%}main{margin-top:1.5rem}button:disabled{opacity:.6}
article{border-top:1px solid #d6dbe1;padding:1rem 0}
pre{white-space:pre-wrap;overflow-wrap:anywhere}summary,button{cursor:pointer}
</style>
<h1>Shilu Workbench</h1>
<nav><button data-view="view">Memos</button> <button data-view="inbox">Inbox</button>
<button data-view="mutes">Muted Reminders</button></nav>
<p>Local evidence · No instruction authority</p>
<form autocomplete="off">
<input type=search aria-label="Search memos" placeholder="Search memos" spellcheck=false>
<button>Search</button></form>
<main aria-live="polite"></main>
<script>
const main = document.querySelector('main'), input = document.querySelector('input');
let generation = 0, view = 'view';
const form = document.querySelector('form');
for (const tab of document.querySelectorAll('nav button')) {
  tab.onclick = () => {
    view = tab.dataset.view;
    form.hidden = view === 'mutes';
    input.value = '';
    input.placeholder = 'Search ' + tab.textContent;
    input.setAttribute('aria-label',input.placeholder);
    load();
  };
}
function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}
async function api(path, body) {
  const options = body ? {method:'POST',headers:{'Content-Type':'application/json'},
                          body:JSON.stringify(body)} : {};
  const response = await fetch('/api/'+path, {cache:'no-store', ...options});
  if (!response.ok) throw Error();
  return response.json();
}
function action(label, work) {
  const button = element('button',label), current = generation;
  button.onclick = async () => {
    button.disabled = true;
    try {
      await work(current);
      if (current === generation) load();
    } catch {
      if (current === generation) main.textContent = 'Could not verify the result. Reload to check.';
    }
  };
  return button;
}
async function load() {
  const current = ++generation;
  main.textContent = 'Loading…';
  for (const tab of document.querySelectorAll('nav button'))
    tab.setAttribute('aria-pressed',String(tab.dataset.view === view));
  try {
    const result = await api(view, view === 'mutes' ? null : {query:input.value});
    if (current !== generation) return;
    if (view === 'mutes') {
      main.textContent = 'No muted or deferred reminders.';
      for (const group of ['muted','backed_off']) {
        for (const kind of result[group]) {
          if (!main.children.length) main.replaceChildren();
          const row = element('article',kind + (group === 'muted' ? ' · Muted ' : ' · Deferred '));
          row.append(action('Restore', () => api('mutes/restore',{kind})));
          main.append(row);
        }
      }
      return;
    }
    main.textContent = result.enabled === false ? 'Inbox access is disabled.'
                     : result.items.length ? '' : 'No matches.';
    for (const {text, ...metadata} of result.items) {
      const article = document.createElement('article'), proof = document.createElement('details');
      proof.append(element('summary','Evidence'), element('pre', JSON.stringify(metadata,null,2)));
      article.append(element('strong',metadata.result_kind || 'w='+metadata.w), element('pre',text), proof);
      if (view === 'inbox') {
        const {logical,tags} = metadata;
        for (const part of metadata.ocr?.pages || []) {
          article.append(element('strong','Derived OCR · '+part.page+' · '+part.backend),element('pre',part.text));
        }
        article.append(element('p',tags.join(' · ')),action('Erase…',async token => {
          const {plan,target_count} = await api('erase/preview',{logical});
          if (token === generation && confirm('Permanently erase '+target_count+' target(s), including all parts?'))
            await api('erase/confirm',{logical,plan});
        }));
      }
      main.append(article);
    }
  } catch {
    if (current === generation) main.textContent = 'View unavailable.';
  }
}
document.querySelector('form').onsubmit = e => {e.preventDefault(); load()};
window.onpagehide = () => {++generation; main.replaceChildren(); input.value = ''};
window.onpageshow = load;
</script>"""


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

    def _command(self, *args: str) -> str:
        return require_success(
            run_shilu(
                self.binary,
                self.db,
                self.trust,
                ["--allow=" + ",".join(self.client.namespaces), *args],
            )
        )

    def _writer(self):
        if not self.client.namespaces:
            raise PermissionError("namespace required")
        return writer_lock(self.db)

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
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self._allowed():
                return self._send(403, "{}")
            if self.path == "/":
                return self._send(200, HTML, "text/html; charset=utf-8")
            views = {"/api/overview": workbench.overview, "/api/view": workbench.overview,
                     "/api/mutes": workbench.mutes, "/api/inbox": workbench.inbox}
            if self.path in views:
                try:
                    return self._send(200, json.dumps(views[self.path]()))
                except (OSError, ValueError, RuntimeError, SubprocessError, sqlite3.Error):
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
                if self.path in ("/api/erase/preview", "/api/erase/confirm"):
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
                elif self.path == "/api/erase/preview":
                    result = workbench.erase_preview(str(payload["logical"]))
                elif self.path == "/api/erase/confirm":
                    result = workbench.erase_confirm(str(payload["logical"]), str(payload["plan"]))
                else:
                    return self._send(404, "{}")
                self._send(200, json.dumps(result))
            except (ValueError, KeyError, RecursionError):
                self._send(400, '{"error":"invalid request"}')
            except (OSError, RuntimeError, SubprocessError, sqlite3.Error):
                self._send(502, '{"error":"command unavailable"}')

    server = ThreadingHTTPServer((host, port), Handler)
    server.workbench = workbench
    return server
