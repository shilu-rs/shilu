"""Wave 1A + Wave 1B tests: restart-safe secret, bounded open, fail-closed head, and verified original resolver."""

import json
import os
import stat
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from .conftest import SRC


def _post(url, op, data):
    base = url.rsplit("/", 2)[0]
    secret = url.split("/")[-2]
    req = Request(
        f"{base}/{op}",
        json.dumps(data).encode(),
        {"Content-Type": "application/json", "Origin": base, "Cookie": f"shilu={secret}"},
    )
    return urlopen(req)


class _StubResolver:
    def __init__(self, payload=b"ID3-audio-bytes", mime="audio/aac", official_url=None, large=False):
        self.payload = payload
        self.mime = mime
        self.official_url = official_url
        self.large = large

    def describe(self, rec, nav_rec=None):
        return {
            "has_original": not self.large,
            "kind": "audio" if self.mime.startswith("audio/") else "document",
            "mime": self.mime,
            "byte_len": len(self.payload),
            "size_ok": not self.large,
            "deferred_large": self.large,
            "filename": "clip.aac",
            "official_url": self.official_url,
            "official_host": "doc.weixin.qq.com" if self.official_url else None,
            "raw_path": "/should/never/leak",
        }

    def read_verified(self, rec, nav_rec=None, max_bytes=25 * 1024 * 1024):
        if self.large or len(self.payload) > max_bytes:
            raise ValueError("deferred_large")
        return self.payload, self.mime, "clip.aac"


def test_secret_file_reused_across_restarts_with_0600(store, tmp_path):
    from shilu_ui.server import serve

    secret_path = tmp_path / "ui.secret"
    with serve(store[0], ["clip", "file"], 0, secret_file=secret_path) as s1:
        url1 = s1.url
    mode = stat.S_IMODE(os.stat(secret_path).st_mode)
    assert mode == 0o600
    with serve(store[0], ["clip", "file"], 0, secret_file=secret_path) as s2:
        assert s2.url.split("/")[-2] == url1.split("/")[-2]


def test_resolver_contract_security_and_quicksearch_exclusion(store):
    from shilu_ui.server import serve

    resolver = _StubResolver(official_url="https://doc.weixin.qq.com/doc/abc")
    with serve(store[0], ["clip", "file"], 0, resolver=resolver) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with _post(server.url, "open", {"w": 3}) as r:
                body = json.load(r)
            assert body["item"]["original"]["has_original"] is True
            assert body["item"]["original"]["official_host"] == "doc.weixin.qq.com"
            assert "raw_path" not in body["item"]["original"]

            # /quicksearch must never receive original metadata (no second disclosure channel).
            with _post(server.url, "open", {"w": 3, "quick": True}) as r:
                qbody = json.load(r)
            assert "original" not in qbody["item"]

            # Verified POST /original returns exact bytes with no-store & epoch headers.
            with _post(server.url, "original", {"w": 3}) as r:
                assert r.headers["Cache-Control"] == "no-store"
                assert r.headers["Content-Type"] == "audio/aac"
                assert r.headers["X-Shilu-Epoch"] == str(body["epoch"])
                assert r.read() == b"ID3-audio-bytes"

            # Unauthorized namespace is denied.
            with pytest.raises(HTTPError) as exc:
                _post(server.url, "original", {"w": 3, "ns": "file"})
            assert exc.value.code == 409
        finally:
            server.shutdown()
            thread.join()


def test_folder_click_exits_decisions_and_original_ui_flow(browser, store):
    from shilu_ui.server import serve

    resolver = _StubResolver(official_url="https://doc.weixin.qq.com/doc/abc")
    with serve(store[0], ["clip", "file"], 0, resolver=resolver) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            p = browser.new_page(locale="en-US")
            p.set_default_timeout(6000)
            p.goto(server.url)
            p.wait_for_selector(".original-box .orig-load")
            assert p.locator(".original-box .official-link").get_attribute("rel") == "noopener noreferrer"
            assert "plaintext_unerasable" in p.locator(".original-box").inner_text()

            # Explicit click loads verified audio without auto-loading before click.
            assert p.locator("audio").count() == 0
            p.click(".original-box .orig-load")
            p.wait_for_selector(".original-box audio")

            # Pure-text safe mode clears active audio immediately.
            p.click("#safe-mode")
            p.wait_for_function("() => document.querySelectorAll('audio').length === 0")

            # Clicking a source from Decisions returns to timeline and clears state filter.
            p.click("#decisions")
            p.wait_for_selector(".pair")
            p.click('[data-ns="clip"]')
            p.wait_for_selector(".rows[role='listbox']")
            assert p.locator("#timeline.on").count() == 1

            # /head failure must fail-closed (hardClear) immediately.
            p.route("**/head", lambda route: route.fulfill(status=500, body="{}"))
            p.wait_for_selector("#unlock")
            assert p.evaluate("import('./local.js').then(m=>m.retained())") == 0
            p.close()
        finally:
            server.shutdown()
            thread.join()


def test_snippet_finds_tail_hit_past_4096_bytes(store, monkeypatch):
    from shilu_ui.adapter import Projection

    # Direct single-witness >4096B test covering multi-chunk bounded scan in snippet().
    full_text = ("a" * 4550) + "needle_tail_token" + ("b" * 100)
    api = Projection(store[0], ["clip", "file"], "clip")

    def fake_bounded(w, offset=0, length=4096):
        chunk = full_text[offset:offset + length]
        return {"w": w, "offset": offset, "length": len(chunk), "total_bytes": len(full_text), "text": chunk}

    monkeypatch.setattr(api, "bounded", fake_bounded)
    head_row = fake_bounded(99, 0, 512)
    snip = api.snippet(head_row, "needle_tail_token")
    assert "needle_tail_token" in snip


def test_cross_revision_nav_w_is_rejected_on_original(store):
    from shilu_ui.server import serve

    resolver = _StubResolver()
    with serve(store[0], ["clip", "file"], 0, resolver=resolver) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Passing a non-kind-4 / mismatched revision nav_w must be rejected (409).
            with pytest.raises(HTTPError) as exc:
                _post(server.url, "original", {"w": 3, "nav_w": 1})
            assert exc.value.code == 409
        finally:
            server.shutdown()
            thread.join()




@pytest.mark.parametrize("module", ["dt_core", "dt_readers.sub", "dt_adapters:resolve"])
def test_private_resolver_is_rejected_before_import(module, monkeypatch):
    from shilu_ui import server

    with monkeypatch.context() as patch:
        patch.setattr(server.importlib, "import_module", lambda *_: pytest.fail("private import"))
        with pytest.raises(ValueError, match="private resolver"):
            server._load_resolver(module)
