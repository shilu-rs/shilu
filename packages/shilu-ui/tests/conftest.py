import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[3]
SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
BIN = os.environ.get("SHILU_TEST_BINARY", ROOT / "target/debug/shilu")
SLOT = dict(scope="crew", subject="orchid", key="launch")


@pytest.fixture
def store(tmp_path):
    args = [str(BIN), "--db", str(tmp_path / "data"), "--trust", str(tmp_path / "trust")]
    def run(*cmd):
        return subprocess.check_output([*args, *cmd], text=True)
    run("init")
    for value in ["alpha Monday", "alpha Tuesday"]:
        run("remember", "--json", json.dumps(dict(SLOT, text=value, valid_at=1)))
    run("clip", "alpha secret 🧭 机密")
    run("clip", "outside", "--namespace", "file")
    return args, run


@pytest.fixture
def ui(store, request):
    from shilu_ui.server import serve
    with serve(store[0], ["clip", "file"], 0, model=getattr(request, "param", None)) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        yield server.url
        server.shutdown()
        thread.join()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel=os.getenv("SHILU_UI_BROWSER", "chrome"))
        yield chrome
        chrome.close()


@pytest.fixture
def page(browser, ui):
    p = browser.new_page(locale="en-US")
    p.set_default_timeout(6000)
    p.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=ui.rsplit("/", 2)[0])
    p.goto(ui + "#/w/3")
    p.wait_for_selector("article blockquote")
    yield p
    p.close()
