"""Authority, concurrent operations and availability on temporary local stores."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess

import pytest

from shilu_cli.ui import Workbench


@pytest.fixture
def store(tmp_path):
    binary = os.environ.get("SHILU_TEST_BINARY", Path(__file__).resolve().parents[3] / "target/release/shilu")
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    command = [binary, "--db", db, "--trust", trust, "--allow=work"]

    def cli(*args, data=None):
        return subprocess.run([*command, *args], input=data, capture_output=True, text=True,
                              check=True, timeout=15).stdout

    cli("init")
    tag = cli("clip", "--namespace", "work", "initial alpha").split("logical=")[1].strip()
    return command, cli, tag


def test_workbench_checks_current_grant_at_preview_and_commit(store):
    cmd, cli, tag = store
    restricted = Workbench(cmd[0], cmd[2], cmd[4], ("file",))
    allowed = Workbench(cmd[0], cmd[2], cmd[4], ("work",))
    preview = allowed.erase_preview(tag)
    with pytest.raises(RuntimeError, match="namespace denied"):
        restricted.erase_preview(tag)
    with pytest.raises(RuntimeError, match="namespace denied"):
        restricted.erase_confirm(tag, preview["plan"])
    assert json.loads(cli("open", "1"))["evidence"][0]["text"] == "initial alpha"
    assert "revoked" in allowed.erase_confirm(tag, preview["plan"])["receipt"]


def test_reader_reopens_projection_and_survives_temporary_unavailability(store):
    cmd, cli, _ = store
    with subprocess.Popen([*cmd, "serve", "--stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as proc:
        def call(query):
            req = dict(jsonrpc="2.0", id=3, method="tools/call",
                       params=dict(name="locate", arguments=dict(query=query)))
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        try:
            assert "result" in call("alpha")
            cli("index", "--rebuild")
            cli("clip", "--namespace", "work", "new beta")
            assert "beta" in call("beta")["result"]["structuredContent"]["evidence"][0]["text"]
            marker = cmd[4] / "intent"
            marker.touch()
            assert "error" in call("alpha")
            marker.unlink()
            assert "result" in call("alpha")
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)


def test_overlapping_imports_and_concurrent_readers(store):
    _, cli, _ = store

    def operation(i):
        if i % 3 == 0:
            return cli("open", "1")
        if i % 3 == 1:
            return cli("memo", "seal", "--json", "-", data=json.dumps(dict(
                theta=f"{i:064x}", witnesses=[1], text="derived", result_kind="summary")))
        records = [dict(namespace="work", source="s", version=str(v), text=f"v{v}",
                        auto_parent=True, idempotency_key=str(v)) for v in (0, i)]
        return cli("import", "--jsonl", "-", data="\n".join(map(json.dumps, records)))

    with ThreadPoolExecutor(max_workers=6) as pool:
        assert all(pool.map(operation, range(24)))
    assert "revisions=10 " in cli("verify")


@pytest.mark.parametrize("name", ["partner-data", "Partner_Data", "companion", "CompanionCache"])
def test_sync_excludes_non_owner_paths(tmp_path, name):
    from shilu_sync.common import local
    with pytest.raises(ValueError):
        local(tmp_path / name, optional=True)
