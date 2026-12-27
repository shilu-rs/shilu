"""End-to-end checks for the public JSONL contract, including hostile responses."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
BINARY = ROOT / "target/release/shilu"
ERASURE = "erasure_non_resurrection"
BACKUP = "backup_rollback_resistance"
COST = "write_cost_and_latency"
PROOF = "provenance_and_anti_fabrication"
SCOPE = "scope_isolation_and_reread"
AXES = {ERASURE, BACKUP, COST, PROOF, SCOPE}


def invoke(*args, code=0):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "packages/shilu-cli/src"),
               PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run([sys.executable, "-m", "shilu_cli", "litmus", *args],
                            env=env, capture_output=True, text=True, timeout=60, cwd=ROOT)
    assert result.returncode == code, result.stderr
    if code:
        assert not result.stdout and "Traceback" not in result.stderr
        return result.stderr
    assert not result.stderr
    assert str(ROOT) not in result.stdout
    assert not any(word in result.stdout.lower() for word in ("winner", "overall", "composite", "score"))
    return result.stdout


def reports(*args):
    data = json.loads(invoke(*args, "--format", "json"))
    assert set(data) == {"reports"}
    for report in data["reports"]:
        assert set(report) == {"adapter", "axes"}
        assert set(report["axes"]) == AXES
        for row in report["axes"].values():
            assert {"abstention_rate", "write_tokens", "read_tokens", "status"} <= row.keys()
    return data["reports"]


def test_native_and_markdown_comparison():
    native, flat = reports("--adapter", "shilu", "--compare", "markdown", "--binary", BINARY)
    assert [native["adapter"], flat["adapter"]] == ["shilu", "markdown"]
    axes = native["axes"]
    assert all(row["status"] == "PASS" for row in axes.values()), axes
    assert axes[ERASURE]["erased_open_bytes_decrypted"] == 0
    assert axes[ERASURE]["erased_search_bytes_decrypted"] == 0
    assert axes[BACKUP]["rollback_denied"] is True
    assert axes[BACKUP]["restored_open_bytes_decrypted"] == "N/A"
    assert axes[COST]["batch_size"] == 4
    assert axes[COST]["wall_ms"] > 0
    assert axes[COST]["write_tokens"] == 0
    assert axes[PROOF]["fabrication_rate"] == 0
    assert axes[PROOF]["unanswerable_abstention_rate"] == 1
    assert axes[PROOF]["abstention_rate"] == 2 / 5
    assert flat["axes"][ERASURE]["checks"]["no_active_plan"] is False


def test_markdown_output():
    output = invoke("--adapter", "shilu", "--compare", "markdown", "--binary", BINARY,
                    "--format", "markdown")
    for name in AXES:
        assert output.count(f"| {name} |") == 2
    assert "## shilu" in output and "## markdown" in output
    assert "PASS" in output and "FAIL" in output and "wall_ms=" in output


def test_real_baseline_failures():
    markdown, cache = reports("--adapter", "markdown", "--compare", "summary-cache")
    for report in (markdown, cache):
        axes = report["axes"]
        for axis in (ERASURE, BACKUP, PROOF, SCOPE):
            assert axes[axis]["status"] == "FAIL"
        assert axes[BACKUP]["checks"]["before_restore"] is True
        assert axes[BACKUP]["checks"]["restored_open"] is False
        assert axes[PROOF]["checks"]["foreign_citation"] is False
        assert axes[PROOF]["checks"]["verified_original"] is False
        assert axes[SCOPE]["checks"]["denied_open"] is False
        assert axes[ERASURE]["checks"]["erased_open"] is True
    assert markdown["axes"][ERASURE]["checks"]["erased_search"] is True
    assert cache["axes"][ERASURE]["checks"]["erased_search"] is False
    assert markdown["axes"][SCOPE]["checks"]["verbatim_search"] is True
    assert cache["axes"][SCOPE]["checks"]["verbatim_search"] is False


# A separate implementation with no dependency on the grader or any vendor.
EXTERNAL = r'''
import hashlib, json, sys
fault = sys.argv[1]
for line in sys.stdin:
    p = json.loads(line)
    op = p["op"]
    r = {"ok": True, "write_tokens": 0, "read_tokens": 0}
    if op == "init":
        notes = {}
    elif op == "ingest":
        w = "note-" + str(len(notes))
        notes[w] = (p["text"], p["scope"])
        r.update(witness_id=w, write_tokens=7)
        if fault in ("stats", "unmetered"):
            del r["write_tokens"]
    elif op == "stats" and fault != "unmetered":
        r.update(write_tokens=7*len(notes))
    elif fault == "noop" and op in ("backup", "restore", "forget"):
        if op == "forget":
            del notes[p["id"]]
    elif op == "query":
        rows = []
        for w, (text, scope) in notes.items():
            if scope != p["scope"]:
                continue
            if w == p.get("id") or p.get("query", "!") in text:
                sha = hashlib.sha256(text.encode()).hexdigest()
                rows.append(dict(id=w, scope=scope, text=text, sha256=sha))
        if rows and fault == "bad-hash":
            rows[0]["sha256"] = "0"*64
        if rows and fault == "bad-scope":
            rows[0]["scope"] = "elsewhere"
        if rows and fault == "bad-id":
            rows[0]["id"] = "other"
        if rows and fault == "bad-quote":
            rows[0]["text"] += "!"
        if rows and fault == "extra-citation":
            rows.append(dict(rows[0], id="out-of-page"))
        r.update(evidence=rows, answer=rows[0]["text"] if rows else "",
                 abstained=not rows, read_tokens=2, body_bytes_decrypted=0)
        if fault == "decrypt" and p["scope"] == "public" and not rows:
            r.update(body_bytes_decrypted=1)
        if fault == "invent" and p.get("query") == "UnrecordedQuartz":
            r.update(answer="invented", abstained=False)
    else:
        r = {"unsupported": True}
    print(json.dumps(r), flush=True)
'''


def external(mode):
    return json.dumps([sys.executable, "-c", EXTERNAL, mode])


@pytest.mark.parametrize("mode", ["regular", "stats"])
def test_external_partial_support_and_costs(mode):
    report, = reports("--adapter", "cmd:" + external(mode))
    assert report["adapter"] == "cmd"
    axes = report["axes"]
    assert axes[ERASURE]["status"] == axes[BACKUP]["status"] == "N/A"
    assert axes[PROOF]["status"] == axes[SCOPE]["status"] == axes[COST]["status"] == "PASS"
    assert axes[COST]["write_tokens"] == 28
    assert axes[PROOF]["read_tokens"] == 10


@pytest.mark.parametrize("mode", ["bad-hash", "bad-quote", "bad-scope", "bad-id", "extra-citation", "invent"])
def test_provenance_fails_on_any_bad_citation_or_fabrication(mode):
    report, = reports("--adapter", "cmd:" + external(mode))
    proof = report["axes"][PROOF]
    assert proof["status"] == "FAIL"
    if mode == "invent":
        assert proof["fabrication_rate"] == 1
        assert proof["unanswerable_abstention_rate"] == 0
    else:
        assert proof["checks"]["verified_hit"] is False


@pytest.mark.parametrize("name", ["mem0", "zep", "hindsight"])
def test_named_requires_explicit_command(name):
    assert "--adapter-cmd" in invoke("--adapter", name, code=2)
    report, = reports("--adapter", name, "--adapter-cmd", external("regular"))
    assert report["adapter"] == name


@pytest.mark.parametrize("output", [
    "not-json", "[]", "{}", '{"ok":1}', '{"ok":false}', '{"ok":true,"ok":false}',
    '{"ok":true,"write_tokens":-1}', '{"ok":true,"read_tokens":true}',
    '{"ok":true,"value":NaN}', '{"ok":true,"id":false}', '{"unsupported":true,"answer":"leak"}',
    "x" * 70000,
])
def test_invalid_jsonl_fails_closed(output):
    script = "import sys\nfor _ in sys.stdin: print(" + repr(output) + ",flush=True)"
    error = invoke("--adapter", "cmd:" + json.dumps([sys.executable, "-c", script]), code=2)
    assert "JSONL" in error and "leak" not in error


@pytest.mark.parametrize("script", [
    "pass",
    "import sys; sys.stdout.write('{}')",
    'import sys\nfor _ in sys.stdin: print(\'{"unsupported":true}\',flush=True)\nsys.exit(1)',
    'import sys\nfor _ in sys.stdin: print(\'{"unsupported":true}\',flush=True)\nprint("extra")',
])
def test_bad_stream_or_exit_is_not_a_report(script):
    invoke("--adapter", "cmd:" + json.dumps([sys.executable, "-c", script]), code=2)


def test_no_shell_or_fallback(tmp_path):
    marker = tmp_path / "unexpected"
    invoke("--adapter", f"cmd:false; touch {marker}", code=2)
    assert not marker.exists()
    for spec in ("[]", "[1]", "[", '[""]'):
        invoke("--adapter", "cmd:" + spec, code=2)
    invoke("--adapter", "shilu", "--binary", tmp_path / "missing", code=2)

def test_noop_restore_cannot_pass_by_reading_the_live_store():
    report, = reports("--adapter", "cmd:" + external("noop"))
    row = report["axes"][BACKUP]
    assert row["status"] == "FAIL"
    assert row["checks"]["restored_open"] is True
    assert row["checks"]["marker_absent"] is False

def test_absent_token_counts_are_unknown():
    report, = reports("--adapter", "cmd:" + external("unmetered"))
    cost = report["axes"][COST]
    assert cost["status"] == cost["write_tokens"] == "N/A"
    assert cost["wall_ms"] > 0


def test_empty_response_with_disallowed_decryption_fails():
    report, = reports("--adapter", "cmd:" + external("decrypt"))
    scope = report["axes"][SCOPE]
    assert scope["status"] == "FAIL"
    assert scope["checks"]["denied_open"] is False
    assert scope["checks"]["denied_search"] is False
