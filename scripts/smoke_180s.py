#!/usr/bin/env python3
"""Offline end-to-end acceptance smoke for Station 2 Track C."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from bare_mcp_acceptance import Room

HERE = pathlib.Path(__file__).resolve().parents[1]
PKG = HERE / "packages" / "shilu-cli" / "src"
RB = HERE / "packages" / "shilu-rightbrain" / "src"


def cli(binary, db, trust, *args, input_text=None):
    result = subprocess.run([binary, "--db", str(db), "--trust", str(trust), "--allow", "file,clip,obsidian,session,decisions", *args], input=input_text, text=True, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return result.stdout


def request(url, method="GET", payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, method=method, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=5) as response:
        return response.status, response.read().decode()


def run(binary: str) -> float:
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="shilu-track-c-") as temp:
        root = pathlib.Path(temp).resolve()
        db, trust, home = root / "canonical.db", root / "trust", root / "home"
        vault = root / "vault"
        vault.mkdir()
        (vault / "note.md").write_text("---\ntags: [alpha, beta]\naliases: [A]\ndate: 2026-12-22\n---\nDecision: import the first-minute asset\nPreference: deterministic parsing\nSee [[other-note]].\n", encoding="utf-8")
        (vault / "other-note.md").write_text("# Linked evidence\n", encoding="utf-8")
        decisions = root / "DECISIONS.md"
        decisions.write_text("| id | decision | append-only | supersedes | date |\n|---|---|---|---|---|\n| D-SMOKE | keep evidence local | yes | | 2026-12-22 |\n", encoding="utf-8")
        session = root / "session.jsonl"
        session.write_text(json.dumps({"timestamp": "2026-12-22T01:02:03Z", "role": "user", "content": "synthetic session <private>omit</private> token=secret"}) + "\n", encoding="utf-8")
        for profile in (".claude", ".codex", ".cursor", ".config/opencode"):
            (home / profile).mkdir(parents=True)
        room = Room(home, pathlib.Path(binary).resolve(strict=True))
        result = json.loads(room.run([room.binary, "--db", db, "--trust", trust, "onboard",
                                     "--json", "--no-schedule", "--source", f"obsidian:{vault}",
                                     "--source", f"cursor:{session}", "--source", f"markdown:{decisions}"]))
        counts = result["sync"]["namespaces"]
        assert [counts[k]["imported"] for k in ("obsidian", "session", "file")] == [2, 1, 1]
        for host in (home / ".claude.json", home / ".codex/config.toml", home / ".cursor/mcp.json", home / ".config/opencode/opencode.json"):
            assert host.exists(), host
        located = json.loads(cli(binary, db, trust, "locate", "first-minute"))
        evidence = located.get("evidence", [])
        assert evidence and evidence[0].get("quote_sha256"), located
        witness = evidence[0]["w"]
        opened = json.loads(cli(binary, db, trust, "open", str(witness)))
        assert opened.get("evidence"), opened
        resolved = json.loads(cli(binary, db, trust, "resolve", "D-SMOKE"))
        assert isinstance(resolved, dict)
        mark = {"theta": "ba" * 32, "result_kind": "note", "text": "verified memo", "witnesses": [witness]}
        sealed = json.loads(cli(binary, db, trust, "memo", "seal", "--json", "-",input_text=json.dumps(mark)))
        assert sealed["derived"] and sealed["instruction_authority"]=="none"
        assert not (root / "MEMORY_VIEW").exists()
        # The source is not the logical tag, so obtain an exact logical tag from a tiny known import.
        clip = cli(binary, db, trust, "clip", "ERASE_ME_UNIQUE_7294", "--source", "smoke-erase")
        tag = clip.strip().split("logical=", 1)[1]
        preview = cli(binary, db, trust, "forget", "--logical", tag).strip().split()[-1].split("=", 1)[1]
        confirmed = cli(binary, db, trust, "forget", "--logical", tag, "--expected", preview)
        assert "".join(confirmed.split())
        cli(binary, db, trust, "verify")
        assert not json.loads(cli(binary, db, trust, "locate", "ERASE_ME_UNIQUE_7294")).get("evidence")
        # The separate UI is only distributed with the optional CLI.
        if not PKG.is_dir():
            return time.monotonic() - started
        proc = subprocess.Popen([sys.executable, "-m", "shilu_cli", "ui", "--allow", "file,clip,obsidian,session,decisions", "--binary", binary, "--db", str(db), "--trust", str(trust), "--port", "0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env={**os.environ, "PYTHONPATH": os.pathsep.join([str(PKG),str(RB)])})
        try:
            line = proc.stdout.readline().strip()
            info = json.loads(line)
            base = f"http://127.0.0.1:{info['port']}"
            assert request(base + "/")[0] == 200
            assert request(base + "/api/overview")[0] == 200
            status, data = request(base + "/api/view", "POST", {"query": "verified memo"}, {"Origin": base})
            assert status == 200 and json.loads(data)["items"][0]["proof"][0]["quote_sha256"] == evidence[0]["quote_sha256"]
            status, stream = request(base + "/api/events")
            assert status == 200 and "data:" in stream
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    return time.monotonic() - started


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    args = parser.parse_args()
    elapsed = run(args.binary)
    assert elapsed < 180, elapsed
    print(json.dumps({"status": "PASS", "elapsed_seconds": round(elapsed, 3)}))


if __name__ == "__main__":
    main()
