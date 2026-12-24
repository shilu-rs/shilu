"""Offline CLI acceptance and failure reporting, using disposable stores only."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/litmus_10q.py"
BINARY = Path(os.environ.get("SHILU_TEST_BINARY", ROOT / "target/release/shilu")).absolute()
IDS = {"retry", "provenance", "scope_denial", "pagination", "conflict", "supersede_forget",
       "stale_head", "stale_digest", "memo_erasure", "mcp_stdio"}


def invoke(tmp_path, binary):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    result = subprocess.run(
        [sys.executable, "-B", "-I", str(SCRIPT), "--binary", str(binary)],
        cwd=tmp_path, capture_output=True, text=True, timeout=120,
        env={"HOME": str(tmp_path), "PATH": os.defpath, "TMPDIR": str(scratch)},
    )
    assert not result.stderr, result.stderr
    assert list(tmp_path.iterdir()) == [scratch] and not list(scratch.iterdir())
    report = json.loads(result.stdout)
    questions = report["questions"]
    assert len(questions) == 10 and {q["id"] for q in questions} == IDS
    assert all(q["question"] and q["status"] in {"PASS", "FAIL"} for q in questions)
    assert report["passed"] == sum(q["status"] == "PASS" for q in questions)
    assert str(tmp_path) not in result.stdout
    return result.returncode, report


@pytest.fixture(scope="module")
def native_run(tmp_path_factory):
    return invoke(tmp_path_factory.mktemp("litmus"), BINARY)


@pytest.mark.parametrize("question_id", sorted(IDS))
def test_native_question(native_run, question_id):
    _, report = native_run
    question, = [q for q in report["questions"] if q["id"] == question_id]
    assert question["status"] == "PASS", question


def test_offline_ten_questions(native_run):
    code, report = native_run
    assert code == 0 and report["status"] == "PASS" and report["passed"] == 10, report
    assert report["local_pin"] == {
        "binary_sha256": hashlib.sha256(BINARY.read_bytes()).hexdigest(),
        "script_sha256": hashlib.sha256(SCRIPT.read_bytes()).hexdigest(),
    }


def test_missing_binary_never_falls_back(tmp_path):
    code, report = invoke(tmp_path, tmp_path / "missing")
    assert code != 0 and report["status"] == "FAIL" and report["passed"] == 0
    assert report["local_pin"]["binary_sha256"] is None
    assert all(q["error"] == "cannot read binary" for q in report["questions"])


def test_resurrection_after_rebuild_fails_run_and_preserves_other_results(tmp_path, monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location("litmus", SCRIPT)
    litmus = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(litmus)
    roots = set()
    erased_reads = []

    class FaultyStore(litmus.Store):
        rebuilt = False

        def run(self, *args, **kwargs):
            if args == ("init",):
                roots.add(self.root)
                assert not list(Path(self.root).iterdir())
            output = super().run(*args, **kwargs)
            if args == ("index", "--rebuild"):
                self.rebuilt = True
            return output

        def read(self, op, **kwargs):
            frame = super().read(op, **kwargs)
            if op == "resolve" and frame["unknown_after_erasure"]:
                erased_reads.append(self.rebuilt)
                if self.rebuilt:
                    frame["evidence"] = super().read("open", witness=1)["evidence"]
            return frame

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(litmus, "Store", FaultyStore)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--binary", str(BINARY)])
    assert litmus.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert erased_reads == [False, True]
    assert report["status"] == "FAIL" and report["passed"] == 9
    failed = [q["id"] for q in report["questions"] if q["status"] == "FAIL"]
    assert failed == ["supersede_forget"]
    assert len(roots) == 10 and all(Path(root).parent == tmp_path for root in roots)
    assert not list(tmp_path.iterdir())
