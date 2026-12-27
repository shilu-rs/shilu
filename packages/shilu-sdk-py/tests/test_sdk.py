import ast
import copy
import json
import os
from pathlib import Path

import pytest

import shilu
from shilu import Answer, Evidence, Memory, ShiluError, adapters, resolve_binary

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT.parents[1] / "target/release/shilu"
SLOT = dict(subject="orchid", scope="team", key="release")
QUESTION = "When does Orchid launch?"


@pytest.fixture
def memory(tmp_path, monkeypatch):
    monkeypatch.setenv("SHILU_BINARY", str(BINARY))
    return Memory(tmp_path)


def test_quickstart(memory):
    m = memory
    r = m.ingest("Project Orchid launches Friday.", namespace="file", source="plan-a")
    a = m.read("When does Orchid launch?", reader=lambda q, evidence: "Friday")
    assert m.verify(a)
    assert isinstance(a, Answer) and isinstance(a.evidence[0], Evidence)
    assert a.citations == [r["witness"]] and a.text == "Friday"
    assert m.read(QUESTION).text == "Project Orchid launches Friday."
    assert m.verify_store()
    assert m.mcp_config()["args"][-2:] == ["serve", "--stdio"]
    assert m.mcp_config()["command"] == str(BINARY)


def test_tampering_and_empty(memory):
    assert not memory.verify(memory.read("missing"))
    memory.ingest("Orchid launches Friday.")
    a = memory.read(QUESTION)
    for attr, value in (("quote_sha256", "0" * 64), ("text", "Monday"), ("w", 99)):
        bad = copy.deepcopy(a)
        setattr(bad.evidence[0], attr, value)
        assert not memory.verify(bad)
    a.citations.clear()
    assert not memory.verify(a)
    assert memory.verify_store()


def test_reader_selects_only_bound_citations(memory):
    r = memory.ingest("Orchid Friday")
    memory.ingest("Orchid notes")
    result = memory.read("Orchid", reader=lambda q, e: {"answer": "Fri", "citations": [r["witness"]]})
    assert memory.verify(result) and len(result.evidence) == 1
    with pytest.raises(ValueError):
        memory.read("Orchid", reader=lambda q, e: {"text": "no", "citations": [999]})


def test_forget_after_reopen_and_multi_witness(memory, tmp_path):
    r = memory.ingest("Orchid " + "兰" * 2100, source="long")
    a = memory.read("Orchid")
    assert memory.verify(a) and len(a.evidence[0].text.encode()) > 2048
    tag = r["logical"]
    p = memory.forget_preview(tag)
    assert p["target_count"] == 1 and len(r["witness_ids"]) == 2
    with pytest.raises(ValueError):
        memory.forget_confirm(tag, "0" * 64)
    assert memory.verify(a)
    receipt = Memory(tmp_path).forget_confirm(tag, p["plan"])
    assert receipt["bytes_decryptable"] == 0 and receipt["witnesses"] == r["witness_ids"]
    assert not memory.verify(a) and memory.verify_store()


def test_supersede_then_erase_does_not_resurrect(memory):
    a = memory.remember("Friday", **SLOT)
    b = memory.ingest("Monday", source="plan-b")
    memory.remember(witness=b["witness"], op="SUPERSEDE", target=a["action"], **SLOT)
    assert [e["text"] for e in memory.resolve(**SLOT)["evidence"]] == ["Monday"]
    p = memory.forget_preview(b["logical"])
    memory.forget_confirm(b["logical"], p["plan"])
    state = memory.resolve(**SLOT)
    assert state["unknown_after_erasure"] and state["evidence"] == []


def test_scope(memory, tmp_path):
    r = memory.remember("Orchid", **SLOT)
    assert memory.resolve(**{**SLOT, "scope": "other"})["evidence"] == []
    narrow = Memory(tmp_path, allow=["file"])
    assert narrow.open(r["witness"])["evidence"] == []
    assert not narrow.verify(memory.read("Orchid"))
    assert narrow.locate("Orchid")["evidence"] == []
    with pytest.raises(ShiluError):
        narrow.ingest("hello", namespace="clip")
    with pytest.raises(ShiluError):
        narrow.forget_preview(r["logical"])


def test_binary_order(tmp_path, monkeypatch):
    monkeypatch.setattr(shilu, "__file__", str(tmp_path / "__init__.py"))
    name = "shilu.exe" if os.name == "nt" else "shilu"
    path, env, bundle, explicit = [tmp_path / d / name for d in ("path", "env", "_bin", "explicit")]
    for item in (path, env, bundle, explicit):
        item.parent.mkdir()
        item.touch(mode=0o755)
    monkeypatch.setenv("PATH", str(path.parent))
    monkeypatch.setenv("SHILU_BINARY", str(env))
    assert resolve_binary(explicit) == str(explicit)
    assert resolve_binary() == str(bundle)
    bundle.unlink()
    assert resolve_binary() == str(env)
    monkeypatch.delenv("SHILU_BINARY")
    assert resolve_binary() == str(path)


def test_no_sqlite_import():
    for src in (ROOT / "src").rglob("*.py"):
        for node in ast.walk(ast.parse(src.read_text())):
            if isinstance(node, ast.Import):
                assert all(alias.name.split(".")[0] != "sqlite3" for alias in node.names)
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] != "sqlite3"


def test_adapters():
    for factory, response in (
        (adapters.openai_reader, {"choices": [{"message": {"content": "ok"}}]}),
        (adapters.ollama_reader, {"message": {"content": "ok"}}),
        (adapters.anthropic_reader, {"content": [{"text": "ok"}]}),
        (adapters.gemini_reader, {"text": "ok"}),
    ):
        reader = factory(lambda **kwargs: response, model="offline-stub")
        assert reader("test", []) == "ok"
    for tools in (adapters.langgraph_tools, adapters.openai_tools, adapters.anthropic_tools):
        assert len(json.loads(json.dumps(tools()))) == 3


def test_revisions_stale_plan_and_paged_scan(memory):
    first = memory.ingest("Orchid " + "a" * (4096 * 20), source="same")
    old = memory.forget_preview(first["logical"])
    second = memory.ingest("Orchid second", source="same")
    assert first["logical"] == second["logical"]
    with pytest.raises(ValueError):
        memory.forget_confirm(first["logical"], old["plan"])
    current = memory.forget_preview(first["logical"])
    assert current["target_count"] == 2
    proof = memory.forget_confirm(first["logical"], current["plan"])
    assert proof["witnesses"] == first["witness_ids"] + second["witness_ids"]


def test_incomplete_post_erasure_proof_is_not_success(memory, monkeypatch):
    tag = memory.ingest("Orchid")["logical"]
    plan = memory.forget_preview(tag)["plan"]
    native_open = memory.open
    monkeypatch.setattr(memory, "open", lambda *a, **kw: dict(native_open(*a, **kw),
                                                              body_bytes_decrypted=1))
    with pytest.raises(ShiluError, match="Erasure committed but proof incomplete"):
        memory.forget_confirm(tag, plan)


@pytest.mark.parametrize("change", ["superseded", "conflict", "erased"])
def test_receipt_lifecycle(memory, tmp_path, change):
    first = memory.remember("Approved", **SLOT)
    receipt = memory.issue_receipt("Ship", premises=[SLOT])
    assert memory.check_receipt(dict(receipt, conclusion="altered"))["status"] == "UNVERIFIABLE"
    assert Memory(tmp_path, allow=["file"]).check_receipt(receipt)["status"] == "UNVERIFIABLE"
    other = memory.ingest("Paused")
    assert memory.check_receipt(json.loads(json.dumps(receipt))) == dict(
        status="VALID", reusable=True, conclusion="Ship", reasons=[])
    if change == "erased":
        tag = first["logical"]
        memory.forget_confirm(tag, memory.forget_preview(tag)["plan"])
    elif change == "conflict":
        memory.remember("Paused", **SLOT)
    else:
        memory.remember(witness=other["witness"], op="SUPERSEDE", target=first["action"], **SLOT)
    result = memory.check_receipt(receipt)
    assert result["status"] == "INVALIDATED" and not result["reusable"] and result["conclusion"] is None
    reason, = result["reasons"]
    assert reason["kind"] == "premise_" + change and reason["old_w"] == first["witness"]
    if change == "superseded":
        assert reason["new_text"] == "Paused" and reason["new_w"] == other["witness"]
