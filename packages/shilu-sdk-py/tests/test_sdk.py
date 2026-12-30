import ast
import copy
import json
import os
from pathlib import Path

import pytest

import shilu
from shilu import Answer, Evidence, Memory, ShiluError, adapters, resolve_binary

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("SHILU_TEST_BINARY", ROOT.parents[1] / "target/release/shilu"))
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
    a = memory.confirm("Friday", **SLOT)
    b = memory.ingest("Monday", source="plan-b")
    memory.confirm(witness=b["witness"], op="SUPERSEDE", target=a["action"], **SLOT)
    assert [e["text"] for e in memory.resolve(**SLOT)["evidence"]] == ["Monday"]
    p = memory.forget_preview(b["logical"])
    memory.forget_confirm(b["logical"], p["plan"])
    state = memory.resolve(**SLOT)
    assert state["unknown_after_erasure"] and state["evidence"] == []


def test_scope(memory, tmp_path):
    r = memory.confirm("Orchid", **SLOT)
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
    first = memory.confirm("Approved", **SLOT)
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
        memory.confirm("Paused", **SLOT)
    else:
        memory.confirm(witness=other["witness"], op="SUPERSEDE", target=first["action"], **SLOT)
    result = memory.check_receipt(receipt)
    assert result["status"] == "INVALIDATED" and not result["reusable"] and result["conclusion"] is None
    reason, = result["reasons"]
    assert reason["kind"] == "premise_" + change and reason["old_w"] == first["witness"]
    if change == "superseded":
        assert reason["new_text"] == "Paused" and reason["new_w"] == other["witness"]


def test_withdrawn_conflict_requires_new_receipt(memory):
    memory.confirm("Approved", **SLOT)
    issued = memory.issue_receipt("Ship", [SLOT])
    conflict = memory.confirm("Hold", **SLOT)
    memory.confirm(witness=conflict["witness"], op="RETIRE", target=conflict["action"], **SLOT)
    result = memory.check_receipt(issued)
    assert result["status"] == "INVALIDATED" and result["conclusion"] is None
    assert result["reasons"][0]["kind"] == "premise_changed"
    assert shilu.check_exit(result) == 1
    assert memory.check_receipt(memory.issue_receipt("Reviewed", [SLOT]))["reusable"]


def test_chain(memory, tmp_path):
    import hashlib

    def bind(receipt, parents):
        data = dict(receipt_id=receipt["receipt_sha256"], receipt=receipt,
                    depends_on=[p["receipt_id"] for p in parents], action_kind=None,
                    parent_hashes={p["receipt_id"]: p["dependency_sha256"] for p in parents})
        wire = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return dict(data, dependency_sha256=hashlib.sha256(wire.encode()).hexdigest())

    other = dict(SLOT, key="other")
    memory.confirm("Approved", **SLOT)
    memory.confirm("OK", **other)
    root = bind(memory.issue_receipt("Ship", [SLOT]), [])
    leaf = bind(memory.issue_receipt("Execute", [other]), [root])
    records = [leaf, root]
    assert [r["conclusion"] for r in memory.validate_chain(records)] == ["Ship", "Execute"]
    assert memory.affected_receipts(records) == []
    with pytest.raises(ShiluError):
        memory.validate_chain([leaf])
    with pytest.raises(ShiluError):
        memory.validate_chain([root, dict(leaf, depends_on=[])])
    # Replace one version in the independent floor without moving the store.
    floor = tmp_path / "floor"
    mark = {k: root["receipt"][k] for k in ("head_seq", "head_root", "revocation_epoch")}
    pins = {r["receipt_id"]: r["dependency_sha256"] for r in records}
    pins[root["receipt_id"]] = "a" * 64
    floor.write_text(json.dumps(dict(mark, dependency_versions=pins)))
    parent, child = memory.validate_chain(records, watermark_path=floor)
    assert parent["status"] == "UNVERIFIABLE" and parent["conclusion"] is None
    assert child["status"] == "INVALIDATED" and child["reasons"] == [dict(kind="dependency_reissued")]
    memory.confirm("Paused", **SLOT)
    assert memory.check_receipt(leaf["receipt"])["reusable"]
    blocked = memory.affected_receipts(records)
    assert all(r["reasons"] == [dict(kind="premise_conflict")] for r in blocked)
    assert len(blocked) == 2 and all(not r["reusable"] and r["conclusion"] is None for r in blocked)
    floor = tmp_path / "floor"
    floor.write_text(json.dumps(dict(head_seq=1000, revocation_epoch=0, head_root="0" * 64)))
    assert memory.validate_chain(records, watermark_path=floor)[0]["reasons"][0]["kind"] == "waterline_rollback"


def test_exact_prefix_and_exit_contract(memory, tmp_path, monkeypatch):
    memory.confirm("Approved", **SLOT)
    receipt = memory.issue_receipt("Ship", [SLOT])
    memory.ingest("unrelated")
    floor = tmp_path / "floor"
    mark = {k: receipt[k] for k in ("head_seq", "head_root", "revocation_epoch")}
    floor.write_text(json.dumps(dict(mark, head_root="0" * 64)))
    result, = memory.validate_chain([receipt], watermark_path=floor)
    assert result["reasons"][0]["kind"] == "waterline_rollback"
    assert shilu.check_exit([result]) == 3
    assert shilu.check_exit(memory.check_receipt(receipt)) == 0
    assert shilu.check_exit(dict(status="MUST_REREAD", reusable=False)) == 1
    assert shilu.check_exit(dict(status="VALID", reusable=False)) == 3
    monkeypatch.setattr(memory, "_run", lambda *a, **kw: "PASS seq=1")
    assert shilu.check_exit(memory.check_receipt(receipt)) == 3


def test_malformed_verify_never_releases_conclusion(memory, monkeypatch):
    memory.confirm("Approved", **SLOT)
    receipt = memory.issue_receipt("Ship", [SLOT])
    run = memory._run
    for key in ("protocol", "head", "status", "reusable", "conclusion", "receipt_id",
                "root_causes", "reasons", "topological_depth"):
        for missing in (True, False):
            def malformed(*args, **kwargs):
                frame = json.loads(run(*args, **kwargs))
                row = frame if key in ("protocol", "head") else frame["result"]
                if missing:
                    del row[key]
                else:
                    row[key] = True if key in ("protocol", "topological_depth") else 0
                return json.dumps(frame)
            monkeypatch.setattr(memory, "_run", malformed)
            result = memory.check_receipt(receipt)
            assert result["status"] == "UNVERIFIABLE" and result["conclusion"] is None, key


def test_genesis_prefix(memory, tmp_path):
    floor = tmp_path / "initial"
    mark = dict(head_seq=0, head_root=memory._store()["root"], revocation_epoch=0)
    floor.write_text(json.dumps(mark))
    assert memory._chain_head(floor)[0] == 0
    memory.confirm("Approved", **SLOT)
    receipt = memory.issue_receipt("Ship", [SLOT])
    for n in range(3):
        assert memory.validate_chain([receipt], watermark_path=floor)[0]["reusable"]
        memory.ingest(str(n))
    floor.write_text(json.dumps(dict(mark, head_root="0"*64)))
    assert memory.validate_chain([receipt], watermark_path=floor)[0]["status"] == "UNVERIFIABLE"


def test_raw_wire_integer_tokens_and_evidence_types(memory, monkeypatch):
    raw = (ROOT.parent / "sdk-wire-1.0.json").read_bytes().decode()
    good = raw.replace('"action": 1.0', '"action": 1')
    for call in [lambda: memory.open(1), lambda: memory.locate("x"), lambda: memory.resolve(**SLOT)]:
        monkeypatch.setattr(memory, "_run", lambda *a, **kw: good)
        assert call()["evidence"][0]["text"] == "1.0"
        for bad in (raw, good.replace('"w": 1', '"w": true'), good.replace('"revision": 1', '"revision": 1e0'),
                    good.replace('"searchable_s": 1', '"searchable_s": true'),
                    good.replace('"revocation_epoch": 0', '"revocation_epoch": 0.0'),
                    good.replace('"length": 3', '"length": false'),
                    good.replace('"namespace": "clip"', '"namespace": 7')):
            monkeypatch.setattr(memory, "_run", lambda *a, **kw: bad)
            with pytest.raises(ShiluError):
                call()
    monkeypatch.setattr(memory, "_run", lambda *a, **kw: good)
    with pytest.raises(ShiluError):
        memory.open(True)


@pytest.mark.parametrize("command,field,value", [("verify", "protocol", "true"), ("verify", "protocol", "1.0"),
                                                   ("verify", "revocation_epoch", "false")])
def test_raw_wire_failures_block_receipt_reuse(memory, monkeypatch, command, field, value):
    memory.confirm("Approved", **SLOT)
    receipt = memory.issue_receipt("Ship", [SLOT])
    run = memory._run

    def mutate(name, *args, **kw):
        raw = run(name, *args, **kw)
        if name == command:
            original = 0 if field == "revocation_epoch" else 1
            token = f'"{field}":{original}'
            assert token in raw
            return raw.replace(token, f'"{field}":{value}')
        return raw

    monkeypatch.setattr(memory, "_run", mutate)
    result, = memory.validate_chain([receipt])
    assert shilu.check_exit(result) == 3 and result["conclusion"] is None


@pytest.mark.parametrize("target,token,replacement,code", json.loads((ROOT.parent / "sdk-wire-cases.json").read_bytes()))
def test_shared_raw_json(memory, tmp_path, monkeypatch, target, token, replacement, code):
    memory.confirm("1.0", **SLOT)
    receipt = memory.issue_receipt("Ship", [SLOT])
    floor = tmp_path / "floor"
    mark = {k: receipt[k] for k in ("head_seq", "head_root", "revocation_epoch")}
    run = memory._run

    def mutate(name, raw):
        if name != target:
            return raw
        assert token in raw
        return raw.replace(token, replacement, 1)

    floor.write_text(mutate("floor", json.dumps(mark, separators=(",", ":"))))
    monkeypatch.setattr(memory, "_run", lambda name, *a, **kw: mutate(name, run(name, *a, **kw)))
    result, = memory.validate_chain([receipt], watermark_path=floor)
    assert shilu.check_exit(result) == code
    assert result["conclusion"] == ("Ship" if code == 0 else None)


def test_long_locate_uses_cli_without_replacing_reader(memory):
    from unittest.mock import patch

    with memory as m:
        w = m.ingest("Orchid launches Friday.")["witness"]
        assert m.locate("Orchid")["evidence"][0]["w"] == w
        child, rpc_id = m._child, m._rpc_id
        # The kernel accepts at most 4096 raw query bytes. JSON escapes expand
        # this valid Unicode query beyond the stdio frame limit.
        query = "Orchid " + "兰花" * 520
        assert len(query.encode("utf-8")) <= 4096
        with patch.object(shilu.subprocess, "run", wraps=shilu.subprocess.run) as run:
            assert m.locate(query)["evidence"][0]["w"] == w
            run.assert_called_once()
            assert run.call_args.args[0][-3:] == ["locate", "--json", "-"]
            assert len(run.call_args.kwargs["input"].encode("utf-8")) > 6000
            assert json.loads(run.call_args.kwargs["input"])["query"] == query
            assert m._rpc_id == rpc_id
            assert m.locate("Friday")["evidence"][0]["w"] == w
            assert m._child is child and child.poll() is None and m._rpc_id == rpc_id + 1
            run.assert_called_once()


def test_over_kernel_limit_preserves_reader(memory):
    with memory as m:
        m.locate("Orchid")
        child, rpc_id = m._child, m._rpc_id
        with pytest.raises(ShiluError, match="candidate/query bounds"):
            m.locate("Orchid " * 900)
        assert m._rpc_id == rpc_id
        m.locate("Friday")
        assert m._child is child and m._rpc_id == rpc_id + 1


def test_persistent_reader_and_crash_recovery(memory):
    with memory as m:
        w = m.ingest("Orchid")["witness"]
        assert m._child is None
        assert m.locate("Orchid")["evidence"]
        child = m._child
        assert "--allow-write" not in child.args
        assert m.open(w)["evidence"] and m.collect("Orchid")["evidence"]
        assert m._child is child and m._rpc_id == 4
        child.kill()
        child.wait(timeout=5)
        assert m.open(w)["evidence"]
        replacement = m._child
        assert replacement is not child
        m.confirm("Monday", **SLOT)
        assert m.resolve(**SLOT)["evidence"][0]["text"] == "Monday"
        assert m._child is replacement
    assert replacement.poll() is not None
    m.close()


def test_compact_conflict_wire(memory, monkeypatch):
    case = json.loads((ROOT.parents[1] / "fixtures/v040_golden/wire_compact_conflict.json").read_bytes())
    frame = case["frame"]
    monkeypatch.setattr(memory, "_run", lambda *a, **kw: json.dumps(frame))
    assert memory.resolve(**case["request"]) == frame
    for mutation in case["reject_mutations"]:
        frame = copy.deepcopy(case["frame"])
        *path, key = mutation["pointer"].strip("/").split("/")
        obj = frame
        for k in path:
            obj = obj[int(k) if k.isdigit() else k]
        if mutation.get("remove"):
            del obj[key]
        else:
            obj[key] = mutation["replace"]
        with pytest.raises(ShiluError):
            memory.resolve(**case["request"])


def test_four_way_compact_conflict(memory):
    values = [str(i) + "x" * 300 for i in range(4)]
    for value in values:
        memory.confirm(value, valid_at=1, **SLOT)
    frame = memory.resolve(**SLOT, valid_at=1, budget=1200)
    assert frame["conflict"] and frame["reason"] == "blocked_by_policy_or_conflict"
    assert len(frame["evidence"]) == 4
    for row in frame["evidence"]:
        assert row["text"] == "" and "offset" not in row
        original, = memory.open(row["w"], cursor=frame["cursor"])["evidence"]
        assert original["quote_sha256"] == row["quote_sha256"] and original["text"] in values


def test_forget_only_opens_targets(memory, monkeypatch):
    memory.ingest("unrelated")
    r = memory.ingest("target")
    monkeypatch.setattr(memory, "locate", lambda *a, **kw: pytest.fail("store scan"))
    opened = []
    native = memory.open

    def track(w, **opts):
        opened.append(w)
        return native(w, **opts)

    monkeypatch.setattr(memory, "open", track)
    proof = memory.forget_confirm(r["logical"], memory.forget_preview(r["logical"])["plan"])
    assert opened == proof["witnesses"] == r["witness_ids"]


@pytest.mark.parametrize("patch", [
    {"key_location": {"kind": ""}}, {"prior_copies": "erased"}, {"erased_witness_ids": [True]},
    {"seq": 42}, {"epoch": 99}, {"journal": "bad"}, {"erased_units": 0},
])
def test_reject_inconsistent_erasure_receipts(memory, monkeypatch, patch):
    tag = memory.ingest("target")["logical"]
    preview = memory.forget_preview(tag)
    native = memory._run

    def mutate(command, *args, **kwargs):
        raw = native(command, *args, **kwargs)
        if command == "forget" and "--expected" in args:
            return json.dumps({**json.loads(raw), **patch})
        return raw

    monkeypatch.setattr(memory, "_run", mutate)
    with pytest.raises(ShiluError, match="committed but proof incomplete"):
        memory.forget_confirm(tag, preview["plan"])


def test_reader_reaped_on_collection(tmp_path):
    import gc
    m = Memory(tmp_path, binary=BINARY)
    m.locate("Orchid")
    child = m._child
    del m
    gc.collect()
    assert child.wait(timeout=3) == 0


def test_agent_default(memory):
    note = memory.remember("unconfirmed", **SLOT)
    assert (note["actor"], note["authority"], note["basis"]) == ("agent", 0, "agent_asserted")
    assert memory.confirm("confirmed", **SLOT)["authority"] == 1
    assert "agent_notes" in memory.diagnostics["capabilities"]


def test_external_key_receipt(memory, monkeypatch):
    tag = memory.ingest("target")["logical"]
    native = memory._run
    def future(command, *args, **kwargs):
        raw = native(command, *args, **kwargs)
        if command == "forget" and "--expected" in args:
            return json.dumps(dict(json.loads(raw), key_location={"kind": "external"}))
        return raw
    monkeypatch.setattr(memory, "_run", future)
    proof = memory.forget_confirm(tag, memory.forget_preview(tag)["plan"])
    assert proof["key_location"]["kind"] == "external"


def test_hot_directory_without_projection(memory, tmp_path):
    first = memory.ingest("v1 private text", source="same", observed_us=9)
    memory.ingest("v2", source="same", observed_us=11)
    memory.ingest("excluded", namespace="clip")
    memory.close()
    projection = tmp_path / "canonical.db.read"
    projection.rename(tmp_path / "held")
    opts = dict(revocation_epoch=0, namespaces=["file"])
    first_page = memory.changes_since(**opts, limit=1)
    row, = first_page["evidence"]
    assert row["w"] == first["witness"] and row["event"] == "added"
    assert row["byte_len"] == 15 and row["observed_us"] == 9 and "text" not in row
    second = memory.changes_since(**opts, start=first_page["next_start"], cursor=first_page["cursor"])
    latest, = second["evidence"]
    assert latest["event"] == "revised" and latest["revision"] == 2 and latest["anchor_links"]
    assert memory.changes_since(**opts, after_ts=2**53-1)["evidence"] == []
    assert memory.open(latest["w"], changes_since={"revocation_epoch": 0}, cursor=second["cursor"])["evidence"][0]["text"] == "v2"
    assert not projection.exists()
    with pytest.raises(ShiluError):
        memory.open(3, changes_since={"revocation_epoch": 0}, namespaces=["file"])
    memory.close()
    (tmp_path / "held").rename(projection)
    memory.forget_confirm(first["logical"], memory.forget_preview(first["logical"])["plan"])
    with pytest.raises(ShiluError):
        memory.changes_since(**opts)
    tombstones = memory.changes_since(revocation_epoch=1, after_seq=3)["evidence"]
    assert tombstones == [dict(event="revoked", seq=4, w=w) for w in [1, 2]]


def test_double_basis_scope(memory):
    memory.confirm("Friday", **SLOT)
    legacy = memory.issue_receipt("Go", [SLOT])
    scope = dict(namespaces=["file"], after_seq=0, waterline=legacy["head_seq"])
    receipt = memory.issue_receipt("Go", [SLOT], coverage_scope=scope)
    assert memory.check_receipt(receipt)["status"] == "VALID"
    for bad in [dict(scope, waterline=0), dict(scope, sources=["0"*64]), dict(scope, namespaces=["outside"])]:
        assert memory.check_receipt(legacy, coverage_scope=bad)["status"] == "UNVERIFIABLE"
    memory.ingest("out of scope", namespace="clip")
    assert memory.check_receipt(receipt)["status"] == "VALID"
    change = memory.ingest("unrelated words", namespace="file")
    assert memory.check_receipt(legacy)["status"] == "VALID"
    for result in [memory.check_receipt(receipt), memory.check_receipt(legacy, coverage_scope=scope)]:
        assert result["status"] == "MUST_REREAD" and result["conclusion"] is None
        assert result["reasons"][0]["coordinates"] == [dict(w=change["witness"], seq=change["committed_s"])]
    memory.confirm("Thursday", **SLOT)
    assert memory.check_receipt(receipt)["status"] == "INVALIDATED"


def test_delivery_exact_gap_and_denial(memory):
    ids = [memory.ingest("item " + str(i), source=str(i))["witness"] for i in range(10)]
    frame = memory._frame("open", witnesses=ids)
    sigma = frame["read_sigma"]
    assert sigma["requested"] == sigma["selected"] == ids
    assert sigma["delivered"] and set(ids) - set(sigma["delivered"]) == {r[0] for r in sigma["missing_ranges"]}
    assert sigma["missing_ranges"]
    denied = memory.open(1, namespaces=["clip"])["read_sigma"]
    assert denied["authorized"] == denied["delivered"] == []
    assert denied["missing_ranges"] == [[1, 0, None]]
    frame["evidence"].pop()
    with pytest.raises(ShiluError):
        shilu._delivery(frame)


def test_source_coverage_and_partial_range(memory):
    memory.confirm("Friday", **SLOT)
    memory.ingest("start", source="A")
    first = memory.changes_since(revocation_epoch=0, namespaces=["file"])
    scope = dict(namespaces=["file"], sources=[first["evidence"][0]["source"]], waterline=first["committed_s"])
    receipt = memory.issue_receipt("Go", [SLOT], coverage_scope=scope)
    memory.ingest("unrelated", source="B")
    assert memory.check_receipt(receipt)["status"] == "VALID"
    item = memory.ingest("x" * 4000, source="A")
    assert memory.check_receipt(receipt)["status"] == "MUST_REREAD"
    w = item["witness"]
    page = memory.open(w, length=4000, budget=2000)
    n = page["evidence"][0]["length"]
    assert 0 < n < 4000 and page["read_sigma"]["missing_ranges"] == [[w, n, 4000 - n]]
