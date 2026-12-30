"""No revoked original can enter an investigation or a model-facing tool delta."""
import json
from pathlib import Path
import subprocess

import pytest

from shilu_rightbrain._query_session import _Session, _Pinned, EvidenceChanged
from shilu_rightbrain._snapshot import DeepSession
from shilu_rightbrain._working_set import _Investigation, _Media, directory
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.packetizer import assemble_evidence_packet
from shilu_rightbrain.query import execute_query
from test_agentic import Host, seed

SECRET = "quarantined cobalt message"


def investigation(session):
    return _Investigation(session, "cobalt", seed(), _Media(None, None, 0, ()), None)


def search(run):
    run.steps.append(run.move(dict(op="search", query="cobalt")))
    return directory(run, 24576)


@pytest.mark.parametrize("flag", ["parent_revoked", "parent_erased", "revoked", "erased",
                                  "head_erased", "unknown_after_erasure"])
@pytest.mark.parametrize("value", [True, "false", None])
def test_tool_turn_never_caches_or_previews_flagged_body(flag, value):
    host = Host(SECRET + " x" * 9000)
    def mark(op, frame):
        if op == "open":
            for row in frame["evidence"]:
                row[flag] = value
    host.mutate = mark
    session = _Pinned(host, ["work"], None)
    run = investigation(session)
    state = search(run)
    assert state["evidence"] == [] and run.fresh == []
    assert 1 not in session.opened and "w1" not in run.items
    assert not run.exposed and not run.expanded
    assert SECRET not in json.dumps(state)
    deep = DeepSession(host, ["work"], None, session.stamp, lambda: None)
    with pytest.raises(EvidenceChanged, match="erasure"):
        deep.originals([1])
    assert not deep.records and not deep.opened


def test_changed_cache_cannot_replay_expanded_view():
    session = _Pinned(Host(SECRET), ["work"], None)
    run = investigation(session)
    assert run.open([1]) == ["w1"]
    run.steps.append(run.move(dict(op="open", ids=["w1"])))
    session.opened[1]["parent_erased"] = True
    with pytest.raises(EvidenceChanged):
        directory(run, 24576)
    assert not run.exposed


def command(binary, tmp_path):
    db, trust = tmp_path / "db", tmp_path / "trust"
    def call(*args, data=""):
        cmd = [binary, "--db", db, "--trust", trust, "--allow=file,session", *args]
        return subprocess.run(cmd, text=True, input=data, check=True, capture_output=True).stdout
    call("init")
    return call, db, trust


def ingest(call, *records):
    data = "\n".join(map(json.dumps, records))
    return json.loads(call("import", "--jsonl", "-", data=data))["witness_ids"]


def record(source, text, **meta):
    return dict(namespace="file", source=source, text=text, private_meta=meta)


def test_native_erasure_blocks_child_at_every_body_boundary(binary, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "shilu-collectors/src"))
    from shilu_collectors.__main__ import convert

    call, db, trust = command(binary, tmp_path)
    assert ingest(call, record("origin", "original ruling")) == [1]
    source = json.loads(call("open", "1"))["evidence"][0]["source"]
    path = tmp_path / "mail.json"
    path.write_text(json.dumps(dict(body=SECRET, parent_wid=1, parent_source=source, forward_origin="direct")))
    (child,), report = convert("email", path.resolve())
    assert not report["gaps"]
    assert ingest(call, child, record("other", "cobalt live control"),
                  record("next", "cobalt third generation", parent_wid=2),
                  record("note", "cobalt source only", parent_source="origin")) == [2, 3, 4, 5]
    with NativeReader(binary, db, trust, ["file"]) as host:
        s = _Session(host, ["file"], None)
        live = s.open([2, 4, 5])
        assert len(live) == 3
        assert live[0]["parent_wid"] == live[2]["parent_wid"] == 1
        assert live[0]["parent_source"] == source
        assert "unverified relay" in assemble_evidence_packet("cobalt", live)["packet"]
        assert SECRET in json.dumps(search(investigation(_Pinned(host, ["file"], None))))
        epoch = s.stamp[1]
    plan = json.loads(call("forget", "--witness", "1", "--format", "json"))
    call("forget", "--witness", "1", "--expected", plan["plan"])
    with NativeReader(binary, db, trust, ["file"]) as host:
        frame = host.internal("open", witnesses=[2, 4, 5])
        assert frame["revocation_epoch"] > epoch
        assert [r["w"] for r in frame["evidence"]] == [2, 4, 5]
        assert all(row["parent_revoked"] is True for row in frame["evidence"])
        assert not assemble_evidence_packet("cobalt", frame["evidence"])["packet"]
        located = host.internal("locate", query="cobalt")
        result = execute_query(host, "cobalt", namespaces=["file"], max_rounds=1)
        assert result["unknown_after_erasure"] and "live control" in result["packet"]
        run = investigation(_Pinned(host, ["file"], None))
        state = search(run)
        assert [r["id"] for r in state["evidence"]] == ["w3"]
        assert set(run.session.opened) == {3}
        for value in [frame, located, result, state, run.items, run.exposed]:
            assert all(s not in json.dumps(value) for s in (SECRET, "third generation", "source only"))


def test_bad_link_is_never_a_grant_or_a_direct_claim(binary, tmp_path):
    call, db, trust = command(binary, tmp_path)
    other = dict(record("foreign", "not visible"), namespace="session")
    rows = [record("first", "safe"), other]
    for n, link in enumerate([dict(parent_wid=True), dict(parent_wid=2), dict(parent_wid=5),
                              dict(parent_wid=1, parent_source="wrong"), dict(parent_source="absent")]):
        rows.append(record(str(n), SECRET, **link))
    rows.append(record("free", "unverified copy", forward_origin="1"))
    ingest(call, *rows)
    with NativeReader(binary, db, trust, ["file"]) as host:
        s = _Session(host, ["file"], None)
        assert s.open([3, 4, 5, 6, 7]) == []
        copy, = s.open([8])
        assert "parent_wid" not in copy and "unverified relay" in assemble_evidence_packet("", [copy])["packet"]


def test_cached_relay_rechecks_pinned_epoch_before_tool_turn():
    host = Host("parent", SECRET)
    def link(op, frame):
        for row in frame["evidence"]:
            if row["w"] == 2:
                row.update(parent_wid=1, parent_source="folder")
    host.mutate = link
    run = investigation(_Pinned(host, ["work"], None))
    assert run.open([2]) == ["w2"]
    run.steps = [{"op": "search"}, run.move(dict(op="open", ids=["w2"]))]
    host.epoch += 1
    with pytest.raises(EvidenceChanged, match="snapshot"):
        directory(run, 24576)
    assert not run.exposed


def test_disclosure_blocks_invalid_private_flags_including_ranges(binary, tmp_path):
    call, db, trust = command(binary, tmp_path)
    keys = ("parent_revoked", "parent_erased", "revoked", "erased", "head_erased", "unknown_after_erasure")
    ids = ingest(call, *(record(k, SECRET + k, **{k: None}) for k in keys))
    for w in ids:
        raw = json.loads(call("open", str(w)))["evidence"][0]
        assert raw[keys[w - 1]] is True and not raw.get("text") and "bytes_hex" not in raw
    assert SECRET not in call("locate", "cobalt")
    with NativeReader(binary, db, trust, ["file"]) as host:
        assert _Session(host, ["file"], None).open(ids) == []
        with pytest.raises(EvidenceChanged):
            host.internal("open", ranges=[dict(w=1, offset=0, length=6)])


def test_child_only_memo_cannot_reintroduce_a_revoked_relay(binary, tmp_path):
    call, _, _ = command(binary, tmp_path)
    ingest(call, record("parent", "first"), record("child", SECRET, parent_wid=1))
    note = json.dumps(dict(theta="ab" * 32, result_kind="note", witnesses=[2], text=SECRET))
    memo_id = str(json.loads(call("memo", "seal", "--json", "-", data=note))["memo_id"])
    assert SECRET in call("view") and SECRET in call("memo", "unseal", "--memo-id", memo_id)
    assert json.loads(call("memo", "reindex"))["indexed"] == 1
    plan = json.loads(call("forget", "--witness", "1", "--format", "json"))
    call("forget", "--witness", "1", "--expected", plan["plan"])
    assert SECRET not in call("view")
    assert json.loads(call("memo", "reindex"))["indexed"] == 0
    with pytest.raises(subprocess.CalledProcessError):
        call("memo", "unseal", "--memo-id", memo_id)
    with pytest.raises(subprocess.CalledProcessError):
        call("memo", "seal", "--json", "-", data=note)
    call("verify")


def test_supplied_tombstone_blocks_typed_descendants_not_forward_strings():
    rows = [dict(w=1, revoked=True), dict(w=3, parent_wid=2, text=SECRET),
            dict(w=2, parent_wid=1, text=SECRET), dict(w=4, forward_origin="1", text="free reference")]
    result = assemble_evidence_packet("cobalt", rows, [dict(text=SECRET, supporting_ws=[3])])
    assert SECRET not in str(result) and "unverified relay" in result["packet"]
    assert [row["w"] for row in result["witnesses"]] == [4]
