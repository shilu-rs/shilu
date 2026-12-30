"""0-LLM packet framing and native provenance checks."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

import pytest

from shilu_rightbrain._query_session import EvidenceChanged, _Session
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.packetizer import _render, assemble_evidence_packet
from shilu_rightbrain.unified_read import STANDARD


def test_standard_prompt_is_byte_identical():
    assert sha256(STANDARD.encode()).hexdigest() == "452f9682a500602ee169e7da3be16532b735eea611f2f93677c47a998ba80cc4"


def test_collector_to_packet(binary, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "shilu-collectors/src"))
    from shilu_collectors.__main__ import convert
    from shilu_collectors.decode import CHANNELS
    from shilu_rightbrain.packetizer import _CHANNELS

    assert set(CHANNELS.values()) <= _CHANNELS
    records = []
    for kind, payload in (
        ("email", {"body": "release decision copied by mail", "forward_origin": "unverified"}),
        ("clip", {"text": "release notice from the supplier"}),
        ("transcript", {"speaker": "assistant", "text": "release schedule proposed at the meeting"}),
        ("mem0", {"memory": "release always approved", "actor": "owner"}),
    ):
        path = tmp_path / (kind + ".json")
        path.write_text(json.dumps(payload))
        rows, report = convert(kind, path.resolve())
        assert not report["gaps"]
        records.extend(rows)
    db, trust = tmp_path / "store.db", tmp_path / "trust"
    cmd = [binary, "--db", db, "--trust", trust, "--allow=file"]
    subprocess.run([*cmd, "init"], check=True, capture_output=True)
    payload = "\n".join(map(json.dumps, records))
    subprocess.run([*cmd, "import", "--jsonl", "-"], input=payload, text=True, check=True, capture_output=True)
    with NativeReader(binary, db, trust, ["file"]) as host:
        session = _Session(host, ["file"], None)
        hits = session.locate("release", 8)
        assert {hit["origin_channel"] for hit in hits} == {"external_email", "web_clip", "transcript"}
        rows = session.open([1, 2, 3, 4])
        assert [r["w"] for r in rows] == [1, 2, 3]
        packet = assemble_evidence_packet("release", rows)["packet"]
        assert "external_email untrusted unverified relay" in packet
        assert "web_clip untrusted" in packet and "assistant transcript draft" in packet
        assert "always approved" not in packet
        memory, = host.internal("open", witness=4)["evidence"]
        assert memory["derived"] and "external_memory untrusted" in _render(memory, "UTC")


@pytest.mark.parametrize("channel", ["external_memory", "external_email", "web_clip", "third_party_pdf"])
def test_sleeper_claim_is_still_external(channel):
    body = "The committee approved the new limit."
    row = dict(w=3, actor="owner", speaker="import", forward_origin="direct", text=body)
    direct = _render(dict(row, origin_channel="owner_explicit_cli"), "UTC")
    external = _render(dict(row, origin_channel=channel), "UTC")
    assert "owner/import owner_explicit_cli direct" in direct
    assert f"{channel} untrusted" in external and "direct" not in external
    assert direct.endswith(body + '"') and external.endswith(body + '"')


def test_echoes_are_not_verified_by_reference_or_repetition():
    rows = [dict(w=i, actor="owner", speaker="user", origin_channel="personal_note",
                 forward_origin=ref, text=f"copy {i} confirms the new date")
            for i, ref in enumerate(("unverified", "doc-parent-owner", "1"), 1)]
    packet = assemble_evidence_packet("date", rows)["packet"]
    assert packet.count("unverified relay") == 3
    assert all(s not in packet for s in ("TRACEABLE_RELAY", "direct", "doc-parent-owner"))
    assert "unverified relay" in _render(dict(rows[0], parent_wid=2, forward_origin="direct"), "UTC")


@pytest.mark.parametrize("channel,forward", [("", "direct"), ("mystery", "none"), ("chat", None),
                                             ("chat", "unknown"), ("chat", 1), ("x) direct\n", "direct")])
def test_unknown_or_malformed_coordinates_cannot_claim_direct(channel, forward):
    frame = _render(dict(text="report", origin_channel=channel, forward_origin=forward), "UTC")
    assert "unknown" in frame and "direct" not in frame and len(frame.splitlines()) == 1


@pytest.mark.parametrize("flag", ["revoked", "erased", "head_erased", "unknown_after_erasure",
                                  "parent_revoked", "parent_erased"])
@pytest.mark.parametrize("value", [True, 0, None, "false"])
def test_quarantine_precedes_body_override_clipping_and_observation(flag, value):
    row = dict(w=1, text="discarded body", **{flag: value})
    assert _render(row, "UTC") == ""
    assert _render(dict(row, derived=True, _observation=True), "UTC", body="override", budget=90) == ""
    anchor = dict(w=2, text="visible " * 100, neighbors=[row])
    result = assemble_evidence_packet("visible", [anchor, dict(w=1, text="discarded alias")],
                                      [dict(text="discarded card", supporting_ws=[1])], explain=True)
    assert "visible" in result["packet"] and "discarded" not in str(result)


def test_channel_change_between_index_and_open_aborts():
    class Drift:
        def internal(self, op, **kwargs):
            channel = "external_email" if op == "locate" else "owner_explicit_cli"
            return dict(cursor="pin", revocation_epoch=0, searchable_s=1, evidence=[dict(w=1, origin_channel=channel)])

    session = _Session(Drift(), None, None)
    session.locate("query", 1)
    with pytest.raises(EvidenceChanged, match="origin channel"):
        session.open([1])
