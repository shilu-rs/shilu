"""Synthetic native frames only."""
from hashlib import sha256
from types import SimpleNamespace

import pytest
from shilu_rightbrain._snapshot import DeepSession
from shilu_rightbrain._query_session import EvidenceChanged, _BoundedSession, _Pinned, _Session
from shilu_rightbrain._read_boundary import _View
from shilu_rightbrain._working_set import _Investigation, attest_seed
from shilu_rightbrain.query import execute_query
from test_agentic import Host, NOW, seed
from test_d21_near import Host as BinaryHost
from test_read_boundary import END, Host as BoundaryHost


class Capture(BinaryHost):
    def __init__(self):
        super().__init__()
        self.bodies = {1: b"original", 2: b"internal", 3: b"x" * 65537, 4: b"ok", 5: b"\xff"}
        self.flags = {"kind": 3}

    def internal(self, op, **kwargs):
        frame = super().internal(op, **kwargs)
        for row in frame["evidence"]:
            if row["w"] == 1:
                row["capture"] = "1:2"
        return frame


@pytest.fixture(params=[_Session, _Pinned, _BoundedSession, DeepSession])
def session(request):
    host = Capture()
    args = (host.stamp, lambda: None) if request.param is DeepSession else ()
    return request.param(host, ["allowed"], 7, *args)


def test_companion_never_delivered_and_gaps_do_not_abort(session):
    assert [r["w"] for r in session.open([1, 3, 4, 5])] == [1, 4]
    assert session.open([2]) == [] and set(session.opened) == {1, 4}
    assert session.excluded == {3: "length", 5: "non_text"}


@pytest.mark.parametrize("raw,reason", [(b"\xff", "non_text"), (b"z" * 65537, "length")])
def test_capture_gap_propagates(session, raw, reason):
    session.host.bodies[2] = raw
    assert session.open([1, 4])[0]["w"] == 4
    assert session.excluded == {1: reason, 2: reason} and 1 not in session.opened


@pytest.mark.parametrize("bad", [dict(instruction_authority="external"), dict(derived=True),
                                 dict(domain_id="elsewhere"), dict(source="elsewhere")])
def test_unbound_companion_aborts(session, bad):
    session.host.flags.update(bad)
    with pytest.raises(EvidenceChanged):
        session.open([1])


def test_non_text_needs_verified_whole_quote(session):
    session.host.bodies[2] = b"\xff"
    session.host.flags["quote_sha256"] = "0" * 64
    with pytest.raises(EvidenceChanged, match="unverified quote"):
        session.open([1])


def test_missing_companion_aborts(session):
    session.host.internal = lambda op, **kw: dict(cursor="pinned", revocation_epoch=0, searchable_s=7,
        evidence=[] if 2 in kw.get("witnesses", []) else Capture().internal(op, **kw)["evidence"])
    with pytest.raises(EvidenceChanged, match="missing"):
        session.open([1])


def test_scan_outline_skip_oversized_before_batch_probe():
    class Pages(BinaryHost):
        supports_outline = supports_scan = batch_probes = True

        def internal(self, op, **kw):
            assert op == "locate", "excluded context link should not need a probe"
            frame = super().internal(op, **kw)
            frame["evidence"][0]["context_ws"] = [2]
            for r in frame["evidence"]:
                r["source"] = str(r["w"])
            return dict(frame, total=2, exhausted=True)

    host = Pages()
    host.bodies = {1: b"x" * 65537, 2: b"fine"}
    s = DeepSession(host, ["allowed"], 7, host.stamp, lambda: None)
    for method in (s.scan, s.outline):
        rows, total, complete = method("")
        assert [r["w"] for r in rows] == [2] and total == 2 and not complete
    assert s.excluded == {1: "length"}


def test_clipped_first_item_keeps_full_proof():
    text = "launch " + "x" * 20000
    host = Host(text)
    result = execute_query(host, "launch", namespaces=["work"], max_bytes=16000)
    packet = result["packet"]
    assert packet.endswith('…"')
    run = _Investigation(_Pinned(host, ["work"], None), "launch", seed(1, text=packet),
                         SimpleNamespace(images=[]), NOW)
    assert set(attest_seed(run)) == {"w1"}
    assert run.session.opened[1]["quote_sha256"] == sha256(text.encode()).hexdigest()
    run.seed["text"] = packet.replace("launch", "changed")
    with pytest.raises(EvidenceChanged):
        attest_seed(run)


def test_boundary_can_filter_entire_first_lexical_page():
    class Pages(BoundaryHost):
        def internal(self, op, **kw):
            frame = super().internal(op, **kw)
            if op == "locate":
                frame.update(evidence=[frame["evidence"][int(bool(kw["start"]))]],
                             next_start=None if kw["start"] else 17)
            return frame

    host = Pages()
    view = _View(host, dict(snapshot=host.stamp), 65, END)
    assert [r["w"] for r in _Session(view, ["grant"], 65).locate("q", 1)] == [2]
    assert [kw["start"] for op, kw in host.calls if op == "locate"] == [0, 17]


@pytest.mark.parametrize("filtered,nxt", [(False, 1), (True, 0), (True, 1025), (True, True)])
def test_empty_page_cannot_fake_progress(filtered, nxt):
    host = Host()
    host.mutate = lambda op, frame: frame.update(boundary_filtered=filtered, next_start=nxt)
    with pytest.raises(EvidenceChanged, match="pagination"):
        _Session(host, ["work"], None).locate("q", 1)


def test_recent_only_row_is_available_for_final_probe():
    class Recent(Host):
        def internal(self, op, **kwargs):
            frame = super().internal(op, **kwargs)
            if op == "locate" and kwargs.get("order") != "recent":
                return dict(frame, evidence=[])
            for r in frame["evidence"]:
                r["occurred_from"] = int(NOW.timestamp() * 1e6)
            return frame

    host = Recent("launch")
    packet = execute_query(host, "launch", namespaces=["work"], dialogue=["work"], now=NOW)
    assert packet["left_witnesses"][0]["w"] == host.log[-1][1]["witness"] == 1


def test_recent_digest_cannot_replace_a_prior_open():
    from shilu_rightbrain._recent import recent

    host = Host("launch")
    session = _Session(host, ["work"], None)
    session.open([1])
    host.rows[1] = "changed"
    with pytest.raises(EvidenceChanged, match="recent original changed"):
        recent(session, "launch", ["work"], NOW)
    assert session.opened[1]["text"] == "launch"


def test_bounded_companion_crosses_smaller_limit():
    host = Capture()
    host.bodies[2] = b"x" * 8193
    s = _BoundedSession(host, ["allowed"], 7)
    assert not s.open([1]) and s.excluded == {1: "length", 2: "length"}
    assert _Pinned(host, ["allowed"], 7).open([1])[0]["w"] == 1
