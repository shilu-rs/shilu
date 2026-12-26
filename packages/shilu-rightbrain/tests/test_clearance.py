"""Release regressions. Only disposable stores and scripted readers."""

from hashlib import sha256

import pytest
from shilu_rightbrain.query import EvidenceChanged, execute_query
from shilu_rightbrain.read_first import read_full
from test_agentic import Host, Native, NOW, read, seed
from test_query_switches import Window


@pytest.mark.parametrize("split", [0, 4093])
def test_private_middle_is_not_an_independent_capture(store, split):
    text = (
        "x" * split
        + "<PrIvAtE>"
        + "a " * 2350
        + "Orchid canary. "
        + "b " * 2400
        + "</private>"
    )
    store.run("clip", text, "--namespace", "work", "--source", "capture")
    packet = execute_query(
        Native(store), "canary", namespaces=["work"]
    )
    assert not packet["packet"] and not packet["left_witnesses"]


@pytest.mark.parametrize(
    "stamp", [None, [], ["root", True, 99], ["root", 2, 99.0], ["root", 0, 99]]
)
def test_initial_stamp_precedes_any_disclosure(stamp):
    h = Host("launch")
    h.epoch = 1 if stamp and stamp[1] is True else 2
    initial = dict(seed(1), snapshot=stamp)

    def never(*args):
        pytest.fail("unbound seed reached reader")

    with pytest.raises(EvidenceChanged):
        read(h, never, initial=initial)
    with pytest.raises(EvidenceChanged):
        read_full(
            h,
            reader=("system", "q"),
            seed=initial,
            call=never,
            namespaces=["work"],
            now=NOW,
        )


def test_default_final_probe_checks_prefix():
    host = Host("launch")

    def forge(op, frame):
        if op == "open" and host.log[-1][1].get("length") == 8:
            frame["evidence"][0].update(
                bytes_hex=b"forged".hex(), range_sha256=sha256(b"forged").hexdigest()
            )

    host.mutate = forge
    with pytest.raises(EvidenceChanged, match="final probe"):
        execute_query(host, "launch", namespaces=["work"])


@pytest.mark.parametrize("tag", ["session_tag", "topic_tag"])
def test_default_neighborhood_obeys_route(tag):
    result = execute_query(Window({tag: "a" * 64}), "launch", namespaces=["work"])
    assert result["trace"]["candidate_ws"] == [2, 1]


def test_native_link_can_cross_only_attested_layout_gap():
    class Layout(Window):
        def internal(self, op, **kw):
            frame = super().internal(op, **kw)
            if op == "locate":
                frame["evidence"][0]["context_ws"] = [1, 4]
            if kw.get("start") == 2:
                frame["evidence"] = [self.row(4, op, 0, 8)]
            return frame

    result = execute_query(
        Layout({}), "launch", namespaces=["work"]
    )
    assert set(result["trace"]["candidate_ws"]) == {1, 2, 4}


def test_default_dedup_keeps_repeated_native_coordinates(store):
    for source in ("one", "two"):
        store.run("clip", "Orchid launch", "--namespace", "work", "--source", source)
    result = execute_query(Native(store), "Orchid", namespaces=["work"])
    assert {r["w"] for r in result["left_witnesses"]} == {4, 5}


def test_layout_gap_requires_a_native_proof():
    from shilu_rightbrain._turn_window import adjacent

    rows = {1: {}, 3: {}}
    assert adjacent(rows, 1, 1) is None
    rows[3]["layout_after"] = 1
    assert adjacent(rows, 1, 1) == 3 and adjacent(rows, 3, -1) == 1


def test_packet_neighbors_respect_topic_even_without_turn_numbers():
    from shilu_rightbrain.packetizer import assemble_evidence_packet

    row = dict(
        w=1,
        text="launch",
        topic_tag="first",
        neighbors=[dict(w=2, text="unrelated", topic_tag="other")],
    )
    assert "unrelated" not in assemble_evidence_packet("launch", [row])["packet"]


def test_operator_does_not_dispatch_an_isolated_private_middle(store):
    from test_operators import runner

    store.run(
        "clip",
        "<private>" + "a" * 4300 + "canary" + "b" * 4300 + "</private>",
        "--namespace",
        "work",
        "--source",
        "private-capture",
    )
    row = Native(store).internal("open", witness=5, length=4096)["evidence"][0]
    assert "canary" in row["text"] and "private" not in row["text"]
    row.pop("capture", None)  # Caller metadata is not the basis for granting dispatch.
    row.update(session_id="s", occurred_from="2025-01-02")

    def never(*_):
        pytest.fail("private sibling sent to operator")

    result = runner(store, never).run([row], current_count=0)
    assert not result.calls and not result.sealed


def test_split_capture_limit_is_explicit_and_never_reveals_a_suffix(store):
    store.run(
        "clip", "x" * 65535 + " " + " canary", "--namespace", "work", "--source", "big"
    )
    result = execute_query(Native(store), "canary", namespaces=["work"])
    assert not result["packet"]
    assert "capture_limit" in result["trace"]["excluded"].values()


def clip(store, text, source="orchid"):
    store.run("clip", text, "--namespace", "work", "--source", source)


def run(host, query="Orchid", **options):
    return execute_query(host, query, namespaces=["work"], **options)


def test_final_probe_is_verified_even_if_whole_quote_hash_survives(store):
    clip(store, "Orchid statement.")

    class Corrupt(Native):
        def internal(self, op, **args):
            frame = super().internal(op, **args)
            if op == "open" and args.get("length") == 8:
                row = frame["evidence"][0]
                row["text"] = "X" * 8
                row["range_sha256"] = sha256(b"X" * 8).hexdigest()
            return frame

    with pytest.raises(EvidenceChanged, match="final probe"):
        run(Corrupt(store))


def test_no_private_term_can_escape_its_capture_or_erasure(store):
    clip(store, "<private>" + "hidden " * 75 + ". Orchid hidden.</private>")
    assert not run(Native(store))["packet"]
    assert not run(Native(store), "synthetic", max_bytes=1)["packet"]
    store.forget(2)
    assert not run(Native(store), "synthetic")["packet"]


def test_append_restart_is_bounded_and_requires_stable_host_authority(store):
    clip(store, "Orchid original.", "first")

    class Moving(Native):
        writes = 0
        def internal(self, op, **args):
            if op == "open" and not self.writes:
                self.writes += 1
                clip(store, "Orchid second.", "second")
            return super().internal(op, **args)
    host=Moving(store)
    result=run(host,binding=lambda:"store/domain/grant-1")
    assert result["trace"]["restarts"]==1 and "second" in result["text"]
    changed=iter(("grant-1","grant-2"))
    with pytest.raises(EvidenceChanged):
        run(Native(store),binding=lambda:next(changed))


def _capture_row(w, text, *, kind=1, capture="10:2", revision=7, source="s" * 64, derived=False):
    raw = text.encode()
    digest = sha256(raw).hexdigest()
    row = dict(
        w=w, kind=kind, derived=derived, instruction_authority="none", source=source, revision=revision, namespace="work",
        domain_id=None, offset=0, length=len(raw), total_bytes=len(raw),
        quote_sha256=digest, range_sha256=digest, text=text,
    )
    if capture is not None:
        row["capture"] = capture
    return row


class _CaptureHost:
    def __init__(self, rows):
        self.rows = {r["w"]: dict(r) for r in rows}

    def internal(self, op, **kw):
        assert op == "open"
        ids = kw.get("witnesses") or [kw["witness"]]
        return dict(
            cursor="head-1", revocation_epoch=0, searchable_s=10,
            evidence=[dict(self.rows[w]) for w in ids],
        )


def test_structured_primary_companion_capture_allowed_and_screened_for_privacy():
    from shilu_rightbrain._query_session import _Session

    ok_host = _CaptureHost([
        _capture_row(10, "Quarterly budget note", kind=1, capture="10:2"),
        _capture_row(11, '{"type":"doc","title":"budget"}', kind=3, capture=None),
    ])
    opened = _Session(ok_host, ["work"], None).open([10])
    assert [r["w"] for r in opened] == [10] and opened[0]["text"] == "Quarterly budget note"

    # Privacy screening must still inspect kind=3 sibling text and exclude the whole capture.
    priv_host = _CaptureHost([
        _capture_row(10, "Public prefix <pri", kind=1, capture="10:2"),
        _capture_row(11, "vate>secret</private>", kind=3, capture=None),
    ])
    sess = _Session(priv_host, ["work"], None)
    assert sess.open([10]) == [] and sess.excluded == {10: "private", 11: "private"}


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        dict(kind=3, capture="99:2"),          # mismatched capture id
        dict(kind=3, derived=True, capture=None),  # derived cannot act as primary companion
        dict(kind=3, revision=8, capture=None),    # different revision
        dict(kind=3, source="x" * 64, capture=None),  # different source
        dict(kind=1, capture=None),            # kind=1 sibling still requires matching capture
        dict(kind=2, capture=None),            # derived kind=2 rejected
    ],
)
def test_capture_rejects_unbound_or_forged_companion(bad_kwargs):
    from shilu_rightbrain._query_session import _Session

    host = _CaptureHost([
        _capture_row(10, "Primary text", kind=1, capture="10:2"),
        _capture_row(11, "Companion", **bad_kwargs),
    ])
    with pytest.raises(EvidenceChanged, match="unbound capture"):
        _Session(host, ["work"], None).open([10])
