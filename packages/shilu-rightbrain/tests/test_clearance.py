"""Release regressions. Only disposable stores and scripted readers."""

from hashlib import sha256

import pytest
from shilu_rightbrain.query import EvidenceChanged, execute_query
from shilu_rightbrain.read_first import read_full
from test_agentic import Host, Native, NOW, read, seed
from test_query_switches import Window


@pytest.mark.parametrize("split", [0, 4093])
@pytest.mark.parametrize("spans", [False, True])
def test_private_middle_is_not_an_independent_capture(store, split, spans):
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
        Native(store), "canary", namespaces=["work"], span_selection=spans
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
                frame["evidence"].pop(0)
            return frame

    result = execute_query(
        Layout({}), "launch", namespaces=["work"], expand_neighbors=True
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
