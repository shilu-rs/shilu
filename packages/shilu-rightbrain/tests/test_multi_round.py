"""Explicit multi-round reads against disposable native stores."""
import json
import pytest

from shilu_rightbrain import multi_round_read
from shilu_rightbrain._query_session import EvidenceChanged
from shilu_rightbrain.native_reader import NativeReader
from test_agentic import Host
from test_track2_scan import _cli

SCOPE = dict(namespaces=["work"], stamp=("root", 2, 99))


def unpack(packet):
    return [json.loads(line) for line in packet.split("\n") if line]


def select_all(packet):
    return {"selected_w": [row["w"] for row in unpack(packet)]}


def check(result, cap):
    rows = unpack(result["text"])
    assert result["selected_ws"] == [r["w"] for r in rows]
    assert result["packed_original_bytes"] == len(result["text"].encode()) <= cap
    assert result["derived_bytes_to_reader"] == 0
    assert result["elapsed_ms"] >= 0
    return rows


@pytest.mark.parametrize("task", ["persona", "personamem", "PersonaMem", "other", ""])
def test_personamem_and_unknown_tasks_are_blocked_before_any_io(task):
    host = Host("seed")
    with pytest.raises(ValueError, match="task"):
        multi_round_read(host, [1], task=task, follow_up=pytest.fail, max_bytes=500, **SCOPE)
    assert not host.log


@pytest.mark.parametrize("rounds", [1, 5, True, 2.0])
def test_round_limits(rounds):
    with pytest.raises(ValueError):
        multi_round_read(Host("seed"), [1], task="doc", follow_up=pytest.fail, max_bytes=500,
                         max_rounds=rounds, **SCOPE)


@pytest.mark.parametrize("rounds", [2, 3, 4])
def test_native_follow_up_deduplicates_and_searches_counter_evidence(store, rounds):
    for n in range(5):
        store.run("clip", f"claim{n} " + ("contradiction" if n == 2 else "ordinary"),
                  "--namespace", "work", "--source", f"note{n}")
    with NativeReader(store.binary, store.db, store.trust, ["work"]) as reader:
        frame = reader.internal("locate", query="claim0", fields="index", limit=1)
        stamp = frame["cursor"], frame["revocation_epoch"], frame["searchable_s"]
        calls = []

        def follow(packet):
            calls.append(select_all(packet)["selected_w"])
            return ({"counter_query": "contradiction"} if len(calls) == 2
                    else {"selected_w": [4, 4 + len(calls), 4]})

        result = multi_round_read(reader, [4], task="multi_hop", follow_up=follow,
                                  max_bytes=1000, max_rounds=rounds, namespaces=["work"], stamp=stamp)
        check(result, 1000)
        assert calls == [[4 + n] for n in range(rounds)]
        assert result["rounds"] == rounds and result["counter_searches"] == 1
        assert result["selected_ws"] == list(range(4, 5 + rounds))


def test_native_forget_inside_callback_aborts_even_on_stop(store):
    with NativeReader(store.binary, store.db, store.trust, ["public"]) as reader:
        frame = reader.internal("locate", query="synthetic", fields="index", limit=1)
        opts = dict(namespaces=["public"], stamp=(frame["cursor"], frame["revocation_epoch"], frame["searchable_s"]),
                    max_bytes=500)
        def revoke(packet):
            store.forget(1)
            return None

        with pytest.raises(EvidenceChanged):
            multi_round_read(reader, [1], task="beam", follow_up=revoke, **opts)


@pytest.mark.parametrize("task", ["mab", "beam", "doc", "halumem", "multi_hop"])
def test_duplicate_only_hop_then_search_respects_total_framed_bytes(task):
    host = Host("alpha", "β" * 200, "omega")
    replies = iter([{"selected_w": [1, 1]}, {"query": "omega"}])
    deltas = []
    def ask(delta):
        deltas.append(delta)
        return next(replies)
    result = multi_round_read(host, [1], task=task, follow_up=ask, max_bytes=100, **SCOPE)
    assert [r["text"] for r in check(result, 100)] == ["alpha", "omega"]
    assert deltas[1] == ""
    assert [a["witnesses"] for op, a in host.log if op == "open"] == [[1], [1], [2, 3], [3]]


@pytest.mark.parametrize("revoke_at", [1, 2, 3, 4])
def test_duplicate_only_actions_still_revalidate_each_hop(revoke_at):
    host = Host("claim")
    calls = []
    def ask(delta):
        calls.append(delta)
        if len(calls) == revoke_at:
            host.epoch += 1
        return {"selected_w": [1]}
    with pytest.raises(EvidenceChanged):
        multi_round_read(host, [1], task="doc", follow_up=ask, max_bytes=500, max_rounds=4, **SCOPE)
    assert len(calls) == revoke_at


def test_beam_followup_never_delivers_only_the_first_piece():
    host = Host("user", "reply", "continued")
    def annotate(_, frame):
        for row in frame["evidence"]:
            if row["w"] > 1:
                row.update(actor="assistant", capture="2:2")
    host.mutate = annotate
    replies = iter([{"selected_w": [2]}, {"selected_w": [3]}])
    result = multi_round_read(host, [1], task="beam", follow_up=lambda _: next(replies),
                              max_bytes=500, **SCOPE)
    assert result["selected_ws"] == [1, 2, 3]
    result = multi_round_read(host, [1], task="beam", follow_up=lambda _: {"selected_w": [2]},
                              max_bytes=100, **SCOPE)
    assert result["selected_ws"] == [1]


def imported(tmp_path, binary, turns):
    db, trust = tmp_path / "db", tmp_path / "trust"
    _cli(binary, db, trust, "init")
    data = "".join(json.dumps(dict(namespace="chat", source=source, version=str(i),
                                    private_meta=dict(family_kind="append_container", actor=actor),
                                    text=text), ensure_ascii=False) + "\n"
                   for i, (source, actor, text) in enumerate(turns))
    receipt = json.loads(_cli(binary, db, trust, "import", "--jsonl", "-", stdin_bytes=data.encode()))
    return NativeReader(binary, db, trust, ["chat"]), receipt


def scope(reader):
    frame = reader.internal("locate", query="", fields="index", limit=1, kind=1)
    return dict(namespaces=["chat"], stamp=tuple(frame[k] for k in ("cursor", "revocation_epoch", "searchable_s")))

@pytest.mark.parametrize("fault", ["digest", "changed", "derived", "parent", "private", "grant"])
def test_followup_rechecks_capture_and_request_grant(fault):
    host = Host("seed", "third party")
    generation = ["initial"]
    seen = []

    def change(op, frame):
        for row in frame["evidence"]:
            if op != "open" or row["w"] != 2:
                continue
            seen.append(row["w"])
            if fault == "changed" and len(seen) == 2:
                row["actor"] = "forged"
            if fault == "digest":
                row["quote_sha256"] = "0" * 64
            if fault == "derived":
                row["derived"] = True
            if fault == "parent":
                row["parent_revoked"] = True

    def follow(delta):
        assert [row["w"] for row in unpack(delta)] == [1]
        if fault == "grant":
            generation[0] = "changed"
        return {"selected_w": [2]}

    host.mutate = change
    if fault == "private":
        host.rows[2] = "<private>restricted</private>"
    with pytest.raises(EvidenceChanged):
        multi_round_read(host, [1], task="doc", follow_up=follow, binding=lambda: generation[0], **SCOPE)
    if fault == "grant":
        assert not seen
