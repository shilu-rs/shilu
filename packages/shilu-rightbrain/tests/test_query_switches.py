"""One-variable checks on scripted directory actions and disposable native stores."""

import json
from hashlib import sha256

import pytest
from shilu_rightbrain.agentic import Direct, read_agentic
from shilu_rightbrain.query import EvidenceChanged, _context, _merge, execute_query
from test_agentic import NOW, STOP, Host, Native, read, script, seed, state

OPEN = {"op": "open", "ids": ["w1"]}
RECENT = {"op": "search", "query": "history", "order": "recent"}


def test_unissued_handle_rejects_entire_selection_without_a_retry():
    host = Host("launch", "not granted")
    invalid = {"op": "open", "ids": ["w1", "w987654321"]}

    def decide(system, content):
        (row,) = state(system, content)["directory"]
        assert (row["id"], row["status"]) == ("w1", "unopened")
        return json.dumps(invalid)

    result = read(host, decide, initial=seed(browse_ids=[1]))
    t = result["trace"]
    assert len(t["steps"]) == 1 and t["actions"] == 0
    assert t["stop_reason"] == "invalid_action"
    assert "987654321" not in str(host.log)
    assert not result["witnesses"] and not result["text"]
    assert "not granted" not in str(result)


@pytest.mark.parametrize("field", ["grant", "namespaces", "cursor", "policy", "revocation_epoch",
                                    "known_at", "range_sha256", "quote_sha256", "scope"])
def test_authority_edits_are_terminal(field):
    # Start with a valid handle so only the injected authority field can invalidate it.
    action = dict(OPEN, **{field: "not authorized"})
    t = read(Host("launch"), script(action), initial=seed(browse_ids=[1]))["trace"]
    assert t["actions"] == 0 and len(t["steps"]) == 1
    assert t["stop_reason"] == "invalid_action"


@pytest.mark.parametrize("fault", ["epoch", "policy", "hash", "scope", "erasure"])
def test_native_failure_is_never_a_retryable_action(fault):
    host = Host("launch")
    calls = []

    def corrupt(op, frame):
        if fault == "epoch":
            frame["revocation_epoch"] += 1
        elif fault == "policy":
            frame["reason"] = "blocked_by_policy_or_conflict"
        elif fault == "erasure":
            frame["evidence"][0]["erased"] = True
        elif fault == "scope":
            frame["evidence"][0]["namespace"] = "private"
        else:
            frame["evidence"][0]["range_sha256"] = "0" * 64

    def decide(*_):
        calls.append(1)
        host.mutate = corrupt
        return "bad JSON"

    with pytest.raises(EvidenceChanged):
        read(host, decide, initial=seed(1))
    assert calls == [1]


@pytest.mark.parametrize("action", [STOP, OPEN, RECENT, Direct("withheld")])
def test_revoke_during_decision_blocks_delivery(action):
    host = Host("launch")

    def revoke(*_):
        host.epoch += 1
        return action if isinstance(action, Direct) else json.dumps(action)

    with pytest.raises(EvidenceChanged):
        read(host, revoke, initial=seed(browse_ids=[1]))


@pytest.mark.parametrize("fault", ["binding", "epoch"])
def test_revoke_during_second_direct_answer_blocks_delivery(fault):
    host = Host("history")
    generation = ["grant"]
    calls = []

    def revoke(system, content):
        ctx = state(system, content)
        calls.append(ctx["step"])
        if ctx["step"] == 1:
            return json.dumps(RECENT)
        assert [r["id"] for r in ctx["evidence"]] == ["w1"]
        if fault == "epoch":
            host.epoch += 1
        else:
            generation[0] = "revoked"
        return Direct("withheld")

    with pytest.raises(EvidenceChanged):
        read(host, revoke, initial=seed(), binding=lambda: generation[0])
    assert calls == [1, 2]


def test_recent_is_local_to_explicit_search():
    host = Host("history", "other")
    result = read(host, script(RECENT, {"op": "search", "query": "other"}), initial=seed())
    searches = [(kw["query"], kw.get("order")) for op, kw in host.log
                if op == "locate" and kw["query"] in ("history", "other")]
    assert searches == [("history", "recent"), ("history", None), ("other", "relevance")]
    assert result["trace"]["actions"] == 2


def test_native_recent_orders_candidates_and_projects_only_search_leads(store):
    history = [
        {"source": f"event-{i}", "namespace": "work", "text": f"history decision {i}",
             "occurred_from": 1790000000000000 + i * 1000000}
        for i in range(10)
    ]
    path = store.db.parent / "events.jsonl"
    path.write_text("\n".join(map(json.dumps, history)))
    store.run("import", "--jsonl", path)

    def recent(system, content):
        ctx = state(system, content)
        if ctx["step"] == 1:
            return json.dumps(RECENT)
        assert [row["occurred_us"] for row in ctx["evidence"]] == [
            event["occurred_from"] for event in reversed(history[2:])
        ]
        return Direct("history decision 9")

    r = read(Native(store), recent)
    assert r["answer"] == "history decision 9"
    assert r["trace"]["candidate_ws"] == list(range(13, 3, -1))
    assert r["trace"]["steps"][0]["opened"] == [f"w{i}" for i in range(13, 5, -1)]
    assert r["witnesses"] == list(range(13, 5, -1))


def test_native_fourth_turn_and_topic_barrier(store):
    turns = ["missing detail", "another fact", "when?", "yes", "launch",
             "last reply", "topic shift", "do not cross back"]
    records = [
        {"text": t, "logical": str(i), "private_meta": {
            "family_kind": "append_container", "actor": "user", "session_tag": "a" * 64,
            "topic_tag": ("c" if i == 6 else "b") * 64}}
        for i, t in enumerate(turns)
    ]
    path = store.db.parent / "conversation.jsonl"
    path.write_text(json.dumps({"namespace": "work", "source": "room", "records": records}))
    store.run("import", "--jsonl", path)
    host = Native(store)

    def query(**kwargs):
        return execute_query(host, "launch", namespaces=["work"], **kwargs)

    base = query()
    assert "ablations" not in base["trace"] and "missing detail" not in base["packet"]
    r = query(expand_neighbors=True)
    assert set(r["trace"]["candidate_ws"]) == set(range(4, 10))
    assert "missing detail" in r["packet"] and "topic shift" not in r["packet"]
    assert "do not cross back" not in r["packet"]
    assert r == query(expand_neighbors=True)

    snap = base["trace"]["snapshot"]
    initial = seed(8, text='data="[undated] w=8 (user) launch"')
    initial["snapshot"] = [snap["cursor"], snap["revocation_epoch"], snap["searchable_s"]]

    def follow(system, content):
        ctx = state(system, content)
        if ctx["step"] == 1:
            assert ctx["neighbors"] == ["w8"]
            return '{"op":"neighbors","id":"w8"}'
        assert "w8" not in ctx["neighbors"]
        assert {row["id"] for row in ctx["evidence"]} == {"w4", "w5", "w6", "w7", "w9"}
        assert "topic shift" not in str(content) and "do not cross back" not in str(content)
        return Direct("missing detail")

    result = read(host, follow, initial=initial)
    assert result["answer"] == "missing detail"
    assert set(result["witnesses"]) == set(r["trace"]["candidate_ws"])
    assert "missing detail" in result["text"] and "topic shift" not in result["text"]
    assert "do not cross back" not in result["text"]
    assert all(kw["namespaces"] == ["work"] for _, kw in host.log)


class Window(Host):
    def __init__(self, change):
        super().__init__("before", "launch", "outside", "after gap")
        self.change = change

    def internal(self, op, **args):
        frame = super().internal(op, **args)
        if op == "locate":
            frame["evidence"] = [dict(self.row(2, op), context_ws=[1, 3])]
        elif args.get("before"):
            if args["start"] == 0:
                frame.update(evidence=[self.row(i, op, 0, 8) for i in (2, 1)], next_start=2)
            else:
                frame["evidence"] = [dict(self.row(3, op, 0, 8), **self.change),
                                     self.row(4, op, 0, 8)][:args["limit"] - args["start"]]
        return frame


@pytest.mark.parametrize("change", [{"source": "other"}, {"revision": 2},
                                    {"topic_id": "other"}, {"session_tag": "f" * 64}])
def test_no_grant_across_source_revision_or_topic(change):
    host = Window(change)
    packet = execute_query(host, "launch", namespaces=["work"], expand_neighbors=True)
    assert packet["trace"]["candidate_ws"] == [2, 1]
    assert "outside" not in packet["packet"] and "after gap" not in packet["packet"]
    assert [kw["start"] for op, kw in host.log if kw.get("before")] == [0, 2]


@pytest.mark.parametrize("change", [{"range_sha256": "0" * 64}, {"quote_sha256": "0" * 64},
                                    {"head_erased": True}, {"derived": True}, {"revision": True}])
def test_no_retry_for_broken_window_proof(change):
    with pytest.raises(EvidenceChanged):
        execute_query(Window(change), "launch", namespaces=["work"], expand_neighbors=True)


def test_equal_lexical_order_only_no_calendar_or_reversed_order_suppression():
    pool = [{"w": i, "quote_sha256": sha256(bytes([i])).hexdigest()} for i in (1, 2, 3)]
    rounds = [{"op": name} for name in ("locate", "calendar", "lexical")]
    receipt = []
    same = _merge([pool, pool, pool], 3, rounds, receipt)
    assert same == _merge([pool, pool], 3)
    assert receipt == [{"round": 2, "same_as": 0}]
    receipt.clear()
    channels = [pool, pool, pool[::-1]]
    assert _merge(channels, 3, rounds, receipt) == _merge(channels, 3)
    assert not receipt
    changed = [dict(pool[0], quote_sha256="0" * 64), *pool[1:]]
    with pytest.raises(EvidenceChanged):
        _merge([pool, changed], 3, duplicates=[])


def test_inherited_scores_include_second_hop_and_calendar_floor():
    host = Host("before", "first", "second", "after")
    class Session:
        opened = {}
        def request(self, *args, **kw):
            return {"evidence": [host.row(w, "open", 0, 8) for w in (1, 2, 3, 4)]}

    ranked = [(dict(host.row(2, "locate"), context_ws=[1, 3]), 10.0), (host.row(3, "locate"), 2.0)]
    args = (Session(), ranked, 4, True, [{"w": 5}])
    assert _context(*args) == {1: 9, 2: 10, 3: 9, 4: 8, 5: 1}


def test_query_switches_default_off_and_trace_is_reproducible(store):
    host = Native(store)
    question = "What happened to the synthetic source?"
    base = execute_query(host, question)
    assert "ablations" not in base["trace"]
    for flag in ("dedup_lexical", "expand_neighbors"):
        assert execute_query(host, question, **{flag: False}) == base
        result = execute_query(host, question, **{flag: True})
        assert list(result["trace"]["ablations"]) == [flag]
        assert result == execute_query(host, question, **{flag: True})
        with pytest.raises(TypeError):
            execute_query(host, question, **{flag: 1})


def test_gap_never_bridged_even_when_farther_row_has_matching_topic():
    class Gap(Window):
        def internal(self, op, **args):
            frame = super().internal(op, **args)
            if args.get("start") == 2:
                frame["evidence"].pop(0)
            return frame

    trace = execute_query(Gap({}), "launch", namespaces=["work"], expand_neighbors=True)["trace"]
    assert trace["candidate_ws"] == [2, 1]
    action = {"op": "neighbors", "id": "w2"}
    result = read(Gap({}), script(action, STOP), initial=seed(2, text='data="[undated] w=2 (user) launch"'))
    assert set(result["witnesses"]) == {1, 2} and "after gap" not in result["text"]


def test_no_retry_for_callback_exception_or_native_open_failure():
    def fail(*args):
        raise ValueError("transport failure")

    with pytest.raises(ValueError, match="transport failure"):
        read(Host("launch"), fail, initial=seed(1))
    host = Host("launch")

    def corrupt(op, frame):
        if op == "open":
            frame["evidence"][0]["range_sha256"] = "0" * 64

    host.mutate = corrupt
    with pytest.raises(EvidenceChanged):
        read(host, script(OPEN), initial=seed(1))


def test_later_anchors_keep_their_verified_native_links(store):
    rows = []
    for i in range(4):
        records = [
            {"logical": f"{i}-{j}", "text": f"{word} {i}", "private_meta": {
                "family_kind": "append_container", "actor": "user"}}
            for j, word in enumerate(["launch", "followup"])
        ]
        rows.append({"namespace": "work", "source": f"room{i}", "records": records})
    path = store.db.parent / "rooms.jsonl"
    path.write_text("\n".join(map(json.dumps, rows)))
    store.run("import", "--jsonl", path)
    host = Native(store)
    base = execute_query(host, "launch", namespaces=["work"])["trace"]
    trace = execute_query(host, "launch", namespaces=["work"], expand_neighbors=True)["trace"]
    assert len(base["candidate_ws"]) == 8
    assert set(base["candidate_ws"]) == set(trace["candidate_ws"])
    assert [r["radius"] for r in trace["ablations"]["expand_neighbors"]] == [4, 4, 4, 1]


@pytest.mark.parametrize("change", [{"source": "other"}, {"revision": 2},
                                    {"topic_id": "other"}, {"session_tag": "f" * 64}])
def test_neighbors_action_stops_at_first_wall(change):
    host = Window(change)
    initial = seed(2, text='data="[undated] w=2 (user) launch"')

    def decide(system, content):
        ctx = state(system, content)
        assert "outside" not in str(content) and "after gap" not in str(content)
        if ctx["step"] == 1:
            assert ctx["neighbors"] == ["w2"] and "before" not in str(content)
            return '{"op":"neighbors","id":"w2"}'
        assert "w2" not in ctx["neighbors"]
        (row,) = ctx["evidence"]
        assert row["id"] == "w1" and "before" in row["text"]
        return Direct("before")

    result = read(host, decide, initial=initial)
    assert set(result["witnesses"]) == {1, 2}
    assert result["text"].count("launch") == 1 and "before" in result["text"]
    assert result["answer"] == "before"
    assert result["trace"]["steps"][0]["opened"] == ["w1"]


@pytest.mark.parametrize("first", [None, "open", "search"])
def test_no_neighbor_action_when_seed_and_first_read_cover_window(first):
    host = Window({})
    def framed(*ids):
        return "\n".join(f'data="[undated] w={i} (user) {host.rows[i]}"' for i in ids)
    initial = (seed(1, 2, 3, 4, text=framed(1,2,3,4)) if first is None
               else seed(1, 3, 4, text=framed(1,3,4), browse_ids=[2]))

    def decide(system, content):
        ctx = state(system, content)
        if first and ctx["step"] == 1:
            assert "w1" in ctx["neighbors"]
            if first == "open":
                return '{"op":"open","ids":["w2"]}'
            return '{"op":"search","query":"launch"}'
        if first:
            assert [row["id"] for row in ctx["evidence"]] == ["w2"]
        assert ctx["neighbors"] == []
        return '{"op":"neighbors","id":"w1"}'

    result = read(host, decide, initial=initial)
    trace = result["trace"]
    assert trace["stop_reason"] == "invalid_action"
    assert trace["actions"] == int(first is not None)
    assert result["text"].count("launch") == 1


def test_neighbor_preflight_limits_probes_before_callback():
    host = Host(*(f"turn {w}" for w in range(1, 9)))

    def decide(system, content):
        ctx = state(system, content)
        assert ctx["neighbors"] == []
        assert [kw["witness"] for _, kw in host.log if kw.get("before")] == [1, 2, 3]
        return Direct("no neighbors")

    result = read(host, decide, initial=seed(browse_ids=list(host.rows)))
    assert result["answer"] == "no neighbors" and not result["witnesses"]


@pytest.mark.parametrize("change", [{"range_sha256": "0" * 64}, {"quote_sha256": "0" * 64},
                                    {"head_erased": True}, {"derived": True}, {"revision": True}])
def test_broken_neighbor_proof_blocks_second_decision(change):
    def choose(system, content):
        assert state(system, content)["step"] == 1, "invalid window exposed to reader"
        return '{"op":"neighbors","id":"w2"}'

    with pytest.raises(EvidenceChanged):
        read(Window(change), choose, initial=seed(2, text='data="[undated] w=2 (user) launch"'))


def test_neighbor_open_must_match_the_preflighted_original():
    host = Window({})
    host.rows[3] = "neighbor version A"
    calls = []

    def choose(system, content):
        ctx = state(system, content)
        calls.append(ctx["step"])
        assert ctx["step"] == 1, "changed neighbor reached the reader"
        assert ctx["neighbors"] == ["w2"]
        # Same coordinates, length and eight-byte prefix, different full digest.
        host.rows[3] = "neighbor version B"
        return '{"op":"neighbors","id":"w2"}'

    with pytest.raises(EvidenceChanged):
        read(host, choose, initial=seed(2, text='data="[undated] w=2 (user) launch"'))
    assert calls == [1]


class ScopedHost(Host):
    namespaces = ("work", "public")
    stamp = ("root", 2, 99)
    known_at = 99
    valid_at = 123

    def row(self, w, op, *args):
        row = super().row(w, op, *args)
        row.update(instruction_authority="none", namespace="public" if w == 3 else "work")
        return row

    def internal(self, op, **args):
        frame = super().internal(op, **args)
        if op == "locate":
            frame["evidence"] = [
                r for r in frame["evidence"] if r["namespace"] in args["namespaces"]
            ]
        return frame


@pytest.mark.parametrize("order", [{}, {"order": "recent"}])
def test_bounded_search_like_only_uses_shown_namespace(order):
    host = ScopedHost("launch", "Juniper runway", "Juniper decoy")
    initial = seed(1, bounded=True)
    action = dict(op="search", query="Juniper", like="w1", **order)
    result = read_agentic(host, "launch", decide=script(action, STOP), initial=initial,
                          namespaces=list(host.namespaces), now=NOW, known_at=98)
    searches = [kw for op, kw in host.log if op == "locate" and kw["query"] == "Juniper"]
    assert searches and all(kw["namespaces"] == ["work"] for kw in searches)
    assert any(kw.get("order") == "recent" for kw in searches) == bool(order)
    assert any(kw.get("order") is None for kw in searches)
    assert all(kw["known_at"] == 98 and kw["valid_at"] == 123 and kw["cursor"] == "root"
               for _, kw in host.log)
    assert result["trace"]["calls"] == len(host.log)
    assert result["witnesses"] == [1, 2] and "decoy" not in str(result)
    assert result["text"].startswith(initial["text"] + "\n")


@pytest.mark.parametrize("fault", ["stamp", "known_at", "valid_at", "namespaces"])
def test_bounded_reader_rejects_untrusted_scope_before_decision(fault):
    host = ScopedHost("launch")
    setattr(host, fault, {"stamp": ("different", 2, 99), "known_at": 97,
                          "valid_at": 0, "namespaces": ("public",)}[fault])
    with pytest.raises(EvidenceChanged):
        read(host, script(), initial=seed(1, bounded=True), known_at=98)
    assert not host.log


@pytest.mark.parametrize("like", ["work", "w3", "d1", True, 1])
def test_bounded_search_cannot_name_an_unissued_namespace_or_handle(like):
    host = ScopedHost("launch", "other", "decoy")
    action = {"op": "search", "query": "Juniper", "like": like}
    result = read(host, script(action), initial=seed(1, bounded=True), known_at=98)
    assert result["trace"]["stop_reason"] == "invalid_action"
    assert not any(kw.get("query") == "Juniper" for _, kw in host.log)
