"""Offline checks for the shared retrieval plan and optional episode layer."""

import json
from types import SimpleNamespace

import pytest

from shilu_rightbrain import episode_navigation as nav
from shilu_rightbrain import query
from shilu_rightbrain.memo import MemoClient


class Host:
    def __init__(self, store):
        self.store = store
        self.requests = []

    def internal(self, op, **kwargs):
        self.requests.append((op, kwargs))
        return json.loads(self.store.run(op, "--json", json.dumps(kwargs)))


@pytest.mark.parametrize(
    "question",
    [
        "What is the order in which the launches occurred?",
        "In which order did the teams finish?",
        "Give me a comprehensive summary of the launch",
        "What changed over the course of the launch?",
        "Summarise our discussions",
        "按先后顺序梳理发布进展",
    ],
)
def test_overview_cannot_stop_on_a_single_exact_hit(question):
    assert query.global_intent(question)
    assert not query.should_early_stop(question, [{"text": question}])


def test_topic_and_temporal_scope():
    for question in (
        "Give me a comprehensive summary of our conversations",
        "Can you list the order in which events occurred?",
        "请给我全面总结",
    ):
        assert not query._focus(question, None)
    assert query._focus("Give a comprehensive summary of Orchid", None) == {"orchid"}
    for question in (
        "What happened next?",
        "What was my earliest appointment?",
        "最早的会议",
    ):
        assert not query.should_early_stop(question, [{"text": question}])
    assert not query.global_intent("What was the order number?")


def test_quoted_prose_expands_without_turning_apostrophes_into_options():
    for question in (
        """Mira opened the door. What happens next? ["Mira didn't enter.", "She left."]""",
        """Mira opened the door. What happens next? ['Mira ran.', 'She left.']""",
        "Mira opened the door. What happens next? “Mira ran.” or “She left.”",
    ):
        assert not query.should_early_stop(question, [{"text": question}])
        stem, options = query._variants(question)
        assert "door" in stem and "left" not in stem
        assert "Mira" in options and "left" in options and "door" not in options
    assert query._variants('Who wrote "The Moonstone"?')[0] == "The Moonstone"
    assert not query._variants('Please find "ERR-184"')
    assert query.should_early_stop("Mira's project", [{"text": "Mira's project"}])


def test_no_cards_all_modes_identical_and_off_never_touches_memo(store):
    host = Host(store)
    ask = "How did the synthetic project evolve?"
    outputs = [
        query.execute_query(
            host,
            ask,
            memo_client=object() if mode == "off" else store.client,
            episode_mode=mode,
        )
        for mode in ("off", "navigation", "full")
    ]
    assert outputs[0] == outputs[1] == outputs[2] == query.execute_query(host, ask)
    for mode in (None, "none", 1, []):
        with pytest.raises(ValueError, match="episode_mode"):
            query.execute_query(host, ask, episode_mode=mode)


def test_same_lexical_plan_only_verified_originals_in_navigation(store):
    store.run(
        "clip", "sapphire " + "ordinary " * 220, "--namespace", "work", "--source", "a"
    )
    store.run(
        "clip", "opening " + "ledger " * 300, "--namespace", "work", "--source", "b"
    )
    store.client.seal(
        "cd" * 32,
        "episode_rollup",
        [5],
        json.dumps(
            {
                "summary": "sapphire initial funding approved",
                "occurred_from": 1790000000000000,
            }
        ),
    )
    question = "Give a comprehensive summary of sapphire"
    modes = ("off", "navigation", "full")
    hosts = [Host(store) for _ in modes]
    off, navigation, full = [
        query.execute_query(host, question, episode_mode=mode, memo_client=store.client)
        for host, mode in zip(hosts, modes, strict=True)
    ]
    assert query.execute_query(Host(store), question, memo_client=store.client) == navigation
    calls = [[q for op, q in host.requests if op == "locate"] for host in hosts]
    assert calls[0] == calls[1] == calls[2]
    for key in (
        "rounds",
        "snapshot",
        "lexical_round_ws",
        "lexical_query_sha256",
        "lexical_candidate_ws",
        "candidate_ws",
    ):
        assert off["trace"][key] == navigation["trace"][key] == full["trace"][key]
    trace = full["trace"]
    assert trace["lexical_candidate_ws"] == trace["candidate_ws"] == [4]
    assert trace["snapshot"].keys() == {"cursor", "searchable_s", "revocation_epoch"}
    assert trace["episode_ws"] == navigation["trace"]["episode_ws"] == [5]
    assert not off["trace"]["episode_ws"] and "opening" not in off["packet"]
    assert not navigation["derived_cards"] and "opening" in navigation["packet"]
    assert all(not r["derived"] for r in navigation["witnesses"])
    assert full["derived_cards"][0]["supporting_ws"] == [5]
    assert full["derived_cards"][0]["instruction_authority"] == "none"
    assert full["explain"]["budget_decisions"]
    assert all(len(r["packet"].encode()) <= 16000 for r in (off, navigation, full))


def item(i, ws, **fields):
    body = dict(summary="Orchid funding", occurred_from=1790000000000000 + i, **fields)
    return {
        "memo_id": i,
        "result_kind": "episode_rollup",
        "derived": True,
        "instruction_authority": "none",
        "text": json.dumps(body),
        "proof": [{"w": w, "quote_sha256": str(w)} for w in ws],
    }


def test_equal_relevance_spans_both_ends_even_with_duplicate_periods():
    items = [item(i, [i]) for i in range(1, 13)]
    cards = query.select_cards(items[::-1] + [item(13, [12])], None, True, {"orchid"})
    assert len(cards) == 4
    ids = [c["proof"][0]["w"] for c in cards]
    assert ids[0] == 1 and ids[-1] == 12 and ids == sorted(set(ids))
    assert query.select_cards(items, None, True, {"cedar"}) == []
    window = {"from_us": 1790000000000002, "until_us": 1790000000000005}
    assert [c["memo_id"] for c in nav.ordered_cards(items, window)] == [2, 3, 4]


def test_complete_proofs_bounded_even_when_sources_are_ineligible(store, monkeypatch):
    items = [item(i, range(32 * i, 32 * i + 32)) for i in range(1, 24)]
    monkeypatch.setattr(MemoClient, "view", lambda *a, **kw: {"items": items})
    session = query._Session(Host(store), None, None)
    batches = []

    def read(ids):
        batches.append(ids)
        return [
            {"w": i, "kind": 1, "derived": False, "stale": True, "quote_sha256": str(i)}
            for i in ids
        ]

    session.open = read
    assert not query._cards(session, store.client, "Give a comprehensive summary")
    assert len(batches) == 4 and all(len(ids) == 32 for ids in batches)


def test_non_primary_and_mismatched_proof_cannot_navigate(store, monkeypatch):
    card = item(1, [1])
    monkeypatch.setattr(MemoClient, "view", lambda *a, **kw: {"items": [card]})
    for mode in ("navigation", "full"):
        with pytest.raises(query.EvidenceChanged, match="proof"):
            query.execute_query(
                Host(store),
                "Give a summary",
                memo_client=store.client,
                episode_mode=mode,
            )


@pytest.mark.parametrize(
    "bad",
    [
        '  {"summary":"Orchid"',
        '["Orchid"]',
        '{"summary":null}',
        '{"other":"Orchid"}',
        '{"summary":"Orchid","summary":"Cedar"}',
        '{"summary":"Orchid\\ud800"}',
        '{"summary":"Orchid","occurred_from":4,"occurred_to":2}',
        '{"summary":"Orchid","witnesses":["42"]}',
        '{"summary":"Orchid","instruction_authority":"explicit"}',
        '{"summary":"Orchid","events":[{"w":"1","quote_sha256":"bad"}]}',
        "Orchid…",
        "- [2025-02-04] Orchid (w=1)\n- [2025-02-05] Later (w=",
        "- [2025-02-04] Orchid (w=42)",
    ],
)
def test_malformed_or_incomplete_cards_never_reach_proof_selection(bad):
    assert nav.ordered_cards([dict(item(1, [1]), text=bad)], None) == []


def test_bounded_representatives_compete_with_bm25_without_accumulating_votes():
    sources = {
        i: {
            "w": i,
            "text": "Orchid" if i == 19 else "notes",
            "derived": False,
            "kind": 1,
        }
        for i in range(1, 33)
    }
    session = SimpleNamespace(opened=sources)
    originals = [{"w": 40, "relevance": 7.0}, dict(sources[19], relevance=0.2)]
    card = {
        "result_kind": "episode_rollup",
        "supporting_ws": list(sources),
        "_timeline": True,
    }
    selected = query.include_originals([card], session, originals, {"orchid"})
    assert len(selected) == 4 and 19 in selected
    assert len(originals) == 5 and originals[1]["relevance"] == 7.0
    assert sources[19].get("relevance") is None
    assert all(r["relevance"] <= 7.0 for r in originals)


def test_truncated_event_labels_only_navigate_or_render_complete_statements():
    partial = "unfinished " + "a" * 109
    complete = "Orchid shipped."
    second = complete + " A" + "b" * (118 - len(complete))
    first_bullet = f"- [2025-01-02] {partial} (w=1)"
    card = dict(item(1, [1, 2]), text=first_bullet)
    assert not nav.display_summary(card)
    card["text"] += f"\n- [2025-01-03] {second} (w=2)"
    assert nav.display_summary(card) == "- [2025-01-03] Orchid shipped. (w=2)"
    assert card["text"].startswith(first_bullet)
    assert not nav.ordered_cards([item(1, [1], truncated=True)], None)


def test_unrenderable_page_still_routes_to_whole_verified_originals(store):
    store.run(
        "clip",
        "complete independent evidence " + "ledger " * 300,
        "--namespace",
        "work",
        "--source",
        "record",
    )
    store.client.seal(
        "da" * 32,
        "episode_rollup",
        [4],
        json.dumps({"summary": "- [2025-01-02] Orchid " + "x" * 113 + " (w=4)"}),
    )
    question = "Give a comprehensive summary of Orchid"
    host = Host(store)
    full = query.execute_query(host, question, memo_client=store.client, episode_mode="full")
    navigation = query.execute_query(
        host, question, memo_client=store.client, episode_mode="navigation"
    )
    assert full == navigation
    assert full["trace"]["episode_ws"] == [4]
    assert not full["derived_cards"] and "Orchid" not in full["packet"]
    assert "complete independent evidence" in full["packet"]
    assert not query.execute_query(
        host, question, memo_client=store.client, episode_mode="off"
    )["packet"]


def test_complete_english_bullet_at_label_limit():
    label = "A"*117
    text = f"- [2025-01-02] {label}. (w=1)"
    assert nav.display_summary(dict(item(1,[1]),text=text)) == text
    assert not nav.display_summary(dict(item(1,[1]),text=text.replace(". (w", "... (w")))
