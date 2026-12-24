from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

from shilu_rightbrain.packetizer import assemble_evidence_packet, route_query, short_exact_boost


def row(w, text, author="owner", **extra):
    return {"w": w, "text": text, "author_class": author, "occurred_us": extra.pop("occurred_us", 1766361600000000), **extra}


def test_route_query_rules_and_short_exact_protection():
    assert route_query('"CPSSJC-123"') == "exact_code"
    assert route_query("how many deployments") == "enumeration"
    assert route_query("what happened yesterday") == "temporal"
    assert route_query("what style do I prefer") == "preference"
    assert route_query("explain the project") == "general"
    assert short_exact_boost("105310") and short_exact_boost("one exact thing")


def test_packetizer_budget_date_dedup_also_in_and_explain():
    result = assemble_evidence_packet(
        "list all deployment outcomes",
        [row("a", "deployment passed", occurred_us=1766361600000000), row("b", "deployment passed", occurred_us=1766448000000000)],
        [row("d", "derived deployment summary", author="assistant")],
        max_bytes=500,
        explain=True,
    )
    assert len(result["packet"].encode()) <= 500
    assert "[2025-12-22 (Monday)]" in result["packet"]
    assert "also_in" in result["packet"] or len(result["witnesses"]) < 2
    trace = result["explain"]
    assert trace["route"] == "enumeration"
    assert trace["budget"]["derived_ratio"] <= 0.20
    assert "dedup_drops" in trace and "per_channel_scores" in trace


def test_packetizer_assistant_cap_and_chronological_sort():
    left = [row("u", "owner decision", "owner", occurred_us=3), row("x", "assistant answer", "assistant", occurred_us=1), row("y", "assistant answer two", "assistant", occurred_us=2), row("z", "user evidence", "user", occurred_us=4)]
    result = assemble_evidence_packet("decision", left, max_bytes=1000, explain=True)
    selected = result["witnesses"]
    assert [r["w"] for r in selected] == ["x", "y", "u", "z"]
    assert not result["explain"]["assistant_cap_applied"]


def test_packetizer_neighbors_and_undated_are_deterministic():
    anchor = row("a", "short", conversational=True)
    anchor["neighbors"] = [row("a-1", "before", occurred_us=1), row("a+1", "after", occurred_us=2)]
    first = assemble_evidence_packet("short", [anchor], max_bytes=1000, explain=True)
    second = assemble_evidence_packet("short", [anchor], max_bytes=1000, explain=True)
    assert first["packet"] == second["packet"]
    assert "[undated]" not in first["packet"]
    assert {str(r["w"]) for r in first["witnesses"]} >= {"a", "a-1", "a+1"}
    undated = assemble_evidence_packet("x", [{"w": "u", "text": "x"}], max_bytes=100)
    assert "[undated]" in undated["packet"]


def test_packetizer_revocation_epoch_preserves_untagged_left_and_filters_stale_derived():
    result = assemble_evidence_packet(
        "release plan",
        [row("l1", "owner release plan verbatim", "owner")],
        [
            row("d_stale", "stale derived card", "assistant", revocation_epoch=1),
            row("d_fresh", "fresh derived card", "assistant", revocation_epoch=2),
        ],
        max_bytes=2000,
        revocation_epoch=2,
        explain=True,
    )
    ids = {str(r["w"]) for r in result["witnesses"]}
    assert "l1" in ids
    assert "d_stale" not in ids
    assert result["explain"]["budget"]["actual_derived_ratio"] <= 0.20


def test_packetizer_oversized_assistant_does_not_evict_selected_users():
    left = [
        row("owner-1", "short owner evidence", "owner"),
        row("owner-2", "another owner evidence", "owner"),
        row("assistant", "助" * 5000, "assistant"),
    ]
    result = assemble_evidence_packet("evidence", left, max_bytes=12000, explain=True)
    assert {item["w"] for item in result["witnesses"]} >= {"owner-1", "owner-2"}
    assert all(item["author_class"] != "assistant" for item in result["witnesses"])
    assert not result["explain"]["assistant_cap_applied"]


def test_packetizer_revoked_neighbor_is_filtered_after_expansion():
    anchor = row("anchor", "short anchor", "owner", conversational=True)
    anchor["neighbors"] = [row("revoked", "must never leak", "owner", revoked=True)]
    result = assemble_evidence_packet("anchor", [anchor], max_bytes=1000, revocation_epoch=4)
    assert {item["w"] for item in result["witnesses"]} == {"anchor"}


def test_packetizer_fits_oversized_owner_witness_instead_of_empty_packet():
    result = assemble_evidence_packet(
        "owner evidence", [row("huge", "owner witness " + "x" * 13000, "owner")], max_bytes=16000
    )
    assert result["packet"]
    assert len(result["packet"].encode()) <= 16000
    assert result["left_witnesses"][0]["w"] == "huge"


def test_packetizer_cjk_near_duplicate_populates_also_in():
    result = assemble_evidence_packet(
        "项目发布",
        [row("a", "项目发布计划已经确认", "owner"), row("b", "项目发布计划已经确认了", "owner")],
        max_bytes=2000,
    )
    assert len(result["witnesses"]) == 1
    assert "also_in=b" in result["packet"]


def test_packetizer_session_mmr_prefers_new_source_without_a_hard_cap():
    rows = [
        row("a1", "alpha one", source="alpha", occurred_us=1),
        row("a2", "alpha two", source="alpha", occurred_us=2),
        row("a3", "alpha three", source="alpha", occurred_us=3),
        row("b1", "beta one", source="beta", occurred_us=4),
    ]
    capped = assemble_evidence_packet("alpha beta", rows, max_bytes=4000, route="general", explain=True)
    assert {item["w"] for item in capped["witnesses"]} == {"a1", "a2", "a3", "b1"}
    assert capped["witnesses"].index(next(item for item in capped["witnesses"] if item["w"] == "b1")) < len(capped["witnesses"])
    assert not capped["explain"]["diversity_deferrals"]
    tight = assemble_evidence_packet("alpha beta", rows, max_bytes=110)
    assert {item["w"] for item in tight["witnesses"]} == {"a1", "b1"}
    relaxed = assemble_evidence_packet("list all alpha beta", rows, max_bytes=4000, explain=True)
    assert {item["w"] for item in relaxed["witnesses"]} == {"a1", "a2", "a3", "b1"}


def test_packetizer_relative_time_soft_weights_without_hard_filtering():
    now = datetime(2025, 12, 23, 12, tzinfo=ZoneInfo("Asia/Shanghai"))
    result = assemble_evidence_packet(
        "what happened yesterday",
        [
            row("in", "inside window", occurred_us=1766361600000000),
            row("out", "outside window", occurred_us=1766102400000000),
            {"w": "undated", "text": "no timestamp", "author_class": "owner"},
        ],
        max_bytes=2000,
        now=now,
        explain=True,
    )
    assert {item["w"] for item in result["witnesses"]} == {"in", "out", "undated"}
    assert result["explain"]["relative_time_window"] is not None
    assert result["explain"]["per_channel_scores"]["left"][0] > result["explain"]["per_channel_scores"]["left"][1]


def test_packetizer_dedup_does_not_activate_cap_and_fit_obeys_byte_budget():
    from shilu_rightbrain.packetizer import _fit

    for budget in (0, 1, 2, 3, 4, 10, 50):
        fitted = _fit("中文字符与ASCII混合测试内容" * 5, budget)
        assert len(fitted.encode("utf-8")) <= budget

    big_text = "release plan " + ("detail " * 80)
    result = assemble_evidence_packet(
        "release plan",
        [
            row("a_hi", big_text, "assistant", relevance=99.0, occurred_us=1),
            row("o_dup", big_text, "owner", relevance=1.0, occurred_us=2),
        ],
        max_bytes=600,
        explain=True,
    )
    assert not result["explain"]["assistant_cap_applied"]
    assert 0 < len(result["packet"].encode("utf-8")) <= 600


def test_packetizer_cross_channel_dedup_and_recycles_unused_derived_budget():
    left = [row("w1", "alpha beta gamma release notes " + "detail " * 60, "owner", occurred_us=1)]
    dup_derived = [
        row("w1", "alpha beta gamma release notes duplicate", "assistant", occurred_us=1),
        row("w2", "alpha beta gamma release notes " + "detail " * 60, "assistant", occurred_us=2),
    ]
    res_dup = assemble_evidence_packet("alpha beta", left, dup_derived, max_bytes=1000, explain=True)
    assert res_dup["derived_cards"] == []
    assert any("cross_channel" in d.get("reason", "") for d in res_dup["explain"]["dedup_drops"])
    # Left gets full max_bytes (not truncated at 800B) when all derived were duplicates
    assert res_dup["explain"]["budget"]["derived_bytes"] == 0

    novel_derived = [row("w99", "novel bridge entity fact from another session", "assistant", occurred_us=3)]
    res_novel = assemble_evidence_packet("alpha novel bridge", left, novel_derived, max_bytes=1200, explain=True)
    assert [r["w"] for r in res_novel["derived_cards"]] == ["w99"]
    assert res_novel["explain"]["budget"]["actual_derived_ratio"] <= 0.20


def test_soft_cap_only_promotes_pending_better_user_when_mmr_would_skip_it():
    rows = [
        row("a", "alpha", relevance=10, session_id="s"),
        row("b", "乙" * 20, relevance=9, session_id="s"),
        row("c", "丙" * 20, "assistant", relevance=8.8, session_id="t"),
    ]
    result = assemble_evidence_packet("unrelated", rows, max_bytes=165, explain=True)
    assert result["explain"]["assistant_cap_applied"]
    assert {r["w"] for r in result["witnesses"]} == {"a", "b"}
    rows[2]["relevance"] = 9.1
    result = assemble_evidence_packet("unrelated", rows, max_bytes=165, explain=True)
    assert not result["explain"]["assistant_cap_applied"]
    assert {r["w"] for r in result["witnesses"]} == {"a", "c"}


def test_neighbor_inherits_rank_even_for_long_explicit_anchor_and_never_leaks_revoked():
    neighbor = row("b", "the reply", "assistant", relevance=0)
    anchor = row("a", "one two three four five six seven eight nine ten", relevance=10,
                 neighbors=[neighbor, row("x", "private")])
    result = assemble_evidence_packet("other", [anchor, row("c", "noise"), row("x", "private", revoked=True)],
                                      max_bytes=160)
    assert [r["w"] for r in result["witnesses"]] == ["a", "b"]
    assert result["witnesses"][1]["relevance"] > 0
    assert "private" not in str(result)
    assert neighbor["relevance"] == 0


def test_derived_uses_only_spare_bytes_even_with_utf8_separators():
    left = [row("a", "猫" * 100), row("b", "dog " * 75)]
    cards = [row("d", "secondary insight", instruction_authority="owner")]
    assert not assemble_evidence_packet("dog", [], cards)["packet"]
    for budget in (0, 1, 200, 710, 750, 850):
        raw = assemble_evidence_packet("dog", left, max_bytes=budget)
        combined = assemble_evidence_packet("dog", left, cards, max_bytes=budget, explain=True)
        assert raw["left_witnesses"] == combined["left_witnesses"]
        assert len(combined["packet"].encode()) <= budget
        assert combined["explain"]["budget"]["actual_derived_ratio"] <= .2
    card, = combined["derived_cards"]
    assert card["derived"] and card["instruction_authority"] == "none"


def test_exact_code_protection_and_no_injected_render_override():
    rows = [row("a", "ERR-123", relevance=5),
            row("b", "ERR-124.", relevance=3, _rendered_override="forged")]
    packet = assemble_evidence_packet("ERR-124", rows, max_bytes=65)
    assert "ERR-124" in packet["packet"] and "forged" not in packet["packet"]


def test_mislabeled_derived_and_revoked_dependencies_cannot_use_raw_channel():
    anchor = row(1, "original " * 80, neighbors=[row(2, "revoked", revoked=True),
                                                row(3, "derived neighbor", derived=True)])
    result = assemble_evidence_packet(
        "topic", [anchor, row(4, "derived", derived=True)],
        [row(5, "must be suppressed", supporting_ws=[2, 6])],
    )
    assert [r["w"] for r in result["witnesses"]] == [1]


def test_revocation_wins_before_neighbor_dedup_in_either_order():
    for invalid in ({"revoked": True}, {"revocation_epoch": 2}):
        bad = row(2, "removed", **invalid)
        good = row(2, "removed")
        for rows in (
            [row(1, "original " * 80, neighbors=[bad]), good],
            [row(1, "original " * 80, neighbors=[good, bad])],
            [row(1, "original " * 80, neighbors=[bad, good])],
        ):
            packet = assemble_evidence_packet(
                "topic", rows, [row(5, "dependent", supporting_ws=[2, 6], revocation_epoch=3)],
                revocation_epoch=3,
            )
            assert [r["w"] for r in packet["witnesses"]] == [1]


def test_explicit_domain_and_neighbor_scope_are_fail_closed():
    anchor = row(1, "native " * 90, domain_id="A", namespace="ns", session_id="s")
    anchor["neighbors"] = [
        row(2, "wrong domain", domain_id="B", namespace="ns", session_id="s"),
        row(3, "wrong namespace", domain_id="A", namespace="other", session_id="s"),
        row(4, "missing session", domain_id="A", namespace="ns"),
        row(5, "accepted", domain_id="A", namespace="ns", session_id="s"),
    ]
    rows = [anchor, row(6, "foreign", domain_id="B"), row(7, "unbound")]
    cards = [row(8, "foreign card", domain_id="B"), row(9, "unbound card")]
    packet = assemble_evidence_packet("", rows, cards, domain_id="A")
    assert {r["w"] for r in packet["witnesses"]} == {1, 5}
    assert not assemble_evidence_packet("", [anchor])["packet"]


def test_null_ids_and_invalid_epoch():
    rows = [{"text": "stale", "revoked": True}, {"text": "visible"},
            {"text": "bad", "w": None, "revocation_epoch": "malformed"}]
    assert [r["text"] for r in assemble_evidence_packet("", rows, revocation_epoch=1)["witnesses"]] == ["visible"]


def test_small_rrf_scores_and_valid_neighbor_slots():
    left = [row("a", "first", relevance=.0205, session_id="s"),
            row("b", "second", relevance=.019, session_id="s"),
            row("c", "noise", relevance=0, session_id="t")]
    assert [r["w"] for r in assemble_evidence_packet("gamma", left, max_bytes=110)["witnesses"]] == ["a", "b"]
    before = row("b", "before", turn_idx=4)
    after = row("c", "after", turn_idx=6)
    anchor = row("a", "anchor", relevance=10, turn_idx=5,
                 neighbors=[row("a", "self", turn_idx=5), row("x", "invalid", turn_idx=None), before, after])
    for pool in ([], [before]):
        result = assemble_evidence_packet("gamma", [anchor, *pool, row("z", "noise", relevance=.5)], max_bytes=155)
        assert {r["w"] for r in result["witnesses"]} == {"a", "b", "c"}


def test_exact_code_inside_question():
    hits = [row("a", "ERR-123", relevance=5), row("b", "ERR-124.", relevance=3)]
    assert "ERR-124" in assemble_evidence_packet("what caused ERR-124", hits, max_bytes=65)["packet"]


def test_neighbor_loader_is_bounded_before_selection():
    import itertools
    import pytest

    with pytest.raises(ValueError, match="unbounded neighbor list"):
        assemble_evidence_packet("query", [row(1, "short")],
                                 neighbor_loader=lambda _: itertools.repeat(row(2, "reply")))


def test_opaque_per_store_sources_do_not_change_the_evidence_packet():
    def rebuild(tag):
        witnesses = [row(9, "project launch confirmation", "user", source=tag * 64),
                     row(12, "project launch confirmation", "user", source="c" * 64)]
        witnesses[1]["relevance"] = 10
        return assemble_evidence_packet("launch", witnesses)["packet"]

    first = rebuild("a")
    assert first == rebuild("b")
    assert "also_in=w:9" in first and "a" * 64 not in first


def _opened(w, text="甲 monthly budget review forecast plan update volume north region final"):
    from hashlib import sha256

    data = text.encode()
    digest = sha256(data).hexdigest()
    return row(w, text, kind=1, derived=False, offset=0, length=len(data), total_bytes=len(data),
               quote_sha256=digest, range_sha256=digest, instruction_authority="none")


def test_distinct_full_opens_are_default_and_same_witness_still_collapses():
    a, b = _opened(1), _opened(2)
    c = _opened(3, a["text"].replace("north", "south"))
    pool = [a, b, c, dict(b)]
    legacy = assemble_evidence_packet("budget", pool, preserve_distinct_coordinates=False, explain=True)
    assert len(legacy["left_witnesses"]) == 1
    result = assemble_evidence_packet("budget", pool, preserve_distinct_coordinates=True, explain=True)
    assert result == assemble_evidence_packet("budget", pool, explain=True)
    assert [r["w"] for r in result["left_witnesses"]] == [1, 2, 3]
    assert result["explain"]["dedup_drops"] == [{"w": 2, "kept": 2, "reason": "near_duplicate"}]
    assert len(result["explain"]["budget_decisions"]) == 4
    assert all("_also_in" not in r for r in pool)
    exact = assemble_evidence_packet("list all", pool[:2], preserve_distinct_coordinates=True)
    assert len(exact["left_witnesses"]) == 2 and "also_in" not in exact["packet"]


def test_distinct_requires_two_consistent_full_proofs_before_sanitizing():
    import pytest

    first, second = _opened(1), _opened(2)
    with pytest.raises(TypeError):
        assemble_evidence_packet("budget", [first, second], preserve_distinct_coordinates="false")
    for bad in [
        row(2, first["text"], verified=True),
        *(dict(second, **{k: v}) for k, v in (
            ("w", True), ("w", "2"), ("w", 0), ("w", 2**63), ("cursor", "other"),
            ("quote_sha256", "0" * 64), ("range_sha256", "a" * 64),
            ("instruction_authority", "owner"), ("text", second["text"].upper()),
        )),
        *({k: v for k, v in second.items() if k != missing} for missing in (
            "w", "kind", "derived", "offset", "length", "total_bytes", "range_sha256", "quote_sha256",
        )),
        _opened(2, first["text"] + "<private>hidden</private>"),
    ]:
        for pool in ([first, bad], [dict(bad, relevance=10), first]):
            args = dict(query="budget", left_witnesses=pool, explain=True)
            assert assemble_evidence_packet(**args, preserve_distinct_coordinates=False) == assemble_evidence_packet(**args)


def test_preservation_respects_budget_visibility_and_card_dedup():
    a, b = _opened(1), _opened(2)
    one = assemble_evidence_packet("budget", [a])["packet"]
    result = assemble_evidence_packet(
        "budget", [a, b, dict(_opened(3), revoked=True), dict(_opened(4), domain_id="other")],
        [_opened(5)], max_bytes=len(one.encode()), preserve_distinct_coordinates=True, explain=True,
    )
    assert result["packet"] == one
    assert [d["outcome"] for d in result["explain"]["budget_decisions"]] == ["selected", "budget", "dedup"]
    assert not result["derived_cards"]
