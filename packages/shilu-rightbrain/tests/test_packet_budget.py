"""Synthetic offline checks for evidence selection and the public budget trace."""

import json

import pytest

from shilu_rightbrain.packetizer import _render, assemble_evidence_packet, route_query


def packet(query, rows, cards=(), budget=16000, **kwargs):
    result = assemble_evidence_packet(
        query, rows, cards, budget, explain=True, **kwargs
    )
    trace = result["explain"]
    decisions = trace["budget_decisions"]
    assert len({d["candidate_id"] for d in decisions}) == len(decisions)
    assert (
        sum(d["charged_bytes"] for d in decisions)
        == len(result["packet"].encode())
        <= budget
    )
    assert trace["budget"]["actual_derived_ratio"] <= 0.2
    for d in decisions:
        assert 0 <= d["charged_bytes"] <= min(d["cost"], d["remaining"])
        assert d["outcome"] in {"selected", "clipped", "dedup", "budget", "other"}
        assert (d["outcome"] in {"selected", "clipped"}) == bool(d["charged_bytes"])
        if d["outcome"] == "selected":
            assert d["cost"] == d["charged_bytes"]
        assert isinstance(d["priority"], float) and isinstance(d["score"], float)
    return result, decisions


@pytest.mark.parametrize(
    ("query", "route"),
    [
        ('Which choice fits best, "red" or "deep blue"?', "general"),
        ("What's the name of Maya's project?", "general"),
        ("How many times did he say 'all done'?", "enumeration"),
        ('What did I prefer, "tea" or "coffee"?', "preference"),
        ('Describe the order in which "we landed" and "they arrived".', "temporal"),
        ("Which came earlier: 'July' or 'September'?", "temporal"),
        ('请回顾“周末出游”和"去学校"的顺序', "temporal"),
        ('What caused "ERR-184"?', "exact_code"),
        ("Look for 'CPSSJC-123' here", "exact_code"),
        ('Locate "/opt/build/output.json"', "exact_code"),
        ("Explain 91adcfe", "exact_code"),
        ("105310", "exact_code"),
        ("请查ERR-184的报错", "exact_code"),
        ('Find the symbol "E_CONNRESET"', "exact_code"),
    ],
)
def test_quotes_alone_do_not_identify_codes(query, route):
    assert route_query(query) == route


def test_compact_user_and_dated_evidence_survive_a_full_size_noise_pool():
    rows = [
        {
            "w": i,
            "actor": "assistant",
            "relevance": 5.0,
            "text": f"release guidelines version {i} " + chr(65 + i) * 3900,
        }
        for i in range(8)
    ]
    rows.extend(
        [
            {
                "w": 9,
                "actor": "user",
                "text": "My release preference is a quiet launch.",
                "relevance": 2.8,
            },
            {
                "w": 10,
                "text": "Launch moved to Monday.",
                "occurred_from": 1766361600000000,
                "relevance": 2.7,
            },
        ]
    )
    result, decisions = packet("When was my release launch?", rows)
    assert {9, 10} <= {d["w"] for d in decisions[:2]}
    assert {9, 10} <= {r["w"] for r in result["left_witnesses"]}
    assert "[2025-12-22" in result["packet"]
    assert any(d["outcome"] == "budget" for d in decisions)
    assert result == packet("When was my release launch?", list(rows))[0]


def test_marginal_coverage_changes_the_second_pick_across_sources():
    rows = [
        {"w": 1, "text": "violet first", "relevance": 3.0},
        {"w": 2, "text": "violet second", "relevance": 2.8},
        {"w": 3, "text": "amber third", "relevance": 2.6},
    ]
    result, decisions = packet("violet amber", rows, budget=95)
    assert [r["w"] for r in result["left_witnesses"]] == [1, 3]
    assert [d["w"] for d in decisions] == [1, 3, 2]
    assert decisions[1]["priority"] > decisions[2]["priority"]
    assert decisions[1]["score"] < decisions[2]["score"]


def test_exact_tier_precedes_density_soft_cap_and_near_duplicate_elimination():
    boilerplate = " one two three four five six seven eight nine ten eleven twelve"
    original = {
        "w": 10,
        "actor": "assistant",
        "text": "ERR-184" + boilerplate + " x" * 2400,
        "relevance": 1,
    }
    impostor = {
        "w": 2,
        "actor": "user",
        "text": "ERR-185" + boilerplate + " x",
        "relevance": 100,
    }
    result, decisions = packet('Explain "ERR-184"', [impostor, original], budget=125)
    assert "ERR-184" in result["packet"] and "ERR-185" not in result["packet"]
    assert "also_in" not in result["packet"]
    assert decisions[0]["exact"] and decisions[0]["outcome"] == "clipped"
    assert decisions[1]["outcome"] == "budget"
    assert result["left_witnesses"][0]["text"] == original["text"]
    assert not any(k.startswith("_") for k in original)


def test_undated_native_order_preserves_updates_without_sorting_blinded_sources():
    rows = [
        {
            "w": 10,
            "source": "x",
            "text": "changed to orange",
            "occurred_from": None,
            "observed_us": 1,
        },
        {
            "w": 2,
            "source": "x",
            "text": "initial red",
            "occurred_from": None,
            "observed_us": 5,
        },
        {
            "w": 12,
            "source": "x",
            "text": "changed to blue",
            "occurred_from": None,
            "observed_us": 2,
        },
        {"w": 6, "source": "y", "text": "another session"},
        {"w": 11, "occurred_from": 3, "text": "third"},
        {"w": 13, "occurred_from": 1, "text": "first"},
    ]
    result, _ = packet("colors", rows)
    assert [r["w"] for r in result["witnesses"]] == [2, 6, 10, 12, 13, 11]
    assert result["packet"].count("[undated]") == 4
    rows[0]["source_order"], rows[1]["source_order"] = 2, 10
    result, _ = packet("colors", rows)
    assert [r["w"] for r in result["witnesses"]] == [10, 6, 2, 12, 13, 11]


def test_timeline_is_whole_and_distinct_even_if_support_and_terms_are_visible():
    rows = [{"w": 1, "text": "launch moved Monday " + "more " * 600}]
    card = {
        "memo_id": 17,
        "supporting_ws": [1],
        "text": "launch moved Monday",
        "_timeline": True,
        "_observation": True,
        "observed_at": "unknown",
        "scope": "public",
        "relevance": 3.0,
    }
    result, decisions = packet("launch timeline", rows, [card], plan_derived=True)
    assert result["derived_cards"][0]["text"] == card["text"]
    assert decisions[-1]["memo_id"] == 17 and decisions[-1]["outcome"] == "selected"
    assert "observed_at=unknown scope=public" in result["packet"]
    for replacement, outcome in [
        (dict(card, _timeline=False), "dedup"),
        (dict(card, text=rows[0]["text"]), "dedup"),
        (dict(card, text="too large" * 400), "budget"),
    ]:
        result, decisions = packet(
            "launch timeline", rows, [replacement], plan_derived=True
        )
        assert not result["derived_cards"] and decisions[-1]["outcome"] == outcome
        assert len(decisions) == 2


def test_released_reservation_traces_only_final_plan_and_includes_both_dedup_steps():
    rows = [
        {"w": 1, "text": "original " + "x" * 900},
        {"w": 2, "text": "original " + "x" * 900},
    ]
    cards = [{"memo_id": 3, "text": "summary", "supporting_ws": [1]}]
    result, decisions = packet("original", rows, cards, 1000, plan_derived=True)
    assert result["packet"] == packet("original", rows, budget=1000)[0]["packet"]
    assert result["explain"]["budget"]["released_bytes"] > 0
    assert [d["outcome"] for d in decisions] == ["dedup", "selected", "dedup"]
    assert decisions[1]["remaining"] == 1000 and decisions[1]["cost"] == len(
        result["packet"].encode()
    )
    assert decisions[2]["reason"] == "cross_channel_supporting_in_left"


def test_trace_excludes_ineligible_ids_and_contains_no_candidate_payloads():
    rows = [
        {
            "w": 1,
            "text": "visible",
            "neighbors": [{"w": 91, "text": "hidden", "revoked": True}],
        },
        {"w": 91, "text": "hidden"},
        {"w": 97, "text": "<private>hidden</private>"},
        {"w": 92, "text": "stale", "stale": True},
        {"w": 93, "text": "foreign", "domain_id": "different"},
        {"w": 94, "text": "gone", "erased": True},
        {"w": 2, "text": "unselected" * 50, "source": "private source"},
        {"w": "private string", "text": "!!!"},
    ]
    cards = [
        {"memo_id": 95, "text": "dependent", "supporting_ws": [91]},
        {"memo_id": 98, "text": "dependent", "supporting_ws": [97]},
        {"memo_id": 96, "text": "stale card", "revoked": True},
    ]
    result, decisions = packet("visible", rows, cards, 45)
    assert len(decisions) == 3
    assert {d["w"] for d in decisions} == {None, 1, 2}
    assert {d["outcome"] for d in decisions} == {"selected", "budget", "other"}
    assert all(d["memo_id"] is None for d in decisions)
    assert not any(
        x in json.dumps(decisions)
        for x in ("visible", "unselected", "private", "hidden")
    )
    assert "hidden" not in str(result)
    assert "explain" not in assemble_evidence_packet("visible", rows)


def test_zero_and_exhausted_budgets_still_trace_each_eligible_row():
    rows = [
        {"w": 1, "text": '汉字🙂"<>\\' * 10, "relevance": 5.0},
        {"w": 2, "text": "tail"},
    ]
    full = len(_render(rows[0], "UTC").encode())
    for budget in (0, 15, 41, full, full + 1, 512):
        result, decisions = packet("汉字", rows, budget=budget)
        assert len(decisions) == 2
        assert decisions[1]["remaining"] == budget - decisions[0]["charged_bytes"]
        if budget <= 15:
            assert not result["packet"]
        if budget == full:
            assert (
                decisions[1]["remaining"] == 0 and decisions[1]["outcome"] == "budget"
            )
        for line in result["packet"].splitlines():
            assert " w=" in json.loads(line[5:])


def test_repetition_does_not_turn_a_compact_original_into_a_duplicate():
    rows = [
        {"w": 1, "text": "quiet launch " * 1000, "actor": "assistant", "relevance": 4},
        {"w": 2, "text": "quiet launch", "actor": "user", "relevance": 2},
    ]
    result, decisions = packet("quiet launch", rows, budget=256)
    assert [r["w"] for r in result["left_witnesses"]] == [2]
    assert [d["outcome"] for d in decisions] == ["selected", "budget"]


def test_relative_path_precision_includes_the_first_directory():
    rows = [
        {"w": 1, "text": "docs/index.py", "relevance": 20},
        {"w": 2, "text": "src/index.py", "relevance": 1},
    ]
    result, decisions = packet('Locate "src/index.py"', rows, budget=64)
    assert [d["exact"] for d in decisions] == [True, False]
    assert "src/index.py" in result["packet"]


def test_preplanned_card_cannot_clip_a_complete_primary_original():
    rows = [{"w": 1, "text": "complete " + "x" * 950}]
    cards = [{"memo_id": 1, "text": "other historical context", "supporting_ws": [2]}]
    result, decisions = packet("complete", rows, cards, 1000, plan_derived=True)
    assert [d["outcome"] for d in decisions] == ["selected", "budget"]
    assert result["packet"] == packet("complete", rows, budget=1000)[0]["packet"]


def test_interval_preserves_short_user_date_even_after_terms_are_covered():
    rows = [
        dict(w=1, actor="assistant", text="delivery deadline shipping between " + "x"*650, relevance=6),
        dict(w=2, actor="user", text="My shipping deadlines end on August 9, 2030.", relevance=2.2),
        dict(w=3, actor="user", text="Banquet on August 8.", relevance=2.2),
    ]
    _, trace = packet("How many days between shipping and delivery deadline?", rows, budget=730)
    assert trace[0]["w"] == 2
    assert trace[0]["outcome"] == "selected"
    assert next(d for d in trace if d["w"] == 3)["score"] == 2.2


@pytest.mark.parametrize("timestamp", [{"occurred_from":1750000000000000},{"observed_us":0}])
def test_numeric_tie_breaks_even_with_shared_timestamps(timestamp):
    rows = [dict(w=i, source="same", text=f"note {i} record {i}", **timestamp) for i in [10,2,12]]
    result,_=packet("list all notes", rows)
    assert [r["w"] for r in result["left_witnesses"]]==[2,10,12]
    if "observed_us" in timestamp:
        assert "1970" not in result["packet"] and "[undated]" in result["packet"]


@pytest.mark.parametrize(("query","text"),[
    ("签约和上线相隔几天？","今年5月3日签约。"),
    ("How many days between packing and shipping?","Shipping on May 15th."),
])
def test_explicit_interval_dates_across_languages(query,text):
    row=dict(w=7, actor="user", text=text,relevance=3.0)
    _, trace=packet(query,[row])
    assert trace[0]["score"]>4


def test_plain_english_is_not_a_hex_hash():
    assert route_query("The sign was defaced")!="exact_code"
