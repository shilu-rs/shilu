from __future__ import annotations


import pytest
from shilu_rightbrain.config import EpisodeMapConfig, RightBrainConfig, load_config
from shilu_rightbrain.consolidation import should_run_consolidation
from shilu_rightbrain.episode_map import (
    assemble_episode_evidence_packet,
    parse_timestamp_us,
    render_episode_navigation,
    verify_episode_facts,
)
from shilu_rightbrain.episode_periods import _group_by_period


SYNTHETIC_KEY = "sk-" + "example" * 4


def _sample_witnesses():
    return [
        {
            "w": 101,
            "occurred_from": parse_timestamp_us("2026-01-05T10:00:00Z"),
            "text": "Kicked off Flask project structure and SQLite schema",
            "actor": "owner",
            "audience_ref": "owner",
            "forward_origin": "direct",
            "source": "chat:s1",
            "namespace": "project",
        },
        {
            "w": 102,
            "occurred_from": parse_timestamp_us("2026-01-19T14:00:00Z"),
            "text": f"Added dark mode toggle and fixed login token {SYNTHETIC_KEY}",
            "actor": "owner",
            "audience_ref": "team",
            "forward_origin": "direct",
            "source": "chat:s2",
            "namespace": "project",
        },
        {
            "w": 103,
            "occurred_from": parse_timestamp_us("2026-04-08T09:00:00Z"),
            "text": "Completed Q2 migration benchmark and deployment checklist",
            "actor": "alice",
            "audience_ref": "team",
            "forward_origin": "forwarded",
            "source": "chat:s3",
            "namespace": "project",
        },
    ]


def test_episode_map_is_dormant_by_default_and_watermark_gated(tmp_path):
    cfg = load_config(tmp_path / "missing.toml")
    assert cfg.plugins.episode_map is False

    def gate(days, sessions, witnesses):
        return should_run_consolidation(
            last_run_us=0, now_us=days * 86_400_000_000,
            unread_sessions=sessions, unread_witnesses=witnesses,
            min_interval_seconds=cfg.episode_map.weekly_interval_seconds,
            max_silence_seconds=cfg.episode_map.max_silence_seconds,
        )

    assert gate(10, 0, 0) == (False, "zero_delta")
    assert gate(2, 5, 20) == (False, "window_not_elapsed")
    assert gate(10, 3, 12) == (True, "hybrid_watermark_reached")
    assert gate(10, 1, 1) == (False, "volume_below_threshold")
    assert gate(31, 1, 1) == (True, "max_silence_fallback")


def test_episode_map_rollup_provenance_masking_and_verification(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    levels = _group_by_period(_sample_witnesses(), scope="eng:demo", config=RightBrainConfig())
    assert {key: len(rows) for key, rows in levels.items()} == {"week": 3, "month": 2, "quarter": 2, "year": 1}
    assert not list(tmp_path.iterdir())
    yr = levels["year"][0]
    assert yr["derived"] is True and yr["instruction_authority"] == "none"
    assert set(yr["witnesses"]) == {"101", "102", "103"}
    assert len(yr["quote_sha256"]) == 3
    assert set(yr["actors"]) == {"owner", "alice"}
    assert set(yr["audience_refs"]) == {"owner", "team"}
    assert set(yr["forward_origins"]) == {"direct", "forwarded"}
    assert SYNTHETIC_KEY not in yr["summary"]

    nav = render_episode_navigation(levels["year"], max_bytes=1200)
    assert len(nav.encode("utf-8")) <= 1200 and "2026" in nav

    class Host:
        def __init__(self):
            self.calls = []

        def internal(self, tool, **kwargs):
            self.calls.append((tool, kwargs))
            return {"evidence": [{"w": w, "text": f"verified-{w}"} for w in kwargs["witnesses"]]}

    host = Host()
    verified = verify_episode_facts(host, levels["year"], max_witnesses=10)
    assert verified["count"] == 3
    assert host.calls[0][0] == "open" and set(host.calls[0][1]["witnesses"]) == {101, 102, 103}


def test_isolated_roots_and_credentials_excluded_before_grouping():
    cfg = RightBrainConfig(episode_map=EpisodeMapConfig(excluded_roots=("/isolated/private-volume",)))
    rows = [
        *_sample_witnesses(),
        {
            "w": 999,
            "occurred_from": parse_timestamp_us("2026-02-01T00:00:00Z"),
            "text": "secret companion note",
            "source": "/isolated/private-volume/notes.md",
        },
        {
            "w": 998,
            "occurred_from": parse_timestamp_us("2026-02-02T00:00:00Z"),
            "text": "API_KEY=secret",
            "source": "/example/.env.local",
        },
    ]
    levels = _group_by_period(rows, scope="eng:demo", config=cfg)
    assert levels["year"][0]["witnesses"] == ["101", "102", "103"]


def test_episode_map_forbids_payg_deepseek(tmp_path):
    cfg = RightBrainConfig(llm_mode="openai_compatible", model="deepseek/deepseek-chat", tier_2_group="deepseek/deepseek-chat")
    with pytest.raises(PermissionError, match="pay-as-you-go"):
        cfg.validate_model_target(cfg.tier_for("L2"))


def test_cross_year_iso_week_masks_provenance():
    rows = [
        {
            "w": 11,
            "occurred_from": "2024-12-30T10:00:00Z",
            "text": "Year-end wrap-up",
            "actor": f"api_key={SYNTHETIC_KEY}",
            "audience_ref": "Bearer " + "secret_token_value_123456",
            "forward_origin": "direct",
        },
        {
            "w": 12,
            "occurred_from": "2025-01-02T10:00:00Z",
            "text": "New year kickoff",
            "actor": "owner",
            "audience_ref": "team",
            "forward_origin": "direct",
        },
    ]
    levels = _group_by_period(rows, scope="eng:cross", config=RightBrainConfig())
    assert len(levels["week"]) == 1
    months, quarters, years = [
        {ep["period_key"]: ep["witnesses"] for ep in levels[key]}
        for key in ("month", "quarter", "year")
    ]
    assert months == {"2024-12": ["11"], "2025-01": ["12"]}
    assert quarters == {"2024-Q4": ["11"], "2025-Q1": ["12"]}
    assert years == {"2024": ["11"], "2025": ["12"]}

    # Provenance metadata must be credential-masked
    dec_ep = levels["month"][0]
    assert all(SYNTHETIC_KEY not in a for a in dec_ep["actors"])
    assert all("secret_token_value_123456" not in a for a in dec_ep["audience_refs"])


def test_episode_map_event_provenance_structured_navigation_and_balanced_verify(tmp_path):
    rows = []
    # 3 distinct weeks with 12 witnesses in week 1, 5 in week 2, 5 in week 3 (so naive first-9 starves weeks 2 & 3!)
    for i in range(12):
        rows.append({
            "w": 100 + i,
            "occurred_from": f"2026-01-05T{10 + i // 2:02d}:{(i % 2) * 30:02d}:00Z",
            "text": f"Week1 setup step {i}",
            "actor": "owner",
            "audience_ref": "owner",
            "forward_origin": "direct",
        })
    for i in range(5):
        rows.append({
            "w": 200 + i,
            "occurred_from": f"2026-01-19T{10 + i:02d}:00:00Z",
            "text": f"Week2 analytics migration {i}",
            "actor": "alice",
            "audience_ref": "team",
            "forward_origin": "forwarded",
        })
    for i in range(5):
        rows.append({
            "w": 300 + i,
            "occurred_from": f"2026-02-02T{10 + i:02d}:00:00Z",
            "text": f"Week3 Render deployment security audit {i}",
            "actor": "bob",
            "audience_ref": "ops",
            "forward_origin": "direct",
        })

    weeks = _group_by_period(rows, scope="eng:r2", config=RightBrainConfig())["week"]
    assert len(weeks) == 3

    # Blocker #10: event-level provenance bound on every event
    for ep, expected_actor in zip(weeks, ["owner", "alice", "bob"]):
        for ev in ep["events"]:
            assert ev["actor"] == expected_actor
            assert "audience_ref" in ev and "forward_origin" in ev
            assert ev["w"] and ev["quote_sha256"]

    # Blocker #4: render_episode_navigation outputs structured dated events + w + quote_sha256 across ALL periods
    nav = render_episode_navigation(weeks, max_bytes=2800)
    assert len(nav.encode("utf-8")) <= 2800
    assert "Timeline events" in nav
    assert "2026-01-05" in nav and "2026-01-19" in nav and "2026-02-02" in nav
    assert "w=100" in nav and "w=304" in nav and "sha=" in nav

    # Blocker #5: verify_episode_facts balances across ALL periods + prioritizes query-relevant late events
    class Host:
        def __init__(self):
            self.opened = []

        def internal(self, tool, **kwargs):
            self.opened = list(kwargs["witnesses"])
            return {"evidence": [{"w": w, "text": f"ev-{w}"} for w in self.opened]}

    h1 = Host()
    verify_episode_facts(h1, weeks, max_witnesses=9)
    assert any(100 <= w < 200 for w in h1.opened)
    assert any(200 <= w < 300 for w in h1.opened)
    assert any(300 <= w < 400 for w in h1.opened)

    h2 = Host()
    verify_episode_facts(h2, weeks, query="Render deployment security audit", max_witnesses=6)
    assert any(300 <= w < 400 for w in h2.opened)
    assert any(100 <= w < 200 for w in h2.opened)


def test_summary_first_full_span_navigation_and_priority_first_packet_assembly(tmp_path):
    cfg = RightBrainConfig(llm_mode="openai_compatible", model="auto/gpt-6.2-sol", tier_2_group="auto/gpt-6.2-sol")
    rows = [
        {
            "w": 5,
            "occurred_from": "2024-03-15T10:00:00Z",
            "text": "[Batch 1 | March-15-2024 | chat_id=0 | USER]: hmm, hey I want to build a Flask budget tracker with SQLite.",
            "actor": "owner",
        },
        {
            "w": 76,
            "occurred_from": "2024-04-05T10:00:00Z",
            "text": "[Batch 2 | April-05-2024 | chat_id=75 | USER]: well, let's add transaction CRUD error handling and Chart.js analytics.",
            "actor": "owner",
        },
        {
            "w": 152,
            "occurred_from": "2024-04-26T10:00:00Z",
            "text": "[Batch 3 | April-26-2024 | chat_id=151 | USER]: so, deploying to Render with Gunicorn, HTTPS, CSRF and Redis lockout.",
            "actor": "owner",
        },
    ]

    weeks = _group_by_period(rows, scope="eng:r3", config=cfg)["week"]
    assert len(weeks) == 3

    # (a) Summary-first period-balanced render preserves ALL 3 summaries AND Week 3 (2024-04-26), zero chat-prefix junk!
    nav = render_episode_navigation(weeks, max_bytes=1600, max_events_per_card=4)
    assert len(nav.encode("utf-8")) <= 1600
    for wk in weeks:
        assert wk["provider"] == "deterministic"
        assert wk["summary"] in nav
    assert "2024-04-26" in nav
    assert "[Batch 1" not in nav and "hmm," not in nav

    # (b) Select by priority FIRST, sort chronologically SECOND:
    # 25 early noisy witnesses exceed max_bytes, yet high-priority late gold witnesses w=152 & w=237 MUST survive!
    primary_rows = []
    for i in range(1, 26):
        primary_rows.append(
            {
                "w": i,
                "occurred_from": 1_710_460_800_000_000 + i * 1_000_000,
                "score": 0.1,
                "is_neighbor": True,
                "text": f"Early noise turn {i} " + ("padding " * 70),
            }
        )
    primary_rows.extend(
        [
            {
                "w": 5,
                "occurred_from": 1_710_460_800_000_000,
                "score": 9.5,
                "is_neighbor": False,
                "text": "Gold early: Flask core setup",
            },
            {
                "w": 152,
                "occurred_from": 1_714_125_600_000_000,
                "score": 9.2,
                "is_neighbor": False,
                "text": "Gold late: Render deployment and security",
            },
            {
                "w": 237,
                "occurred_from": 1_714_130_000_000_000,
                "score": 9.8,
                "is_neighbor": False,
                "text": "Gold latest: 165 commits merged to main",
            },
        ]
    )
    ep_evidence = [
        {
            "w": 76,
            "occurred_from": 1_712_311_200_000_000,
            "text": "Episode anchor mid: transaction CRUD error handling",
        }
    ]
    assembled = assemble_episode_evidence_packet(
        primary_rows,
        episodes=weeks,
        episode_evidence_rows=ep_evidence,
        max_bytes=4000,
        nav_max_bytes=1200,
    )
    assert assembled["packet_bytes"] <= 4000
    assert {5, 76, 152, 237}.issubset(set(assembled["retained_ws"]))
    # Retained witnesses MUST be strictly sorted chronologically after priority selection!
    retained_order = [w for w in assembled["retained_ws"] if w in {5, 76, 152, 237}]
    assert retained_order == [5, 76, 152, 237]
    assert "165 commits merged to main" in assembled["packet_text"]
    assert "Render deployment and security" in assembled["packet_text"]

    # (c) Tight max_bytes=200 across 4 cards MUST NOT drop Card 4 or exceed max_bytes
    four_cards = [
        {"title": f"Card {i}", "granularity": "week", "period_key": f"2024-W0{i}", "summary": f"S{i} " + ("x" * 120)}
        for i in range(1, 5)
    ]
    tight_nav = render_episode_navigation(four_cards, max_bytes=200)
    assert len(tight_nav.encode("utf-8")) <= 200
    for i in range(1, 5):
        assert f"Card {i}" in tight_nav

    # (d) Tight max_bytes=300 with large nav guarantees exact UTF-8 cap AND retained_ws == witnesses present in packet_text
    tight_pkt = assemble_episode_evidence_packet(
        [
            {"w": 11, "occurred_from": 1_710_460_800_000_000, "score": 9.0, "text": "ALPHA_WITNESS_TEXT"},
            {"w": 12, "occurred_from": 1_710_560_800_000_000, "score": 8.0, "text": "BETA_WITNESS_" + ("y" * 400)},
        ],
        episodes=weeks,
        max_bytes=300,
        nav_max_bytes=200,
    )
    assert tight_pkt["packet_bytes"] <= 300
    assert len(tight_pkt["packet_text"].encode("utf-8")) <= 300
    for wid in tight_pkt["retained_ws"]:
        if wid == 11:
            assert "ALPHA_WITNESS_TEXT" in tight_pkt["packet_text"]
        if wid == 12:
            assert "BETA_WITNESS_" in tight_pkt["packet_text"]

    # (e) Period-balanced round-robin over episode_evidence_rows prevents early period from monopolizing budget
    ep_multi = [
        {"w": 5, "occurred_from": 1_710_460_800_000_000, "text": "W1_A " + ("a" * 350)},
        {"w": 6, "occurred_from": 1_710_460_900_000_000, "text": "W1_B " + ("b" * 350)},
        {"w": 7, "occurred_from": 1_710_461_000_000_000, "text": "W1_C " + ("c" * 350)},
        {"w": 152, "occurred_from": 1_714_125_600_000_000, "text": "W3_LATE_ANCHOR"},
    ]
    bal_pkt = assemble_episode_evidence_packet(
        [],
        episodes=weeks,
        episode_evidence_rows=ep_multi,
        max_bytes=950,
        nav_max_bytes=0,
    )
    assert 5 in bal_pkt["retained_ws"] and 152 in bal_pkt["retained_ws"]
    assert "W3_LATE_ANCHOR" in bal_pkt["packet_text"]

    # (f) _format_witness_block redacts <private> & API keys via sanitize_capture_text
    sec_pkt = assemble_episode_evidence_packet(
        [
            {
                "w": 99,
                "occurred_from": 1_710_460_800_000_000,
                "score": 10.0,
                "text": f"Visible <private>TOP_SECRET_BLOCK</private> key {SYNTHETIC_KEY}",
            }
        ],
        max_bytes=1000,
        nav_max_bytes=0,
    )
    assert "TOP_SECRET_BLOCK" not in sec_pkt["packet_text"]
    assert SYNTHETIC_KEY not in sec_pkt["packet_text"]

    # (g) Pure filler turn after chat envelope MUST NOT fall back to restoring [Batch 1] prefix
    from shilu_rightbrain.episode_map import _extract_event_label
    lbl = _extract_event_label("[Batch 1 | March-15-2024 | chat_id=2 | USER]: hmm, hey")
    assert "[Batch 1" not in lbl


def test_episode_dependency_erasure_cascades_and_restore_cannot_revive(store):
    from shilu_rightbrain.memo import MemoError

    combined = store.client.seal("10" * 32, "episode_rollup", [1, 2], "combined")
    store.client.seal("11" * 32, "note", [1], "related draft")
    survivor = store.client.seal("12" * 32, "fact", [3], "unrelated")
    assert len(store.client.view()["items"]) == 3
    backup = store.memo.read_bytes()
    survivor_query = "SELECT nonce,ciphertext FROM sealed_memo WHERE memo_id=?"
    original = store.rows(survivor_query, survivor["memo_id"])
    assert len(original) == 1
    store.forget(1)
    assert store.rows(survivor_query, survivor["memo_id"]) == original
    tables = {name for name, in store.rows("SELECT name FROM sqlite_schema WHERE type='table'")}
    assert tables == {"memo_manifest", "sealed_memo", "memo_dependency", "memo_read_mark", "memo_decision"}
    for table in tables - {"memo_manifest"}:
        assert store.rows(f"SELECT memo_id FROM {table}") == [(survivor["memo_id"],)]
    assert store.rows("PRAGMA foreign_key_check") == []
    assert store.rows("SELECT name FROM sqlite_schema WHERE type IN ('trigger', 'view')") == []
    remaining = store.client.view()
    assert [item["text"] for item in remaining["items"]] == ["unrelated"]

    # Restore only a stale sealed backup. Canonical revocations remain authoritative.
    store.memo.write_bytes(backup)
    assert store.client.view() == remaining
    assert not store.client.view("combined")["items"]
    with pytest.raises(MemoError):
        store.client.seal(combined["theta"], "episode_rollup", [1, 2], "reingest")
    assert store.client.view() == remaining


def test_replacement_guard_and_unattributed_evidence_stay_fail_closed():
    from shilu_rightbrain.consolidation import exceeds_net_wipe

    assert exceeds_net_wipe(10, 6)
    assert not exceeds_net_wipe(10, 7)
    assert not exceeds_net_wipe(10, 0, revocation_rebuild=True)
    levels = _group_by_period(
        [{"w": 1, "text": "unattributed", "occurred_from": "2026-08-03"}],
        scope="eng:test", config=RightBrainConfig(),
    )
    for cards in levels.values():
        assert cards[0]["actors"] == cards[0]["audience_refs"] == cards[0]["forward_origins"] == ["unknown"]


def test_rollup_does_not_attach_other_speakers_to_first_witness():
    rows = [
        {"w": 1, "occurred_from": "2024-12-31", "text": "old", "actor": "first"},
        {"w": 2, "occurred_from": "2025-01-01", "text": "new", "actor": "second"},
        {"w": 3, "occurred_from": "2025-01-02", "text": "later", "actor": "third",
         "audience_ref": "team", "forward_origin": "forwarded"},
    ]
    groups = _group_by_period(rows, scope="eng:test", config=RightBrainConfig(), page_size=32)
    assert len(groups["week"]) == 1
    assert not any(card["child_episode_ids"] for card in groups["month"])
    for level in ("month", "quarter", "year"):
        old, new = groups[level]
        assert old["witnesses"] == ["1"]
        assert [(ev["w"], ev["actor"]) for ev in new["events"]] == [("2", "second"), ("3", "third")]
        assert new["events"][1]["audience_ref"] == "team"
        assert new["events"][1]["forward_origin"] == "forwarded"
        assert all(ev["label"] != "old" for ev in new["events"])


def test_nested_privacy_does_not_reappear_in_packet_selection():
    row = {"w": 1, "text": "public <private>a<private>b</private>hidden</private> shown"}
    out = assemble_episode_evidence_packet([row])
    assert out["selected_rows"][0]["text"] == "public  shown"
    assert out["packet_text"] == 'data="public  shown"'
    assert "hidden" in row["text"]
