from __future__ import annotations


import pytest
from shilu_rightbrain.config import EpisodeMapConfig, RightBrainConfig, load_config
from shilu_rightbrain.consolidation import should_run_consolidation
from shilu_rightbrain.episode_periods import _group_by_period
from shilu_rightbrain.operator_memo import parse_timestamp_us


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

    # (g) Pure filler turn after chat envelope MUST NOT fall back to restoring [Batch 1] prefix
    from shilu_rightbrain.operator_memo import _extract_event_label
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


def test_packet_and_memo_timestamp_units_stay_distinct():
    import pytest
    from shilu_rightbrain.packetizer import _utc_us

    assert _utc_us(0) is None and parse_timestamp_us(0) == 0
    assert _utc_us(-2) == -2_000_000 and parse_timestamp_us(-2) == -2
    assert _utc_us(10**14) == parse_timestamp_us(10**14) == 10**14
    assert parse_timestamp_us("10000000000") == 10**10 and parse_timestamp_us("2") == 2_000_000
    assert _utc_us("bad") is None and parse_timestamp_us("1970-01-01") == 0
    with pytest.raises(ValueError):
        parse_timestamp_us("bad")
    assert _utc_us("1970-01-01T01:00:00+01:00") == parse_timestamp_us("1970-01-01T00:00:00Z")
