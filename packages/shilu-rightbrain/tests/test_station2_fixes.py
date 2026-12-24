import json
import subprocess

import pytest

from shilu_rightbrain.memo import MemoError

from shilu_rightbrain.handoff_worker import _focus_title, _strip_focus_host_envelopes
from shilu_rightbrain.config import RightBrainConfig
from shilu_rightbrain.profile_focus import _focus_id, _safe_title, _trim
from shilu_rightbrain.s3_rules import _is_explicit_rule_signal, classify_tier
from shilu_rightbrain.shilu_timeline import _keep_revision_heads, adaptive_neighbor_framing, index, prepare_shilu_query


def test_latest_uses_fixed_dual_channels_and_preserves_provenance_and_time_basis():
    class Host:
        def __init__(self):
            self.calls = []

        def internal(self, tool, **kwargs):
            self.calls.append((tool, kwargs))
            if kwargs["order"] == "relevance":
                return {"evidence": [
                    {"w": "same", "source": "relevance", "occurred_from": 1_735_689_600_000_000},
                    {"w": "observed", "source": "relevance", "observed_us": 1_735_689_600_000_000},
                    {"w": "missing", "source": "relevance"},
                ]}
            if kwargs.get("max_per_family") == 2:
                return {"evidence": [
                    {"w": "same", "source": "recent", "also_in": ["recent-channel"]},
                    {"w": "r2", "source": "recent-2", "occurred_from": 1_735_689_601_000_000},
                    {"w": "r3", "source": "recent-3", "occurred_from": 1_735_689_602_000_000},
                    {"w": "r4", "source": "recent-4", "occurred_from": 1_735_689_603_000_000},
                ]}
            return {"evidence": []}

    host = Host()
    packet = index(host, "预算", limit=10, pool_limit=10)
    assert [(call[1]["order"], call[1]["limit"]) for call in host.calls] == [("relevance", 10), ("relevance", 10)]
    assert host.calls[1][1]["collapse"] == "revision_chain"
    rows = {row["w"]: row for row in packet["evidence"]}
    assert rows["same"]["time_basis"] == "occurred"
    assert rows["same"]["event_date"] == "2025-01-01"
    assert rows["observed"]["time_basis"] == "observed" and "event_date" not in rows["observed"]
    assert rows["missing"]["time_basis"] == "missing" and "event_date" not in rows["missing"]


def test_latest_recent_fallback_prevents_single_long_session_starvation():
    class StarvedHost:
        def __init__(self):
            self.calls = []

        def internal(self, tool, **kwargs):
            self.calls.append(kwargs)
            if kwargs.get("collapse") == "revision_chain":
                return {"evidence": [{"w": 10, "occurred_from": 200}, {"w": 11, "occurred_from": 210}]}
            return {"evidence": [{"w": 1, "occurred_from": 100}]}

    host = StarvedHost()
    packet = index(host, "update", limit=10, pool_limit=10)
    assert len(host.calls) == 2
    assert host.calls[1]["collapse"] == "revision_chain"
    assert {row["w"] for row in packet["evidence"]} == {1, 10, 11}


def test_explicit_time_to_legacy_fallback_excludes_future_and_undated_rows():
    class LegacyHost:
        def internal(self, tool, **kwargs):
            if "strict_time" in kwargs:
                raise TypeError("legacy host")
            return {"evidence": [
                {"w": 1, "occurred_from": 10},
                {"w": 2, "observed_us": 20},
                {"w": 3, "occurred_from": 30},
                {"w": 4},
                {"w": 5, "occurred_from": 0, "observed_us": 0},
            ]}

    packet = index(LegacyHost(), "history", order="relevance", limit=10, pool_limit=10, time_to=20)
    assert [row["w"] for row in packet["evidence"]] == [1, 2]


def test_adaptive_neighbor_framing_caps_hydration_at_max_anchors_and_handles_index_rows():
    class CountingHost:
        def __init__(self):
            self.center_opens = []

        def internal(self, tool, **kwargs):
            if "before" in kwargs:
                return {"evidence": []}
            self.center_opens.append(kwargs["witness"])
            return {"evidence": [{"w": kwargs["witness"], "text": "x" * 500, "occurred_from": kwargs["witness"]}]}

    rows = [{"w": i, "revision": 1} for i in range(1, 25)]
    host = CountingHost()
    adaptive_neighbor_framing(host, rows, max_bytes=20000, max_anchors=3)
    assert host.center_opens == [1, 2, 3]

    zero_host = CountingHost()
    adaptive_neighbor_framing(zero_host, rows, max_bytes=20000, max_anchors=0)
    assert zero_host.center_opens == []


def test_adaptive_neighbor_framing_only_expands_short_high_confidence_text_and_caps_bytes():
    class Host:
        def __init__(self):
            self.opens = []

        def internal(self, tool, **kwargs):
            self.opens.append(kwargs)
            return {"evidence": [
                {"w": "before", "text": "before", "occurred_from": 1},
                {"w": "after", "text": "after", "occurred_from": 3},
            ]}

    host = Host()
    rows = [{"w": "anchor", "text": "short", "confidence": 0.95, "occurred_from": 2}]
    framed = adaptive_neighbor_framing(host, rows, max_bytes=500)
    assert len(host.opens) == 1
    assert {row["w"] for row in framed} == {"before", "anchor", "after"}
    assert sum(len(json.dumps(row, ensure_ascii=False).encode()) + 1 for row in framed) <= 500

    host = Host()
    long_row = {"w": "long", "text": "x" * 400, "confidence": 0.99, "occurred_from": 2}
    framed_long = adaptive_neighbor_framing(host, [long_row], max_bytes=1200)
    assert framed_long == [long_row | {"time_basis": "occurred", "event_date": "1970-01-01"}]
    assert host.opens == []


def test_adaptive_neighbor_framing_opens_index_rows_and_keeps_observed_order():
    class Host:
        def __init__(self):
            self.opens = []

        def internal(self, tool, **kwargs):
            self.opens.append(kwargs)
            if "before" in kwargs:
                return {"evidence": [
                    {"w": 10, "text": "left", "revision": 4, "observed_us": 10},
                    {"w": 12, "text": "right", "revision": 4, "observed_us": 12},
                ]}
            return {"evidence": [{"w": 11, "text": "center", "revision": 4, "observed_us": 11}]}

    host = Host()
    framed = adaptive_neighbor_framing(host, [{"w": 11, "revision": 4, "confidence": 0.9}], max_bytes=1000)
    assert [row["w"] for row in framed] == [11, 10, 12]
    assert host.opens[0] == {"witness": 11, "offset": 0, "length": 2048}
    assert host.opens[1]["before"] == 1 and host.opens[1]["after"] == 1


def test_adaptive_neighbor_framing_falls_back_to_same_revision_numeric_neighbors():
    class Host:
        def internal(self, tool, **kwargs):
            if "before" in kwargs:
                raise TypeError("legacy open does not accept windows")
            witness = kwargs["witness"]
            revision = 9 if witness in (10, 11, 12) else 8
            return {"evidence": [{"w": witness, "text": str(witness), "revision": revision, "occurred_from": witness}]}

    framed = adaptive_neighbor_framing(
        Host(), [{"w": 11, "revision": 9, "text": "center", "confidence": 0.95, "occurred_from": 11}], max_bytes=1000,
    )
    assert {row["w"] for row in framed} == {10, 11, 12}


def test_index_time_to_forces_strict_time_and_collapse_is_configurable():
    class Host:
        def __init__(self):
            self.calls = []

        def internal(self, tool, **kwargs):
            self.calls.append(kwargs)
            return {"evidence": []}

    host = Host()
    index(host, "history", order="relevance", limit=1, pool_limit=1, time_to=123, collapse="none")
    assert host.calls[0]["time_to"] == 123
    assert host.calls[0]["strict_time"] is True
    assert host.calls[0]["collapse"] == "none"


def test_real_binary_index_locate_and_neighbor_framing(tmp_path, binary):
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    subprocess.run([str(binary), "--db", str(db), "--trust", str(trust), "init"], check=True, capture_output=True, text=True)
    items = [
        {"family": "integration", "logical": "short-before", "text": "before real-anchor", "observed_us": 1_000_000, "occurred_from": 1_000_000, "private_meta": {"family_kind": "append_container"}},
        {"family": "integration", "logical": "short-center", "text": "real-anchor", "observed_us": 1_000_001, "occurred_from": 1_000_001, "private_meta": {"family_kind": "append_container"}},
        {"family": "integration", "logical": "short-after", "text": "after real-anchor", "observed_us": 1_000_002, "occurred_from": 1_000_002, "private_meta": {"family_kind": "append_container"}},
        {"family": "integration", "logical": "long", "text": "long-anchor " + ("x" * 500), "observed_us": 1_000_003, "occurred_from": 1_000_003, "private_meta": {"family_kind": "append_container"}},
        {"family": "integration", "logical": "future", "text": "real-anchor future", "observed_us": 2_000_000, "occurred_from": 2_000_000, "private_meta": {"family_kind": "append_container"}},
    ]
    payload = json.dumps({"namespace": "session", "source": "integration", "version": "packed", "records": items}, ensure_ascii=False) + "\n"
    subprocess.run(
        [str(binary), "--db", str(db), "--trust", str(trust), "--allow", "session", "import", "--jsonl", "-"],
        input=payload, check=True, capture_output=True, text=True,
    )

    class BinaryHost:
        def internal(self, tool, **kwargs):
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": kwargs}}
            result = subprocess.run(
                [str(binary), "--db", str(db), "--trust", str(trust), "--allow", "session", "serve", "--stdio"],
                input=json.dumps(request) + "\n", check=True, capture_output=True, text=True,
            )
            response = json.loads(result.stdout)
            return response["result"]["structuredContent"]

    host = BinaryHost()
    indexed = index(host, "real-anchor", order="relevance", limit=12, pool_limit=12, collapse="none")
    assert indexed["evidence"]
    short = next(row for row in indexed["evidence"] if row.get("w") == 2)
    framed = adaptive_neighbor_framing(host, [short], max_bytes=4000)
    assert short["w"] in {row["w"] for row in framed}
    assert len(framed) == 3
    assert len(adaptive_neighbor_framing(host, [{"w": 4, "confidence": 0.99}], max_bytes=4000)) == 1
    historical = index(host, "real-anchor", order="relevance", limit=12, pool_limit=12, collapse="none", time_to=1_500_000)
    assert all(row.get("occurred_from", 0) <= 1_500_000 for row in historical["evidence"])
    assert not any(row.get("occurred_from") == 2_000_000 for row in historical["evidence"])


def test_correction_signal_requires_explicit_behavioral_syntax():
    ordinary = (
        "Why do some living rooms just feel naturally welcoming?",
        "What are the options here?",
        "Could you give a few practical examples?",
        "Can you help make this sound a bit more polished?",
        "I do not know what happened.",
        "I don't think so.",
        "I do not remember that.",
        "Please forget that I like keeping my living room tidy.",
        "Please forget my phone number.",
        "Please forget my phone number from now on",
        "ask_to_forget my address",
    )
    explicit = (
        "以后统一按简洁格式回复",
        "From now on, always keep the response concise.",
        "From now on, can you use concise formatting?",
        "Please forget the previous format and use concise replies from now on",
        "Do not add unsupported claims.",
        "Please avoid adding unsupported claims.",
    )
    assert not any(map(_is_explicit_rule_signal, ordinary))
    assert all(map(_is_explicit_rule_signal, explicit))


def test_directives_are_classified_without_promotion():
    assert classify_tier("以后使用简洁格式") == 1
    assert classify_tier("部署必须先问，回复简洁") == 2


def test_profile_focus_display_redacted_and_bounded():
    assert _focus_id("eng:x", "Plan 2026") != _focus_id("eng:x", "Plan 2027")
    for title in ("Quarterly budget plan 2026", "Quarterly budget review 2027"):
        assert _safe_title(title) == title[:-5]
    config = RightBrainConfig()
    assert len(_trim("示例" * 1000, config).encode()) <= config.profile_focus.max_bytes


def test_focus_filters_host_envelopes_aborted_and_ack_leads():
    assert _strip_focus_host_envelopes("<instructions>hidden boilerplate") == ""
    assert _strip_focus_host_envelopes("<turn_aborted foo>partial") == ""
    assert _focus_title("ok，继续推进一下") == ""


def test_index_public_packet_strips_revision_rank_and_query_uses_requested_timezone():
    class Host:
        def internal(self, _tool, **_kwargs):
            return {"evidence": [{"w": "w1", "source": "s", "revision": 1, "occurred_from": 1, "_revision_chain_rank": 0}]}

    packet = index(Host(), "topic", order="relevance", limit=1, pool_limit=1)
    assert all("_revision_chain_rank" not in row for row in packet["evidence"])
    prepared = prepare_shilu_query("today", tz="Asia/Shanghai")
    assert prepared["window"]["start_utc_us"] < prepared["window"]["end_utc_us"]


def test_keep_revision_heads_retains_earliest_source_revision():
    rows = [
        {"w": "w1", "source": "s", "revision": 1, "occurred_from": 1},
        {"w": "w2", "source": "s", "revision": 2, "occurred_from": 2, "_revision_chain_rank": 0},
        {"w": "w3", "source": "s", "revision": 3, "occurred_from": 3, "_revision_chain_rank": 1},
        {"w": "w4", "source": "other", "revision": 1, "occurred_from": 4},
    ]
    kept = _keep_revision_heads(rows, 3)
    assert {row["w"] for row in kept} >= {"w1", "w3"}


def test_recall_error_cannot_replay_an_old_result_or_disclose_input(store, tmp_path):
    store.client.seal("a1" * 32, "handoff", [1], "prior handoff")
    assert store.client.view()["items"]
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    other = type(store)(store.binary, foreign)
    other.memo.write_bytes(store.memo.read_bytes())
    other.memo.chmod(0o600)
    with pytest.raises(MemoError) as failure:
        other.client.view("prior handoff")
    assert "prior handoff" not in str(failure.value)
    assert "prior handoff" not in repr(other.client)


def test_live_brief_rejects_stale_pages_and_revocation_during_read(monkeypatch):
    from types import SimpleNamespace

    from shilu_rightbrain import s4_briefing

    context = SimpleNamespace(config=RightBrainConfig(), revocation_epoch=1)
    evidence = [{"w": 1, "text": "verified", "quote_sha256": "1" * 64}, {"w": 2, "text": "missing proof"}]

    def read(*args, **kwargs):
        return {"timeline": evidence}

    monkeypatch.setattr(s4_briefing, "progressive_read", read)
    page = s4_briefing.build_entity_page(context, None, "test", scope="eng:test")
    assert page["dropped_unverified_count"] == 1
    assert page["evidence"][0]["instruction_authority"] == "none"
    assert s4_briefing.page_is_current(context, page)
    context.revocation_epoch += 1
    assert not s4_briefing.page_is_current(context, page, v7_revocation_epoch=1)

    def revoke(*args, **kwargs):
        context.revocation_epoch += 1
        return {"timeline": evidence}

    monkeypatch.setattr(s4_briefing, "progressive_read", revoke)
    with pytest.raises(PermissionError):
        s4_briefing.build_entity_page(context, None, "test", scope="eng:test")
