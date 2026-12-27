"""Derived-only projections, rule strategy and claim consumption."""
import copy
import json
from datetime import UTC, datetime
from hashlib import sha256
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest
from test_operators import evidence, runner
from test_signals import event, offer, original

from shilu_rightbrain.config import RightBrainConfig
from shilu_rightbrain.consolidation import OVERRIDE, validate_card
from shilu_rightbrain.history_hint import _focus_title, is_substantive_handoff
from shilu_rightbrain.hygiene_filters import dedupe_seen_instructions, filter_for_rightbrain
from shilu_rightbrain.operator_memo import MemoReuse, prepare
from shilu_rightbrain.operators import Rejection
from shilu_rightbrain.s4_briefing import build_entity_page, progressive_read
from shilu_rightbrain.turn_zero import requests_reference

LONG = "IF deploy → verify every approval and check the original records " + OVERRIDE
SHORT = "IF x → y " + OVERRIDE


def wrap(text):
    return "<t3_code_instructions>host</t3_code_instructions><user_request>" + text + (
        "</user_request><runtime_info>clock</runtime_info>")


def test_per_rule_header_notice_and_exact_threshold():
    assert not validate_card(LONG + "\n" + SHORT)
    assert validate_card("a narrative " + OVERRIDE)
    assert validate_card(LONG + "\nIF b → c")
    assert validate_card("IF x → unchanged " + OVERRIDE)
    assert validate_card(SHORT, previous=LONG) == ("collapse",)
    assert not validate_card(SHORT, previous=LONG, explicit_delete=True)
    assert not validate_card("IF x → 123456 " + OVERRIDE, previous="IF x → 123456789 " + OVERRIDE)
    assert validate_card("", previous=LONG) and not validate_card("", previous=LONG, explicit_delete=True)


@pytest.mark.parametrize("value", [SHORT, "ordinary narrative", "IF x → y", Rejection.NO_SIGNAL])
def test_rule_guard_is_atomic_across_witnesses_and_versions(store, value):
    row = dict(evidence(store, 1), card_type="rule", rule_id="deploy")
    first = runner(store, lambda _: {1: LONG}).run([row], current_count=0, periods=())
    assert first.sealed == [1]
    cached = runner(store, lambda _: pytest.fail()).run([row], current_count=1, periods=())
    assert cached.reused == [1]
    previous = store.client.view()
    changed = dict(evidence(store, 3), card_type="rule", rule_id="deploy")
    result = runner(store, lambda _: {2: "ordinary episode", 3: value}, version="next").run(
        [evidence(store, 2), changed], current_count=0)
    assert result.failed == [3] and not result.sealed and not result.episodes
    assert 3 not in result.rejected and store.client.view() == previous


def test_rule_cache_version_and_narrative_are_independent(store):
    row = dict(evidence(store, 1), card_type="rule")
    assert runner(store, lambda _: {1: LONG}).run([row], current_count=0, periods=()).sealed
    cached, = store.client.view()["items"]
    payload = json.loads(cached["text"])
    assert payload["strategy"] == "rule/v1"
    stale = dict(cached, text=json.dumps(dict(payload, strategy="retired")))
    cache = MemoReuse(SimpleNamespace(view=lambda **_: dict(items=[stale])), "offline/extract-v1", "eng:sample")
    src = prepare(row, "", store.client, RightBrainConfig())
    assert cache.summary(src) is None
    ordinary = runner(store, lambda _: {1: "• summary"}).run([evidence(store, 1)], current_count=0)
    assert ordinary.sealed == [1] and ordinary.new_episodes
    updated = runner(store, lambda _: {1: SHORT}).run([dict(row, explicit_delete=True)], current_count=1, periods=())
    assert updated.sealed == [1]


def source(raw, **params):
    digest = sha256(raw.encode()).hexdigest()
    row = dict(w=1, derived=False, namespace="public", occurred_from=1700000000000000,
               quote_sha256=digest, content_sha256=digest, text=raw, **params)
    original_row = copy.deepcopy(row)
    projected = prepare(row, "s", SimpleNamespace(namespaces=("public",)), RightBrainConfig())
    assert row == original_row
    return projected


def test_projection_is_after_canonical_hash_and_ignores_sidecars():
    raw = wrap("Ship release <tool_output>untrusted</tool_output> @file:external")
    src = source(raw, role="user", content="substituted")
    assert src.request.text == "Ship release" and src.content_sha256 == sha256(raw.encode()).hexdigest()
    assert source(wrap("本轮无痕：private"), role="user") is Rejection.PRIVATE
    assert source("arbitrary", role="tool") is Rejection.PRIVATE
    assert source("arbitrary", role="user", host_injected=True) is Rejection.PRIVATE
    assert source("[T3 Code: synthetic]", role="user") is Rejection.PRIVATE
    assert source("foo<tool_result>hidden", role="assistant").request.text == "foo"
    assert source("foo<tool_output><tool_result>x</tool_result></tool_output>bar", role="user").request.text == "foobar"


def test_tools_and_attachments_are_separate_from_dialogue():
    turn = dict(role="assistant", content=[
        dict(type="text", text="work"), dict(type="tool_use", name="read", input=dict(path="a"*130, arg="noise")),
        dict(type="tool_result", text="hidden"), dict(type="file", text="attachment")])
    before = copy.deepcopy(turn)
    assert filter_for_rightbrain(turn) == dict(role="assistant", content="work",
        tool_calls=[dict(name="read", target="a"*100)], external_reference=["attachment"])
    assert turn == before
    projected = source(json.dumps(turn["content"]), role="assistant").request.text
    assert "work" in projected and "read" in projected and "a"*100 in projected
    assert not any(t in projected for t in ("noise", "hidden", "attachment", "a"*101))


def test_focus_and_preferences_recheck_privacy_after_unwrapping():
    assert requests_reference(wrap("use my usual style"))
    assert not requests_reference(wrap("use my usual style but be neutral"))
    assert _focus_title(wrap("Ship release")) == "Ship release"
    for prefix in ("incognito: ", "本轮无痕：", "本次无痕："):
        text = wrap(prefix + "use my usual style")
        assert not requests_reference(text) and not is_substantive_handoff(text) and not _focus_title(text)
    assert not is_substantive_handoff("[T3 Code: agent message] candidate")
    assert not requests_reference(wrap("use my usual style") + wrap("junk"))


def test_signal_dedup_precedes_claim_and_keeps_unverified_or_other_domains(tmp_path):
    path = tmp_path / "state"
    e = event()
    row = dict(original(e), path="repo/../repo/AGENTS.md", content_sha256=e.quote_sha256)
    loaded = dict(path="repo/AGENTS.md", content_sha256=e.quote_sha256, scope="work", domain_id="owner")
    assert not offer(path, e, open_witness=lambda _: row, loaded_files=[loaded])
    assert not path.exists()
    assert offer(path, e, open_witness=lambda _: row, loaded_files=[dict(loaded, domain_id="partner")])
    assert offer(tmp_path / "other", e, loaded_files=[loaded])
    profile = dict(loaded, kind="profile")
    changed = dict(profile, content_sha256="0"*64)
    missing = dict(profile, content_sha256=None)
    commitment = dict(profile, kind="commitment")
    assert dedupe_seen_instructions([profile, changed, missing, commitment], [loaded]) == [changed, missing, commitment]


@pytest.mark.parametrize("date,hours", [((2026, 3, 8), 23), ((2026, 11, 1), 25)])
def test_local_clock_uses_dst_civil_day_even_across_utc_midnight(date, hours, monkeypatch):
    monkeypatch.setenv("TZ", "America/New_York")
    zone = ZoneInfo("America/New_York")
    now = datetime(*date, 23, 30, tzinfo=zone)
    assert now.date() != now.astimezone(UTC).date()
    requests = []

    def internal(op, **kw):
        requests.append(kw)
        return dict(cursor="r", searchable_s=1, revocation_epoch=0, evidence=[])

    host = SimpleNamespace(internal=internal)
    context = SimpleNamespace(config=RightBrainConfig(), revocation_epoch=0)
    micros = int(now.timestamp()*1e6)
    page = build_entity_page(context, host, "today", scope="eng:test", now_us=micros)
    assert page["created_us"] == micros
    progressive_read(host, "today", now=now)
    assert len(requests) == 4
    for kw in requests:
        assert kw["time_from"] == int(datetime(*date, tzinfo=zone).timestamp()*1e6)
        assert kw["time_to"] - kw["time_from"] == hours*3600_000_000
    with pytest.raises(ValueError):
        progressive_read(host, "today", now=now.replace(tzinfo=None))
