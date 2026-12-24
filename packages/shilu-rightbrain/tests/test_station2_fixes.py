import pytest

from shilu_rightbrain.memo import MemoError

from shilu_rightbrain.history_hint import _focus_title, _strip_focus_host_envelopes
from shilu_rightbrain.config import RightBrainConfig


def test_focus_filters_host_envelopes_aborted_and_ack_leads():
    assert _strip_focus_host_envelopes("<instructions>hidden boilerplate") == ""
    assert _strip_focus_host_envelopes("<turn_aborted foo>partial") == ""
    assert _focus_title("ok，继续推进一下") == ""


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
