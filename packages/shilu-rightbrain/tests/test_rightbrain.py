from datetime import datetime, timezone

import pytest

from shilu_rightbrain.config import load_config
from shilu_rightbrain.consolidation import compile_with_bisection
from shilu_rightbrain.privacy import sanitize_capture_text
from shilu_rightbrain.relative_time import parse_relative_time


def test_disabled_external_config_and_env_override(tmp_path, monkeypatch):
    path = tmp_path / 'shilu-rightbrain.toml'
    path.write_text('[gateway]\nmode="ollama"\nurl="http://localhost:11434/v1/chat/completions"\nmodel="local-model"\n', encoding='utf-8')
    cfg = load_config(path)
    assert cfg.llm_mode == 'ollama' and cfg.gateway_url.endswith('/chat/completions')
    monkeypatch.setenv('SHILU_RIGHTBRAIN_LLM_MODE', 'disabled')
    assert load_config(path).llm_mode == 'disabled'


def test_privacy_private_blocks_and_credentials_are_fail_closed():
    assert sanitize_capture_text('a <private>secret</private> b <private>tail') == 'a  b '
    masked = sanitize_capture_text('Bearer abc.def.ghi AKIA' + 'X' * 16 + ' api_key=secret-value')
    assert 'Bearer abc.def.ghi' not in masked and 'AKIA' not in masked and 'secret-value' not in masked


def test_public_scope_rejects_mixed_private_requests():
    from shilu_rightbrain.scope import allowed_card_scopes, ScopeFirewallError
    from shilu_rightbrain.config import RightBrainConfig

    config = RightBrainConfig()
    assert allowed_card_scopes("eng:repo", True, config) == ("eng:repo",)
    with pytest.raises(ScopeFirewallError):
        allowed_card_scopes(["eng:repo", "work:repo"], True, config)


def test_bisection():
    result, bad = compile_with_bisection([1, 2, 3], lambda xs: (_ for _ in ()).throw(ValueError()) if 2 in xs else xs)
    assert bad == [2] and result


def test_relative_time_window():
    now = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
    window = parse_relative_time('昨天', now, use_model=False)
    assert window and window.start_utc_us < window.end_utc_us


def test_seal_and_view_have_no_plaintext_projection_or_authority(store, tmp_path):
    text = "synthetic memo only 9fda8e — do not promote"
    assert store.client.view()["items"] == []
    receipt = store.client.seal("01" * 32, "handoff", [1], text)
    view = store.client.view("9fda8e")
    item, = view["items"]
    for obj in (receipt, view, item):
        assert obj["derived"] is True and obj["instruction_authority"] == "none"
    assert item["text"] == text and item["result_kind"] == "handoff"
    assert all(item[key] == value for key, value in receipt.items())
    assert not list(tmp_path.rglob("*.md")) and not list(tmp_path.rglob("ephemeral.db"))
    for path in tmp_path.rglob("*"):
        if path.is_file() and store.trust not in path.parents:
            assert text.encode() not in path.read_bytes()
    store.forget(1)
    assert store.client.view()["items"] == []


def test_seal_commits_proof_mark_and_decision_together(store):
    from shilu_rightbrain.memo import MemoError

    receipt = store.client.seal("1b" * 32, "note", [1, 2], "committed note")
    query = """
        SELECT d.w, m.through_s, lower(hex(m.content_sha256)), a.accepted
        FROM memo_dependency d JOIN memo_read_mark m USING(memo_id)
        JOIN memo_decision a USING(memo_id) WHERE d.memo_id=? ORDER BY d.w
    """
    expected = [(w, 3, receipt["merkle_root"], 1) for w in (1, 2)]
    assert store.rows(query, receipt["memo_id"]) == expected
    with pytest.raises(MemoError):
        store.client.seal("2b" * 32, "note", [1, 999], "incomplete basis")
    assert store.rows(query, receipt["memo_id"]) == expected
    for table in ("sealed_memo", "memo_read_mark", "memo_decision"):
        assert store.rows(f"SELECT count(*) FROM {table}") == [(1,)]
