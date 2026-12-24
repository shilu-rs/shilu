from datetime import datetime, timezone

import pytest

from shilu_rightbrain.config import load_config
from shilu_rightbrain.consolidation import compile_with_bisection, dedup_recall
from shilu_rightbrain.handoff_worker import _clean_text, build_deterministic_handoff
from shilu_rightbrain.privacy import sanitize_capture_text
from shilu_rightbrain.s3_rules import classify_short_reply
from shilu_rightbrain.relative_time import parse_relative_time
from shilu_rightbrain.shilu_timeline import _display_key, details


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


def test_deterministic_handoff_compresses_failures():
    result = build_deterministic_handoff([{'w': 'w1', 'author_class': 'owner', 'text': '决定采用 src/app.py，下一步待补测试', 'occurred_us': 1}], git_branch='main')
    assert result['provider'] == 'deterministic-0llm' and 'src/app.py' in result['files_touched']
    assert '[tool-error] pytest exit=1' in _clean_text({'text': '<tool_output tool="pytest" exit_code="1">PermissionError: denied /src/a.py</tool_output>'})


def test_short_reply_exact_match_and_ambiguous_sentence_rejection():
    for text in ('记录', '记一下。', '好呀', '行', 'ok', 'yes', '没问题', '批准', '同意'):
        assert classify_short_reply(text) == 'accept'
    for text in ('不用', '不记', '算了', '取消', '拒绝', '不要', 'no', 'dismiss', 'ignore', '跳过'):
        assert classify_short_reply(text) == 'reject'
    assert classify_short_reply('帮我查一下记录') is None
    assert classify_short_reply('今天ok但是价格要改') is None


def test_public_scope_rejects_mixed_private_requests():
    from shilu_rightbrain.scope import allowed_card_scopes, ScopeFirewallError
    from shilu_rightbrain.config import RightBrainConfig

    config = RightBrainConfig()
    assert allowed_card_scopes("eng:repo", True, config) == ("eng:repo",)
    with pytest.raises(ScopeFirewallError):
        allowed_card_scopes(["eng:repo", "work:repo"], True, config)


def test_bisection_and_deduplication():
    result, bad = compile_with_bisection([1, 2, 3], lambda xs: (_ for _ in ()).throw(ValueError()) if 2 in xs else xs)
    assert bad == [2] and result
    assert dedup_recall([{"state_key": "x", "n": 1}, {"state_key": "x", "n": 2}])[0]["n"] == 2


def test_relative_time_and_timeline_details_batch_fallback():
    now = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
    window = parse_relative_time('昨天', now, use_model=False)
    assert window and window.start_utc_us < window.end_utc_us
    class Host:
        def internal(self, tool, **kwargs):
            if tool == 'open' and 'witnesses' in kwargs:
                return {'reason': 'budget_truncated', 'evidence': [{'w': 'a', 'text': 'a'}]}
            return {'evidence': [{'w': kwargs['witness'], 'text': 'x'}]}
    assert details(Host(), ['a', 'b'])['count'] == 2
    assert _display_key({'occurred_from': 2}) > _display_key({'observed_us': 0})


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


def test_idle_handoff_excludes_active_and_preserves_forwarded_sources(tmp_path):
    import sqlite3
    from contextlib import closing
    from shilu_rightbrain.handoff_worker import _recent_idle_conversations

    dialogue = tmp_path / "synthetic.db"
    now = 1_800_000_000
    with closing(sqlite3.connect(dialogue)) as db, db:
        db.execute("""CREATE TABLE messages (
            conversation_id, role, occurred_at, text, message_id, author_class, audience_ref, forward_origin
        )""")
        db.executemany("INSERT INTO messages VALUES (?,?,?,?,?,?,?,?)", [
            ("active", "user", now - 2, "latest", "1", "owner", "self", "direct"),
            ("idle", "user", now - 900, "request", "2", "owner", "self", "direct"),
            ("idle", "user", now - 800, "quoted", "3", "third_party", "group", "forwarded"),
            ("unowned", "user", now - 800, "quoted", "4", "third_party", "group", "forwarded"),
        ])
    (session, _, rows), = _recent_idle_conversations(
        dialogue, now_us=now * 1_000_000, idle_minutes=5, lookback_hours=1,
    )
    assert session == "idle"
    assert [row["w"] for row in rows] == ["2", "3"]
    assert [rows[-1][key] for key in ("author_class", "audience_ref", "forward_origin")] == [
        "third_party", "group", "forwarded",
    ]
