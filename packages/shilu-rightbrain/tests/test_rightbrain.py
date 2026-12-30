from datetime import datetime, timezone

import pytest

from shilu_rightbrain.privacy import sanitize_capture_text
from shilu_rightbrain.relative_time import parse_relative_time


def test_privacy_private_blocks_and_credentials_are_fail_closed():
    assert sanitize_capture_text('a <private>secret</private> b <private>tail') == 'a  b '
    masked = sanitize_capture_text('Bearer abc.def.ghi AKIA' + 'X' * 16 + ' api_key=secret-value')
    assert 'Bearer abc.def.ghi' not in masked and 'AKIA' not in masked and 'secret-value' not in masked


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


def test_config_and_environment_exclusions(monkeypatch, tmp_path):
    from shilu_rightbrain.privacy import is_excluded_witness
    path = tmp_path / "policy.toml"
    path.write_text('[episode_map]\nexcluded_roots=["/isolated/private-volume"]')
    monkeypatch.setenv("SHILU_RIGHTBRAIN_CONFIG", str(path))
    monkeypatch.setenv("SHILU_EXCLUDED_ROOTS", "/restricted")
    for key in ("source", "path", "logical", "namespace"):
        for prefix in ("/isolated/private-volume", "/restricted"):
            assert is_excluded_witness({key: prefix + "/note"})
    assert is_excluded_witness(dict(source="/data/.env.local"))
    for namespace in ("companion", "Partner", "credentials"):
        assert is_excluded_witness(dict(namespace=namespace))
    assert not is_excluded_witness(dict(source="/public/note"))
