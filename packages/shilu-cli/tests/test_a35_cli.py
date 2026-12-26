import hashlib
from decimal import Decimal

from shilu_cli import importers
from shilu_cli.init import init_store
from shilu_cli.process import require_success, run_shilu
from test_capture import store as store


def test_decimal_jsonl(tmp_path):
    from shilu_parsers.tables import aggregate

    file = tmp_path / "records.jsonl"
    file.write_bytes(b'{"amount":100000000000000.01}\n{"amount":9007199254740993.00}\n')
    with file.open("rb") as stream:
        assert aggregate(
            stream,
            ".jsonl",
            expected=hashlib.sha256(file.read_bytes()).hexdigest(),
            sheet="data",
            column="amount",
        ) == Decimal("9107199254740993.01")


def test_resume_and_utf8(store, tmp_path, monkeypatch):
    monkeypatch.setenv("SHILU_NO_LOCAL_PROBE", "1")
    config = tmp_path / "shilu.toml"
    init_store(*store, config)
    path = tmp_path / "chat.jsonl"
    path.write_text('{"text":"中文原件"}\ninvalid\n', encoding="utf-8")
    result = importers.import_sessions(*store, [path])
    assert result["skipped_counts"] == {"invalid_json": 1} and result["status"] == "partial"
    assert "中文原件" in require_success(run_shilu(*store, ["--allow", "session", "open", "1"]))
    note = tmp_path / "note.md"
    for tag in ("blue", "green"):
        note.write_text("---\ntags: [" + tag + "]\n---\n正文", encoding="utf-8")
        assert importers.import_obsidian(*store, tmp_path)["inserted"] == 1
    note.write_text("|a|b|\n|---|---|\n|1|2|\n|3|\n\n|c|d|\n|---|---|\n|4|5|", encoding="utf-8")
    result = importers.import_decisions(*store, [note])
    assert result["inserted"] == 2 and result["skipped"][0]["line"] == 4
