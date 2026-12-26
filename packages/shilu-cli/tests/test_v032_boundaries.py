import io
import json
import sys

import pytest
from shilu_cli import drop, main
from shilu_cli.host_wiring import wire_stop
from shilu_cli.inbox import inbox
from shilu_cli.ui import Workbench
from test_capture import store as store


@pytest.mark.parametrize("name", ["agy", "codex", "claude"])
def test_native_stop_cli_registration(store, tmp_path, name, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    binary, db, trust = store
    target = tmp_path / name / "hooks.json"
    opts = dict(
        cli=tmp_path / "cli",
        binary=binary,
        db=db,
        trust=trust,
        workspace=tmp_path,
        grants=["inbox"],
        transcripts=tmp_path,
    )
    plan = wire_stop(target, name, **opts)
    assert not target.exists()
    for _ in range(2):
        assert wire_stop(target, name, **opts, dry_run=False) == plan
    assert json.loads(target.read_text()) == plan and len(next(iter(plan.values()))["Stop"]) == 1
    draft = "我建议采用混合向量检索，改善召回。"
    drop.drop_item(*store, "这个教训：混合向量检索已经被证伪。", scope="work")
    args = ["--binary", str(binary), "--db", str(db), "--trust", str(trust), "--allow", "inbox"]
    assert main(["precedents", "混合向量", *args]) == 0
    assert next(iter(json.loads(capsys.readouterr().out)["results"].values()))["retrieval"] == "found"
    if name == "agy":
        transcript = tmp_path / "transcript.jsonl"
        transcript.write_text(json.dumps(dict(type="PLANNER_RESPONSE", content=draft, tool_calls=[])))
        event = dict(
            conversationId="one",
            hookEventName="Stop",
            continuationActive=False,
            terminationReason="NO_TOOL_CALL",
            transcriptPath=str(transcript),
        )
    else:
        event = dict(
            session_id="one",
            hook_event_name="Stop",
            stop_hook_active=False,
            last_assistant_message=draft,
        )

    def check(**kw):
        body = dict(cwd=str(tmp_path), **event)
        body.update(kw)
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(body)))
        assert (
            main(
                [
                    "hook",
                    "stop",
                    "--host",
                    name,
                    "--workspace",
                    str(tmp_path),
                    "--transcripts",
                    str(tmp_path),
                    *args,
                ]
            )
            == 0
        )
        return json.loads(capsys.readouterr().out)

    result = check()
    assert result["decision"] == ("continue" if name == "agy" else "block") and "w=1" in result["reason"]
    assert check(continuationActive=True, stop_hook_active=True) == {}
    assert check(incognito=True) == {}
    assert check(cwd=str(tmp_path / "other")) == {}


def test_ocr_group_is_derived_and_erased(store, tmp_path, monkeypatch):
    from PIL import Image
    from shilu_parsers import Engines

    class OCR:
        backend_id = "fake-verified"

        def extract_text(self, *a, **kw):
            return "DerivedExample " * 400

    monkeypatch.setattr(Engines, "auto_local", lambda: Engines(OCR()))
    path = tmp_path / "test.png"
    Image.new("RGB", (80, 80)).save(path)
    receipt = drop.drop_item(*store, file=path, tags=["demo"])
    assert receipt["mode"] == "ocr" and len(receipt["ocr_proofs"]) > 1
    (item,) = inbox(*store, query="DerivedExample")
    assert "DerivedExample" not in item["text"]
    assert item["ocr"]["pages"][0]["backend"] == "fake-verified"
    assert item["ocr"]["pages"][0]["page"] == "[Page 1]"
    import hashlib

    assert item["ocr"]["file_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    from shilu_cli.inbox import _frame

    w = item["ocr"]["witnesses"][0]
    frame = _frame(*store, "open", witness=w)
    (part,) = frame["evidence"]
    assert part["kind"] == 2 and part["derived"] and part["instruction_authority"] == "none"
    assert part.get("actor") != "owner"
    wb = Workbench(*store, ("inbox",))
    plan = wb.erase_preview(receipt["logical"])
    wb.erase_confirm(receipt["logical"], plan["plan"])
    for wid in [receipt["w"], *item["ocr"]["witnesses"], item["tag_proof"]["w"]]:
        for options in ({}, dict(cursor=frame["cursor"]), dict(known_at=frame["searchable_s"])):
            assert not _frame(*store, "open", witness=wid, **options)["evidence"]
    assert not inbox(*store) and not inbox(*store, query="DerivedExample")


def test_windows_pdf_stream_and_failed_ocr_retains_native(store, tmp_path, monkeypatch):
    import pymupdf
    from shilu_parsers import Engines, media
    from shilu_parsers._local_ocr import LocalPages

    class Broken:
        def extract_text(self, *args, **kwargs):
            raise RuntimeError("sensitive plugin error")

    monkeypatch.setattr(media, "_descriptor_pdf", lambda _: False)
    monkeypatch.setattr(Engines, "auto_local", lambda: Engines(LocalPages([Broken()])))
    path = tmp_path / "offline.pdf"
    with pymupdf.open() as doc:
        page = doc.new_page(width=200, height=240)
        page.insert_text((30, 30), "OriginalText")
        pix = pymupdf.Pixmap(pymupdf.csRGB, pymupdf.IRect(0, 0, 100, 100), False)
        pix.clear_with(127)
        page.insert_image((10, 50, 190, 230), pixmap=pix)
        doc.save(path)
    receipt = drop.drop_item(*store, file=path)
    assert receipt["mode"] == "native_text" and "ocr_failed" in receipt["reasons"]
    assert "OriginalText" in inbox(*store)[0]["text"] and "sensitive" not in str(receipt)


def test_command_timeout_output_and_diagnostics():
    from shilu_parsers.ocr import CommandOcrBackend

    def execute(code, timeout=2):
        return CommandOcrBackend([sys.executable, "-c", code], timeout=timeout).extract_text(b"fixture")

    with pytest.raises(ValueError):
        CommandOcrBackend(["./untrusted"])
    with pytest.raises(RuntimeError, match="output limit"):
        execute("import sys; sys.stdout.write('a'*500000)")
    with pytest.raises(TimeoutError):
        execute("import time; time.sleep(5)", 0.05)
    with pytest.raises(RuntimeError) as error:
        execute("import sys; print('secret-example',file=sys.stderr);sys.exit(2)")
    assert "secret-example" not in str(error.value)


def test_engine_order_document_budget_and_no_path_discovery(monkeypatch):
    from shilu_parsers import Engines, _local_ocr
    from shilu_parsers._local_ocr import LocalPages

    class Broken:
        def extract_text(self, data, **kw):
            raise RuntimeError("no bridge")

    class Good:
        backend_id = "verified-local"

        def extract_text(self, data, **kw):
            return "read"

    monkeypatch.setattr("platform.system", lambda: "Darwin")
    monkeypatch.setattr(Engines, "apple", lambda: Engines(Broken()))
    monkeypatch.setattr(_local_ocr, "tesseract", lambda: Good())
    engine = Engines.auto_local().ocr
    assert engine.extract_text(b"data") == "read" and engine.backend_id == "verified-local"
    monkeypatch.setattr("platform.system", lambda: "Windows")
    monkeypatch.setattr(_local_ocr, "tesseract", lambda: None)
    assert Engines.auto_local().ocr is None
    assert Engines.auto_local(plugin=Good()).ocr.extract_text(b"data") == "read"
    limited = LocalPages([Good()], pages=1)
    assert limited.extract_text(b"data") == "read"
    assert limited.extract_text(b"data") == "" and limited.reason == "ocr_budget"
    assert limited.document().extract_text(b"data") == "read"
    assert LocalPages([Good()], seconds=0).extract_text(b"data") == ""
    with pytest.raises(ValueError, match="pixel limit"):
        _local_ocr.validate_image(b"\x89PNG\r\n\x1a\n" + b"0000IHDR" + (4000).to_bytes(4, "big") * 2)
