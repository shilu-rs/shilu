import io
import json
import os
import zipfile

import pytest

from shilu_parsers.ocr import (
    CachedOcrBackend,
    CommandOcrBackend,
    NoopOcrBackend,
    OcrCache,
)
from shilu_parsers.pdf_parser import parse_pdf, to_jsonl, to_revision_records
from shilu_parsers.pptx_parser import parse_pptx
from shilu_parsers.visual_slot import VisualPageSlot


def _pptx_bytes():
    a = "http://schemas.openxmlformats.org/drawingml/2006/main"
    p = "http://schemas.openxmlformats.org/presentationml/2006/main"
    r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    rel = "http://schemas.openxmlformats.org/package/2006/relationships"
    chart = "http://schemas.openxmlformats.org/drawingml/2006/chart"
    files = {
        "[Content_Types].xml": '''<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/></Types>''',
        "ppt/presentation.xml": f'''<p:presentation xmlns:p="{p}" xmlns:r="{r}"><p:sldIdLst><p:sldId id="1" r:id="rId1"/><p:sldId id="2" r:id="rId2"/></p:sldIdLst></p:presentation>''',
        "ppt/_rels/presentation.xml.rels": f'''<Relationships xmlns="{rel}"><Relationship Id="rId1" Target="slides/slide1.xml"/><Relationship Id="rId2" Target="slides/slide2.xml"/></Relationships>''',
        "ppt/slides/slide1.xml": f'''<p:sld xmlns:p="{p}" xmlns:a="{a}" xmlns:r="{r}"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Title</a:t></a:r></a:p></p:txBody></p:sp><p:graphicFrame><a:graphic><a:graphicData><a:tbl><a:tr><a:tc><a:txBody><a:p><a:r><a:t>Name</a:t></a:r></a:p></a:txBody></a:tc><a:tc><a:txBody><a:p><a:r><a:t>Score</a:t></a:r></a:p></a:txBody></a:tc></a:tr><a:tr><a:tc><a:txBody><a:p><a:r><a:t>Ada</a:t></a:r></a:p></a:txBody></a:tc><a:tc><a:txBody><a:p><a:r><a:t>10</a:t></a:r></a:p></a:txBody></a:tc></a:tr></a:tbl></a:graphicData></a:graphic></p:graphicFrame><p:pic><p:blipFill><a:blip r:embed="rIdImg"/></p:blipFill></p:pic></p:spTree></p:cSld></p:sld>''',
        "ppt/slides/slide2.xml": f'''<p:sld xmlns:p="{p}" xmlns:a="{a}" xmlns:r="{r}"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Second</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>''',
        "ppt/slides/_rels/slide1.xml.rels": f'''<Relationships xmlns="{rel}"><Relationship Id="rIdImg" Target="../media/logo.png"/><Relationship Id="rIdNote" Target="../notesSlides/notesSlide1.xml"/><Relationship Id="rIdChart" Target="../charts/chart1.xml"/></Relationships>''',
        "ppt/slides/_rels/slide2.xml.rels": f'''<Relationships xmlns="{rel}"><Relationship Id="rIdImg" Target="../media/logo.png"/></Relationships>''',
        "ppt/notesSlides/notesSlide1.xml": f'''<p:notes xmlns:p="{p}" xmlns:a="{a}"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Speaker note</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>''',
        "ppt/charts/chart1.xml": f'''<c:chartSpace xmlns:c="{chart}"><c:title><c:tx><c:rich><a:p xmlns:a="{a}"><a:r><a:t>Revenue</a:t></a:r></a:p></c:rich></c:tx></c:title><c:barChart><c:ser><c:tx><c:v>North</c:v></c:tx><c:cat><c:strLit><c:pt idx="0"><c:v>Q1</c:v></c:pt></c:strLit></c:cat><c:val><c:numLit><c:pt idx="0"><c:v>42</c:v></c:pt></c:numLit></c:val></c:ser></c:barChart></c:chartSpace>''',
    }
    image = b"synthetic-png-bytes"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, value in files.items():
            z.writestr(name, value)
        z.writestr("ppt/media/logo.png", image)
    return out.getvalue()


class CountingOcr:
    backend_id = "counting"
    def __init__(self): self.calls = 0
    def extract_text(self, image_bytes, *, mime_type="", content_sha256=""):
        self.calls += 1
        return "OCR text"


def test_pptx_order_notes_table_chart_and_deduplicated_ocr():
    backend = CountingOcr()
    result = parse_pptx(_pptx_bytes(), ocr_backend=backend)
    assert result.slide_count == 2
    assert result.blocks[0].text == "[Slide 1]"
    text = "\n".join(block.text for block in result.blocks)
    assert "Name: Ada | Score: 10" in text
    assert "Speaker note" in text
    assert "Series: North" in text and "Categories: Q1" in text and "Values: 42" in text
    assert backend.calls == 1
    assert list(result.ocr_by_sha256.values()) == ["OCR text"]


def test_pdf_and_revision_jsonl(tmp_path):
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open()
    page = document.new_page()
    page.insert_text((72, 72), "Chapter One\nThis is deterministic text.")
    for x in (50, 150, 250):
        page.draw_line((x, 100), (x, 160))
    for y in (100, 130, 160):
        page.draw_line((50, y), (250, y))
    page.insert_text((60, 120), "Name")
    page.insert_text((160, 120), "Score")
    page.insert_text((60, 150), "Ada")
    page.insert_text((160, 150), "10")
    page2 = document.new_page()
    page2.insert_text((72, 72), "Second page\nMore text.")
    document.set_toc([[1, "Chapter One", 1], [2, "Second page", 2]])
    path = tmp_path / "sample.pdf"
    document.save(path)
    document.close()
    result = parse_pdf(path)
    assert result.page_count == 2
    assert all(block.text.startswith("[Page ") for block in result.blocks)
    assert result.source_sha256
    assert result.heading_tree[0].title == "Chapter One"
    table_rows = [block for block in result.blocks if block.block_type == "table_row"]
    assert table_rows and "Name: Ada" in table_rows[0].text and "Score: 10" in table_rows[0].text
    records = to_revision_records(result, source="sample.pdf")
    assert records and all(record["family_kind"] == "revision_chain" for record in records)
    assert all(record["quote_sha256"] == record["private_meta"]["quote_sha256"] for record in records)
    envelope = json.loads(to_jsonl(result, source="sample.pdf"))
    assert envelope["records"][0]["family"] == "revision_chain"
    assert envelope["mode"] == "document"
    assert {row["logical"] for row in envelope["records"]} == {"sample.pdf"}
    implicit = json.loads(to_jsonl(result))
    assert implicit["source"].startswith("path:")
    assert {r["logical"] for r in implicit["records"]} == {implicit["source"]}


def test_ocr_backends_and_cache(tmp_path):
    import shutil
    import sys
    from shilu_parsers._local_ocr import trusted

    assert NoopOcrBackend().extract_text(b"x") == ""
    python_exe = os.environ.get("PYTHON") or sys.executable
    for candidate in (os.environ.get("PYTHON"), sys.executable, "/usr/bin/python3"):
        if not candidate:
            continue
        exe = shutil.which(candidate) or candidate
        try:
            trusted(exe)
            python_exe = exe
            break
        except (OSError, ValueError):
            continue
    backend = CommandOcrBackend([python_exe, "-c", "import sys; sys.stdout.write('ok')"])
    assert backend.extract_text(b"image") == "ok"
    cache = OcrCache(tmp_path / "ocr.sqlite3")
    cached = CachedOcrBackend(backend, cache)
    assert cached.extract_text(b"image", content_sha256="a") == "ok"
    assert cache.get("a", backend.backend_id) == "ok"
    assert cache.purge_cache(["a"]) == 1
    assert cache.get("a", backend.backend_id) is None


def test_visual_slots_epoch_retrieval_and_purge(tmp_path):
    slots = VisualPageSlot(tmp_path / "visual_slots.sqlite3", revocation_epoch=3)
    slots.add_page("doc", 1, b"one", [1, 0], "page-1.png")
    slots.add_page("doc", 2, b"two", [0, 1], "page-2.png")
    assert slots.search_visual_pages([1, 0], top_k=1) == [("doc", 1, pytest.approx(1.0), "page-1.png")]
    with pytest.raises(PermissionError):
        slots.add_page("doc", 3, b"three", [1, 1], "page-3.png", revocation_epoch=2)
    assert slots.reconcile_epoch(4) == 2
    assert slots.search_visual_pages([1, 0]) == []
    slots.add_page("doc", 1, b"one-new", [1, 0], "page-1-new.png")
    assert slots.purge_source("doc") == 1
    assert slots.search_visual_pages([1, 0]) == []


def test_visual_slot_can_rasterize_pdf_with_embedder(tmp_path):
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open()
    document.new_page().insert_text((72, 72), "Visual page")
    pdf_path = tmp_path / "visual.pdf"
    document.save(pdf_path)
    document.close()

    class Embedder:
        def __init__(self): self.calls = 0
        def embed(self, image_bytes, *, mime_type="image/png"):
            self.calls += 1
            assert image_bytes and mime_type == "image/png"
            return [1.0, 0.0]

    embedder = Embedder()
    slots = VisualPageSlot(tmp_path / "slots.sqlite3")
    digest = slots.add_pdf_page("visual.pdf", 1, pdf_path, embedder)
    assert len(digest) == 64 and embedder.calls == 1
    assert slots.search_visual_pages([1, 0])[0][0:2] == ("visual.pdf", 1)


def test_sparse_pdf_table_keeps_zero_and_extra_columns():
    from types import SimpleNamespace
    from shilu_parsers.pdf_parser import _tables

    table = SimpleNamespace(extract=lambda: [["Key", None], [None, None], ["A", 0, "extra"]])
    page = SimpleNamespace(find_tables=lambda: [table])
    block, = _tables(page, 1, "digest", (), [])
    assert "Key: A | Column 2: 0 | Column 3: extra" in block.text


def test_pptx_quote_hashes_match_legacy_serialization():
    from shilu_parsers.pptx_parser import to_revision_records

    records = to_revision_records(parse_pptx(_pptx_bytes()))
    assert [r["quote_sha256"] for r in records] == [
        "c6fb0a14e8d172cd192a5a2b8e14369013752ee1758e143f3c3050864f522e62",
        "e1f37eb87fb1229dc34610dec208fae1027bacc8215b193c10a879b87163194e",
        "2793d105cf34d34bda3f1e8d4bcb09beb3f8852bcd1f5fef490c05ef5401e084",
        "9ad56c9da3d3eee8a6305deedac9e24a078453887d720d3be01c6ecdabf92585",
        "5f4b200af16eb81f64f0817eb6115e50e53004e830e08f45f17556ba49206d06",
        "bfd2edbf230aae90350f2a9b45a376da379b008e3eca254396800aea0e3db511",
        "a1400f9d3dba2bf41731b3b02d3645a0e610aeecdd1444887eb05a6b85ff9e49",
    ]


def test_pdf_broken_table_keeps_original_quote_and_reads_layout_once(monkeypatch):
    from hashlib import sha256
    from types import SimpleNamespace
    from shilu_parsers import pdf_parser

    class FailedTable:
        bbox = (0, 0, 10, 10)

        def extract(self):
            raise IndexError("incomplete cells")

    page = SimpleNamespace(find_tables=lambda: [FailedTable()])
    calls = []
    def layout(p):
        calls.append(p)
        return {"blocks": [{"bbox": (1, 1, 5, 5), "lines": [{"spans": [{"text": "Original"}]}]}]}

    monkeypatch.setattr(pdf_parser, "_pdf_document", lambda raw: ([page], "pymupdf"))
    monkeypatch.setattr(pdf_parser, "_text_layout", layout)
    row, = to_revision_records(parse_pdf(b"fixture"))
    assert calls == [page]
    assert row["quote_sha256"] == sha256(b"[Page 1] Original").hexdigest()
