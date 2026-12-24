"""Admission gates for streaming plugins. Everything is generated locally."""

import hashlib
import io
import json
import shutil
import subprocess
import sys
import zipfile
from decimal import Decimal

import pytest

from shilu_parsers import (
    DerivedIndex,
    Engines,
    Segment,
    aggregate,
    ingest,
    keyframe,
    locate,
    open_png,
)


def parse(path, *, domain="owner", **kwargs):
    with path.open("rb") as f:
        return ingest(f, path, domain_id=domain, **kwargs)


def test_anchor_policy_unknown_and_corruption(tmp_path):
    path = tmp_path / "Downloads" / "sample.md"
    path.parent.mkdir()
    path.write_text("native")
    lazy = parse(path)
    assert lazy.mode == "metadata_only" and lazy.reasons == ("low_value",)
    a = lazy.anchor
    assert (a.path_or_uri, a.filename, a.ext, a.size_bytes) == (
        str(path),
        path.name,
        ".md",
        6,
    )
    assert a.sha256_or_fast_sig == hashlib.sha256(b"native").hexdigest()
    assert (
        a.mtime_us == path.stat().st_mtime_ns // 1000 and a.magic_mime == "text/plain"
    )
    assert parse(path, on_demand=True).native[0].text == "native"
    assert parse(path, source_origin="meeting").anchor.coverage_state == "full_native"
    assert parse(path, expected="0" * 64).actionable
    other = tmp_path / "opaque.zzz"
    other.write_bytes(b"opaque")
    receipt = parse(other)
    assert (
        receipt.mode == "metadata_only"
        and receipt.anchor.coverage_state == "partial_with_nav"
    )
    assert not receipt.actionable and not receipt.blocks
    other = tmp_path / "huge.mp4"
    with other.open("wb") as f:
        f.truncate((200 << 20) + 1)
    assert parse(other).reasons == ("low_value",)
    path.write_bytes(b"\xff")
    corrupt = parse(path, on_demand=True)
    assert (
        corrupt.mode == "corrupted_skipped"
        and corrupt.anchor.coverage_state == "known_boundary"
    )


def test_dtd_non_table_member_and_tampering(tmp_path):
    path = tmp_path / "doc.docx"
    for body in (b'<!DOCTYPE p [<!ENTITY x "expanded">]><p>&x;</p>', b"<p>"):
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("word/document.xml", body)
        result = parse(path)
        assert not result.blocks and result.anchor.coverage_state == "known_boundary"
    with (
        zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z,
        z.open("word/document.xml", "w") as f,
    ):
        for _ in range(33):
            f.write(b" " * (1 << 20))
    result = parse(path)
    assert result.reasons == ("unsafe_archive",) and result.mode == "metadata_only"
    path.write_bytes(b"PK\x03\x04bad directory")
    assert parse(path).mode == "corrupted_skipped"


def test_small_table_binding_and_global_threshold(tmp_path):
    path = tmp_path / "grid.csv"
    path.write_text("region,cost\n" + "A,0.10\n" * 4999)
    result = parse(path)
    assert len(result.native) == 5000 and not result.derived
    assert result.native[-1].header == ("region", "cost") and result.native[
        -1
    ].coordinate == (
        "data",
        5000,
    )
    with path.open("a") as f:
        f.write("合计,499.90\nB,99\n")
    result = parse(path)
    (card,) = result.blocks
    assert card.derived and card.kind == "schema" and not result.native
    assert card.content_sha256 == result.anchor.sha256_or_fast_sig
    info = json.loads(card.text)
    assert info["rows"] == 5002 and info["columns"] == 2
    assert info["types"] == ["text", "number"]
    assert info["totals"] == [[5001, ["合计", "499.90"]]]
    assert info["last"] == [5002, ["B", "99"]]
    opts = {
        "expected": card.content_sha256,
        "sheet": "data",
        "column": "cost",
        "where": {"region": "A"},
    }
    with path.open("rb") as f:
        assert aggregate(f, ".csv", **opts) == Decimal("499.90")
        assert aggregate(f, ".csv", operation="mean", **opts) == Decimal("0.10")
        with pytest.raises(ValueError):
            aggregate(f, ".csv", operation="delete", **opts)
    path.write_bytes(b"changed")
    with path.open("rb") as f, pytest.raises(PermissionError):
        aggregate(f, ".csv", **opts)


def test_all_sheets_and_stale_dimensions(tmp_path):
    path = tmp_path / "grid.xlsx"
    book = pytest.importorskip("openpyxl").Workbook()
    for i in range(16):
        sheet = book.active if i == 0 else book.create_sheet()
        sheet.title = f"Tab{i}"
        sheet.append(["Name", None, "Count"])
        sheet.append(["A", None, i])
    book.save(path)
    result = parse(path)
    assert not result.native and len(result.derived) == 16
    profiles = [json.loads(block.text) for block in result.derived]
    assert [p["sheet"] for p in profiles] == book.sheetnames
    assert profiles[15]["sample"] == [[2, ["A", "", "15"]]]


def test_isolated_last_reference_withdrawal(tmp_path):
    path = tmp_path / "sales.csv"
    path.write_text("a,b\n1,2")
    a = parse(path, force_schema=True)
    b = parse(path, domain="partner", force_schema=True)
    owner, other = DerivedIndex("owner"), DerivedIndex("partner")
    digest = a.anchor.sha256_or_fast_sig
    assert owner.retain("a", a) and owner.retain("b", a) and other.retain("a", b)
    with pytest.raises(PermissionError):
        owner.retain("c", b)
    with pytest.raises(PermissionError):
        other.lookup("owner", digest)
    assert not owner.forget("owner", "a")
    assert (
        not owner.for_reference("owner", "a")
        and owner.for_reference("owner", "b") == a.derived
    )
    assert owner.forget("owner", "b") and not owner.lookup("owner", digest)
    assert other.lookup("partner", digest) == b.derived
    with pytest.raises(PermissionError):
        owner.retain("a", a)


class Pixels:
    """Deterministic image-feature contract for the local visual embedding slot."""

    def __init__(self):
        self.calls = []

    def embed(self, data, *, mime_type):
        image = pytest.importorskip("PIL.Image").open(io.BytesIO(data))
        assert mime_type == "image/png"
        self.calls.append(hashlib.sha256(data).hexdigest())
        return image.convert("RGB").getpixel((10, 10))


class Ocr:
    def extract_text(self, data, *, mime_type, content_sha256):
        assert hashlib.sha256(data).hexdigest() == content_sha256
        return "derived transcript"


def test_scans_are_never_quotes_and_open_verifies_source(tmp_path):
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "scan.pdf"
    with fitz.open() as pdf:
        for rgb in ((1, 0, 0), (0, 0, 1), (1, 0, 0)):
            page = pdf.new_page(width=120, height=120)
            page.draw_rect(page.rect, color=rgb, fill=rgb)
        pdf.save(path)
    visual = Pixels()
    result = parse(path, engines=Engines(Ocr(), visual))
    assert not result.native and len(result.derived) == 3 and len(visual.calls) == 2
    assert (
        result.archetype == "visual"
        and result.anchor.coverage_state == "partial_with_nav"
    )
    assert locate(result, [0, 0, 1], limit=1) == [(1, "[Page 2]")]
    hit = result.blocks[1]
    assert hit.text == "derived transcript" and hit.image_sha256 == visual.calls[1]
    with path.open("rb") as f:
        data = open_png(f, expected=hit.content_sha256, page=2)
        assert hashlib.sha256(data).hexdigest() == hit.image_sha256 and data.startswith(
            b"\x89PNG"
        )
        with pytest.raises(PermissionError):
            open_png(f, expected="0" * 64, page=2)

    class Broken:
        def embed(self, data, **kwargs):
            raise RuntimeError("private exception")

    failed = parse(path, engines=Engines(visual=Broken()))
    assert (
        failed.actionable
        and failed.reasons == ("parser_failure",)
        and not failed.blocks
    )


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision")
def test_local_vision_reads_synthetic_page(tmp_path):
    pytest.importorskip("Vision")
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "image.png"
    with fitz.open() as doc:
        page = doc.new_page(width=520, height=100)
        page.insert_text((15, 70), "SAMPLE 2026", fontsize=52)
        page.get_pixmap().save(path)
    receipt = parse(path, engines=Engines.apple())
    assert not receipt.native and "2026" in receipt.derived[0].text
    with path.open("rb") as f:
        assert open_png(f, expected=receipt.anchor.sha256_or_fast_sig).startswith(
            b"\x89PNG"
        )


@pytest.mark.skipif(
    not all(map(shutil.which, ("ffmpeg", "ffprobe"))), reason="local media tools"
)
def test_video_frames_are_lazy_and_time_bound(tmp_path, monkeypatch):
    path = tmp_path / "clip.mp4"
    subprocess.run(
        [
            "ffmpeg",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=red:s=160x120:d=2",
            "-c:v",
            "mpeg4",
            str(path),
        ],
        check=True,
    )

    class Transcript:
        def transcribe(self, stream):
            assert stream.read(8)[4:] == b"ftyp"
            yield Segment(100, 600, "voice-1", "words")

    calls = []
    run = subprocess.run

    def trace(args, **kw):
        calls.append(args[0])
        return run(args, **kw)

    monkeypatch.setattr(subprocess, "run", trace)
    result = parse(path, engines=Engines(asr=Transcript()))
    assert calls == ["ffprobe"] and result.archetype == "temporal" and not result.native
    timeline, seg = result.derived
    assert (
        timeline.coordinate == (0, 2000)
        and seg.coordinate == (100, 600)
        and seg.speaker == "voice-1"
    )
    with path.open("rb") as f:
        frame = keyframe(f, expected=seg.content_sha256, start_ms=100, end_ms=600)
    assert frame.startswith(b"\x89PNG") and calls == ["ffprobe", "ffmpeg"]


def test_every_disposable_cache_table_is_purged_and_domain_sealed(tmp_path):
    import sqlite3
    from contextlib import closing

    from shilu_parsers import OcrCache, VisualPageSlot

    path = tmp_path / "derived.sqlite"
    ocr = OcrCache(path)
    slots = VisualPageSlot(path)
    marker = "withdrawn-unique-visual"
    digest = hashlib.sha256(marker.encode()).hexdigest()
    ocr.put(digest, "local", marker)
    slots.add_page(digest, 1, marker.encode(), [1.0], marker)
    with pytest.raises(PermissionError):
        OcrCache(path, domain_id="partner")
    with pytest.raises(PermissionError):
        VisualPageSlot(path, domain_id="partner")
    assert ocr.purge_cache([digest]) == slots.purge_source(digest) == 1
    with closing(sqlite3.connect(path)) as db:
        tables = [
            name
            for (name,) in db.execute(
                "SELECT name FROM sqlite_schema WHERE type='table'"
            )
        ]
        assert set(tables) == {"visual_slots", "ocr_cache", "cache_fence"}
        fences = db.execute("SELECT token,epoch FROM cache_fence").fetchall()
        assert len(fences) == 3
        assert all(len(token) == 32 and epoch == 0 for token, epoch in fences)
        assert digest.encode() not in path.read_bytes()
        for table in ("visual_slots", "ocr_cache"):
            assert db.execute(f'SELECT count(*) FROM "{table}"').fetchone() == (0,)
    assert marker.encode() not in path.read_bytes()
    assert OcrCache(path).get(digest, "local") is None
    assert not VisualPageSlot(path).search_visual_pages([1.0])


def test_rich_package_content_and_legacy_revision_filter(tmp_path):
    from test_parsers import _pptx_bytes

    from shilu_parsers.pptx_parser import parse_pptx, to_revision_records

    path = tmp_path / "slides.pptx"
    path.write_bytes(_pptx_bytes())
    result = parse(path, engines=Engines(Ocr()))
    text = "\n".join(b.text for b in result.native)
    assert (
        "Name: Ada | Score: 10" in text
        and "Speaker note" in text
        and "Series: North" in text
    )
    assert "Categories: Q1" in text and "Values: 42" in text
    assert not result.derived
    legacy = parse_pptx(path, ocr_backend=Ocr())
    assert any(b.derived for b in legacy.blocks)
    assert all(
        "derived transcript" not in r["text"] for r in to_revision_records(legacy)
    )


def test_embedded_visual_deduplicates_by_bytes_and_reopens(tmp_path):
    image = pytest.importorskip("PIL.Image")
    data = io.BytesIO()
    image.new("RGB", (200, 200), "red").save(data, format="PNG", compress_level=0)
    path = tmp_path / "slides.pptx"
    with zipfile.ZipFile(path, "w") as z:
        for n in [1, 2]:
            z.writestr(f"ppt/slides/slide{n}.xml", f"<p><t>Item {n}</t></p>")
            z.writestr(
                f"ppt/slides/_rels/slide{n}.xml.rels",
                f'<r><Relationship Id="a" Target="../media/item{n}.png"/></r>',
            )
            z.writestr(f"ppt/media/item{n}.png", data.getvalue())
    features = Pixels()
    receipt = parse(path, engines=Engines(Ocr(), features))
    assert len(receipt.derived) == 2 and len(features.calls) == 1
    assert all(b.kind != "ocr" for b in receipt.native)
    hit = receipt.derived[1]
    assert hit.coordinate == ("[Slide 2]", "ppt/media/item2.png")
    with path.open("rb") as f:
        png = open_png(f, expected=hit.content_sha256, member=hit.coordinate[1])
        assert hashlib.sha256(png).hexdigest() == hit.image_sha256


def test_plugin_ownership_and_private_format_opt_in(tmp_path):
    from shilu_parsers.ingestion import KNOWN

    assert ".et" not in KNOWN and ".wps" not in KNOWN
    path = tmp_path / "custom.unknown"
    path.write_bytes(b"example")
    assert parse(path).mode == "metadata_only"

    def plugin(stream, output):
        output.add("text", ("sample", 1), stream.read(7).decode())

    receipt = parse(path, plugin=plugin)
    assert receipt.native[0].text == "example"
    assert receipt.native[0].content_sha256 == sha_bytes(path)
    assert receipt.native[0].coordinate == ("sample", 1)


def sha_bytes(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_no_torn_source_and_no_cross_domain_ocr_lookup(tmp_path):
    from shilu_parsers import CachedOcrBackend, OcrCache

    path = tmp_path / "note.txt"
    path.write_bytes(b"before")

    def mutate(stream, out):
        out.add("text", 1, stream.read(6).decode())
        path.write_bytes(b"after")

    torn = parse(path, plugin=mutate)
    assert torn.actionable and not torn.blocks and torn.reasons == ("source_changed",)
    cached = CachedOcrBackend(Ocr(), OcrCache(tmp_path / "owner.sqlite"))
    other = parse(path, domain="partner", engines=Engines(cached))
    assert other.actionable and other.reasons == ("cache_domain_mismatch",)


def test_encrypted_file_is_anchored_with_no_content(tmp_path):
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "locked.pdf"
    with fitz.open() as pdf:
        pdf.new_page().insert_text((10, 90), "hidden")
        pdf.save(
            path, encryption=fitz.PDF_ENCRYPT_AES_256, owner_pw="test", user_pw="test2"
        )
    receipt = parse(path)
    assert receipt.anchor.sha256_or_fast_sig == sha_bytes(path)
    assert receipt.anchor.coverage_state == "known_boundary"
    assert (
        receipt.mode == "metadata_only"
        and receipt.reasons == ("encrypted_pdf",)
        and not receipt.blocks
    )


def test_buffered_pdf_keeps_descriptor_and_hash_consistent(tmp_path):
    import pymupdf

    from shilu_parsers.media import pdf

    path = tmp_path / "buffered.pdf"
    with pymupdf.open() as doc:
        for i in range(16):
            doc.new_page().insert_text((40, 70), f"page {i + 1}")
        doc.save(path)
    raw = path.read_bytes()
    expected = hashlib.sha256(raw).hexdigest()
    with path.open("rb", buffering=16384) as stream:
        for page in (1, 16, 1):
            stream.read(5)
            with pdf(stream) as doc:
                assert doc[page - 1].get_text().strip() == f"page {page}"
            assert stream.tell() == 0
            assert stream.read() == raw
            assert open_png(stream, expected=expected, page=page).startswith(b"\x89PNG")


def test_document_purge_removes_only_its_page_variants(tmp_path):
    import sqlite3
    from contextlib import closing

    from shilu_parsers import CachedOcrBackend, OcrCache

    fitz = pytest.importorskip("pymupdf")
    cache = OcrCache(tmp_path / "local.sqlite")
    engines = Engines(CachedOcrBackend(Ocr(), cache))
    digests = []
    for name in ("one", "two"):
        path = tmp_path / f"{name}.pdf"
        with fitz.open() as pdf:
            for rgb in ((1, 0, 0), (0, 0, 1), (1, 0, 0)):
                page = pdf.new_page(width=120, height=120)
                page.draw_rect(page.rect, color=rgb, fill=rgb)
            pdf.set_metadata({"title": name})
            pdf.save(path)
        receipt = parse(path, engines=engines)
        assert len(receipt.derived) == 3
        digests.append(receipt.anchor.sha256_or_fast_sig)
    assert cache.purge_cache(digests[:1]) == 2
    with closing(sqlite3.connect(cache.path)) as db:
        assert db.execute(
            "SELECT DISTINCT content_sha256 FROM ocr_cache"
        ).fetchall() == [(digests[1],)]
    assert cache.purge_cache(digests[1:]) == 2
    assert b"derived transcript" not in cache.path.read_bytes()


@pytest.mark.parametrize("suffix", [".sqlite", ".parquet", ".xlsx", ".xlsm"])
def test_partner_streams_require_isolated_dataset_scratch(
    tmp_path, suffix, monkeypatch
):
    from shilu_parsers import tables

    path = tmp_path / ("dataset" + suffix)
    path.write_bytes(b"PAR1" if suffix == ".parquet" else b"test")
    monkeypatch.setattr(
        tables, "scan", lambda *a, **kw: pytest.fail("unexpected dataset copy")
    )
    result = parse(path, domain="partner")
    assert result.reasons == ("isolated_scratch_required",) and not result.blocks
    if suffix == ".parquet":
        assert result.anchor.magic_mime == "application/vnd.apache.parquet"


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_mixed_page_rotation_retains_image_and_native(tmp_path, rotation):
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "rotated.pdf"
    with fitz.open() as pdf:
        page = pdf.new_page(width=200, height=600)
        page.insert_text((8, 20), "original")
        image = fitz.Pixmap(fitz.csGRAY, fitz.IRect(0, 0, 40, 40), False)
        image.clear_with(100)
        page.insert_image((0, 330, 200, 590), pixmap=image, keep_proportion=False)
        page.set_rotation(rotation)
        pdf.save(path)
    receipt = parse(path, engines=Engines(Ocr()))
    assert receipt.native[0].text.strip() == "original"
    assert receipt.anchor.coverage_state == "partial_with_nav"
    assert receipt.derived[0].coordinate == "[Page 1]"
    with path.open("rb") as stream:
        data = open_png(stream, expected=sha_bytes(path), page=1)
    assert receipt.derived[0].image_sha256 == hashlib.sha256(data).hexdigest()


def test_torn_scan_never_populates_ocr_cache(tmp_path):
    from shilu_parsers import CachedOcrBackend, OcrCache

    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "changing.pdf"
    with fitz.open() as pdf:
        page = pdf.new_page(width=120, height=120)
        page.draw_rect(page.rect, fill=(1, 0, 0))
        pdf.save(path)
    initial = sha_bytes(path)

    class ChangingOcr:
        def extract_text(self, data, **kwargs):
            with path.open("ab") as f:
                f.write(b"\n")
            return "unverified text"

    cache = OcrCache(tmp_path / "isolated.sqlite")
    result = parse(path, engines=Engines(CachedOcrBackend(ChangingOcr(), cache)))
    assert result.actionable and "source_changed" in result.reasons
    assert cache.purge_cache([initial]) == 0
