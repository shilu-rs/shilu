"""Real uncompressed media, worksheet XML and pages. RSS includes interpreter startup."""

import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

MIB = 1 << 20
PROBE = """
import json, resource, sys
from pathlib import Path
from shilu_parsers import ingest, aggregate
def peak_mib():
    if sys.platform.startswith("linux"):
        for line in open("/proc/self/status"):
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) / 1024
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        1048576 if sys.platform == "darwin" else 1024
    )
path = Path(sys.argv[1])
if path.suffix == ".pdf":
    import pymupdf  # noqa: F401
baseline = peak_mib()
with path.open('rb') as stream:
    receipt = ingest(stream, path.name, domain_id="owner")
    value = None
    if receipt.archetype == 'table' and receipt.derived:
        value = str(aggregate(stream, path.suffix, expected=receipt.anchor.sha256_or_fast_sig,
                              sheet="Sales", column="Units"))
    peak = peak_mib()
    print(json.dumps([peak, max(0.0, peak - baseline),
                      receipt.anchor.coverage_state, receipt.reasons,
                      [b.text for b in receipt.blocks][:3], value]))
"""


def measure(path):
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).parents[1] / "src"))
    output = subprocess.check_output(
        [sys.executable, "-c", PROBE, str(path)], env=env, timeout=120
    )
    rss, delta, state, reasons, parts, value = json.loads(output)
    print(path.suffix, path.stat().st_size, f"{rss:.2f} MiB (delta {delta:.2f} MiB)", state, reasons)
    if path.suffix == ".pdf":
        assert delta <= 32 and rss <= 128
    else:
        assert rss <= 64
    assert path.stat().st_size > 20 * MIB
    return state, parts, value


@pytest.mark.parametrize("ext", ["pptx", "docx", "pdf", "xlsx"])
def test_streamed_peak_and_coverage(tmp_path, ext):
    path = tmp_path / ("source." + ext)
    if ext == "pdf":
        fitz = pytest.importorskip("pymupdf")
        with fitz.open() as doc:
            for i in range(64):
                page = doc.new_page()
                page.insert_text((50, 50), f"Evidence {i}")
                pix = fitz.Pixmap(fitz.csRGB, fitz.IRect(0, 0, 360, 360), False)
                pix.clear_with(i)
                page.insert_image((50, 100, 410, 460), pixmap=pix)
            doc.save(path)
        state, parts, _ = measure(path)
        assert state == "partial_with_nav"
        assert parts[0].strip() == "Evidence 0" and parts[2].strip() == "Evidence 1"
    elif ext == "xlsx":
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("xl/workbook.xml", '<book><sheet name="Sales" id="s"/></book>')
            z.writestr(
                "xl/_rels/workbook.xml.rels",
                '<r><Relationship Id="s" Target="worksheets/sheet1.xml"/></r>',
            )
            z.writestr(
                "xl/sharedStrings.xml",
                "<sst><si><t>Area</t></si><si><t>Units</t></si></sst>",
            )
            with z.open("xl/worksheets/sheet1.xml", "w") as f:
                f.write(
                    b'<worksheet><sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>'
                )
                row = b'<row><c t="inlineStr"><is><t>East</t></is></c><c><v>3</v></c></row>'
                for _ in range(128):
                    f.write((row + b" " * 210) * 1024)
                f.write(b"</sheetData></worksheet>")
            assert z.getinfo("xl/worksheets/sheet1.xml").file_size > 32 * MIB
        state, parts, total = measure(path)
        assert state == "partial_with_nav" and total == str(128 * 1024 * 3)
        card = json.loads(parts[0])
        assert card["rows"] == 131073 and card["columns"] == 2
        assert card["last"] == [131073, ["East", "3"]] and len(card["sample"]) == 20
        assert card["top_preview"]["0"] == ["East"] and len(parts[0]) < 4096
    else:
        with zipfile.ZipFile(path, "w") as z:
            part = "ppt/slides/slide1.xml" if ext == "pptx" else "word/document.xml"
            z.writestr(part, "<body><p><t>Evidence</t></p></body>")
            with z.open(part.split("/")[0] + "/media/video.mp4", "w") as f:
                for _ in range(80):
                    f.write(b"x" * MIB)
        assert measure(path) == ("full_native", ["Evidence"], None)


@pytest.fixture(scope="module")
def vision_backend(tmp_path_factory):
    if not shutil.which("clang"):
        pytest.skip("native toolchain unavailable")
    from shilu_parsers.vision_worker import compile_vision

    start = time.perf_counter()
    backend = compile_vision(tmp_path_factory.mktemp("vision"))
    print(f"Vision build {time.perf_counter() - start:.6f} s")
    return backend


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision")
def test_isolated_ocr_parser_peak(tmp_path, vision_backend):
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "scan.png"
    with fitz.open() as doc:
        page = doc.new_page(width=500, height=300)
        page.insert_text((20, 100), "测试文档", fontsize=48, fontname="china-s")
        page.insert_text((20, 190), "SAMPLE 2026", fontsize=48)
        page.get_pixmap().save(path)
    text = _measure_vision(path, vision_backend)
    assert "测试文档" in text and "SAMPLE 2026" in text


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision")
@pytest.mark.parametrize("paper", [255, 248, "hairline", "grayscale"])
def test_scan_bands_peak_and_reading_order(tmp_path, paper, vision_backend):
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / f"page-{paper}.png"
    expected = []
    with fitz.open() as doc:
        page = doc.new_page(width=1190, height=1600)
        if paper == 248:
            page.draw_rect(page.rect, color=None, fill=(paper / 255,) * 3)
        for i in range(20):
            line = f"SAMPLE {2025 + i}" if i % 2 else "测试文档"
            page.insert_text(
                (120, 80 + 75 * i),
                line,
                fontsize=40,
                fontname="helv" if i % 2 else "china-s",
            )
            expected.append(line)
        if paper == "hairline":
            image = pytest.importorskip("PIL.Image")
            pix = page.get_pixmap()
            with image.frombytes("RGB", (pix.width, pix.height), pix.samples) as scan:
                x = scan.width - 16
                scan.paste((254, 254, 254), (x, 0, x + 1, scan.height))
                scan.save(path)
        elif paper == "grayscale":
            page.get_pixmap(colorspace=fitz.csGRAY).save(path)
        else:
            page.get_pixmap().save(path)
    assert _measure_vision(path, vision_backend).splitlines() == expected


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision")
@pytest.mark.parametrize(
    ("width", "height", "lines"), [(500, 300, 5), (1190, 1600, 30)]
)
def test_aligned_columns_peak_and_reading_order(
    tmp_path, width, height, lines, vision_backend
):
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / f"columns-{lines}.png"
    labels = [f"SAMPLE 2026 {i:02}" for i in range(lines)]
    with fitz.open() as doc:
        page = doc.new_page(width=width, height=height)
        for i, label in enumerate(labels):
            y = 44 + 52 * i
            page.insert_text((16, y), "测试文档", fontsize=32, fontname="china-s")
            page.insert_text((180, y), label, fontsize=32)
        page.get_pixmap().save(path)
    assert (
        _measure_vision(path, vision_backend).splitlines()
        == ["测试文档"] * lines + labels
    )


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision")
def test_dense_scan_accurate_order(tmp_path, vision_backend):
    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "dense.png"
    expected = []
    with fitz.open() as doc:
        page = doc.new_page(width=1190, height=1600)
        for i in range(40):
            line = f"SAMPLE {2025 + i}" if i % 2 else "测试文档"
            page.insert_text(
                (120, 30 + 40 * i),
                line,
                fontsize=24,
                fontname="helv" if i % 2 else "china-s",
            )
            expected.append(line)
        page.get_pixmap().save(path)
    assert _measure_vision(path, vision_backend).splitlines() == expected


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision")
@pytest.mark.parametrize("layout", ["gradient", "crowded"])
def test_oversize_scan_without_gutters(tmp_path, layout, vision_backend):
    import hashlib
    import io

    from shilu_parsers import open_png

    fitz = pytest.importorskip("pymupdf")
    image = pytest.importorskip("PIL.Image")
    path = tmp_path / f"{layout}.png"
    with fitz.open() as doc:
        page = doc.new_page(width=1190, height=1600)
        if layout == "gradient":
            for y in range(0, 1600, 40):
                page.draw_rect(
                    (0, y, 1190, y + 40), color=None, fill=((220 + y // 50) / 255,) * 3
                )
        for y in range(30, 1590, 26 if layout == "crowded" else 75):
            page.insert_text(
                (100, y), "测试文档测试文档", fontsize=24, fontname="china-s"
            )
        page.get_pixmap().save(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert _measure_vision(path, vision_backend, boundary=True) is None
    with path.open("rb") as stream:
        png = open_png(stream, expected=digest)
        with pytest.raises(PermissionError):
            open_png(stream, expected="0" * 64)
    with image.open(path) as original, image.open(io.BytesIO(png)) as recovered:
        assert recovered.format == "PNG"
        assert recovered.size == original.size and recovered.mode == original.mode
        assert recovered.tobytes() == original.tobytes()


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision")
def test_unsegmentable_scanned_pdf_reopens_original_page(tmp_path, vision_backend):
    import hashlib

    from shilu_parsers import open_png

    fitz = pytest.importorskip("pymupdf")
    path = tmp_path / "scan.pdf"
    with fitz.open() as doc:
        source = doc.new_page(width=300, height=210)
        for i in range(10):
            source.insert_text(
                (20, 20 + i * 20),
                "测试文档测试文档测试文档",
                fontsize=17,
                fontname="china-s",
            )
        raster = source.get_pixmap(matrix=fitz.Matrix(2, 2)).tobytes("png")
    with fitz.open() as doc:
        page = doc.new_page(width=300, height=210)
        page.insert_image(page.rect, stream=raster)
        doc.save(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    with fitz.open(path) as doc:
        assert not doc[0].get_text().strip()
        expected = doc[0].get_pixmap(matrix=fitz.Matrix(2, 2)).tobytes("png")
    # PyMuPDF shares the fd offset. A buffered reader can retain stale read-ahead.
    with path.open("rb", buffering=0) as stream:
        assert open_png(stream, expected=digest, page=1) == expected
    assert _measure_vision(path, vision_backend, boundary=True) is None


def _measure_vision(path, vision_backend, *, boundary=False):
    original = path.read_bytes()
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).parents[1] / "src"))
    probe = """
import hashlib, json, resource, sys, time
from pathlib import Path
from shilu_parsers import Engines, ingest
from shilu_parsers.vision_worker import VisionCommand
with open(sys.argv[1], "rb") as f:
    start = time.perf_counter()
    r = ingest(f, Path(sys.argv[1]).name, domain_id="owner", engines=Engines(VisionCommand([sys.argv[2]])))
    elapsed = time.perf_counter() - start
    digest = hashlib.sha256()
    with open(sys.argv[1], "rb") as original:
        while chunk := original.read(65536):
            digest.update(chunk)
    assert r.anchor.sha256_or_fast_sig == digest.hexdigest()
    assert not r.native
    if sys.argv[3] == "boundary":
        assert r.anchor.coverage_state == "known_boundary" and not r.blocks
        assert r.mode == "metadata_only" and r.reasons == ("vision_no_safe_split",)
        text = None
    else:
        assert r.anchor.coverage_state == "partial_with_nav"
        (block,) = r.derived
        assert block.kind == "ocr" and block.coordinate == "[Page 1]"
        assert block.content_sha256 == r.anchor.sha256_or_fast_sig
        text = block.text
    print(json.dumps([resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1048576,
                      resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss/1048576, text, elapsed]))
"""
    rss, engine, text, elapsed = json.loads(
        subprocess.check_output(
            [
                sys.executable,
                "-c",
                probe,
                str(path),
                vision_backend.command[0],
                "boundary" if boundary else "ocr",
            ],
            env=env,
        )
    )
    print(f"{path.name} parser {rss:.5f} MiB, Apple Vision subprocess {engine:.5f} MiB")
    if boundary:
        print(f"known boundary in {elapsed:.6f} s")
        assert engine == 0
    else:
        print(f"ingest {elapsed:.6f} s, {1 / elapsed:.3f} pages/s")
        assert 0 < engine <= 64
    assert path.read_bytes() == original
    assert 0 < rss <= 64
    return text
