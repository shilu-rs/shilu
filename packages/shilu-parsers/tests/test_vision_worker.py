"""Lossless scan segmentation and real local Vision worker lifecycle."""

import io
import shutil
import sys

import pytest

from shilu_parsers.streams import Boundary
from shilu_parsers.vision_worker import _images, _scan_bands, vision_worker


@pytest.mark.parametrize("mode", ["L", "RGB"])
def test_bands_preserve_all_nonwhite_pixels_once(mode):
    image = pytest.importorskip("PIL.Image")
    draw = pytest.importorskip("PIL.ImageDraw")
    page = image.new(mode, (800, 1100), "white")
    pen = draw.Draw(page)
    for y in range(0, page.height, 100):
        pen.rectangle((120, y, 635, y + 44), fill=111 if mode == "L" else (255, 0, 255))
    # Even faint ink at the edge of the last line must survive a crop.
    page.putpixel((635, 1099), 254 if mode == "L" else (255, 255, 254))
    encoded = io.BytesIO()
    page.save(encoded, "PNG")
    boxes = _scan_bands(page)
    assert len(boxes) > 1
    restored = image.new(mode, page.size, "white")
    ink_count = 0
    for box, data in zip(boxes, _images(encoded.getvalue()), strict=True):
        with image.open(io.BytesIO(data)) as tile:
            assert tile.tobytes() == page.crop(box).tobytes()
            ink_count += sum(value != 255 for value in tile.tobytes())
            restored.paste(tile, box)
    assert restored.tobytes() == page.tobytes()
    assert ink_count == sum(value != 255 for value in page.tobytes())


@pytest.mark.parametrize("layout", ["columns", "continuous", "transparent"])
def test_preserve_input_when_bands_are_unsafe(layout):
    image = pytest.importorskip("PIL.Image")
    page = image.new("RGBA" if layout == "transparent" else "RGB", (900, 800), "white")
    if layout == "continuous":
        page.paste("gray", (10, 10, 890, 790))
    else:
        for y in range(0, 800, 80):
            page.paste("black", (60, y, 405, y + 40))
            if layout == "columns" and y > 0:
                page.paste("black", (495, y, 840, y + 40))
    encoded = io.BytesIO()
    page.save(encoded, "PNG")
    original = page.tobytes()
    with pytest.raises(Boundary, match="^vision_no_safe_split$"):
        next(_images(encoded.getvalue()))
    with image.open(io.BytesIO(encoded.getvalue())) as recovered:
        assert recovered.tobytes() == original


@pytest.mark.skipif(
    sys.platform != "darwin" or not shutil.which("clang"), reason="macOS Vision"
)
def test_worker_reuse_and_cleanup_on_decode_error(tmp_path):
    fitz = pytest.importorskip("pymupdf")
    with fitz.open() as doc:
        page = doc.new_page(width=500, height=150)
        page.insert_text(
            (28, 90), "测试文档", fontsize=52, fontname="china-s", color=(0, 0, 0.7)
        )
        scan = page.get_pixmap(alpha=True).tobytes("png")
    with vision_worker(scratch=tmp_path) as worker:
        assert worker.extract_text(scan) == "测试文档"
        with pytest.raises(RuntimeError, match="exit code 2"):
            worker.extract_text(b"invalid image")
        assert worker.extract_text(scan) == "测试文档"
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("mode", ["L", "RGB"])
@pytest.mark.parametrize(("start", "width"), [(0, 1), (798, 2), (110, 2)])
def test_projection_only_rule_mask(mode, start, width):
    image = pytest.importorskip("PIL.Image")
    page = image.new(mode, (800, 1100), "white")
    for y in range(30, 1080, 80):
        page.paste("black", (120, y, 635, y + 40))
    boxes = _scan_bands(page)
    assert len(boxes) > 1
    page.paste(
        254 if mode == "L" else (253, 254, 255), (start, 0, start + width, page.height)
    )
    original = page.tobytes()
    assert _scan_bands(page) == boxes
    assert page.tobytes() == original
    encoded = io.BytesIO()
    page.save(encoded, "PNG")
    for box, png in zip(boxes, _images(encoded.getvalue()), strict=True):
        with image.open(io.BytesIO(png)) as tile:
            assert tile.tobytes() == page.crop(box).tobytes()
            if start == 110:
                assert tile.getpixel((start - box[0], 0)) == page.getpixel(
                    (start, box[1])
                )


@pytest.mark.parametrize(
    "variant", ["partial", "interrupted", "wide", "mixed", "one_level"]
)
def test_ambiguous_stripe_is_not_masked(variant):
    image = pytest.importorskip("PIL.Image")
    page = image.new("RGB", (800, 1100), "white")
    for y in range(30, 1080, 80):
        page.paste("black", (120, y, 635, y + 40))
    assert len(_scan_bands(page)) > 1
    page.paste((10, 20, 30), (110, 0, 113 if variant == "wide" else 112, 1100))
    if variant == "partial":
        page.paste("white", (110, 1099, 112, 1100))
    elif variant == "interrupted":
        page.paste("white", (110, 523, 112, 524))
    elif variant == "mixed":
        page.paste((10, 20, 31), (111, 0, 112, 1100))
    elif variant == "one_level":
        page.putpixel((111, 522), (10, 21, 30))
    assert not _scan_bands(page)
    encoded = io.BytesIO()
    page.save(encoded, "PNG")
    with pytest.raises(Boundary, match="^vision_no_safe_split$"):
        next(_images(encoded.getvalue()))


@pytest.mark.skipif(
    sys.platform != "darwin" or not shutil.which("clang"), reason="macOS Vision"
)
def test_native_worker_refuses_oversize_input_without_python(tmp_path):
    import subprocess

    from shilu_parsers.vision_worker import compile_vision

    image = pytest.importorskip("PIL.Image")
    encoded = io.BytesIO()
    image.new("L", (401, 400), "white").save(encoded, "PNG")
    result = subprocess.run(
        compile_vision(tmp_path).command,
        input=encoded.getvalue(),
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 2 and not result.stdout


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Vision")
def test_optional_bridge_respects_page_boundary():
    pytest.importorskip("Vision")
    image = pytest.importorskip("PIL.Image")
    fitz = pytest.importorskip("pymupdf")
    from shilu_parsers.ocr import AppleVisionOcrBackend

    backend = AppleVisionOcrBackend()
    with fitz.open() as doc:
        page = doc.new_page(width=750, height=550)
        for y in (70, 165, 260, 355, 450):
            page.insert_text((60, y), "测试文档", fontsize=38, fontname="china-s")
        scan = page.get_pixmap().tobytes("png")
    assert len(list(_images(scan))) > 1
    assert backend.extract_text(scan).splitlines() == ["测试文档"] * 5
    encoded = io.BytesIO()
    image.new("L", (900, 800), "white").save(encoded, "PNG")
    with pytest.raises(Boundary, match="^vision_no_safe_split$"):
        backend.extract_text(encoded.getvalue())


def test_pdf_decoder_matches_source_tiles():
    from shilu_parsers.vision_worker import _pdf_tiles

    fitz = pytest.importorskip("pymupdf")
    image = pytest.importorskip("PIL.Image")
    with fitz.open() as doc:
        page = doc.new_page(width=720, height=960)
        for y in range(60, 940, 65):
            page.insert_text((50, y), "测试文档", fontname="china-s", fontsize=36)
        png = page.get_pixmap().tobytes("png")
    with image.open(io.BytesIO(png)) as original:
        original.paste((211, 212, 213), (34, 0, 35, original.height))
        encoded = io.BytesIO()
        original.save(encoded, "PNG")
        boxes = _scan_bands(original)
        assert len(boxes) > 1
        tiles = _pdf_tiles(encoded.getvalue(), fitz)
        for box, data in zip(boxes, tiles, strict=True):
            with image.open(io.BytesIO(data)) as crop:
                assert crop.tobytes() == original.crop(box).tobytes()
