"""Regression tests using local documents and real descriptor consumers."""

import hashlib
import io
import os
import shutil
import subprocess
import sys
import wave
import zipfile

import pytest

from shilu_parsers import Engines, Segment, ingest, open_png, parse_pptx
from shilu_parsers.pptx_parser import NS


def read(path, **options):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    with path.open("rb", buffering=16384) as stream:
        receipt = ingest(
            stream, path.name, domain_id="owner", expected=digest, **options
        )
    assert receipt.anchor.sha256_or_fast_sig == digest
    assert all(b.content_sha256 == digest for b in receipt.blocks)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    return receipt


def test_native_logo_and_failed_scan_keep_physical_pages(tmp_path):
    fitz = pytest.importorskip("pymupdf")
    from shilu_parsers.vision_worker import compile_vision

    if sys.platform != "darwin" or not shutil.which("clang"):
        pytest.skip("requires Apple Vision")
    engines = Engines(ocr=compile_vision(tmp_path))
    path = tmp_path / "mixed.pdf"
    with fitz.open() as doc:
        page = doc.new_page(width=300, height=210)
        for i in range(10):
            page.insert_text(
                (20, 20 + i * 20),
                "测试文档测试文档测试文档",
                fontsize=17,
                fontname="china-s",
            )
        scan = page.get_pixmap(matrix=fitz.Matrix(2, 2)).tobytes("png")
    with fitz.open() as doc:
        page = doc.new_page(width=300, height=210)
        page.insert_text((20, 70), "Before")
        page.insert_image((10, 10, 40, 31), stream=scan)
        doc.save(tmp_path / "logo.pdf")
        page = doc.new_page(width=300, height=210)
        page.insert_image(page.rect, stream=scan)
        doc.new_page().insert_text((20, 70), "After")
        doc.save(path)
    logo = read(tmp_path / "logo.pdf", engines=engines)
    assert logo.anchor.coverage_state == "full_native" and not logo.reasons
    receipt = read(path, engines=engines)
    assert receipt.anchor.coverage_state == "partial_with_nav"
    assert "vision_no_safe_split" in receipt.reasons
    assert [(b.coordinate, b.text.strip()) for b in receipt.native] == [
        ("[Page 1]", "Before"),
        ("[Page 3]", "After"),
    ]
    (hit,) = receipt.derived
    assert (hit.kind, hit.coordinate, hit.text) == ("page", "[Page 2]", "")
    with path.open("rb") as stream:
        assert open_png(stream, page=2, expected=hit.content_sha256) == scan


class Color:
    def embed(self, image, *, mime_type):
        from PIL import Image

        with Image.open(io.BytesIO(image)) as picture:
            return picture.convert("RGB").getpixel((0, 0))


@pytest.mark.parametrize("kind", ["docx", "pptx"])
def test_bad_embedded_images_are_local_and_next_image_still_works(tmp_path, kind):
    image = pytest.importorskip("PIL.Image")
    path = tmp_path / ("mixed." + kind)
    word = kind == "docx"
    base = "word" if word else "ppt"
    folder = "word" if word else "ppt/slides"
    part = "document.xml" if word else "slide1.xml"
    images = {"bad": b"broken image" * 1000}
    for key, width, level in [("large", 2500, 6), ("ok", 150, 0)]:
        buffer = io.BytesIO()
        with image.new("RGB", (width, width), "red") as pic:
            pic.save(buffer, format="PNG", compress_level=level)
        images[key] = buffer.getvalue()
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{folder}/{part}", "<p><t>Before</t></p>")
        z.writestr(
            "word/footer1.xml" if word else "ppt/slides/slide2.xml",
            "<p><t>After</t></p>",
        )
        links = []
        for key, data in images.items():
            member = f"{base}/media/{key}.png"
            z.writestr(member, data)
            links.append(f'<Relationship Id="{key}" Target="/{member}"/>')
        z.writestr(f"{folder}/_rels/{part}.rels", "<r>" + "".join(links) + "</r>")
    receipt = read(path, engines=Engines(visual=Color()))
    assert receipt.mode == "navigation"
    assert {"invalid_image", "pixel_limit"} <= set(receipt.reasons)
    assert [b.text for b in receipt.native if not b.text.startswith("[Slide")] == [
        "Before",
        "After",
    ]
    coord = "word/document.xml" if word else "[Slide 1]"
    assert [(b.kind, b.coordinate) for b in receipt.derived] == [
        ("page", (coord, f"{base}/media/{key}.png")) for key in images
    ]
    assert [b.vector for b in receipt.derived] == [(), (), (1, 0, 0)]
    with path.open("rb") as stream:
        hit = receipt.derived[-1]
        raw = open_png(stream, expected=hit.content_sha256, member=hit.coordinate[1])
        assert hashlib.sha256(raw).hexdigest() == hit.image_sha256


def test_presentation_order_labels_and_series_scope(tmp_path):
    path = tmp_path / "order.pptx"
    ns = " ".join(f'xmlns:{k}="{v}"' for k, v in NS.items())
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "ppt/presentation.xml",
            f"<p:presentation {ns}><p:sldIdLst>"
            '<p:sldId r:id="second" id="256"/><p:sldId id="257" r:id="first"/>'
            "</p:sldIdLst></p:presentation>",
        )
        z.writestr(
            "ppt/_rels/presentation.xml.rels",
            "<r>"
            '<Relationship Id="first" Target="slides/slide1.xml"/>'
            '<Relationship Id="second" Target="/ppt/slides/slide2.xml"/></r>',
        )
        for i in (1, 2, 3):
            z.writestr(
                f"ppt/slides/slide{i}.xml",
                f"<p:sld {ns}><p:sp><a:p><a:t>Text {i}</a:t></a:p></p:sp></p:sld>",
            )
        z.writestr(
            "ppt/slides/_rels/slide2.xml.rels",
            "<r>"
            '<Relationship Id="n" Target="../notesSlides/notesSlide7.xml"/>'
            '<Relationship Id="c" Target="../charts/chart1.xml"/></r>',
        )
        z.writestr("ppt/notesSlides/notesSlide7.xml", "<p><t>Note</t></p>")
        label = "<c:dLbls><c:dLbl><c:tx><c:v>Label</c:v></c:tx></c:dLbl></c:dLbls>"
        z.writestr(
            "ppt/charts/chart1.xml",
            f"<c:barChart {ns}>{label}"
            f"<c:ser><c:tx><c:v>North</c:v></c:tx>{label}"
            '<c:val><c:pt idx="bad"><c:v>skip</c:v></c:pt>'
            '<c:pt idx="1"><c:v>42</c:v></c:pt></c:val></c:ser>'
            f"<c:ser>{label}</c:ser></c:barChart>",
        )
    result = read(path)
    assert result.mode == "native"
    assert [(b.coordinate, b.text) for b in result.native] == [
        ("[Slide 1]", "[Slide 1]"),
        ("[Slide 1]", "Text 2"),
        ("[Slide 1]", "Series: North | Categories:  | Values: 42"),
        ("[Slide 1]", "Series: Unnamed | Categories:  | Values: "),
        ("[Slide 1]", "Note"),
        ("[Slide 2]", "[Slide 2]"),
        ("[Slide 2]", "Text 1"),
    ]
    parsed = parse_pptx(path)
    assert parsed.slide_count == 2
    assert [b.text for b in parsed.blocks if b.block_type == "text"] == [
        "[Slide 1] Text 2",
        "[Slide 2] Text 1",
    ]
    assert not any("Label" in b.text for b in parsed.blocks)


def test_nested_text_box_and_loose_runs(tmp_path):
    path = tmp_path / "box.docx"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "word/document.xml",
            "<body><br/><t>outside</t><p><t>Before</t>"
            "<txbxContent><p><t>Inside</t></p></txbxContent><t>After</t></p>"
            "<p/><p><t>Last</t></p></body>",
        )
    assert [(b.coordinate, b.text) for b in read(path).native] == [
        (("word/document.xml", i), text)
        for i, text in [(1, "Before"), (2, "Inside"), (1, "After"), (4, "Last")]
    ]


def test_buffered_plugin_stdin_consumes_whole_descriptor(tmp_path):
    path = tmp_path / "data.custom"
    path.write_bytes(bytes(range(256)) * 1025)

    def digest(stream, out):
        assert os.lseek(stream.fileno(), 0, os.SEEK_CUR) == 0
        script = "import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read(300000)).hexdigest())"
        value = subprocess.check_output([sys.executable, "-c", script], stdin=stream)
        out.add("text", 1, value.decode().strip())

    receipt = read(path, plugin=digest)
    assert receipt.native[0].text == receipt.anchor.sha256_or_fast_sig


@pytest.mark.skipif(not shutil.which("ffprobe"), reason="requires ffprobe")
def test_ffprobe_then_transcription_reads_complete_pcm(tmp_path):
    path = tmp_path / "clip.wav"
    pcm = bytes(range(256)) * 1500
    with wave.open(str(path), "wb") as wav:
        wav.setparams((1, 2, 48000, 0, "NONE", ""))
        wav.writeframes(pcm)

    class AudioDigest:
        def transcribe(self, stream):
            assert os.lseek(stream.fileno(), 0, os.SEEK_CUR) == 0
            digest = hashlib.sha256()
            while chunk := stream.read(8192):
                digest.update(chunk)
            yield Segment(0, 4000, "", digest.hexdigest())

    receipt = read(path, engines=Engines(asr=AudioDigest()))
    timeline, audio = receipt.derived
    assert timeline.coordinate == audio.coordinate == (0, 4000)
    assert audio.text == receipt.anchor.sha256_or_fast_sig


def test_multi_slide_fallback_has_markers_without_relationships(tmp_path):
    path = tmp_path / "minimal.pptx"
    with zipfile.ZipFile(path, "w") as z:
        for n in (2, 1):
            z.writestr(f"ppt/slides/slide{n}.xml", f"<p><t>Text {n}</t></p>")
    assert [(b.coordinate, b.text) for b in read(path).native] == [
        ("[Slide 1]", "[Slide 1]"),
        ("[Slide 1]", "Text 1"),
        ("[Slide 2]", "[Slide 2]"),
        ("[Slide 2]", "Text 2"),
    ]


@pytest.mark.skipif(not shutil.which("ffprobe"), reason="requires ffprobe")
def test_failed_probe_also_restores_buffered_stream(tmp_path):
    path = tmp_path / "invalid.wav"
    original = bytes(range(256)) * 1024
    path.write_bytes(original)
    with path.open("rb", buffering=16384) as stream:
        receipt = ingest(stream, path.name, domain_id="owner")
        assert receipt.reasons == ("invalid_media",)
        assert os.lseek(stream.fileno(), 0, os.SEEK_CUR) == stream.tell() == 0
        assert stream.read(len(original) + 1) == original


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (b"Subject: Only header\r\n", ["Subject: Only header"]),
        (
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n" + "正文".encode(),
            ["正文"],
        ),
    ],
)
def test_single_part_mail(tmp_path, message, expected):
    path = tmp_path / "single.eml"
    path.write_bytes(message)
    assert [b.text for b in read(path).native] == expected


def test_checked_epub_and_multi_run_chart_title(tmp_path, monkeypatch):
    from shilu_parsers import rich

    path = tmp_path / "sample.epub"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("text.xhtml", "<html><body>冬季</body></html>")
    opened = []
    chunks = rich.member_chunks

    def observed(z, name, limit):
        opened.append(name)
        yield from chunks(z, name, limit)

    monkeypatch.setattr(rich, "member_chunks", observed)
    with path.open("rb") as stream:
        receipt = ingest(stream, path.name, domain_id="owner")
    assert opened == ["text.xhtml"] and receipt.native[0].text == "冬季"
    chart = tmp_path / "chart.zip"
    with zipfile.ZipFile(chart, "w") as z:
        z.writestr(
            "chart.xml",
            "<ser><tx><rich><r><t>East </t></r><r><t>Coast</t></r></rich></tx></ser>",
        )
    with zipfile.ZipFile(chart) as z:
        assert next(rich._chart(z, "chart.xml")).startswith("Series: East Coast |")
