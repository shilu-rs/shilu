"""Bounded archive and MIME processing using ordinary, valid local files."""

import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from shilu_parsers import ingest
from shilu_parsers.pptx_parser import NS
from shilu_parsers.streams import MEMBER, MIB, Boundary, archive, member_bytes


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_member_limit_and_directory_metadata_are_preserved(tmp_path, compression):
    path = tmp_path / "ordinary.zip"
    payload = bytes(range(256)) * 256
    with zipfile.ZipFile(path, "w", compression=compression) as z:
        z.writestr("text.txt", payload)
    with path.open("rb") as stream, archive(stream) as z:
        with pytest.raises(Boundary, match="unsafe_archive"):
            member_bytes(z, "text.txt", len(payload) - 1)
        for _ in range(2):
            assert member_bytes(z, "text.txt", len(payload)) == payload
            assert z.getinfo("text.txt").file_size == len(payload)


def test_document_limit_is_not_overridable(tmp_path):
    assert MEMBER == 32 * MIB
    path = tmp_path / "document.docx"
    with zipfile.ZipFile(path, "w") as z, z.open("word/document.xml", "w") as member:
        member.write(b"<body>")
        for _ in range(32):
            member.write(b" " * MIB)
        member.write(b"</body>")
    with path.open("rb") as stream:
        result = ingest(stream, path.name, domain_id="owner", member_limit=64 * MIB)
    assert result.reasons == ("unsafe_archive",) and not result.blocks


PROBE = """
import hashlib, json, resource, shutil, sys, zipfile
from shilu_parsers import CommandOcrBackend, ingest, parse_pptx
from shilu_parsers._local_ocr import trusted

def peak_mib():
    if sys.platform.startswith("linux"):
        for line in open("/proc/self/status"):
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) / 1024
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        1048576 if sys.platform == "darwin" else 1024
    )

def trusted_python():
    for candidate in (sys.executable, "/usr/bin/python3"):
        exe = shutil.which(candidate) or candidate
        try:
            trusted(exe)
            return exe
        except (OSError, ValueError):
            continue
    return sys.executable

sizes = []
original = zipfile.ZipExtFile.read
def measured(self, n=-1):
    assert 0 < n <= 16384
    if self.name.endswith(".bmp"):
        sizes.append(n)
    return original(self, n)
zipfile.ZipExtFile.read = measured

with open(sys.argv[1], "rb") as source:
    if source.name.endswith(".pptx"):
        command = "import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read(4 * 1024**2 + 1)).hexdigest())"
        backend = CommandOcrBackend([trusted_python(), "-c", command])
        result = parse_pptx(source.name, ocr_backend=backend)
        assert len(sizes) >= 250
        assert result.slide_count == 1
        assert result.blocks[-1].derived
        digest = result.source_sha256
        output = result.blocks[-1].text.strip()
    else:
        result = ingest(source, source.name, domain_id="owner")
        assert result.anchor.coverage_state == "full_native"
        digest = result.anchor.sha256_or_fast_sig
        output = [(b.coordinate, b.text) for b in result.native]
print(json.dumps([peak_mib(), digest, output]))
"""


def measure(path):
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).parents[1] / "src"))
    raw = subprocess.check_output(
        [sys.executable, "-c", PROBE, str(path)], env=env, timeout=30
    )
    rss, digest, output = json.loads(raw)
    print(f"{path.suffix} parser {rss:.2f} MiB")
    assert 0 < rss <= 64
    original = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(65536):
            original.update(chunk)
    assert original.hexdigest() == digest
    return output


def test_pptx_public_media_is_chunked_and_hashed(tmp_path):
    image = pytest.importorskip("PIL.Image")
    data = io.BytesIO()
    with image.new("RGB", (1024, 1365), "blue") as bitmap:
        bitmap.save(data, format="BMP")
    assert 3 * MIB < data.tell() <= 4 * MIB
    path = tmp_path / "picture.pptx"
    ns = " ".join(f'xmlns:{key}="{value}"' for key, value in NS.items())
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "ppt/presentation.xml",
            f"<p:presentation {ns}><p:sldIdLst>"
            '<p:sldId id="256" r:id="r1"/></p:sldIdLst></p:presentation>',
        )
        z.writestr(
            "ppt/_rels/presentation.xml.rels",
            '<r><Relationship Id="r1" Target="slides/slide1.xml"/></r>',
        )
        z.writestr(
            "ppt/slides/slide1.xml", f'<p:sld {ns}><a:blip r:embed="img"/></p:sld>'
        )
        z.writestr(
            "ppt/slides/_rels/slide1.xml.rels",
            '<r><Relationship Id="img" Target="../media/picture.bmp"/></r>',
        )
        z.writestr("ppt/media/picture.bmp", data.getvalue())
    assert measure(path) == "[Slide 1] " + hashlib.sha256(data.getvalue()).hexdigest()


def test_multipart_streams_past_large_attachment_and_keeps_headers(tmp_path):
    path = tmp_path / "message.eml"
    with path.open("wb") as mail:
        mail.write(
            b"Subject: =?utf-8?b?5rWL6K+V?=\r\nFrom: a@example.org\r\nTo: b@example.org\r\n"
            b"Date: Tue, 1 Jan 2030 12:00:00 +0000\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="outer"\r\n\r\n'
            b"--outer\r\nContent-Type: text/plain\r\n\r\nBefore\r\n"
            b"--outer\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment; filename=scan.bin\r\n"
            b"Content-Transfer-Encoding: binary\r\n\r\n"
        )
        for _ in range(40):
            mail.write(b"A" * MIB)
        mail.write(
            b"\r\n--outer\r\nContent-Type: text/plain; name=extra.txt\r\n\r\nExcluded\r\n"
            b"--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n"
            b"--inner\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\nQWZ0ZXI=\r\n"
            b"--inner\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n"
            b"\r\n<p>HTML=20body</p><script>Excluded</script>\r\n--inner--\r\n"
            b"--outer--\r\nEpilogue\r\n"
        )
    assert measure(path) == [
        [["header", "Subject"], "Subject: 测试"],
        [["header", "From"], "From: a@example.org"],
        [["header", "To"], "To: b@example.org"],
        [["header", "Date"], "Date: Tue, 01 Jan 2030 12:00:00 +0000"],
        [2, "Before"],
        [6, "After"],
        [7, "HTML body"],
    ]


def test_text_budget_spans_all_mime_leaves(tmp_path):
    path = tmp_path / "message.eml"
    with path.open("wb") as mail:
        mail.write(b"Content-Type: multipart/mixed; boundary=m\n\n")
        for _ in range(3):
            mail.write(b"--m\nContent-Type: text/plain\n\n" + b"a" * 200000 + b"\n")
        mail.write(b"--m--\n")
    with path.open("rb") as stream:
        result = ingest(stream, path.name, domain_id="owner")
    assert result.reasons == ("structure_limit",) and not result.blocks
