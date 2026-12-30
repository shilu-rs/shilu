"""Local-only visual and temporal evidence. Decoders consume pinned descriptors."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import subprocess
import zipfile
import zlib
from collections.abc import Iterable
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .ocr import OcrBackend
    from .visual_slot import VisualEmbedder

from .streams import MIB, Boundary, Corrupt, archive, member_bytes, rewind_fd, verify

IMAGES = {".png", ".jpg", ".jpeg", ".heic", ".webp", ".tiff", ".tif", ".bmp"}
VIDEO = {".mov", ".mp4", ".mkv", ".webm", ".avi"}
MEDIA = VIDEO | {".m4a", ".mp3", ".wav", ".flac", ".ogg", ".aac"}


@dataclass(frozen=True)
class Segment:
    start_ms: int
    end_ms: int
    speaker: str
    text: str


class LocalASR(Protocol):
    def transcribe(self, stream) -> Iterable[Segment]: ...


@dataclass(frozen=True)
class Engines:
    ocr: OcrBackend | None = None
    visual: VisualEmbedder | None = None
    asr: LocalASR | None = None

    @classmethod
    def auto_local(cls, *, plugin=None):
        import platform
        from ._local_ocr import LocalPages, tesseract

        engines=[]
        if platform.system()=="Darwin":
            try:
                engines.append(cls.apple().ocr)
            except (ImportError,RuntimeError,OSError):
                pass
        if command:=tesseract():
            engines.append(command)
        if plugin is not None:
            engines.append(plugin)
        return cls(LocalPages(engines) if engines else None)

    @classmethod
    def apple(cls, *, visual=None, asr=None):
        from .ocr import AppleVisionOcrBackend

        return cls(AppleVisionOcrBackend(), visual, asr)


def vector(values):
    if not 0 < len(values) <= 8192:
        raise ValueError("invalid embedding length")
    norm = math.hypot(*values)
    if not math.isfinite(norm) or not norm:
        raise ValueError("invalid embedding")
    return tuple(v / norm for v in values)


def locate(receipt, query, *, limit=5):
    query = vector(query)
    return sorted(
        (
            (
                sum(a * b for a, b in zip(query, block.vector, strict=True)),
                block.coordinate,
            )
            for block in receipt.blocks
            if block.vector
        ),
        reverse=True,
    )[: max(0, limit)]


@contextmanager
def pdf(stream):
    # Always render from the pinned input, without reopening a filesystem path.
    rewind_fd(stream)
    try:
        with _open_pdf(stream) as doc:
            yield doc
    finally:
        rewind_fd(stream)


def _descriptor_pdf(stream):
    # Preserve constant-memory reads on POSIX. Windows and in-memory inputs
    # never attempt a descriptor pathname.
    if os.name != "posix" or isinstance(stream,io.BytesIO):
        return False
    return os.path.exists(f"/dev/fd/{stream.fileno()}")


@contextmanager
def _open_pdf(stream):
    import pymupdf

    stream.seek(0)
    prefix = stream.read(512).lstrip()
    rewind_fd(stream)
    try:
        if prefix.startswith(b"JVBERi"):
            raw = stream.read(4 * MIB + 1)
            if len(raw) > 4 * MIB:
                raise Boundary("wrapped_pdf_limit")
            try:
                raw = base64.b64decode(b"".join(raw.split()), validate=True)
            except ValueError:
                raw = base64.b64decode(
                    b"".join(raw.strip()[:-8].split()), validate=True
                )
            doc = pymupdf.open(stream=raw, filetype="pdf")
        elif prefix.startswith(b"%PDF") and _descriptor_pdf(stream):
            doc=pymupdf.open(f"/dev/fd/{stream.fileno()}",filetype="pdf")
        elif prefix.startswith(b"%PDF"):
            raw=stream.read(32*MIB+1)
            if len(raw)>32*MIB:
                raise Boundary("pdf_size_limit")
            doc=pymupdf.open(stream=raw,filetype="pdf")
        else:
            raise Corrupt("invalid_pdf")
    except (pymupdf.FileDataError, ValueError) as exc:
        raise Corrupt("parse_error") from exc
    with doc:
        if doc.needs_pass:
            raise Boundary("encrypted_pdf")
        yield doc


def render(page):
    import pymupdf

    scale = min(2, 1600 / max(1, page.rect.width, page.rect.height))
    return page.get_pixmap(matrix=pymupdf.Matrix(scale, scale), alpha=False).tobytes(
        "png"
    )


def png(stream, *, embedded=False):
    from PIL import Image, UnidentifiedImageError

    try:
        with Image.open(stream) as image:
            if embedded and min(image.size) < 96:
                return None
            if image.width * image.height > 4_000_000:
                image.draft("RGB", (1600, 1600))
                if image.width * image.height > 4_000_000:
                    raise Boundary("pixel_limit")
            out = io.BytesIO()
            image.save(out, format="PNG")
            return out.getvalue()
    except Image.DecompressionBombError as exc:
        raise Boundary("pixel_limit") from exc
    except (UnidentifiedImageError, OSError, SyntaxError) as exc:
        raise Corrupt("invalid_image") from exc


def embedded_png(z, member, *, skip_small=False):
    # Never give a decoder direct access to an unbounded decompression stream.
    try:
        raw = member_bytes(z, member, 4 * MIB)
    except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
        raise Corrupt("invalid_image") from exc
    return png(io.BytesIO(raw), embedded=skip_small)


def open_png(stream, *, expected, page=1, member=None):
    verify(stream, expected)
    prefix = stream.read(512).lstrip()
    rewind_fd(stream)
    if member:
        with archive(stream) as z:
            if (
                not member.startswith(("word/media/", "ppt/media/"))
                or z.getinfo(member).file_size > 4 * MIB
            ):
                raise Boundary("invalid_media")
            if z.getinfo(member).compress_type not in (0, 8):
                raise Boundary("invalid_media")
            result = embedded_png(z, member)
    elif prefix.startswith((b"%PDF", b"JVBERi")):
        with pdf(stream) as doc:
            if not 1 <= page <= len(doc):
                raise IndexError("page")
            result = render(doc[page - 1])
    elif page == 1:
        result = png(stream)
    else:
        raise IndexError("page")
    verify(stream, expected)
    return result


def visuals(out, coordinate, produce, *, isolate=False):
    try:
        _visual_block(out, coordinate, produce)
    except (Boundary, Corrupt) as exc:
        if not isolate or str(exc) in {"text_cap", "block_cap", "vector_cap"}:
            raise
        out.issues.add(str(exc))
        out.add("page", coordinate, "", derived=True)
        return type(exc), str(exc)


def _visual_block(out, coordinate, produce):
    out.issues.add("visual_page")
    engines = out.engines
    if not engines.visual and not engines.ocr:
        out.add("page", coordinate, "", derived=True)
        return
    image = produce()
    if not image:
        return
    key = hashlib.sha256(image).hexdigest()
    if key not in out.images:
        if len(out.images) >= 128:
            raise Boundary("image_cap")
        text = (
            engines.ocr.extract_text(image, mime_type="image/png", content_sha256=key)
            if engines.ocr
            else ""
        )
        if reason:=getattr(engines.ocr,"reason",None):
            out.issues.add(reason)
        embedding = (
            vector(engines.visual.embed(image, mime_type="image/png"))
            if engines.visual
            else ()
        )
        out.images[key] = (text, embedding, getattr(engines.ocr,"backend_id","unknown"))
    text, embedding, backend_id = out.images[key]
    out.add(
        "ocr" if text else "page",
        coordinate,
        text,
        derived=True,
        vector=embedding,
        image_sha256=key, backend_id=backend_id,
    )


def pdf_blocks(stream, out, pages):
    import pymupdf

    failed = 0
    with pdf(stream) as doc:
        if len(doc) > pages:
            out.issues.add("page_cap")
        if doc.is_repaired:
            out.issues.add("pdf_repaired")
        for index in range(min(len(doc), pages)):
            page = doc[index]
            coord = f"[Page {index + 1}]"
            text = page.get_text()
            if text.strip():
                out.add("text", coord, text)
                # Use displayed area, not image resolution or unused resources.
                # A logo alone should not force a native page through OCR.
                # Normalize the disposable page while measuring so geometry
                # and bboxes use the same axes across engine versions. Always
                # restore the original orientation before rendering the PNG.
                rotation = page.rotation
                if rotation:
                    page.set_rotation(0)
                try:
                    bounds = page.rect
                    needs_visual = any(
                        (pymupdf.Rect(info["bbox"]) & bounds).get_area() >= bounds.get_area() / 5
                        for info in page.get_image_info()
                    )
                finally:
                    if rotation:
                        page.set_rotation(rotation)
            else:
                needs_visual = bool(page.get_contents())
                if needs_visual:
                    out.issues.add("pdf_image_only_page")
            if needs_visual:
                failure = visuals(
                    out, coord, lambda page=page: render(page), isolate=True
                )
                if failure:
                    if not failed:
                        first_error, code = failure
                    failed += 1
            pymupdf.TOOLS.store_shrink(100)
    # Preserve the existing all-unreadable scan receipt.
    if failed and failed == len(out.blocks):
        raise first_error(code)


def _run(stream, *, instant=None):
    # Restrict demuxers and protocols so a disguised playlist cannot fetch URLs.
    fd = stream.fileno()
    rewind_fd(stream)
    path = f"/dev/fd/{fd}"
    options = [
        "-v",
        "error",
        "-protocol_whitelist",
        "file",
        "-format_whitelist",
        "mov,mp3,wav,flac,ogg,aac,matroska,webm,avi",
    ]
    if instant is None:
        args = [
            "ffprobe",
            *options,
            "-show_entries",
            "format=duration",
            "-of",
            "json",
            path,
        ]
    else:
        args = [
            "ffmpeg",
            "-nostdin",
            *options,
            "-threads",
            "1",
            "-ss",
            f"{instant / 1000:.3f}",
            "-i",
            path,
            "-frames:v",
            "1",
            "-vf",
            "scale=1280:1280:force_original_aspect_ratio=decrease",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "pipe:1",
        ]
    try:
        result = subprocess.run(
            args,
            pass_fds=(fd,),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    finally:
        rewind_fd(stream)
    if result.returncode or not result.stdout:
        raise Corrupt("invalid_media")
    return result.stdout


def temporal(stream, out):
    value = json.loads(_run(stream)).get("format", {}).get("duration")
    if not value:
        raise Boundary("unknown_duration")
    duration = int(Decimal(value) * 1000)
    out.add("timeline", (0, duration), "", derived=True)
    if out.engines.asr:
        rewind_fd(stream)
        for seg in out.engines.asr.transcribe(stream):
            if (
                type(seg.start_ms) is not int
                or type(seg.end_ms) is not int
                or not 0 <= seg.start_ms < seg.end_ms <= duration
                or len(seg.speaker) > 256
            ):
                raise RuntimeError("invalid ASR coordinates")
            out.add(
                "asr",
                (seg.start_ms, seg.end_ms),
                seg.text,
                speaker=seg.speaker,
                derived=True,
            )


def keyframe(stream, *, expected, start_ms, end_ms):
    if (
        type(start_ms) is not int
        or type(end_ms) is not int
        or not 0 <= start_ms < end_ms
    ):
        raise ValueError("invalid time window")
    verify(stream, expected)
    result = _run(stream, instant=(start_ms + end_ms) // 2)
    verify(stream, expected)
    return result
