"""Four-stage ingestion of an already authorized, seekable binary descriptor."""

from __future__ import annotations

import csv
import json
import os
import stat
import subprocess
import zipfile
import zlib
from dataclasses import dataclass, replace
from pathlib import PurePath
from xml.parsers.expat import ExpatError

from . import media, tables
from .streams import MEMBER, MIB, Boundary, Corrupt, fingerprint, rewind_fd

LINEAR = {".html", ".htm", ".md", ".txt", ".json", ".canvas", ".eml", ".markdown", ".log"}
OFFICE = {".docx", ".pptx", ".epub", ".xmind"}
KNOWN = LINEAR | OFFICE | tables.TABLES | media.IMAGES | media.MEDIA | {".pdf", ".zip"}
LOW = {
    "downloads",
    "cache",
    "caches",
    "photos",
    "pictures",
    "installers",
    "node_modules",
    "下载",
    "缓存",
    "照片",
    "安装包",
}


@dataclass(frozen=True, slots=True)
class Anchor:
    path_or_uri: str
    filename: str
    ext: str
    magic_mime: str
    size_bytes: int
    mtime_us: int
    sha256_or_fast_sig: str
    source_origin: str
    domain_id: str
    scope_tag: str
    coverage_state: str = "partial_with_nav"


@dataclass(frozen=True, slots=True)
class Block:
    content_sha256: str
    coordinate: object
    kind: str
    text: str
    derived: bool
    vector: tuple = ()
    image_sha256: str = ""
    backend_id: str = ""
    speaker: str = ""
    cells: tuple = ()
    header: tuple = ()


@dataclass(frozen=True, slots=True)
class Receipt:
    anchor: Anchor
    archetype: str
    mode: str
    blocks: tuple[Block, ...] = ()
    reasons: tuple[str, ...] = ()

    @property
    def actionable(self):
        return self.anchor.coverage_state == "actionable_error"

    @property
    def native(self):
        return tuple(b for b in self.blocks if not b.derived)

    @property
    def derived(self):
        return tuple(b for b in self.blocks if b.derived)


class Output:
    def __init__(self, anchor, engines):
        self.anchor, self.engines = anchor, engines
        self.blocks, self.issues, self.images = [], set(), {}
        self.remaining, self.vectors = 1_000_000, 131072

    def add(self, kind, coordinate, text, *, derived=False, **attrs):
        if len(self.blocks) >= 20000:
            raise Boundary("block_cap")
        if not text.strip() and not derived and kind != "row":
            return
        self.vectors -= len(attrs.get("vector", ()))
        if self.vectors < 0:
            raise Boundary("vector_cap")
        size = len(text)
        if size > self.remaining:
            if kind == "text" and self.remaining:
                self.add(kind, coordinate, text[: self.remaining], derived=derived, **attrs)
            raise Boundary("text_cap")
        self.remaining -= size
        self.blocks.append(
            Block(self.anchor.sha256_or_fast_sig, coordinate, kind, text, derived, **attrs)
        )


def _mime(header):
    for prefix, mime in (
        (b"%PDF", "application/pdf"),
        (b"PAR1", "application/vnd.apache.parquet"),
        (b"PK\x03\x04", "application/zip"),
        (b"\xd0\xcf\x11\xe0", "application/x-ole-storage"),
        (b"\x89PNG", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"SQLite format 3", "application/vnd.sqlite3"),
        (b"ID3", "audio/mpeg"),
    ):
        if header.startswith(prefix):
            return mime
    if header[4:8] == b"ftyp":
        return "video/mp4"
    if header[:4] == b"RIFF":
        return {b"WAVE": "audio/wav", b"WEBP": "image/webp"}.get(
            header[8:12], "application/octet-stream"
        )
    return "text/plain" if header and b"\0" not in header else "application/octet-stream"


def anchor(stream, name, *, domain_id, source_origin, scope_tag):
    if domain_id not in {"owner", "partner"} or scope_tag not in {"public", "work", "personal"}:
        raise ValueError("invalid scope")
    sha, size = fingerprint(stream)
    header = stream.read(512)
    rewind_fd(stream)
    path = PurePath(name)
    return Anchor(
        str(name),
        path.name,
        path.suffix.lower(),
        _mime(header.lstrip()),
        size,
        os.fstat(stream.fileno()).st_mtime_ns // 1000,
        sha,
        source_origin,
        domain_id,
        scope_tag,
    )


def lazy(item, policy_path=None):
    if item.source_origin in {"office", "meeting", "notes", "work"}:
        return False
    parts = {p.casefold() for p in PurePath(policy_path or item.path_or_uri).parts[:-1]}
    return bool(
        parts & LOW
        or any(p.endswith(".photoslibrary") for p in parts)
        or item.ext in {".pkg", ".dmg", ".exe", ".msi"}
        or item.ext in media.VIDEO
        and item.size_bytes > 200 * MIB
    )


def ingest(
    stream,
    name,
    *,
    domain_id,
    source_origin="local",
    scope_tag="work",
    expected=None,
    engines=None,
    on_demand=False,
    max_pages=400,
    member_limit=MEMBER,
    format_hint=None,
    select_json=None,
    scratch=None,
    force_schema=False,
    plugin=None,
    policy_path=None,
):
    stat_before = os.fstat(stream.fileno())
    if not stat.S_ISREG(stat_before.st_mode):
        raise PermissionError("regular files only")
    item = anchor(stream, name, domain_id=domain_id, source_origin=source_origin, scope_tag=scope_tag)
    from ._local_ocr import LocalPages
    from .ocr import CommandOcrBackend
    if engines and isinstance(engines.ocr, LocalPages):
        engines = replace(engines,ocr=engines.ocr.document())
    elif engines and isinstance(engines.ocr,CommandOcrBackend):
        engines = replace(engines,ocr=LocalPages([engines.ocr]))
    out = Output(item, engines or media.Engines())
    kind = "opaque"
    ext = format_hint or item.ext

    bound = None

    def finish(state, mode, *reasons, keep=False):
        now = os.fstat(stream.fileno())
        if (
            not os.path.samestat(stat_before, now)
            or now.st_size != item.size_bytes
            or now.st_mtime_ns != stat_before.st_mtime_ns
            or now.st_ctime_ns != stat_before.st_ctime_ns
        ):
            return Receipt(
                replace(item, coverage_state="actionable_error"),
                kind,
                "metadata_only",
                reasons=("source_changed",),
            )
        if keep and bound is not None:
            bound.commit_document()
        codes = out.issues.union(reasons) if keep else set(reasons)
        return Receipt(
            replace(item, coverage_state=state),
            kind,
            mode,
            tuple(out.blocks) if keep else (),
            tuple(sorted(codes)),
        )

    cache = getattr(out.engines.ocr, "cache", None)
    if cache is not None and getattr(cache, "domain_id", None) != domain_id:
        return finish("actionable_error", "metadata_only", "cache_domain_mismatch")
    if expected is not None and item.sha256_or_fast_sig != expected.removeprefix("sha256:"):
        return finish("actionable_error", "metadata_only", "sha256_mismatch")
    if cache is not None:
        from .ocr import CachedOcrBackend

        ocr = out.engines.ocr
        if isinstance(ocr, CachedOcrBackend):
            bound = CachedOcrBackend(ocr.backend, cache, document=item.sha256_or_fast_sig)
            out.engines = replace(out.engines, ocr=bound)
    if domain_id == "partner" and ext in ({".xlsx", ".xlsm"} | tables.DATASETS) and scratch is None:
        return finish("known_boundary", "metadata_only", "isolated_scratch_required")
    if not on_demand and lazy(item, policy_path):
        return finish("partial_with_nav", "metadata_only", "low_value")
    if item.magic_mime == "application/x-ole-storage" and ext in OFFICE | {".xlsx", ".xlsm"}:
        return finish("known_boundary", "metadata_only", "encrypted")
    try:
        if plugin:
            kind = "linear"
            plugin(stream, out)
        elif ext == ".pdf" or ext == ".html" and item.magic_mime == "application/pdf":
            kind = "linear"
            media.pdf_blocks(stream, out, max_pages)
            if not any(not b.derived for b in out.blocks):
                kind = "visual"
        elif ext in OFFICE | {".zip"}:
            kind = "opaque" if ext == ".zip" else "linear"
            from . import rich

            rich.office(stream, ext, out, member_limit)
        elif ext in LINEAR:
            kind = "linear"
            from . import rich

            rich.linear(stream, ext, out, select_json)
        elif ext in tables.TABLES:
            kind = "table"
            native, cards = tables.scan(
                stream, ext, out.issues, scratch=scratch, force_schema=force_schema
            )
            headers = {}
            for sheet, n, row in native:
                out.add(
                    "row", (sheet, n), "\t".join(row), cells=row, header=headers.setdefault(sheet, row)
                )
            for sheet, card in cards:
                out.add("schema", (sheet, 1), card, derived=True)
        elif ext in media.IMAGES:
            kind = "visual"
            image = media.png(stream)
            media.visuals(out, "[Page 1]", lambda: image)
        elif ext in media.MEDIA:
            kind = "temporal"
            media.temporal(stream, out)
        else:
            return finish("partial_with_nav", "metadata_only", "unknown_format")
    except Boundary as exc:
        if out.blocks and str(exc) in {"text_cap", "block_cap", "image_cap", "vector_cap"}:
            out.issues.add(str(exc))
        else:
            return finish("known_boundary", "metadata_only", str(exc))
    except Corrupt as exc:
        return finish("known_boundary", "corrupted_skipped", str(exc))
    except UnicodeError:
        return finish("known_boundary", "corrupted_skipped", "decode_error")
    except (zipfile.BadZipFile, ExpatError, csv.Error, EOFError, json.JSONDecodeError, zlib.error):
        return finish("known_boundary", "corrupted_skipped", "parse_error")
    except (
        OSError,
        RuntimeError,
        TypeError,
        AttributeError,
        ImportError,
        LookupError,
        ValueError,
        ArithmeticError,
        AssertionError,
        MemoryError,
        subprocess.SubprocessError,
    ):
        # Exceptions from local plugins can contain paths or raw source data.
        return finish("actionable_error", "metadata_only", "parser_failure")
    if not out.blocks:
        return finish("partial_with_nav", "metadata_only", "no_extractable_text")
    if kind == "opaque":
        return finish("partial_with_nav", "metadata_only", keep=True)
    if out.issues or any(b.derived for b in out.blocks):
        return finish("partial_with_nav", "navigation", keep=True)
    return finish("full_native", "native", keep=True)
