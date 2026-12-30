"""Pure-stdlib PPTX parser with notes, tables, charts, and deduplicated OCR."""

from __future__ import annotations

import hashlib
import io
import mimetypes
import zipfile
from dataclasses import dataclass, replace
from itertools import zip_longest
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from .ocr import NoopOcrBackend, OcrBackend
from .streams import (
    MIB,
    Boundary,
    Corrupt,
    archive,
    fingerprint,
    member_bytes,
    relations,
    slide_order,
)

NS = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main", "p": "http://schemas.openxmlformats.org/presentationml/2006/main", "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships", "rel": "http://schemas.openxmlformats.org/package/2006/relationships", "c": "http://schemas.openxmlformats.org/drawingml/2006/chart"}


@dataclass(frozen=True)
class PptxBlock:
    text: str
    slide_number: int
    block_type: str = "text"
    source_sha256: str = ""
    heading_path: tuple[str, ...] = ()

    @property
    def derived(self):
        return self.block_type == "image_ocr"


@dataclass(frozen=True)
class PptxParseResult:
    source_sha256: str
    blocks: tuple[PptxBlock, ...]
    ocr_by_sha256: dict[str, str]
    slide_count: int
    path_id: str | None = None


def _xml(z: zipfile.ZipFile, name: str):
    data = member_bytes(z, name, MIB)
    if b"<!DOCTYPE" in data.replace(b"\0", b""):
        raise Boundary("structure_limit")
    return ET.fromstring(data)


def _text(root) -> str:
    if root is None:
        return ""
    return " ".join(t for node in root.iterfind(".//a:t", NS) if (t := (node.text or "").strip()))


def _table_blocks(slide, slide_number: int, digest: str) -> list[PptxBlock]:
    blocks = []
    for table in slide.iterfind(".//a:tbl", NS):
        rows = []
        for row in table.findall("a:tr", NS):
            rows.append([_text(cell).strip() for cell in row.findall("a:tc", NS)])
        if not rows or not rows[0]:
            continue
        headers = rows[0]
        if len(rows) == 1 and any(headers):
            blocks.append(PptxBlock(f"[Slide {slide_number}] " + " | ".join(headers), slide_number, "table_row", digest))
        for values in rows[1:]:
            if not any(values):
                continue
            pairs = [f"{key or f'Column {i + 1}'}: {value}"
                     for i, (key, value) in enumerate(zip_longest(headers, values, fillvalue=""))]
            blocks.append(PptxBlock(f"[Slide {slide_number}] {' | '.join(pairs)}", slide_number, "table_row", digest))
    return blocks


def _indexed(root, selector):
    def index(node):
        child = node.find("c:idx", NS)
        raw = node.get("idx") if child is None else child.get("val")
        return int(raw) if raw and len(raw) <= 10 and raw.isdecimal() else 1 << 40
    return sorted(root.iterfind(selector, NS), key=index)


def _chart_blocks(z: zipfile.ZipFile, chart_path: str, slide_number: int, digest: str) -> list[PptxBlock]:
    root = _xml(z, chart_path)
    title = _text(root.find(".//c:title", NS)) if root.find(".//c:title", NS) is not None else ""
    blocks = []
    for series in _indexed(root, ".//c:ser"):
        name_node = series.find("c:tx//c:v", NS)
        name = (name_node.text or "").strip() if name_node is not None else _text(series.find("c:tx", NS))
        categories = []
        for point in _indexed(series, ".//c:cat//c:pt"):
            value = point.find("c:v", NS)
            if value is not None:
                categories.append(value.text or "")
        values = []
        for point in _indexed(series, ".//c:val//c:pt"):
            value = point.find("c:v", NS)
            if value is not None:
                values.append(value.text or "")
        parts = [f"Chart: {title}" if title else "Chart", f"Series: {name}" if name else "Series"]
        parts.append("Categories: " + ", ".join(categories))
        parts.append("Values: " + ", ".join(values))
        blocks.append(PptxBlock(f"[Slide {slide_number}] " + " | ".join(parts), slide_number, "chart", digest))
    return blocks


def parse_pptx(source: str | Path | bytes | bytearray, *, ocr_backend: OcrBackend | None = None) -> PptxParseResult:
    with (io.BytesIO(source) if isinstance(source, (bytes, bytearray)) else Path(source).open("rb")) as handle:
        digest, _ = fingerprint(handle)
        with archive(handle) as z:
            parsed = _presentation(z, digest, ocr_backend)
    if isinstance(source, (bytes, bytearray)):
        return parsed
    path_id = "path:" + hashlib.sha256(bytes(Path(source).resolve())).hexdigest()
    return replace(parsed, path_id=path_id)


def _presentation(z, digest, ocr_backend):
    backend = ocr_backend or NoopOcrBackend()
    blocks: list[PptxBlock] = []
    ocr_by_sha256: dict[str, str] = {}
    media_digests = {}
    remaining = 1_000_000
    slide_parts = slide_order(z, limit=MIB)
    if slide_parts is None:
        raise Corrupt("invalid_presentation")
    for slide_number, slide_path in enumerate(slide_parts, 1):
        slide = _xml(z, slide_path)
        slide_rels = relations(z, slide_path, limit=MIB)
        blocks.append(PptxBlock(f"[Slide {slide_number}]", slide_number, "slide_header", digest))
        # Text in shapes is retained in XML order. Tables are represented by self-contained rows below.
        for shape in slide.findall(".//p:sp", NS):
            text = _text(shape)
            if text and not shape.findall(".//a:tbl", NS):
                blocks.append(PptxBlock(f"[Slide {slide_number}] {text}", slide_number, "text", digest))
        blocks.extend(_table_blocks(slide, slide_number, digest))
        for target in slide_rels.values():
            if "/charts/" in target and target.endswith(".xml") and target in z.NameToInfo:
                blocks.extend(_chart_blocks(z, target, slide_number, digest))
        note_target = next((target for target in slide_rels.values() if "/notesSlides/" in target), None)
        if note_target and note_target in z.NameToInfo:
            note_text = _text(_xml(z, note_target))
            if note_text:
                blocks.append(PptxBlock(f"[Slide {slide_number}] {note_text}", slide_number, "speaker_notes", digest))
        for blip in slide.findall(".//a:blip", NS):
            rel_id = blip.attrib.get("{{{}}}embed".format(NS["r"]))
            media_path = slide_rels.get(rel_id, "")
            if not media_path.startswith("ppt/media/") or media_path not in z.NameToInfo:
                continue
            entry = z.getinfo(media_path)
            if not ocr_backend or entry.file_size > 4 * MIB or entry.compress_type not in (0, 8):
                continue
            if media_path not in media_digests:
                image = member_bytes(z, media_path, 4 * MIB)
                key = hashlib.sha256(image).hexdigest()
                media_digests[media_path] = key
                if key not in ocr_by_sha256 and len(ocr_by_sha256) < 20:
                    mime = mimetypes.guess_type(media_path)[0] or "application/octet-stream"
                    try:
                        ocr_by_sha256[key] = backend.extract_text(image, mime_type=mime, content_sha256=key)
                    except (Boundary, Corrupt):
                        continue
            ocr_text = ocr_by_sha256.get(media_digests[media_path], "")
            if ocr_text.strip():
                remaining -= len(ocr_text) + 32
                if remaining < 0:
                    raise Boundary("text_cap")
                blocks.append(PptxBlock(f"[Slide {slide_number}] {ocr_text.strip()}", slide_number, "image_ocr", digest))
    return PptxParseResult(digest, tuple(blocks), ocr_by_sha256, len(slide_parts))


def to_revision_records(result: PptxParseResult, *, namespace: str = "file", source: str | None = None) -> list[dict[str, Any]]:
    source_name = source or result.path_id or result.source_sha256
    records = []
    native_slides = {b.slide_number for b in result.blocks if not b.derived and b.block_type != "slide_header"}
    for block in result.blocks:
        if block.derived or block.slide_number not in native_slides:
            continue
        quote_sha256 = hashlib.sha256(block.text.encode("utf-8")).hexdigest()
        logical = source_name
        records.append({
            "namespace": namespace,
            "source": source_name,
            "version": result.source_sha256,
            "access": "local",
            "logical": logical,
            "family": f"{source_name}#slide={block.slide_number}",
            "family_kind": "revision_chain",
            "text": block.text,
            "quote_sha256": quote_sha256,
            "private_meta": {
                "slide_number": block.slide_number,
                "heading_path": list(block.heading_path),
                "block_type": block.block_type,
                "source_sha256": result.source_sha256,
                "quote_sha256": quote_sha256,
                "family_kind": "revision_chain",
            },
        })
    return records


def to_jsonl(result: PptxParseResult, *, namespace: str = "file", source: str | None = None, auto_parent: bool = True) -> str:
    import json

    records = to_revision_records(result, namespace=namespace, source=source)
    if not records:
        return ""
    items = [
        {"logical": rec["logical"], "family": rec["family"], "text": rec["text"], "private_meta": rec["private_meta"]}
        for rec in records
    ]
    envelope: dict[str, Any] = {
        "namespace": namespace,
        "source": source or result.path_id or result.source_sha256,
        "version": result.source_sha256,
        "access": "local",
        "records": items,
    }
    if auto_parent:
        envelope["auto_parent"] = True
        envelope["mode"] = "document"
    return json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
