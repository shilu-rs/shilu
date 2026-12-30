"""Deterministic, zero-LLM PDF extraction with optional PyMuPDF or pypdf."""

from __future__ import annotations

import hashlib
import io
import json
from dataclasses import dataclass, replace
from itertools import zip_longest
from pathlib import Path
from typing import Any

from .streams import fingerprint


@dataclass(frozen=True)
class PdfBlock:
    text: str
    page_number: int
    heading_path: tuple[str, ...] = ()
    block_type: str = "text"
    source_sha256: str = ""
    bbox: tuple[float, float, float, float] | None = None


@dataclass(frozen=True)
class PdfHeading:
    title: str
    page_number: int
    level: int


@dataclass(frozen=True)
class PdfParseResult:
    source_sha256: str
    blocks: tuple[PdfBlock, ...]
    headings: tuple[PdfHeading, ...] = ()
    page_count: int = 0
    path_id: str | None = None

    @property
    def heading_tree(self) -> tuple[PdfHeading, ...]:
        """Outline entries in deterministic document order with their hierarchy levels."""
        return self.headings

    def revision_records(self, namespace: str = "file", source: str | None = None) -> list[dict[str, Any]]:
        return to_revision_records(self, namespace=namespace, source=source)


def _pdf_document(raw: bytes):
    try:
        import pymupdf
        raw.seek(0)
        data=raw.read((32<<20)+1)
        if len(data)>32<<20:
            raise ValueError("pdf_size_limit")
        return pymupdf.open(stream=data,filetype="pdf"), "pymupdf"
    except ImportError:
        try:
            from pypdf import PdfReader
        except ImportError as exc:
            raise RuntimeError("PDF parsing requires optional dependency pymupdf or pypdf") from exc
        return PdfReader(raw), "pypdf"
    except Exception as exc:
        raise ValueError(f"unable to open PDF: {exc}") from exc


def _outline_entries(reader) -> list[PdfHeading]:
    try:
        outline = reader.outline
    except (AttributeError, ValueError, TypeError):
        return []
    result: list[PdfHeading] = []

    def walk(items, level=1):
        for item in items:
            if isinstance(item, list):
                walk(item, level + 1)
                continue
            try:
                page = reader.get_destination_page_number(item) + 1
                title = str(item.title).strip()
            except (AttributeError, TypeError, ValueError, IndexError):
                continue
            if title:
                result.append(PdfHeading(title, page, level))
    walk(outline)
    return result


def _text_layout(page):
    import pymupdf
    return page.get_text("dict", flags=pymupdf.TEXTFLAGS_DICT & ~pymupdf.TEXT_PRESERVE_IMAGES)


def _font_headings(layout) -> list[tuple[str, float, tuple[float, float, float, float]]]:
    lines = []
    sizes = []
    for block in layout.get("blocks", []):
        for line in block.get("lines", []):
            spans = line.get("spans", [])
            text = "".join(str(s.get("text", "")) for s in spans).strip()
            if not text or not spans:
                continue
            size = max(float(s.get("size", 0)) for s in spans)
            bbox = tuple(float(v) for v in line.get("bbox", (0, 0, 0, 0)))
            lines.append((text, size, bbox))
            sizes.append(size)
    if len(sizes) < 2:
        return []
    median = sorted(sizes)[len(sizes) // 2]
    candidates = []
    for text, size, bbox in lines:
        words = len(text.split())
        short = words <= 14 and len(text) <= 140
        punctuation = text.endswith((".", ";", ":", "。", "；", "："))
        if short and not punctuation and size >= median * 1.20:
            candidates.append((text, size, bbox))
    return candidates


def _page_outline_path(headings: list[PdfHeading], page: int) -> tuple[str, ...]:
    active: dict[int, PdfHeading] = {}
    for heading in headings:
        if heading.page_number <= page:
            active[heading.level] = heading
            for level in tuple(active):
                if level > heading.level:
                    del active[level]
    return tuple(active[level].title for level in sorted(active))


def _prefixed(page: int, text: str) -> str:
    return f"[Page {page}] {text.strip()}"


def _tables(page, page_number: int, source_sha256: str, heading_path: tuple[str, ...], occupied: list[tuple[float, float, float, float]]) -> list[PdfBlock]:
    try:
        found = page.find_tables()
        tables = found.tables if hasattr(found, "tables") else found
    except (AttributeError, RuntimeError, TypeError, ValueError):
        tables = []
    blocks: list[PdfBlock] = []
    for table in tables or []:
        try:
            rows = table.extract() or []
        except (ValueError, IndexError, TypeError, RuntimeError):
            # Don't mark failed geometry as occupied. The original text remains available.
            continue
        if not rows or len(rows) < 2:
            continue
        header = [str("" if value is None else value).strip() for value in rows[0]]
        if not any(header):
            continue
        bbox = tuple(float(v) for v in getattr(table, "bbox", (0, 0, 0, 0)))
        occupied.append(bbox)
        for row in rows[1:]:
            values = [str("" if value is None else value).strip() for value in row]
            if not any(values):
                continue
            pairs = [f"{key or f'Column {i + 1}'}: {value}"
                     for i, (key, value) in enumerate(zip_longest(header, values, fillvalue=""))]
            blocks.append(PdfBlock(_prefixed(page_number, " | ".join(pairs)), page_number, heading_path, "table_row", source_sha256, bbox))
    return blocks


def parse_pdf(source: str | Path | bytes | bytearray) -> PdfParseResult:
    with (io.BytesIO(source) if isinstance(source, (bytes, bytearray)) else Path(source).open("rb")) as handle:
        digest, _ = fingerprint(handle)
        parsed = _parse(handle, digest)
    if isinstance(source, (bytes, bytearray)):
        return parsed
    path_id = "path:" + hashlib.sha256(bytes(Path(source).resolve())).hexdigest()
    return replace(parsed, path_id=path_id)


def _parse(raw, digest):
    document, engine = _pdf_document(raw)
    blocks: list[PdfBlock] = []
    headings: list[PdfHeading] = []
    try:
        if engine == "pypdf":
            headings = _outline_entries(document)
            for page_number, page in enumerate(document.pages, 1):
                text = page.extract_text() or ""
                path = _page_outline_path(headings, page_number)
                for line in text.splitlines():
                    if line.strip():
                        blocks.append(PdfBlock(_prefixed(page_number, line), page_number, path, "text", digest))
            page_count = len(document.pages)
        else:
            # PyMuPDF's TOC is [level, title, page]. It is stable and avoids depending on internal outline objects.
            try:
                headings = [PdfHeading(str(title).strip(), int(page), int(level)) for level, title, page, *_ in document.get_toc() if str(title).strip()]
            except (AttributeError, TypeError, ValueError):
                headings = []
            for page_number, page in enumerate(document, 1):
                path = _page_outline_path(headings, page_number)
                occupied: list[tuple[float, float, float, float]] = []
                table_blocks = _tables(page, page_number, digest, path, occupied)
                layout = _text_layout(page)
                font_heading_lines = _font_headings(layout) if not headings else []
                current_path = list(path)
                if font_heading_lines:
                    # A font heading starts a new sibling at the inferred level. Keep
                    # this local stack so later lines receive the breadcrumb that was
                    # active at their vertical position.
                    font_heading_levels = []
                    for title, size, bbox in font_heading_lines:
                        level = 1 + sum(previous_size > size for previous_size in font_heading_levels)
                        font_heading_levels = font_heading_levels[: level - 1] + [size]
                        headings.append(PdfHeading(title, page_number, level))
                text_blocks: list[PdfBlock] = []
                for raw_block in layout.get("blocks", []):
                    if "lines" not in raw_block:
                        continue
                    lines = []
                    for line in raw_block["lines"]:
                        lines.append("".join(str(span.get("text", "")) for span in line.get("spans", [])))
                    text = " ".join(line.strip() for line in lines if line.strip()).strip()
                    if not text:
                        continue
                    bbox = tuple(float(v) for v in raw_block.get("bbox", (0, 0, 0, 0)))
                    x, y = bbox[0], bbox[1]
                    if any(left <= x <= right and top <= y <= bottom for left, top, right, bottom in occupied):
                        continue
                    heading_match = next((h for h in headings if h.page_number == page_number and text == h.title), None)
                    if heading_match is not None and not path:
                        current_path = list(current_path[: max(0, heading_match.level - 1)]) + [heading_match.title]
                    block_type = "heading" if heading_match is not None else "text"
                    text_blocks.append(PdfBlock(_prefixed(page_number, text), page_number, tuple(current_path), block_type, digest, bbox))
                blocks.extend(sorted(text_blocks + table_blocks, key=lambda b: (b.page_number, b.bbox[1] if b.bbox else 0, b.bbox[0] if b.bbox else 0, b.text)))
            page_count = len(document)
    finally:
        close = getattr(document, "close", None)
        if close:
            close()
    # Keep heading output deterministic and unique while preserving the first occurrence.
    unique = {(h.page_number, h.level, h.title): h for h in headings}
    headings = sorted(unique.values(), key=lambda h: (h.page_number, h.level, h.title))
    return PdfParseResult(digest, tuple(blocks), tuple(headings), page_count)


def to_revision_records(result: PdfParseResult, *, namespace: str = "file", source: str | None = None) -> list[dict[str, Any]]:
    source_name = source or result.path_id or result.source_sha256
    records = []
    for index, block in enumerate(result.blocks):
        quote_sha256 = hashlib.sha256(block.text.encode("utf-8")).hexdigest()
        logical = source_name
        records.append({"namespace": namespace, "source": source_name, "version": result.source_sha256,
                        "access": "local", "logical": logical, "family": "revision_chain", "family_kind": "revision_chain",
                        "text": block.text, "quote_sha256": quote_sha256,
                        "private_meta": {"page_number": block.page_number, "heading_path": list(block.heading_path),
                                         "block_type": block.block_type, "source_sha256": result.source_sha256,
                                         "quote_sha256": quote_sha256, "family_kind": "revision_chain"}})
    return records


def to_jsonl(result: PdfParseResult, *, namespace: str = "file", source: str | None = None, auto_parent: bool = True) -> str:
    records = to_revision_records(result, namespace=namespace, source=source)
    if not records:
        return ""
    items = []
    for record in records:
        items.append({"logical": record["logical"], "family": record["family"], "text": record["text"], "private_meta": record["private_meta"]})
    envelope: dict[str, Any] = {"namespace": namespace, "source": source or result.path_id or result.source_sha256, "version": result.source_sha256,
                "access": "local", "records": items}
    if auto_parent:
        envelope["auto_parent"] = True
        envelope["mode"] = "document"
    return json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
