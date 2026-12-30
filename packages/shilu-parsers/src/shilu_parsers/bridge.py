"""Bounded, single-request stdin protocol. No paths to canonical data or models."""
from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from ._local_ocr import LocalPages
from .ingestion import ingest
from .media import Engines, IMAGES
from .ocr import OcrCache
from .visual_slot import VisualPageSlot


class Thumbnail:
    """Local 8x8 luminance descriptor, no model or HTTP service."""

    def embed(self, image_bytes, **kwargs):
        from PIL import Image

        with Image.open(io.BytesIO(image_bytes)) as image:
            return [1 + x for x in image.convert("L").resize((8, 8)).tobytes()]


def engines(ext):
    if ext in {".csv", ".tsv", ".xlsx"}:
        return Engines()
    try:
        apple = Engines.apple().ocr
    except (RuntimeError, ImportError, OSError):
        return Engines()
    return Engines(ocr=LocalPages([apple]), visual=Thumbnail())


def parse(stream, ext):
    if ext not in IMAGES | {".pdf", ".pptx", ".docx", ".csv", ".tsv", ".xlsx"}:
        raise ValueError("unsupported extension")
    local = engines(ext)
    result = ingest(stream, "input" + ext, domain_id="owner", engines=local, on_demand=True)
    gaps = set(result.reasons) - {"visual_page", "pdf_image_only_page"}
    blocks = []
    for b in result.blocks:
        if b.kind == "page":
            gaps.add("ocr_unavailable" if not local.ocr else "ocr_incomplete")
        if not b.text.strip():
            continue
        block = dict(coordinate=b.coordinate, text=b.text, kind=b.kind)
        if b.kind == "ocr":
            block.update(image=b.image_sha256, backend=b.backend_id, vector=b.vector)
        if b.kind == "schema":
            gaps.add("schema_only")
        blocks.append(block)
    if not blocks and not gaps:
        gaps.add("empty")
    return dict(sha256=result.anchor.sha256_or_fast_sig, blocks=blocks, gaps=sorted(gaps))


def project(path, op, data):
    # Both tables share one store-scoped domain and permanent withdrawal fences.
    for suffix in ("", "-wal", "-shm", "-journal"):
        file = path.with_name(path.name + suffix)
        if path.parent.is_symlink() or file.is_symlink() or (
            file.exists() and (not file.is_file() or file.stat().st_nlink != 1)
        ):
            raise PermissionError("unsafe cache")
    cache = OcrCache(path)
    slots = VisualPageSlot(path)
    if op == "purge":
        keys = [str(int(r)) for r in data]
        cache.purge_cache(keys)
        slots.reconcile_epoch(0, purged=keys)
        cache.verify_purged(keys)
        slots.verify_epoch(0, purged=keys)
        return {"purged": keys}
    key = str(int(data["revision"]))
    for i, block in enumerate(data["blocks"], 1):
        if block["kind"] != "ocr":
            continue
        coord = block["coordinate"]
        match = re.fullmatch(r"\[Page (\d+)\]", str(coord))
        page = int(match[1]) if match else i
        digest = block["image"]
        variant = block["backend"] + "/" + digest
        slots.add_digest(key, page, digest, block["vector"], json.dumps(coord))
        cache.put(key, variant, block["text"])
        if cache.get(key, variant) != block["text"]:
            raise RuntimeError("cache readback")
    return {"retained": key}


def main():
    os.umask(0o077)
    op, argument = sys.argv[1:]
    if op == "parse-v1":
        with tempfile.TemporaryFile() as stream:
            while chunk := sys.stdin.buffer.read(1 << 20):
                if stream.tell() + len(chunk) > 64 << 20:
                    raise ValueError("input limit")
                stream.write(chunk)
            stream.seek(0)
            result = parse(stream, "." + argument)
    elif op in ("retain", "purge"):
        data = sys.stdin.buffer.read((16 << 20) + 1)
        if len(data) > 16 << 20:
            raise ValueError("projection limit")
        result = project(Path(argument), op, json.loads(data))
    else:
        raise ValueError("operation")
    raw = json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if len(raw) > 16 << 20:
        raise ValueError("response limit")
    sys.stdout.buffer.write(raw)
