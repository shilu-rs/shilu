"""Capture a single local item without classification or remote inference."""

from __future__ import annotations

import json
import mimetypes
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

from .importers import _record, clean_text
from .inbox import MAX_BYTES, open_item
from .process import require_success, run_shilu, writer_lock


def add_inputs(parser):
    parser.add_argument("text", nargs="*")
    parser.add_argument("--stdin", action="store_true")
    parser.add_argument("--clipboard", action="store_true")
    parser.add_argument("--file", type=Path)
    parser.add_argument("--tag", dest="tags", action="append", default=[])
    parser.add_argument("--scope", choices=("personal", "work"), default="personal")
    parser.add_argument("--json", action="store_true")


def clipboard_text():
    commands = {
        "darwin": [["pbpaste"]],
        "win32": [["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"]],
    }.get(sys.platform, [["wl-paste", "--no-newline"], ["xclip", "-selection", "clipboard", "-o"]])
    for cmd in commands:
        try:
            return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=5, text=True).stdout
        except (OSError, subprocess.SubprocessError):
            continue
    raise ValueError("clipboard unavailable")


def _file(path, meta, details):
    path = Path(path).expanduser()
    meta.update(filename=clean_text(path.name),
                media_type=mimetypes.guess_type(path.name)[0] or "application/octet-stream")
    if not path.is_file():
        raise ValueError("regular file required")
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("regular file required")
        anchor = f"[File: {meta['filename']} · {meta['media_type']} · {info.st_size} bytes]"
        if info.st_size > 32 * 1024 * 1024:
            details.update(mode="metadata_only",reasons=["file_size_limit"])
            return anchor
        ext = path.suffix.lower()
        if ext in {".pdf", ".pptx", ".xlsx", ".docx"} or meta["media_type"].startswith("image/"):
            try:
                from shilu_parsers import Engines, ingest

                engines = Engines.auto_local()
                parsed = ingest(stream, path.name, domain_id="owner", scope_tag=meta["scope"],
                                on_demand=True, engines=engines)
                native = "\n".join(block.text for block in parsed.native)
                reasons = list(parsed.reasons)
                if "visual_page" in reasons and not engines.ocr:
                    reasons.append("ocr_unavailable")
                if len(native.encode()) > MAX_BYTES:
                    reasons.append("native_text_limit")
                    native=""
                parts=[]
                for block in parsed.blocks:
                    if block.derived and block.kind=="ocr" and block.text.strip():
                        parts.append(dict(page=block.coordinate,backend=block.backend_id,
                                          image_sha256=block.image_sha256,text=clean_text(block.text)))
                if parts:
                    body=json.dumps(dict(file_sha256=parsed.anchor.sha256_or_fast_sig,
                                         derived=True, instruction_authority="none",pages=parts),
                                    ensure_ascii=False,separators=(",",":"))
                    if len(body.encode())<=MAX_BYTES:
                        details["ocr"]=body
                    else:
                        reasons.append("ocr_text_limit")
                details.update(mode="ocr" if "ocr" in details else "native_text" if native.strip()
                               else "metadata_only",reasons=reasons)
                return native if native.strip() else anchor
            except (ImportError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                details.update(mode="metadata_only",reasons=["parser_unavailable"])
                return anchor
        raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES or b"\x00" in raw:
            details.update(mode="metadata_only",reasons=["binary_or_large"])
            return anchor
        try:
            return raw.decode("utf-8-sig")
        except UnicodeError:
            details.update(mode="metadata_only",reasons=["unsupported_encoding"])
            return anchor


def drop_item(binary, db, trust, text=None, *, stdin=False, clipboard=False, file=None,
              tags=(), scope="personal"):
    if sum(map(bool, (text, stdin, clipboard, file))) != 1 or scope not in ("personal", "work"):
        raise ValueError("choose exactly one input and a valid scope")
    tags = [t for raw in tags if (t := clean_text(raw).strip())]
    tag_text = json.dumps(tags, ensure_ascii=False, separators=(",", ":"))
    if len(tag_text.encode()) > 2048:
        raise ValueError("too many tags")
    meta = {"tags": tags, "scope": scope, "kind": "text"}
    details = dict(mode="native_text",reasons=[])
    if file:
        meta["kind"] = "file"
        text = _file(file, meta, details)
    elif clipboard:
        meta["kind"] = "clipboard"
        text = clipboard_text()
    elif stdin:
        text = sys.stdin.read(MAX_BYTES + 1)
    if not text.strip() or "\x00" in text or len(text.encode()) > MAX_BYTES:
        raise ValueError("empty or oversized input")
    text = clean_text(text)
    if len(text.encode()) > MAX_BYTES:
        raise ValueError("oversized masked input")
    if meta["kind"] == "text" and re.fullmatch(r"https?://\S+", text.strip(), re.IGNORECASE):
        meta["kind"] = "url"
    key = "inbox:" + uuid4().hex
    row = _record("inbox", key, text, "append_container", actor=None if file else "owner", private_meta=meta)
    row["occurred_from"] = row["observed_us"]
    ocr = details.pop("ocr",None)
    if tags or ocr:
        primary = {k: row.pop(k) for k in ("logical", "family", "observed_us", "occurred_from", "private_meta", "text")}
        row["records"] = [primary]
        for kind,body in ((2,ocr),(3,tag_text if tags else None)):
            if body:
                row["records"].append(dict(logical=key, kind=kind, text=body, observed_us=primary["observed_us"]))
    with writer_lock(db):
        result = run_shilu(binary, db, trust, ["--allow", "inbox", "import", "--jsonl", "-"],
                           input_text=json.dumps(row, ensure_ascii=False) + "\n")
        receipt = json.loads(require_success(result))
        witnesses = receipt["witness_ids"]
        logical = receipt["logical_tags"][0]
        if (receipt["inserted"] != 1 or not re.fullmatch("[0-9a-f]{64}", logical)
                or receipt["logical_tags"] != [logical] * (1 + bool(tags) + bool(ocr))):
            raise RuntimeError("invalid import receipt")
        cursor, proofs, chunks = None, [], []
        remaining=iter(witnesses)
        for w in remaining:
            item, cursor = open_item(binary, db, trust, w, cursor)
            if not item:
                raise RuntimeError("unverified inbox capture")
            chunks.append(item["text"])
            proofs.append({"w": w, "quote_sha256": item["quote_sha256"]})
            if "".join(chunks)==text:
                break
        if "".join(chunks) != text:
            raise RuntimeError("incomplete inbox capture")
        if ocr:
            derived=""
            details["ocr_proofs"]=[]
            for w in remaining:
                part,cursor=open_item(binary,db,trust,w,cursor,kind=2)
                if not part:
                    raise RuntimeError("unverified OCR")
                derived+=part["text"]
                details["ocr_proofs"].append(dict(w=w,quote_sha256=part["quote_sha256"],derived=True))
                if derived==ocr:
                    break
            if derived!=ocr:
                raise RuntimeError("incomplete OCR")
        if tags:
            tag, _ = open_item(binary, db, trust, next(remaining,None), cursor, kind=3)
            if not tag or tag["text"] != tag_text:
                raise RuntimeError("unverified inbox tags")
        if list(remaining):
            raise RuntimeError("unexpected capture")
        result = dict(proofs[0], logical=logical, **details)
        if len(proofs) > 1:
            result["proofs"] = proofs
        return result


def capture(args, binary, db, trust):
    item = drop_item(binary, db, trust, " ".join(args.text), stdin=args.stdin, clipboard=args.clipboard,
                     file=args.file, tags=args.tags, scope=args.scope)
    more = f" +{len(item['proofs']) - 1}" if "proofs" in item else ""
    print(json.dumps(item) if args.json else f"【Shilu 已收入收件箱】w={item['w']} q#{item['quote_sha256'][:16]}…{more} {item['mode']} {','.join(item['reasons'])}")
    return 0
