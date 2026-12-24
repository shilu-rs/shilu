"""Streaming native text and package structure with physical section coordinates."""

from __future__ import annotations

import codecs
import io
import json
import re
from email import policy
from email.errors import MessageError
from email.parser import BytesHeaderParser
from html.parser import HTMLParser

from .media import IMAGES, embedded_png, visuals
from .streams import (
    MIB,
    Boundary,
    Corrupt,
    archive,
    encoding,
    lines,
    member_bytes,
    member_chunks,
    relations,
    slide_order,
    xml,
)


class Visible(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = []
        self.parts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {
            "meta",
            "img",
            "br",
            "hr",
            "input",
            "link",
            "area",
            "base",
            "embed",
            "source",
            "wbr",
        }:
            return
        if (
            tag in {"head", "script", "style", "template", "noscript"}
            or "hidden" in attrs
            or (attrs.get("aria-hidden") or "").lower() == "true"
            or re.search(
                r"display\s*:\s*none|visibility\s*:\s*hidden",
                attrs.get("style") or "",
                re.IGNORECASE,
            )
        ):
            self.hidden.append(tag)

    def handle_endtag(self, tag):
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()

    def handle_data(self, data):
        if not self.hidden and data.strip():
            self.parts.append(data.strip())


def _html(chunks):
    parser = Visible()
    for chunk in chunks:
        parser.feed(chunk)
        if len(parser.rawdata) > 262144:
            raise Boundary("html_limit")
        yield from parser.parts
        parser.parts.clear()
    parser.close()
    yield from parser.parts


def _scalars(value):
    if isinstance(value, dict):
        for k in sorted(value):
            yield from _scalars(value[k])
    elif isinstance(value, list):
        for item in value:
            yield from _scalars(item)
    elif type(value) in (str, int, float):
        yield str(value)


def _paragraphs(z, name, *, table_rows=False):
    stack = []
    paragraph = pending = 0
    capture = table = False
    header, row, cell = [], None, None
    extras = []
    used = 0
    for op, tag, value in xml(z, name):
        if tag == "p" and op == "+":
            # Emit outer text before a text box, then resume its original number.
            if stack and stack[-1][1]:
                number, parts = stack[-1]
                text = "".join(parts)
                parts.clear()
                pending -= len(text)
                if cell is not None:
                    cell.append(text.strip())
                yield number, text
            paragraph += 1
            stack.append((paragraph, []))
        elif tag == "tbl" and table_rows:
            table = op == "+"
            header, row, cell = [], None, None
        elif tag == "tr" and table:
            if op == "+":
                row = []
            elif row is not None:
                if not header:
                    header = row
                elif len(row) == len(header) >= 2 and all(header):
                    text = " | ".join(
                        f"{k}: {v}" for k, v in zip(header, row, strict=True) if v
                    )
                    used += len(text) + 1
                    if used > 500000:
                        raise Boundary("text_cap")
                    extras.append(text)
                row = None
        elif tag == "tc" and row is not None:
            if op == "+":
                cell = []
            elif cell is not None:
                row.append(" ".join(cell)[:512])
                cell = None
                if len(row) > 4096:
                    raise Boundary("width_limit")
        elif tag == "t":
            capture = op == "+"
        elif stack and (
            (op == "=" and capture) or (tag in ("br", "tab", "cr") and op == "+")
        ):
            part = value if op == "=" else " "
            pending += len(part)
            if pending > 1000000:
                raise Boundary("text_cap")
            stack[-1][1].append(part)
        elif tag == "p" and op == "-":
            number, parts = stack.pop()
            text = "".join(parts)
            pending -= len(text)
            if cell is not None:
                cell.append(text.strip())
            yield number, text
    yield from enumerate(extras, paragraph + 1)


def _chart(z, name):
    stack = []
    fields = field = None
    depth, idx, text = 0, None, ""
    for op, tag, data in xml(z, name):
        if op == "+":
            if tag == "ser":
                fields = {"tx": {}, "cat": {}, "val": {}}
            # Only direct children define the series. Labels and trend lines
            # have their own tx nodes and must not overwrite the series name.
            if tag == "title" or (
                fields is not None and stack[-1:] == ["ser"] and tag in fields
            ):
                field, depth, idx, text = tag, len(stack), 0, ""
            elif field and tag == "pt":
                raw = data.get("idx", "0")
                idx = int(raw) if re.fullmatch(r"[0-9]{1,10}", raw) else None
            elif field and field != "title" and tag in ("t", "v"):
                text = ""
            stack.append(tag)
        elif op == "=":
            if field and stack[-1] in ("t", "v"):
                text = (text + data)[:512]
        else:
            stack.pop()
            if (
                tag in ("t", "v")
                and fields is not None
                and field in fields
                and idx is not None
                and len(fields[field]) < 100
            ):
                previous = fields[field].get(idx, "") if field == "tx" and tag == "t" else ""
                fields[field][idx] = (previous + text)[:512]
            if tag == field and len(stack) == depth:
                if field == "title" and text:
                    yield "Chart title: " + text
                field = None
            if tag == "ser" and fields is not None:
                title, cats, vals = (
                    ", ".join(d[i] for i in sorted(d)) for d in fields.values()
                )
                yield f"Series: {title or 'Unnamed'} | Categories: {cats} | Values: {vals}"
                fields = field = None


def _images(z, targets, out, coord):
    for path in sorted(set(targets)):
        if "/media/" not in path or not path.lower().endswith(tuple(IMAGES)):
            continue
        entry = z.getinfo(path)
        if not 10240 <= entry.file_size <= 4 * MIB or entry.compress_type not in (0, 8):
            continue
        visuals(
            out,
            (coord, path),
            lambda path=path: embedded_png(z, path, skip_small=True),
            isolate=True,
        )


def _slides(z, out):
    ordered = slide_order(z)
    indexed = {}
    notes = {}
    legacy = not any(p.startswith("ppt/slides/_rels/") for p in z.namelist())
    for path in z.namelist():
        if ordered is None and (
            m := re.fullmatch(r"ppt/slides/slide([0-9]{1,10})\.xml", path)
        ):
            if int(m[1]) in indexed:
                raise Corrupt("ambiguous_slide")
            indexed[int(m[1])] = path
        if legacy and (
            m := re.fullmatch(r"ppt/notesSlides/notesSlide([0-9]{1,10})\.xml", path)
        ):
            notes[int(m[1])] = path
    slides = sorted(indexed.items()) if ordered is None else list(enumerate(ordered, 1))
    if not slides and (ordered is not None or not notes):
        raise Corrupt("parse_error")
    for number, path in slides:
        coord = f"[Slide {number}]"
        targets = set(relations(z, path).values())
        if not legacy or ordered is not None or len(slides) > 1:
            out.add("text", coord, coord)
        for _, line in _paragraphs(z, path, table_rows=True):
            out.add("text", coord, line)
        for chart in sorted(
            p for p in targets if "/charts/" in p and p.endswith(".xml")
        ):
            for line in _chart(z, chart):
                out.add("text", coord, line)
        if legacy and (m := re.search(r"/slide([0-9]{1,10})\.xml$", path)):
            note = notes.pop(int(m[1]), None)
            if note:
                targets.add(note)
        for note in sorted(
            p for p in targets if "/notesSlides/" in p and p.endswith(".xml")
        ):
            for _, line in _paragraphs(z, note):
                out.add("notes", coord, line)
        _images(z, targets, out, coord)
    if ordered is None:
        for number, path in sorted(notes.items()):
            for _, line in _paragraphs(z, path):
                out.add("notes", f"[Notes {number}]", line)


def office(stream, ext, out, limit):
    with archive(stream, limit=limit) as z:
        if ext == ".pptx":
            _slides(z, out)
        elif ext == ".docx":
            names = [
                "word/document.xml",
                *sorted(
                    n
                    for n in z.namelist()
                    if n.startswith(("word/footer", "word/header"))
                    and n.endswith(".xml")
                ),
            ]
            if "word/footnotes.xml" in z.NameToInfo:
                names.append("word/footnotes.xml")
            for name in names:
                for i, text in _paragraphs(z, name):
                    out.add("text", (name, i), text)
                _images(z, relations(z, name).values(), out, name)
        elif ext == ".epub":
            for name in z.namelist():
                if name.lower().endswith((".html", ".xhtml")):
                    chunks = member_chunks(z, name, limit)
                    for text in _html(codecs.iterdecode(chunks, "utf-8-sig")):
                        out.add("text", name, text)
        elif ext == ".xmind":
            if "content.json" in z.NameToInfo:
                data = member_bytes(z, "content.json", min(limit, 512 * 1024))
                linear(io.BytesIO(data), ".json", out)
            else:
                active = False
                for op, tag, data in xml(z, "content.xml"):
                    if tag in ("title", "plain", "html"):
                        active = op == "+"
                    elif active and op == "=":
                        out.add("text", "content.xml", data)
        else:
            out.add(
                "directory",
                "archive",
                json.dumps(z.namelist()[:64])[:4096],
                derived=True,
            )


def _mail_text(out, part, number, body):
    part.set_payload(bytes(body))
    try:
        text = part.get_content()
    except (LookupError, UnicodeError, ValueError) as exc:
        raise Corrupt("decode_error") from exc
    if part.get_content_type() == "text/html":
        text = "\n".join(_html([text]))
    out.add("text", number, text)


def _delimiter(line, boundaries):
    if line.startswith(b"--"):
        marker = line.rstrip(b" \t\r\n")
        for level in reversed(range(len(boundaries))):
            boundary = boundaries[level]
            if marker == boundary:
                return level, False
            if marker == boundary + b"--":
                return level, True
    return None


def _mail_headers(out, message):
    for key in ("Subject", "From", "To", "Date"):
        if key in message:
            out.add("text", ("header", key), f"{key}: {message[key]}")


def _mail(stream, out):
    """Read bounded MIME lines. Only retain the current text leaf, never attachments."""
    stream.seek(0)
    parser = BytesHeaderParser(policy=policy.default)
    boundaries = []
    headers = bytearray()
    body = bytearray()
    part = None
    number = 0
    remaining = 524288
    line_start = True
    while line := stream.readline(16384):
        start, line_start = line_start, line.endswith(b"\n")
        marker = _delimiter(line, boundaries) if start and boundaries else None
        if marker:
            level, closing = marker
            if part is not None:
                # The newline immediately preceding a delimiter belongs to it.
                if body.endswith(b"\n"):
                    body.pop()
                    if body.endswith(b"\r"):
                        body.pop()
                _mail_text(out, part, number, body)
                part = None
                body.clear()
            del boundaries[level if closing else level + 1 :]
            headers = None if closing else bytearray()
            continue
        if headers is not None:
            headers.extend(line)
            if len(headers) > 65536:
                raise Boundary("structure_limit")
            if not start or line not in (b"\n", b"\r\n"):
                continue
            number += 1
            if number > 2048:
                raise Boundary("structure_limit")
            message = parser.parsebytes(bytes(headers))
            headers = None
            if number == 1:
                _mail_headers(out, message)
            if message.is_attachment() or message.get_filename() is not None:
                continue
            if message.get_content_maintype() == "multipart":
                token = message.get_boundary()
                if not token or len(token) > 70 or len(boundaries) >= 16:
                    raise Boundary("structure_limit")
                boundaries.append(b"--" + token.encode("ascii"))
            elif message.get_content_type() in ("text/plain", "text/html"):
                part = message
        elif part is not None:
            remaining -= len(line)
            if remaining < 0:
                raise Boundary("structure_limit")
            body.extend(line)
    if part is not None:
        _mail_text(out, part, number, body)
    elif not number and headers:
        # A header-only message need not contain a separating blank line.
        message = parser.parsebytes(bytes(headers))
        _mail_headers(out, message)
        if not message.keys():
            _mail_text(out, message, 1, headers)
    if boundaries:
        out.issues.add("incomplete_multipart")


def linear(stream, ext, out, select_json=None):
    if ext in (".html", ".htm"):
        for i, text in enumerate(_html(lines(stream)), 1):
            out.add("text", i, text)
    elif ext == ".eml":
        try:
            _mail(stream, out)
        except MessageError as exc:
            raise Corrupt("parse_error") from exc
    elif ext in (".json", ".canvas"):
        stream.seek(0)
        raw = stream.read(524289)
        if len(raw) > 524288:
            raise Boundary("structure_limit")
        value = json.loads(raw.decode(encoding(stream)))
        for i, text in enumerate(
            _scalars(select_json(value) if select_json else value), 1
        ):
            out.add("text", i, text)
    else:
        for i, line in enumerate(lines(stream), 1):
            out.add("text", i, line.rstrip("\r\n"))
