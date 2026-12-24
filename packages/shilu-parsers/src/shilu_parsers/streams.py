"""Seekable descriptor primitives. Never extract paths or follow package links."""

from __future__ import annotations

import codecs
import hashlib
import io
import posixpath
import re
import struct
import zipfile
from contextlib import contextmanager
from copy import copy
from xml.parsers import expat

MIB = 1 << 20
MEMBER = 32 * MIB
SHEET = re.compile(r"xl/(worksheets/[^/]+|sharedStrings)\.xml$")


class Boundary(Exception):
    """Fixed safety or format code, safe for receipts."""


class Corrupt(Exception):
    """Unusable source, distinct from an engine failure."""


def rewind_fd(stream):
    """Invalidate buffered read-ahead before and after a shared descriptor handoff."""
    stream.seek(0, 2)
    stream.seek(0)


def fingerprint(stream):
    stream.seek(0)
    sha = hashlib.sha256()
    while data := stream.read(256 * 1024):
        sha.update(data)
    size = stream.tell()
    stream.seek(0)
    return sha.hexdigest(), size


def verify(stream, expected):
    if not expected or fingerprint(stream)[0] != expected.removeprefix("sha256:"):
        raise PermissionError("sha256_mismatch")


@contextmanager
def archive(stream, *, table=False, limit=MEMBER):
    # Bound the central directory BEFORE ZipFile allocates an object per name.
    stream.seek(0, 2)
    size = stream.tell()
    stream.seek(max(0, size - 65557))
    tail = stream.read(65557)
    at = tail.rfind(b"PK\x05\x06")
    if at < 0 or at + 22 > len(tail):
        raise Corrupt("parse_error")
    count, length = struct.unpack_from("<HI", tail, at + 10)
    stream.seek(max(0, size - len(tail) + at - 20))
    if length > 2 * MIB or count > 10000 or stream.read(4) == b"PK\x06\x07":
        raise Boundary("unsafe_archive")
    with zipfile.ZipFile(stream) as z:
        entries = z.infolist()
        if len(entries) != len(z.NameToInfo) or len(entries) != count:
            raise Boundary("unsafe_archive")
        total = 0
        for entry in entries:
            name = entry.filename
            if entry.flag_bits & 1:
                raise Boundary("encrypted")
            if name.startswith("/") or ".." in name.split("/") or "\\" in name:
                raise Boundary("unsafe_archive")
            if name.lower().endswith(
                (".xml", ".rels", ".json", ".html", ".xhtml", ".txt")
            ):
                if entry.compress_type not in {0, 8}:
                    raise Boundary("unsafe_archive")
                if table and SHEET.fullmatch(name):
                    if entry.file_size > 2**31:
                        raise Boundary("sheet_limit")
                    continue
                total += entry.file_size
                if entry.file_size > min(limit, MEMBER) or total > 128 * MIB:
                    raise Boundary("unsafe_archive")
        yield z


def member_chunks(z, name, limit):
    entry = z.getinfo(name)
    if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise Boundary("unsafe_archive")
    if entry.file_size > limit:
        raise Boundary("unsafe_archive")
    # ZipExtFile silently truncates at file_size. Allow one sentinel byte
    # without changing the directory entry or disabling its CRC check.
    probe = copy(entry)
    probe.file_size += 1
    remaining = entry.file_size
    with z.open(probe) as stream:
        while data := stream.read(min(16384, remaining + 1)):
            remaining -= len(data)
            if remaining < 0:
                raise Boundary("unsafe_archive")
            yield data
    if remaining:
        raise Corrupt("parse_error")


def member_bytes(z, name, limit):
    """Materialize only small, size-checked members for byte-oriented decoders."""
    buffer = io.BytesIO()
    for chunk in member_chunks(z, name, min(limit, MEMBER)):
        buffer.write(chunk)
    return buffer.getvalue()


def xml(z, name):
    """SAX with bounded event batches, no element tree or DTD expansion."""
    if name not in z.NameToInfo:
        raise Corrupt("parse_error")
    parser = expat.ParserCreate(namespace_separator="}")
    events = []
    depth = 0

    def start(tag, attrs):
        nonlocal depth
        depth += 1
        if depth > 128 or len(attrs) > 256:
            raise Boundary("unsafe_archive")
        local = tag.rsplit("}", 1)[-1]
        values = {k.rsplit("}", 1)[-1]: v for k, v in attrs.items()}
        # A slide has both a numeric id and a relationship id, in either order.
        if local == "sldId":
            for key, value in attrs.items():
                if key.endswith("}id"):
                    values["id"] = value
        events.append(("+", local, values))

    def end(tag):
        nonlocal depth
        depth -= 1
        events.append(("-", tag.rsplit("}", 1)[-1], None))

    def reject(*args):
        raise Boundary("unsafe_archive")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = lambda s: events.append(("=", "", s))
    parser.StartDoctypeDeclHandler = parser.ExternalEntityRefHandler = reject
    limit = 2**31 if SHEET.fullmatch(name) else MEMBER
    actual = 0
    for data in member_chunks(z, name, limit):
        actual += len(data)
        parser.Parse(data, False)
        if actual - parser.CurrentByteIndex > 256 * 1024:
            raise Boundary("xml_token_limit")
        yield from events
        events.clear()
    parser.Parse(b"", True)
    yield from events


def relations(z, name, *, limit=MEMBER):
    base, file = posixpath.split(name)
    rel = f"{base}/_rels/{file}.rels"
    result = {}
    if rel in z.NameToInfo:
        if z.getinfo(rel).file_size > limit:
            raise Boundary("structure_limit")
        for op, tag, attrs in xml(z, rel):
            if (
                op == "+"
                and tag == "Relationship"
                and attrs.get("TargetMode", "").lower() != "external"
            ):
                target = posixpath.normpath(
                    posixpath.join(base, attrs.get("Target", ""))
                ).lstrip("/")
                if (
                    target.startswith(base.split("/")[0] + "/")
                    and target in z.NameToInfo
                ):
                    result[attrs.get("Id")] = target
                if len(result) > 4096:
                    raise Boundary("unsafe_archive")
    return result


def slide_order(z, *, limit=MEMBER):
    """Resolve only the main presentation list, never custom shows or orphan parts."""
    name = "ppt/presentation.xml"
    if name not in z.NameToInfo:
        return None
    if z.getinfo(name).file_size > limit:
        raise Boundary("structure_limit")
    links = relations(z, name, limit=limit)
    ordered = []
    seen = set()
    stack = []
    for op, tag, attrs in xml(z, name):
        if op == "-":
            stack.pop()
        elif op == "+":
            if tag == "sldId" and stack == ["presentation", "sldIdLst"]:
                path = links.get(attrs.get("id"))
                if (
                    not path
                    or not path.startswith("ppt/slides/")
                    or not path.endswith(".xml")
                ):
                    raise Corrupt("invalid_slide")
                if path in seen:
                    raise Corrupt("ambiguous_slide")
                seen.add(path)
                ordered.append(path)
            stack.append(tag)
    return ordered


def encoding(stream):
    stream.seek(0)
    prefix = stream.read(4)
    stream.seek(0)
    if prefix.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return "utf-32"
    if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    decoder = codecs.getincrementaldecoder("utf-8-sig")()
    try:
        while data := stream.read(65536):
            decoder.decode(data)
        decoder.decode(b"", final=True)
        return "utf-8-sig"
    except UnicodeDecodeError:
        return "gb18030"
    finally:
        stream.seek(0)


def lines(stream):
    decoder = codecs.getincrementaldecoder(encoding(stream))()
    pending = ""
    while True:
        data = stream.read(65536)
        pending += decoder.decode(data, final=not data)
        parts = pending.splitlines(keepends=True)
        pending = parts.pop() if data and parts else ""
        yield from parts
        if len(pending) > 1_000_000:
            yield pending
            raise Boundary("text_cap")
        if not data:
            return
