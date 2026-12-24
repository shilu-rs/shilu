"""Opt-in engines. No model discovery, credential lookup or automatic fallback."""

from __future__ import annotations

import base64
import http.client
import json
import os
import selectors
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Iterator, Sequence
from typing import BinaryIO

from .media import Segment, vector
from .streams import MIB

_CHUNK = 64 * 1024
_LINE_LIMIT = 64 * 1024
_OUTPUT_LIMIT = 8 * MIB
_RESPONSE_LIMIT = 256 * 1024
_ENDPOINT = "http://127.0.0.1:19353/v1/embeddings"
_PROFILE = """
(version 1)
(allow default)
(deny network*)
(deny mach-lookup)
(deny file-write*)
(deny process-fork)
"""


class LocalEngineError(RuntimeError):
    """Fixed error codes suitable for diagnostics, without worker or HTTP content."""


def _timeout(value):
    if type(value) not in (int, float) or not 0 < value <= 86400:
        raise ValueError("invalid engine timeout")
    return float(value)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _object(raw, code):
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if type(value) is dict:
            return value
    except (ValueError, RecursionError):
        pass
    raise LocalEngineError(code)


def _segment(raw: bytes) -> Segment:
    if len(raw) > _LINE_LIMIT:
        raise LocalEngineError("asr_line_limit")
    row = _object(raw, "asr_invalid_row")
    if row.keys() != {"start_ms", "end_ms", "speaker", "text"}:
        raise LocalEngineError("asr_invalid_row")
    start, end = row["start_ms"], row["end_ms"]
    speaker, text = row["speaker"], row["text"]
    if (
        type(start) is not int
        or type(end) is not int
        or not 0 <= start < end < 2**63
        or not isinstance(speaker, str)
        or len(speaker) > 256
        or not isinstance(text, str)
        or not text.strip()
    ):
        raise LocalEngineError("asr_invalid_row")
    # JSON escapes can introduce lone surrogates even in a valid UTF-8 line.
    try:
        speaker.encode()
        text.encode()
    except UnicodeError:
        raise LocalEngineError("asr_invalid_row") from None
    return Segment(start, end, speaker, text)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise LocalEngineError("asr_timeout")
    return remaining


def _exchange(proc, fd, size, deadline) -> Iterator[bytes]:
    """Pump both pipes concurrently, including workers that emit before reading."""
    incoming, outgoing = proc.stdout, proc.stdin
    offset = total = 0
    pending = memoryview(b"")
    tail = b""
    with selectors.DefaultSelector() as poll:
        for pipe, event in (
            (outgoing, selectors.EVENT_WRITE),
            (incoming, selectors.EVENT_READ),
        ):
            os.set_blocking(pipe.fileno(), False)
            poll.register(pipe, event)
        while poll.get_map():
            for key, _ in poll.select(_remaining(deadline)):
                if key.fileobj is outgoing:
                    if not pending:
                        pending = memoryview(
                            os.pread(fd, min(_CHUNK, size - offset), offset)
                        )
                        if not pending:
                            raise LocalEngineError("asr_short_input")
                    try:
                        written = os.write(key.fd, pending)
                    except BlockingIOError:
                        continue
                    offset += written
                    pending = pending[written:]
                    if offset == size:
                        poll.unregister(outgoing)
                        outgoing.close()
                    continue

                try:
                    data = os.read(key.fd, _CHUNK)
                except BlockingIOError:
                    continue
                if not data:
                    poll.unregister(incoming)
                    if tail:
                        yield tail
                    continue
                total += len(data)
                if total > _OUTPUT_LIMIT:
                    raise LocalEngineError("asr_output_limit")
                *lines, tail = (tail + data).split(b"\n")
                yield from lines
                if len(tail) > _LINE_LIMIT:
                    raise LocalEngineError("asr_line_limit")


class CommandASR:
    """Run a trusted, single-process macOS worker with preinstalled local weights.

    Use an absolute executable and fixed arguments. The worker receives the whole
    encoded media stream on non-seekable stdin and writes UTF-8 JSONL on stdout.
    It must support read-only operation without helpers, IPC or network access.
    No sandbox means no execution. Silence may produce zero rows.
    """

    def __init__(self, command: Sequence[str], *, timeout: float = 300):
        if (
            isinstance(command, (str, bytes))
            or not command
            or any(type(s) is not str or not s or "\x00" in s for s in command)
            or not os.path.isabs(command[0])
        ):
            raise ValueError("expected an absolute ASR command and fixed arguments")
        self._command = tuple(command)
        self._timeout = _timeout(timeout)

    def transcribe(self, stream: BinaryIO) -> tuple[Segment, ...]:
        """Read the pinned regular file from offset zero, preserving its position."""
        try:
            return self._run(stream)
        except subprocess.TimeoutExpired:
            code = "asr_timeout"
        except (OSError, ValueError, subprocess.SubprocessError):
            code = "asr_io_failure"
        raise LocalEngineError(code)

    def _run(self, stream):
        sandbox = (
            shutil.which("sandbox-exec", path=os.defpath)
            if sys.platform == "darwin"
            else None
        )
        if not sandbox:
            raise LocalEngineError("asr_sandbox_unavailable")
        fd = stream.fileno()
        source = os.fstat(fd)
        if not stat.S_ISREG(source.st_mode) or not source.st_size:
            raise LocalEngineError("asr_invalid_input")
        deadline = time.monotonic() + self._timeout
        with subprocess.Popen(
            [sandbox, "-p", _PROFILE, *self._command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
            cwd=os.sep,
            bufsize=0,
            env={
                "PATH": os.defpath,
                "PYTHONDONTWRITEBYTECODE": "1",
                "HF_HUB_OFFLINE": "1",
            },
        ) as proc:
            try:
                # Commit only a complete, successful transcript. Bound live text
                # and object count independently of the wire size and media size.
                rows = []
                remaining = 1_000_000
                for raw in _exchange(proc, fd, source.st_size, deadline):
                    row = _segment(raw)
                    remaining -= len(row.text) + len(row.speaker)
                    if remaining < 0 or len(rows) >= 20_000:
                        raise LocalEngineError("asr_transcript_limit")
                    rows.append(row)
                if proc.wait(timeout=_remaining(deadline)):
                    raise LocalEngineError("asr_worker_failed")
                return tuple(rows)
            finally:
                if proc.returncode is None:
                    # The sandbox denies fork. Popen.kill also checks for a
                    # completed worker before signalling it.
                    proc.kill()
                    proc.wait()


def _image_body(prefix, image, suffix):
    yield prefix
    view = memoryview(image)
    step = 48 * 1024  # multiple of three, so only the final chunk has padding
    for offset in range(0, len(view), step):
        yield base64.b64encode(view[offset : offset + step])
    yield suffix


class LoopbackWeMM:
    """VisualEmbedder and text query client for a single fixed IPv4 service.

    The optional key is supplied by the caller. A new direct connection per
    request avoids proxy discovery, cookies, redirects and retrying private data.
    """

    MODEL = "tencent/WeMM-Embedding-Omni-3B"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        dimensions: int = 2048,
        timeout: float = 15,
        endpoint: str = _ENDPOINT,
    ):
        if type(endpoint) is not str or endpoint != _ENDPOINT:
            raise ValueError("invalid local embedding endpoint")
        if type(dimensions) is not int or not 1 <= dimensions <= 8192:
            raise ValueError("invalid embedding dimensions")
        if api_key is not None and (
            type(api_key) is not str
            or not 1 <= len(api_key) <= 4096
            or any(not 33 <= ord(c) <= 126 for c in api_key)
        ):
            raise ValueError("invalid embedding key")
        self._key = api_key
        self._dimensions = dimensions
        self._timeout = _timeout(timeout)

    def embed(
        self, image_bytes: bytes, *, mime_type: str = "image/png"
    ) -> tuple[float, ...]:
        if (
            type(image_bytes) is not bytes
            or not 0 < len(image_bytes) <= 24 * MIB
            or type(mime_type) is not str
            or mime_type not in ("image/png", "image/jpeg", "image/webp")
        ):
            raise ValueError("invalid embedding image")
        prefix = (
            f'{{"model":"{self.MODEL}","dimensions":{self._dimensions},"input":['
            f'{{"type":"image_url","image_url":{{"url":"data:{mime_type};base64,'
        ).encode("ascii")
        suffix = b'"}}]}'
        size = len(prefix) + 4 * ((len(image_bytes) + 2) // 3) + len(suffix)
        return self._post(_image_body(prefix, image_bytes, suffix), size)

    def embed_query(self, text: str) -> tuple[float, ...]:
        if type(text) is not str or not 0 < len(text) <= _CHUNK or not text.strip():
            raise ValueError("invalid embedding query")
        body = json.dumps(
            {"model": self.MODEL, "dimensions": self._dimensions, "input": [text]}
        ).encode("ascii")
        return self._post(body, len(body))

    def _post(self, body, size):
        headers = {"Content-Type": "application/json", "Content-Length": str(size)}
        if self._key:
            headers["Authorization"] = "Bearer " + self._key
        conn = http.client.HTTPConnection("127.0.0.1", 19353, timeout=self._timeout)
        try:
            conn.set_debuglevel(0)
            conn.request("POST", "/v1/embeddings", body, headers)
            with conn.getresponse() as response:
                if response.status != 200:
                    raise LocalEngineError("wemm_http_failure")
                raw = response.read(_RESPONSE_LIMIT + 1)
                if len(raw) > _RESPONSE_LIMIT:
                    raise LocalEngineError("wemm_response_limit")
                if response.length:
                    raise LocalEngineError("wemm_incomplete_response")
        except TimeoutError:
            raise LocalEngineError("wemm_timeout") from None
        except (OSError, ValueError, http.client.HTTPException):
            raise LocalEngineError("wemm_io_failure") from None
        finally:
            conn.close()
        return self._parse(_object(raw, "wemm_invalid_response"))

    def _parse(self, payload):
        rows = payload.get("data")
        if (
            payload.get("model", self.MODEL) != self.MODEL
            or not isinstance(rows, list)
            or len(rows) != 1
            or not isinstance(rows[0], dict)
            or type(rows[0].get("index")) is not int
            or rows[0]["index"] != 0
        ):
            raise LocalEngineError("wemm_invalid_response")
        values = rows[0].get("embedding")
        if (
            isinstance(values, list)
            and len(values) == self._dimensions
            and all(type(v) in (int, float) for v in values)
        ):
            try:
                return vector(values)
            except (ValueError, OverflowError):
                pass
        raise LocalEngineError("wemm_invalid_vector")
