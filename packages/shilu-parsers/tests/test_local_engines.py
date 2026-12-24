"""Offline wire tests. HTTP stops at a memory socket, ASR runs a real child."""

import base64
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import wave
from pathlib import Path

import pytest

from shilu_parsers import Engines, Segment, ingest, locate
from shilu_parsers.local_engines import CommandASR, LocalEngineError, LoopbackWeMM
from shilu_parsers.visual_slot import VisualPageSlot

MAC = pytest.mark.skipif(
    sys.platform != "darwin", reason="requires macOS worker sandbox"
)
ROW = {"start_ms": 0, "end_ms": 50, "speaker": "A", "text": "你好"}
LINE = json.dumps(ROW, ensure_ascii=False).encode()
MIB = 1 << 20


def worker(script, *args, timeout=5):
    return CommandASR(
        [sys.executable, "-I", "-B", "-S", "-c", script, *args], timeout=timeout
    )


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "synthetic.wav"
    with wave.open(str(path), "wb") as wav:
        wav.setparams((1, 2, 8000, 0, "NONE", ""))
        wav.writeframes(b"\x01\x00" * 8000)
    with path.open("rb") as stream:
        yield stream


@MAC
def test_pinned_source_no_ambient_access(source, tmp_path, monkeypatch):
    expected = hashlib.sha256(source.read()).hexdigest()
    source.seek(11)
    path = Path(source.name)
    path.rename(tmp_path / "moved")
    path.write_bytes(b"replacement")
    monkeypatch.setenv("PRIVATE_SENTINEL", "must not leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid")
    # Even an inheritable source FD must be closed in the worker.
    os.set_inheritable(source.fileno(), True)
    script = """
import hashlib, json, os, socket, stat, sys
assert not {"PRIVATE_SENTINEL", "HTTPS_PROXY", "HOME"} & os.environ.keys()
assert stat.S_ISFIFO(os.fstat(0).st_mode)
try:
    os.fstat(int(sys.argv[1]))
except OSError:
    pass
else:
    sys.exit(10)
# No connect, listen or packet transmission. Binding alone must be forbidden.
try:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
except PermissionError:
    pass
else:
    sys.exit(11)
try:
    pid = os.fork()
except PermissionError:
    pass
else:
    if not pid:
        os._exit(0)
    os.waitpid(pid, 0)
    sys.exit(13)
try:
    open(sys.argv[2], "xb").close()
except PermissionError:
    pass
else:
    sys.exit(12)
digest = hashlib.sha256(sys.stdin.buffer.read()).hexdigest()
print(json.dumps(dict(start_ms=1, end_ms=55, speaker="B", text=digest)))
"""
    before = set(tmp_path.iterdir())
    engine = worker(script, str(source.fileno()), str(tmp_path / "forbidden"))
    assert engine.transcribe(source) == (Segment(1, 55, "B", expected),)
    assert source.tell() == 11 and not source.closed
    assert set(tmp_path.iterdir()) == before


@MAC
@pytest.mark.skipif(not shutil.which("ffprobe"), reason="local media probe unavailable")
def test_temporal_receipt_and_out_of_range(source):
    script = """
import json, sys, wave
with wave.open(sys.stdin.buffer, "rb") as audio:
    duration = audio.getnframes() * 1000 // audio.getframerate()
    assert audio.readframes(8000) == b"\\x01\\x00" * 8000
    print(json.dumps(dict(start_ms=10, end_ms=duration + int(sys.argv[1]),
                          speaker="S", text="speech")))
"""

    def run(delta):
        return ingest(
            source,
            "audio.wav",
            domain_id="owner",
            engines=Engines(asr=worker(script, delta)),
        )

    receipt = run("0")
    assert not receipt.native and receipt.archetype == "temporal"
    timeline, speech = receipt.derived
    assert timeline.coordinate == (0, 1000)
    assert (speech.kind, speech.coordinate, speech.speaker, speech.text) == (
        "asr",
        (10, 1000),
        "S",
        "speech",
    )
    assert speech.content_sha256 == receipt.anchor.sha256_or_fast_sig
    failed = run("1")
    assert failed.actionable and not failed.blocks


@MAC
def test_duplex_and_fragmented_utf8(tmp_path):
    path = tmp_path / "input"
    with path.open("wb") as out:
        out.truncate(3 * MIB)
    script = f"""
import sys
line = {LINE!r}
out = sys.stdout.buffer
out.write((line + b"\\r\\n") * 3000)
out.flush()
assert sum(map(len, iter(lambda: sys.stdin.buffer.read(8192), b""))) == 3 << 20
for byte in line:
    out.write(bytes([byte]))
    out.flush()
"""
    with path.open("rb") as stream:
        assert worker(script).transcribe(stream) == (Segment(**ROW),) * 3001


@MAC
@pytest.mark.parametrize(
    "raw",
    [
        b"\xff",
        b"\n",
        b"{",
        b"[]",
        b"{}",
        LINE[:-1] + b',"text":"duplicate"}',
        json.dumps({**ROW, "start_ms": True}).encode(),
        json.dumps({**ROW, "start_ms": -1}).encode(),
        json.dumps({**ROW, "end_ms": 0}).encode(),
        json.dumps({**ROW, "end_ms": 1.5}).encode(),
        json.dumps({**ROW, "speaker": None}).encode(),
        json.dumps({**ROW, "speaker": "s" * 257}).encode(),
        json.dumps({**ROW, "text": " "}).encode(),
        json.dumps({**ROW, "text": "\ud800"}).encode(),
        json.dumps({**ROW, "unexpected": "payload"}).encode(),
    ],
)
def test_invalid_transcript_is_atomic(source, raw):
    script = f"import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write({LINE!r}+b'\\n'+{raw!r})"
    with pytest.raises(LocalEngineError, match="^asr_invalid_row$"):
        worker(script).transcribe(source)


@MAC
@pytest.mark.parametrize(
    ("output", "code"),
    [
        ("b'x' * 65537", "line_limit"),
        ("(line + b'\\n') * 20001", "transcript_limit"),
        ("(line.replace(b'A', b'a' * 256) + b'\\n') * 4000", "transcript_limit"),
        ("(line + b' ' * 64000 + b'\\n') * 132", "output_limit"),
    ],
)
def test_output_limits(source, output, code):
    script = f"import sys; sys.stdin.buffer.read(); line={LINE!r}; sys.stdout.buffer.write({output})"
    with pytest.raises(LocalEngineError, match=f"^asr_{code}$"):
        worker(script).transcribe(source)


@MAC
def test_nonzero_exit_discards_rows_and_redacts(source):
    script = f"""
import sys
sys.stdin.buffer.read()
sys.stdout.buffer.write({LINE!r})
sys.exit("private details")
"""
    with pytest.raises(LocalEngineError, match="^asr_worker_failed$"):
        worker(script).transcribe(source)


@MAC
@pytest.mark.parametrize("setup", ["", "sys.stdin.buffer.read(); os.close(1)"])
def test_timeout_kills_and_reaps(tmp_path, monkeypatch, setup):
    path = tmp_path / "big"
    with path.open("wb") as out:
        out.truncate(4 * MIB)
    processes = []
    launch = subprocess.Popen

    def record(*args, **kwargs):
        proc = launch(*args, **kwargs)
        processes.append(proc)
        return proc

    monkeypatch.setattr(subprocess, "Popen", record)
    engine = worker(f"import sys, os, time\n{setup}\ntime.sleep(20)", timeout=0.4)
    started = time.monotonic()
    with (
        path.open("rb") as stream,
        pytest.raises(LocalEngineError, match="^asr_timeout$"),
    ):
        engine.transcribe(stream)
    assert time.monotonic() - started < 4
    (proc,) = processes
    assert proc.returncode and proc.stdin.closed and proc.stdout.closed
    with pytest.raises(ChildProcessError):
        os.waitpid(proc.pid, os.WNOHANG)


def test_no_unsandboxed_fallback(source, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda *args, **kwargs: None)
    with pytest.raises(LocalEngineError, match="^asr_sandbox_unavailable$"):
        worker("pass").transcribe(source)
    with pytest.raises(ValueError):
        CommandASR("worker --token")
    with pytest.raises(ValueError):
        CommandASR(["relative"])
    for timeout in (True, float("nan"), float("inf"), 0):
        with pytest.raises(ValueError):
            CommandASR([sys.executable], timeout=timeout)
        with pytest.raises(ValueError):
            LoopbackWeMM(timeout=timeout)


class Wire:
    """Exercise HTTPConnection framing, including Content-Length, without a network."""

    def __init__(self):
        self.reply = b""
        self.calls = []
        self.writes = []
        self.closed = False

    def respond(self, body, status=200, extra=b"", missing=0):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.reply = (
            f"HTTP/1.1 {status} Answer\r\nContent-Length: {len(body) + missing}\r\n".encode()
            + extra
            + b"\r\n"
            + body
        )

    def connect(self, address, timeout, source_address):
        self.calls.append((address, timeout, source_address))
        self.closed = False
        self.writes.clear()
        return self

    def setsockopt(self, *args):
        pass

    def sendall(self, data):
        self.writes.append(bytes(data))

    def makefile(self, mode):
        return io.BytesIO(self.reply)

    def close(self):
        self.closed = True

    def request(self):
        headers, body = b"".join(self.writes).split(b"\r\n\r\n", 1)
        assert headers.startswith(
            b"POST /v1/embeddings HTTP/1.1\r\nHost: 127.0.0.1:19353\r\n"
        )
        assert b"Content-Type: application/json" in headers
        assert f"Content-Length: {len(body)}".encode() in headers
        assert b"Transfer-Encoding" not in headers
        return headers, json.loads(body)


@pytest.fixture
def wire(monkeypatch):
    fake = Wire()
    monkeypatch.setenv("http_proxy", "http://proxy.invalid:8080")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setattr(socket, "create_connection", fake.connect)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: pytest.fail("unexpected DNS"))
    monkeypatch.setattr(
        socket.socket, "connect", lambda *a: pytest.fail("unexpected connection")
    )
    return fake


def payload(values):
    return {
        "model": "tencent/WeMM-Embedding-Omni-3B",
        "data": [{"index": 0, "embedding": values}],
    }


def test_exact_wire_and_streamed_image(wire):
    client = LoopbackWeMM(api_key="synthetic", timeout=3)
    wire.respond(payload([3, 4] + [0] * 2046))
    image = bytes(range(256)) * 1000 + b"!"
    embedding = client.embed(image)
    assert embedding == (0.6, 0.8) + (0.0,) * 2046
    assert wire.closed and max(map(len, wire.writes)) <= 65536
    headers, body = wire.request()
    assert b"Authorization: Bearer synthetic" in headers
    assert body == {
        "input": [
            {
                "type": "image_url",
                "image_url": {
                    "url": "data:image/png;base64," + base64.b64encode(image).decode()
                },
            }
        ],
        "model": "tencent/WeMM-Embedding-Omni-3B",
        "dimensions": 2048,
    }
    assert client.embed_query("图表") == embedding
    assert wire.request()[1] == {
        "input": ["图表"],
        "model": "tencent/WeMM-Embedding-Omni-3B",
        "dimensions": 2048,
    }
    assert wire.closed and wire.calls == [(("127.0.0.1", 19353), 3, None)] * 2


def test_visual_receipt_and_slot(wire, tmp_path):
    from PIL import Image

    path = tmp_path / "page.png"
    Image.new("RGB", (16, 16), "red").save(path)
    client = LoopbackWeMM(dimensions=2)
    wire.respond(payload([0, 2]))
    with path.open("rb") as stream:
        receipt = ingest(
            stream, path.name, domain_id="owner", engines=Engines(visual=client)
        )
    (block,) = receipt.derived
    assert block.vector == (0, 1) and not receipt.native
    headers, body = wire.request()
    assert b"Authorization" not in headers
    png = base64.b64decode(body["input"][0]["image_url"]["url"].split(",")[1])
    assert hashlib.sha256(png).hexdigest() == block.image_sha256
    slot = VisualPageSlot(tmp_path / "slot.sqlite")
    slot.add_page("doc", 1, png, block.vector, "p1")
    slot.add_page("doc", 2, b"other", [1, 0], "p2")
    query = client.embed_query("red")
    assert locate(receipt, query) == [(1.0, "[Page 1]")]
    assert slot.search_visual_pages(query, 1) == [("doc", 1, 1.0, "p1")]


def test_reject_invalid_configuration_before_io(wire):
    for origin in (
        "https://127.0.0.1:19353",
        "http://localhost:19353",
        "http://127.0.0.2:19353",
        "http://127.0.0.1:19354",
        "http://[::1]:19353",
        "http://2130706433:19353",
        "http://127.0.0.1@elsewhere.invalid",
        "http://user@127.0.0.1:19353",
    ):
        with pytest.raises(ValueError):
            LoopbackWeMM(endpoint=origin + "/v1/embeddings")
    for suffix in ("?token=x", "#fragment", "/", "\n"):
        with pytest.raises(ValueError):
            LoopbackWeMM(endpoint="http://127.0.0.1:19353/v1/embeddings" + suffix)
    for key in ("", "a\r\nx: leaked", " ", "界"):
        with pytest.raises(ValueError):
            LoopbackWeMM(api_key=key)
    for dimensions in (True, 0, 8193):
        with pytest.raises(ValueError):
            LoopbackWeMM(dimensions=dimensions)
    client = LoopbackWeMM()
    with pytest.raises(ValueError):
        client.embed(b"abc", mime_type='image/png","url":"http://example.invalid')
    with pytest.raises(ValueError):
        client.embed_query(" ")
    assert not wire.calls


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 401, 503])
def test_never_redirect_or_retry(wire, status):
    wire.respond(b"private", status, b"Location: http://elsewhere.invalid/\r\n")
    with pytest.raises(LocalEngineError, match="^wemm_http_failure$"):
        LoopbackWeMM(api_key="synthetic").embed_query("secret")
    assert wire.closed and len(wire.calls) == 1


@pytest.mark.parametrize(
    "bad",
    [
        b'{"data":[],"data":[{"embedding":[1,2],"index":0}]}',
        b"\xff",
        b"not JSON",
        [],
        {},
        {"data": []},
        {**payload([1, 2]), "model": "other"},
        {"data": [{"embedding": [1, 2]}]},
        {"data": [{"embedding": [1, 2], "index": False}]},
        {"data": [{"embedding": [1, 2], "index": 1}]},
        {"data": payload([1, 2])["data"] * 2},
        payload([1]),
        payload([0, 0]),
        payload(["1", 2]),
        payload([True, 1]),
        payload([float("nan"), 2]),
        payload([float("inf"), 1]),
        payload([10**400, 1]),
    ],
)
def test_reject_bad_response(wire, bad):
    wire.respond(bad)
    with pytest.raises(LocalEngineError, match="^wemm_invalid_(response|vector)$"):
        LoopbackWeMM(dimensions=2).embed_query("q")
    assert wire.closed


def test_response_bounds_and_timeout(wire, monkeypatch):
    client = LoopbackWeMM(dimensions=2)
    wire.respond(b" " * (256 * 1024 + 1))
    with pytest.raises(LocalEngineError, match="^wemm_response_limit$"):
        client.embed_query("q")
    wire.respond(payload([1, 2]), missing=4)
    with pytest.raises(LocalEngineError, match="^wemm_incomplete_response$"):
        client.embed_query("q")

    def fail(*args):
        raise TimeoutError("private")

    monkeypatch.setattr(wire, "makefile", fail)
    with pytest.raises(LocalEngineError, match="^wemm_timeout$"):
        client.embed_query("q")
    assert wire.closed


@MAC
def test_peak_rss_and_exact_byte_count(tmp_path):
    # A fresh interpreter counts imports. Discard encoded chunks at the mock
    # socket, otherwise the test itself would accumulate a second image.
    path = tmp_path / "sparse"
    with path.open("wb") as out:
        out.truncate(80 * MIB)
        out.seek(-1, 2)
        out.write(b"!")
    counter = """
import json, sys
size = 0
for chunk in iter(lambda: sys.stdin.buffer.read(16384), b''):
    size += len(chunk)
    last = chunk[-1]
print(json.dumps(dict(start_ms=0, end_ms=1, speaker="", text=f"{size}/{last}")))
"""
    probe = """
import io, resource, socket, sys
from shilu_parsers.local_engines import CommandASR, LoopbackWeMM
class Sink:
    sent = 0
    def sendall(self, data):
        assert len(data) <= 65536
        self.sent += len(data)
    def makefile(self, mode):
        return io.BytesIO(b'HTTP/1.0 200 OK\\r\\n\\r\\n{"data":[{"index":0,"embedding":[2]}]}')
    def setsockopt(self, *args):
        pass
    def close(self):
        pass

def forbidden(*args):
    raise AssertionError("unexpected network")
socket.socket.connect = socket.getaddrinfo = forbidden
sink = Sink()
socket.create_connection = lambda *args: sink
with open(sys.argv[1], "rb") as stream:
    result = CommandASR([sys.executable, "-I", "-B", "-S", "-c", sys.argv[2]]).transcribe(stream)
assert result[0].text == f"{80 << 20}/33"
assert LoopbackWeMM(dimensions=1).embed(b'x' * (24 << 20)) == (1.0,)
assert (32 << 20) < sink.sent < (32 << 20) + 1024
print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
"""
    peak = int(
        subprocess.check_output(
            [sys.executable, "-B", "-S", "-c", probe, str(path), counter],
            env={
                "PYTHONPATH": str(Path(__file__).parents[1] / "src"),
                "PATH": os.defpath,
            },
            timeout=30,
        )
    )
    print(f"ASR + WeMM peak RSS {peak / MIB:.2f} MiB")
    assert peak <= 64 * MIB
