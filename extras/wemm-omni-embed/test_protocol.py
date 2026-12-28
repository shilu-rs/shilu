"""Offline contract tests. Optionally pass the Shilu binary for a real store test."""
from contextlib import contextmanager
from hashlib import sha256
from http.server import HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from unittest.mock import Mock, patch

import server
import shilu_embed as bridge

MODEL = "wemm-omni-3b-bf16"
VECTOR = [1.0] + [0.0] * 2047
BINARY = None


@contextmanager
def encoder():
    with HTTPServer(("127.0.0.1", 0), server.Handler) as http:
        http.model = MODEL
        http.encode = Mock(return_value=VECTOR)
        thread = Thread(target=http.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield http
        finally:
            http.shutdown()
            thread.join()


class Protocol(unittest.TestCase):
    def test_loopback(self):
        with encoder() as http:
            self.assertEqual(bridge.request_vectors(["one", "二"], MODEL, http.server_port),
                             [VECTOR, VECTOR])
            for items, model in [([], MODEL), ([""], MODEL), (["x"], "unknown"),
                                 ([{"image": "untrusted"}], MODEL), (["x"] * 17, MODEL)]:
                with self.assertRaisesRegex(ValueError, "HTTP 400"):
                    bridge.request_vectors(items, model, http.server_port)
            self.assertEqual(http.encode.call_count, 2)

    def test_invalid_vectors(self):
        with encoder() as http:
            for vector in ([0.0] * 2048, [1], [float("nan")] * 2048):
                http.encode.return_value = vector
                with self.assertRaises(ValueError):
                    bridge.request_vectors(["one"], MODEL, http.server_port)

    def test_bridge(self):
        note = "雪"
        row = {"witness_id": 7, "length": 3, "revocation_epoch": 0}
        part = {"w": 7, "text": note, "total_bytes": 3, "offset": 0,
                "quote_sha256": sha256(note.encode()).hexdigest()}
        frame = {"revocation_epoch": 0, "evidence": [part]}
        run = Mock(side_effect=[json.dumps(row), json.dumps(frame), ""])
        with patch.object(bridge, "request_vectors", return_value=[VECTOR]) as encode:
            bridge.fill(run, "test", MODEL, 1234, 1)
            encode.assert_called_once_with([note], MODEL, 1234)
        self.assertEqual(run.call_args_list[0].args,
                         ("index", "--pending-vectors", "--vector-profile", "test"))
        self.assertEqual(run.call_args.args, ("index", "--vectors", "-", "--vector-profile", "test"))
        self.assertEqual(json.loads(run.call_args.kwargs["data"]), {"witness_id": 7, "vector": VECTOR})
        frame["revocation_epoch"] = 1
        with self.assertRaises(ValueError):
            bridge.read_text(Mock(return_value=json.dumps(frame)), row)

    def test_store(self):
        if not BINARY:
            self.skipTest("Pass a Shilu binary to exercise CLI round trips")
        with tempfile.TemporaryDirectory() as tmp, encoder() as http:
            flags = ["--db", str(Path(tmp) / "db"), "--trust", str(Path(tmp) / "trust")]
            cmd = [BINARY, *flags]
            note = "a" * 767 + "雪" * 1000
            subprocess.check_output([*cmd, "init"])
            subprocess.check_output([*cmd, "clip", note])
            args = [sys.executable, bridge.__file__, "--shilu", BINARY, *flags,
                    "--port", str(http.server_port), "--vector-profile", "test"]
            receipt = json.loads(subprocess.check_output(args, timeout=30))
            self.assertEqual(receipt["inserted"], 1)
            self.assertEqual(subprocess.check_output(args, timeout=30), b"")
            http.encode.assert_called_once_with(text=note)


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        BINARY = str(Path(sys.argv.pop(1)).resolve(strict=True))
    unittest.main()
