"""Offline contract tests."""
from contextlib import contextmanager
from http.server import HTTPServer
from threading import Thread
import unittest
from unittest.mock import Mock

import server
import shilu_embed as bridge

MODEL = "wemm-omni-3b-bf16"
VECTOR = [1.0] + [0.0] * 2047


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


if __name__ == "__main__":
    unittest.main()
