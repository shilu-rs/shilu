#!/usr/bin/env python3
"""Client for an explicitly started loopback encoder."""
from http.client import HTTPConnection
import json
import math


def request_vectors(texts, model, port):
    conn = HTTPConnection("127.0.0.1", port, timeout=180)
    try:
        body = json.dumps({"input": texts, "model": model}).encode()
        conn.request("POST", "/v1/embeddings", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"Embedding server returned HTTP {response.status}")
        reply = json.loads(response.read(4 * 1024 * 1024))
    finally:
        conn.close()
    rows = reply["data"]
    if reply["model"] != model or len(rows) != len(texts):
        raise ValueError("Mismatched model or batch size")
    vectors = []
    for i, row in enumerate(sorted(rows, key=lambda r: r["index"])):
        vec = row["embedding"]
        if (row["index"] != i or not isinstance(vec, list) or len(vec) != 2048
                or not all(type(x) in (int, float) and math.isfinite(x) for x in vec)
                or not any(vec)):
            raise ValueError("Invalid embedding response")
        vectors.append(vec)
    return vectors
