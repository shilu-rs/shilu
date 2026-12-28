#!/usr/bin/env python3
"""Fill pending Shilu vectors using an explicitly started loopback encoder."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
import json
import math
from pathlib import Path
import subprocess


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


def read_text(run, row):
    # Reassemble slices as bytes and allow short reads at UTF-8 boundaries.
    raw = bytearray()
    witness = row["witness_id"]
    while len(raw) < row["length"]:
        size = min(768, row["length"] - len(raw))
        frame = json.loads(run("open", str(witness), "--offset", str(len(raw)),
                               "--length", str(size)))
        if frame["revocation_epoch"] != row["revocation_epoch"] or not frame["evidence"]:
            raise ValueError("Evidence changed or unavailable, rerun pending scan")
        part, = frame["evidence"]
        chunk = part["text"].encode() if "text" in part else bytes.fromhex(part["bytes_hex"])
        if (part["w"] != witness or part["offset"] != len(raw) or not 0 < len(chunk) <= size
                or part.get("length", len(chunk)) != len(chunk)
                or part["total_bytes"] != row["length"]):
            raise ValueError("Invalid witness range")
        raw.extend(chunk)
    if not raw or sha256(raw).hexdigest() != part["quote_sha256"]:
        raise ValueError("Incomplete witness")
    return raw.decode()


def fill(run, profile, model, port, batch_size):
    flags = ["--vector-profile", profile]
    pending = run("index", "--pending-vectors", *flags).splitlines()
    for start in range(0, len(pending), batch_size):
        batch = [json.loads(line) for line in pending[start:start + batch_size]]
        texts = [read_text(run, row) for row in batch]
        vectors = request_vectors(texts, model, port)
        feed = "".join(json.dumps({"witness_id": row["witness_id"], "vector": vec}) + "\n"
                       for row, vec in zip(batch, vectors, strict=True))
        print(run("index", "--vectors", "-", *flags, data=feed), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shilu", default="shilu")
    parser.add_argument("--db", type=Path, default=Path.home() / ".shilu/canonical.db")
    parser.add_argument("--trust", type=Path, default=Path.home() / ".shilu/trust")
    parser.add_argument("--allow", default="file,clip")
    parser.add_argument("--vector-profile", required=True)
    parser.add_argument("--dtype", choices=["bf16", "fp8"], default="bf16")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--batch-size", type=int, choices=range(1, 17), default=4)
    args = parser.parse_args()

    def run(*argv, data=""):
        cmd = [args.shilu, "--db", args.db.expanduser(), "--trust", args.trust.expanduser(),
               "--allow", args.allow, *argv]
        return subprocess.run(cmd, input=data, stdout=subprocess.PIPE,
                              check=True, encoding="utf-8").stdout

    fill(run, args.vector_profile, "wemm-omni-3b-" + args.dtype, args.port, args.batch_size)


if __name__ == "__main__":
    main()
