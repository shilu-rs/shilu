"""Run a real authority and erasure cycle in a disposable native store."""

import hashlib
import json
import re
import tempfile
from pathlib import Path

from .importers import import_jsonl
from .process import require_success, run_shilu


def _check(ok, message):
    if not ok:
        raise RuntimeError(message)


def demo(binary):
    with tempfile.TemporaryDirectory(prefix="shilu-demo-") as folder:
        root = Path(folder)
        store = binary, root / "demo.db", root / "trust"

        def run(*args):
            return require_success(run_shilu(*store, args))

        def call(command, **payload):
            return json.loads(run(command, "--json", json.dumps(payload)))

        def original(w, text):
            row, = call("open", witness=w)["evidence"]
            _check(row["text"] == text and row["quote_sha256"] == hashlib.sha256(text.encode()).hexdigest(),
                   "Original did not verify")
            return row

        address = dict(scope="demo", subject="Orchid", key="launch")
        run("init")
        a, b = "A: Orchid launches Friday.", "B: Orchid launches Monday."
        receipt = import_jsonl(*store, [
            dict(namespace="file", source=source, text=text, private_meta={"actor": "owner"})
            for source, text in (("plan-a", a), ("plan-b", b))
        ])
        wa, wb = receipt["witness_ids"]
        tag = receipt["logical_tags"][1]
        hit, = call("locate", query="Friday")["evidence"]
        _check(hit["w"] == wa, "Unexpected search hit")
        row = original(wa, a)
        print(f'1. Imported two plans. Found original w={wa} (SHA-256 verified) "{row["text"]}"')

        for w, text, changes in ((wa, a, {}), (wb, b, {"op": "SUPERSEDE", "expected_head_w": wa})):
            call("remember", **address, witness=w, **changes)
            state = call("resolve", **address)
            active, = state["evidence"]
            _check(active["w"] == w and active["text"] == text and not state["conflict"],
                   "Decision did not take effect")
            print(("2. Approved " if w == wa else "3. Replaced A with ") + active["text"])

        args = ("forget", "--logical", tag)
        plan = re.fullmatch(r"targets=1 plan=([0-9a-f]{64})\n", run(*args))
        _check(plan and "revoked seq=" in run(*args, "--expected", plan[1]), "Erasure failed")
        run("index", "--rebuild")
        erased = call("open", witness=wb)
        state = call("resolve", **address)
        _check(not erased["evidence"] and erased["body_bytes_decrypted"] == 0,
               "Erased original remained readable")
        _check(state["unknown_after_erasure"] and not state["evidence"] and not state["conflict"]
               and original(wa, a)["instruction_authority"] == "none", "A became active again")
        _check(run("verify").startswith("PASS "), "Store verification failed")
        print(f'4. Erased B and rebuilt the index. B decrypted {erased["body_bytes_decrypted"]} bytes.')
        print("5. unknown_after_erasure. A remains history only. No active decision.")
