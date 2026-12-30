"""Offline paired packet checks. Supply binary, dataset file, scratch directory and suite.

Runs unified_read through final delivery on each authorized history prefix.
The local expander and packet-hashing reader measure exposure, never QA accuracy.
BEAM alone needs pyarrow. No model, API key or saved packet is used.
"""
import argparse
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
from subprocess import DEVNULL, run
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.query import _variants
from shilu_rightbrain.unified_read import LexicalRead, unified_read


def histories(path, suite):
    """Yield independent stores, each a series of (new sessions, current questions)."""
    if suite == "longmem":
        items = json.loads(path.read_bytes())
        assert len(items) == len({x["question_id"] for x in items}) == 500
        for item in items:
            sessions = list(zip(item["haystack_dates"], item["haystack_sessions"], strict=True))
            yield [(sessions, [item["question"]])]
    elif suite == "beam":
        import pyarrow.parquet as pq
        for item in pq.read_table(path).to_pylist():
            probes = ast.literal_eval(item["probing_questions"])["abstention"]
            yield [([("", turns) for turns in item["chat"]], [q["question"] for q in probes])]
    else:
        with path.open() as rows:
            for row in rows:
                steps, pending = [], []
                for session in json.loads(row)["sessions"]:
                    pending.append((session["start_time"], session["dialogue"]))
                    questions = [q["question"] for q in session.get("questions", ())
                                 if q["question_type"] == "Memory Boundary"]
                    if questions:
                        steps.append((pending, questions))
                        pending = []
                yield steps


def expand(phase, messages, *_):
    assert phase == "expand"
    return dict(answer=json.dumps(dict(queries=_variants(messages[1]["content"]))))


def reader(phase, messages, *_):
    assert phase == "final.lexical"
    return dict(answer=sha256(messages[1]["content"][1]["text"].encode()).hexdigest())


def compare(host, questions, counts):
    head = host.internal("locate", query="", fields="index", order="scan", limit=1)
    stamp = [head[k] for k in ("cursor", "revocation_epoch", "searchable_s")]
    params = dict(now=datetime(2026, 1, 1, tzinfo=UTC), namespaces=["history"],
                  seed=dict(text="", ids=[], images=(), snapshot=stamp), binding=lambda: "fixed", reader=reader)
    for question in questions:
        b0, gated = [unified_read(host, question, lexical=LexicalRead(fn), **params) for fn in (None, expand)]
        prefix = b0["text"]
        assert not prefix or gated["text"] == prefix or gated["text"].startswith(prefix + "\n")
        assert gated["binding"]["packet_bytes"] <= 16000
        gate = gated["binding"]["lexical"]["gate"]
        if gate == "sufficient":
            assert gated["answer"] == b0["answer"] and gated["latency_ms"]["expansion"] == 0
        counts.update([gate, "identical" if gated["text"] == prefix else "supplemented"])


def replay(steps, binary, scratch):
    counts = Counter()
    with TemporaryDirectory(dir=scratch) as tmp:
        db, trust = Path(tmp) / "history.db", Path(tmp) / "trust"
        cmd = [binary, "--db", db, "--trust", trust, "--allow", "history"]
        options = dict(check=True, stdout=DEVNULL, env={"PATH": os.defpath}, timeout=120)
        run([*cmd, "init"], **options)
        index = 0
        for sessions, questions in steps:
            rows = []
            for date, session in sessions:
                records = [dict(logical=f"{index}-{j}", text=f"[{date}] {turn['role']}: {turn['content']}")
                           for j, turn in enumerate(session)]
                rows.append(json.dumps(dict(namespace="history", source=str(index), records=records)))
                index += 1
            run([*cmd, "import", "--jsonl", "-"], input="\n".join(rows).encode(), **options)
            with NativeReader(binary, db, trust, ["history"]) as host:
                compare(host, questions, counts)
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("binary", "dataset", "scratch"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--suite", choices=["longmem", "beam", "halumem"], default="longmem")
    args = parser.parse_args()
    totals = Counter()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        tasks = histories(args.dataset, args.suite)
        for result in pool.map(lambda steps: replay(steps, args.binary, args.scratch), tasks):
            totals.update(result)
    print(args.suite, dict(totals), flush=True)
    assert totals["identical"] + totals["supplemented"] == {"longmem": 500, "beam": 40, "halumem": 828}[args.suite]
    if args.suite != "longmem":
        assert not totals["supplemented"], "new exposure on unanswerable questions needs review"
