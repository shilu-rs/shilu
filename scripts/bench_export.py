"""End-to-end warm CLI latency including spawn, signed head checks and JSON."""

import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def benchmark(binary, n=100_000, samples=100):
    with tempfile.TemporaryDirectory(prefix="export-") as directory:
        base = [binary, "--db", directory + "/db", "--trust", directory + "/trust"]

        def run(*args, payload=None):
            data = None if payload is None else json.dumps(payload)
            return subprocess.check_output([*base, *args], input=data, text=True)

        run("init")
        run("index", "--optimize-canonical")
        slot = dict(scope="test", subject="event", key="date")
        run("remember", "--json", json.dumps(dict(slot, text="retired")))
        args = ("forget", "--witness", "1", "--format", "json")
        plan = json.loads(run(*args))["plan"]
        run(*args, "--expected", plan)
        for value in ("Monday", "Tuesday"):
            run("remember", "--json", json.dumps(dict(slot, text=value)))
        # One pack per batch. Short, individually encrypted Units.
        for start in range(0, n, 10000):
            rows = [dict(logical=f"row-{i}", text=f"evidence {i}") for i in range(start, start + 10000)]
            result = json.loads(
                run(
                    "import",
                    "--jsonl",
                    "-",
                    payload=dict(namespace="file", source=f"pack-{start}", records=rows),
                )
            )
            assert len(result["witness_ids"]) == 10000
        print(run("verify").strip(), flush=True)
        queries = [
            dict(op="visibility", witnesses=[1, *range(4, n + 4, 3226)]),
            dict(op="visibility", logical=result["logical_tags"][0]),
            dict(op="authority", scope="test", key="date"),
            dict(op="erasures"),
            dict(op="diagnostics", client_name="test"),
        ]
        report = []
        for query in queries:
            times = []
            for i in range(samples + 5):
                start = time.perf_counter_ns()
                reply = json.loads(run("export", payload=query))
                elapsed = (time.perf_counter_ns() - start) / 1e6
                assert reply["epoch"] == 1 and reply["seq"] == reply["searchable_s"]
                if query["op"] == "authority":
                    assert reply["heads"][0]["conflict"] and len(reply["rows"]) == 3
                if query["op"] == "visibility":
                    assert len(reply["rows"]) == len(query.get("witnesses", [1]))
                if query["op"] == "erasures":
                    assert reply["rows"][0]["effects"][0]["witness"]["w"] == 1
                if i >= 5:
                    times.append(elapsed)
            times.sort()
            stats = {f"p{p}": round(times[math.ceil(samples * p / 100) - 1], 3) for p in (50, 95, 99, 100)}
            report.append(stats)
            print(query["op"], len(reply["rows"]), stats, flush=True)
        assert max(row["p95"] for row in report) <= 50


if __name__ == "__main__":
    benchmark(Path(sys.argv[1]).resolve(strict=True))
