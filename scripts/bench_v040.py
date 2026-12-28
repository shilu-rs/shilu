#!/usr/bin/env python3
"""Disposable v0.4 benchmark. Timings are wall milliseconds, including transport.

Use a release build. Cold means a new process, without flushing OS caches.
Rebuild probes use independent CLI reads so a long-lived MCP session cannot
hold a lock. Compare the slowest overlapping read to the idle CLI median.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


def ms(start):
    return (time.perf_counter_ns() - start) / 1e6


def summary(samples):
    return dict(n=len(samples), median=round(statistics.median(samples), 3),
                p95=round(sorted(samples)[math.ceil(.95 * len(samples)) - 1], 3),
                max=round(max(samples), 3))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def benchmark(binary, scale, root):
    env = dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), str(root))
    cli = [str(binary), "--db", "canonical.db", "--trust", "trust"]
    options = dict(cwd=root, env=env, encoding="utf-8")
    results = {}

    def run(*args):
        start = time.perf_counter_ns()
        p = subprocess.run([*cli, *args], capture_output=True, timeout=600, **options)
        elapsed = ms(start)
        require(p.returncode == 0, f"{args[0]}: {p.stderr}")
        return p.stdout, elapsed

    def once(key, *args):
        out, elapsed = run(*args)
        results[key] = round(elapsed, 3)
        return out

    run("init")
    notes = root / "notes"
    notes.mkdir()
    for i in range(300):
        (notes / f"{i:03}.md").write_text(f"Travel ledger entry {i}.\n", encoding="utf-8")
    receipt = json.loads(once("import_dir_300", "import", "--dir", "notes"))
    require(receipt["inserted"] == 300, "unexpected directory count")
    queries = dict(rare="Juniper", crowded="bulletin", cjk="東京会議", multilingual="café")
    with (root / "records.jsonl").open("w", encoding="utf-8") as stream:
        for i in range(scale):
            extra = " Juniper" if i == 0 else ""
            if i % 97 == 0:
                extra += " 東京会議 café München 서울"
            row = dict(namespace="file", source=f"doc-{i}", text=f"bulletin {i}{extra}",
                       observed_us=1700000000000000 + i)
            print(json.dumps(row, ensure_ascii=False), file=stream)
    receipt = json.loads(once("import_jsonl", "import", "--jsonl", "records.jsonl"))
    require(receipt["inserted"] == scale, "unexpected JSONL count")
    w = receipt["witness_ids"][0]
    tag = receipt["logical_tags"][-1]
    address = dict(scope="team", subject="travel", key="route")
    run("remember", "--json", json.dumps(dict(address, witness=w)))
    water = json.loads(once("waterline", "waterline", "--format", "json"))
    require(water["visible_units"] == scale + 300, "unexpected waterline")
    results["cold_cli_version"] = summary([run("--version")[1] for _ in range(10)])

    with subprocess.Popen([*cli, "serve", "--stdio"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, **options) as proc:
        def rpc(method, **params):
            msg = dict(jsonrpc="2.0", method=method, id=1, params=params)
            start = time.perf_counter_ns()
            print(json.dumps(msg), file=proc.stdin, flush=True)
            reply = json.loads(proc.stdout.readline())
            elapsed = ms(start)
            require("result" in reply and reply["id"] == 1, str(reply))
            return reply["result"], elapsed

        rpc("initialize", protocolVersion="2025-06-18", capabilities={},
            clientInfo=dict(name="benchmark", version="1"))
        print('{"jsonrpc":"2.0","method":"notifications/initialized"}', file=proc.stdin, flush=True)
        cases = {f"locate_{kind}": ("locate", dict(query=q)) for kind, q in queries.items()}
        cases.update(open=("open", dict(witness=w)), resolve=("resolve", address),
                     collect=("collect", dict(query=queries["rare"])))
        for case, (name, args) in cases.items():
            samples = []
            for _ in range(21):
                reply, elapsed = rpc("tools/call", name=name, arguments=args)
                frame = reply.get("structuredContent") or json.loads(reply["content"][0]["text"])
                require(frame["evidence"], f"{case} yielded no evidence: {frame}")
                samples.append(elapsed)
            results[f"mcp_{case}"] = summary(samples[1:])
        proc.stdin.close()
        require(proc.wait(timeout=10) == 0, "MCP exit")

    def probe():
        out, elapsed = run("locate", queries["rare"])
        require(json.loads(out)["evidence"][0]["w"] == w, "incorrect concurrent result")
        return elapsed

    idle = [probe() for _ in range(5)]
    results["cli_locate_idle"] = summary(idle)
    overlap = []
    with ThreadPoolExecutor(max_workers=1) as pool:
        rebuild = pool.submit(run, "index", "--rebuild")
        while not rebuild.done():
            overlap.append(probe())
        results["rebuild_with_reads"] = round(rebuild.result()[1], 3)
    require(overlap, "no concurrent sample")
    results["cli_locate_during_rebuild"] = summary(overlap)
    results["read_stall_over_idle"] = round(max(overlap) - statistics.median(idle), 3)
    plan = once("forget_preview", "forget", "--logical", tag).strip().split("plan=")[1]
    out = once("forget_confirm", "forget", "--logical", tag, "--expected", plan)
    require("revoked seq=" in out, "forget failed")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--scale", type=int, default=10000)
    args = parser.parse_args()
    if args.scale < 1:
        parser.error("scale must be positive")
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="shilu_bench_") as tmp:
        results = benchmark(binary, args.scale, Path(tmp))
    print(json.dumps(dict(binary_sha256=digest, scale=args.scale, ms=results), indent=2))


if __name__ == "__main__":
    main()
