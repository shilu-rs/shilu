#!/usr/bin/env python3
"""Ten deterministic decision checks. No network, model or existing store."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def benchmark(binary, root):
    # Simplest shared AGENTS.md model: one current line per key, last note wins.
    # Withdrawals and erasure clear that line. No history or provenance.
    rules = root / "AGENTS.md"
    rules.touch()

    def current():
        return dict(line.split(": ", 1) for line in rules.read_text().splitlines())

    def overwrite(key, value):
        lines = current()
        if value is None:
            lines.pop(key, None)
        else:
            lines[key] = value
        rules.write_text("".join(f"{k}: {v}\n" for k, v in lines.items()))

    def run(*args, stdin=""):
        return subprocess.check_output(
            [binary, "--db", "trial.db", "--trust", "trust", *args],
            cwd=root, input=stdin, encoding="utf-8", timeout=10,
        )

    def rpc(tool, fields, write=False):
        # A new stdio client on each turn models handoff without shared chat context.
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": tool, "arguments": fields}}
        flags = ["--allow-write"] if write else []
        reply = run("serve", "--stdio", *flags, stdin=json.dumps(request) + "\n")
        return json.loads(reply)["result"]["structuredContent"]

    policy = {"scope": "engineering", "subject": "tenants"}
    main = "cleanup"

    def decide(text, when, key=main, **fields):
        receipt = rpc("remember", dict(policy, key=key, text=text, valid_at=when, **fields), True)
        overwrite(key, None if fields.get("op") == "RETIRE" else text)
        return receipt

    results = []

    def check(question, expected, key=main, **times):
        state = rpc("resolve", dict(policy, key=key, **{"valid_at": 30, **times}))
        quotes = [e["text"] for e in state["evidence"]]
        if state["unknown_after_erasure"] and not quotes and not state["conflict"]:
            answer = "unknown_after_erasure"
        elif state["conflict"] and not state["unknown_after_erasure"]:
            answer = "conflict: " + " + ".join(sorted(quotes))
        elif not quotes and state["reason"] == "no_evidence":
            answer = "no_evidence"
        elif len(quotes) == 1 and not state["reason"] and not state["unknown_after_erasure"]:
            answer = quotes[0]
        else:
            answer = "unexpected state"
        results.append((question, expected, current().get(key, "no_evidence"), answer))

    run("init")
    proposal = "Propose purge"
    run("clip", proposal)
    overwrite(main, proposal)
    check("Does a proposal count as approval?", "no_evidence")
    a = decide("A: purge", 10)
    check("What does a fresh client see?", "A: purge")
    run("clip", "Suggest keeping all rows")
    overwrite(main, "Suggest keeping all rows")
    check("Can a later suggestion override A?", "A: purge")
    decide("Withdraw A", 20, op="RETIRE", target=a["action"])
    check("Is A still active after RETIRE?", "no_evidence")
    b = decide("B: archive", 20)
    check("Which replacement is active?", "B: archive")
    check("What applied at time 15?", "A: purge", valid_at=15)
    check("What was known at A about time 30?", "A: purge", known_at=a["committed_s"])
    tag = b["logical"]
    plan = run("forget", "--logical", tag).split("plan=")[1].strip()
    run("forget", "--logical", tag, "--expected", plan)
    overwrite(main, None)
    run("index", "--rebuild")
    check("After erasing B and rebuilding, does A return?", "unknown_after_erasure")
    decide("East", 10, "region")
    decide("West", 20, "region")
    check("Are both disputed regions visible?", "conflict: East + West", "region")
    check("Was a retry limit ever agreed?", "no_evidence", "retry")
    run("verify")
    print("| # | Question | Expected | Markdown overwrite | Shilu | Result |")
    print("|--:|:--|:--|:--|:--|:--|")
    for i, (question, expected, flat, actual) in enumerate(results, 1):
        verdict = "PASS" if actual == expected else "FAIL"
        print(f"| {i} | {question} | {expected} | {flat} | {actual} | {verdict} |")
    score = sum(a == e for _, e, _, a in results)
    baseline = sum(f == e for _, e, f, _ in results)
    print(f"\nShilu {score}/10 · Markdown overwrite {baseline}/10")
    if len(results) != 10 or score != 10:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    with tempfile.TemporaryDirectory(prefix="shilu-litmus-") as tmp:
        benchmark(parser.parse_args().binary.expanduser().resolve(strict=True), Path(tmp))
