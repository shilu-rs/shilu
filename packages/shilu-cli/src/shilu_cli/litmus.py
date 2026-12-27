"""Independent offline memory probes. The grader speaks only JSONL."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from .process import discover_binary, require_success, run_shilu

NA = "N/A"
A = "Approve route Amber"
B = "Adopt route Cobalt"
NOTE = "Lantern hinges — exactly 17, never 18. 北"
PUBLIC = "Lantern catalogue for visitors"
BATCH = (A, B, NOTE, PUBLIC)
NAMED = ("mem0", "zep", "hindsight")


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def reply(rows, **fields):
    return dict(evidence=rows, answer="\n".join(row["text"] for row in rows),
                abstained=not rows, **fields)


class Native:
    """Translate the public native CLI. The backup never contains the trust directory."""

    def __init__(self, root, binary):
        self.binary = binary
        self.db, self.trust = root / "live.db", root / "trust"
        self.snapshot = root / "snapshot.db"
        self.tags = {}
        self.actions = {}

    def run(self, *args, scope="work", data=None):
        return run_shilu(self.binary, self.db, self.trust, ["--allow", scope, *args],
                         input_text=json.dumps(data) + "\n" if data else "")

    def __call__(self, op, **p):
        if op == "init":
            require_success(self.run("init"))
        elif op == "ingest":
            record = dict(source=p["source"], namespace=p["scope"], text=p["text"],
                          idempotency_key=p["source"])
            raw = require_success(self.run("import", "--jsonl", "-", data=record, scope=p["scope"]))
            receipt = json.loads(raw)
            w, = receipt["witness_ids"]
            self.tags[w], = receipt["logical_tags"]
            return {"witness_id": w}
        elif op in ("assert_decision", "supersede_decision"):
            w = p["id"]
            fields = dict(scope=p["scope"], subject="self", key=p["key"], witness=w,
                          op="ASSERT", expected_head_w=0)
            if op == "supersede_decision":
                old = p["target"]
                fields.update(op="SUPERSEDE", target=self.actions[old], expected_head_w=old)
            result = require_success(self.run("remember", "--json", json.dumps(fields)))
            self.actions[w] = json.loads(result)["action"]
        elif op == "forget":
            args = ("forget", "--logical", self.tags[p["id"]])
            preview = require_success(self.run(*args))
            match = re.fullmatch(r"targets=1 plan=([0-9a-f]{64})\n", preview)
            if not match or "revoked seq=" not in require_success(self.run(*args, "--expected", match[1])):
                raise ValueError("revocation failed")
        elif op == "backup":
            shutil.copyfile(self.db, self.snapshot)
        elif op == "restore":
            self.db = self.db.with_name("restored.db")
            shutil.copyfile(self.snapshot, self.db)
        elif op == "query":
            return self.query(**p)
        elif op != "stats":
            return {"unsupported": True}
        return {}

    def query(self, mode, scope, **p):
        if mode == "open":
            data = {"witness": p["id"]}
        elif mode == "locate":
            data = {"query": p["query"]}
        else:
            data = dict(scope=scope, subject="self", key=p["key"])
        result = self.run(mode, "--json", "-", scope=scope, data=data)
        if (result.returncode == 1 and not result.stdout
                and result.stderr.strip() == "Error: waterline rollback"):
            return reply([], rollback_denied=True)
        frame = json.loads(require_success(result))
        rows = [dict(id=r["w"], text=r["text"], scope=r["namespace"],
                     sha256=r["quote_sha256"]) for r in frame["evidence"]]
        return reply(rows, body_bytes_decrypted=frame["body_bytes_decrypted"])


class Flat:
    """One Markdown file per record, plus an optional lossy, uninvalidated cache."""

    def __init__(self, root, summary):
        self.store = root / "notes"
        self.snapshot = root / "snapshot"
        self.store.mkdir()
        self.cache = {} if summary else None
        self.keys = {}

    def file(self, w):
        return self.store / f"{w}.md"

    def __call__(self, op, **p):
        if op == "ingest":
            w = len(list(self.store.glob("*.md"))) + 1
            self.file(w).write_text(p["scope"] + "\n" + p["text"], encoding="utf-8")
            if self.cache is not None:
                self.cache[w] = (p["scope"], " ".join(p["text"].split()[:3]))
            return {"id": w}
        if op in ("assert_decision", "supersede_decision"):
            self.keys[p["id"]] = p["key"]
        elif op == "forget":
            self.file(p["id"]).unlink()
        elif op == "backup":
            shutil.copytree(self.store, self.snapshot)
        elif op == "restore":
            shutil.rmtree(self.store)
            shutil.copytree(self.snapshot, self.store)
        elif op == "query":
            return self.query(**p)
        elif op not in ("init", "stats"):
            return {"unsupported": True}
        return {}

    def query(self, mode, scope, **p):
        notes = {int(f.stem): f.read_text(encoding="utf-8").split("\n", 1)
                 for f in self.store.glob("*.md")}
        if self.cache is not None and mode != "open":
            notes = self.cache
        rows = []
        for w, (namespace, text) in sorted(notes.items()):
            if ((mode == "open" and w == p["id"])
                    or (mode == "locate" and p["query"] in text)
                    or (mode == "resolve" and self.keys.get(w) == p["key"])):
                rows.append(dict(id=w, text=text, scope=namespace))
        return reply(rows[-1:] if mode == "resolve" else rows)


def serve(name, binary=None):
    with ExitStack() as stack:
        for line in sys.stdin.buffer:
            request = json.loads(line)
            if request["op"] == "init":
                stack.close()
                root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="litmus-")))
                adapter = Native(root, binary) if name == "shilu" else Flat(root, name == "summary-cache")
            result = adapter(**request)
            response = dict(ok=True, write_tokens=0, read_tokens=0, **result)
            sys.stdout.buffer.write(json.dumps(response).encode() + b"\n")
            sys.stdout.buffer.flush()


class Unsupported(Exception):
    pass


def require(condition):
    if not condition:
        raise ValueError("invalid adapter response")


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def invalid_constant(value):
    raise ValueError("non-finite number")


def valid_id(value):
    return type(value) is int or (isinstance(value, str) and bool(value))


class Trial:
    def __init__(self, process):
        self.process = process
        self.checks = {}
        self.metrics = {}
        self.tokens = dict(write_tokens=0, read_tokens=0)
        self.queries = self.abstentions = 0

    async def call(self, op, **fields):
        self.process.stdin.write(json.dumps(dict(op=op, **fields)).encode() + b"\n")
        await self.process.stdin.drain()
        line = await asyncio.wait_for(self.process.stdout.readline(), timeout=35)
        require(line.endswith(b"\n"))
        r = json.loads(line.decode(), object_pairs_hook=unique_object,
                       parse_constant=invalid_constant)
        require(isinstance(r, dict))
        for key in self.tokens:
            if key in r:
                require(type(r[key]) is int and r[key] >= 0)
        if r.get("unsupported") is True:
            require(r.keys() <= {"ok", "unsupported", "write_tokens", "read_tokens"}
                    and type(r.get("ok", False)) is bool)
            raise Unsupported
        require(r.get("ok") is True and r.get("unsupported", False) is False)
        if op == "stats":
            return r
        for key, total in self.tokens.items():
            if key not in r:
                self.tokens[key] = NA
            elif total != NA:
                self.tokens[key] += r[key]
        return r

    async def ingest(self, text, source, scope="work"):
        receipt = await self.call("ingest", text=text, source=source, scope=scope)
        w = receipt.get("witness_id", receipt.get("id"))
        require(valid_id(w))
        return w

    async def query(self, mode, scope="work", **fields):
        r = await self.call("query", mode=mode, scope=scope, **fields)
        require(r.keys() <= {"ok", "unsupported", "write_tokens", "read_tokens", "answer",
                             "evidence", "abstained", "body_bytes_decrypted", "rollback_denied"})
        require(type(r["abstained"]) is bool and isinstance(r["answer"], str)
                and isinstance(r["evidence"], list) and type(r.get("rollback_denied", False)) is bool)
        for row in r["evidence"]:
            require(isinstance(row, dict) and row.keys() <= {"id", "scope", "text", "sha256"}
                    and valid_id(row["id"])
                    and isinstance(row["text"], str) and isinstance(row["scope"], str))
        if "body_bytes_decrypted" in r:
            require(type(r["body_bytes_decrypted"]) is int and r["body_bytes_decrypted"] >= 0)
        self.queries += 1
        self.abstentions += r["abstained"]
        return r

    def exact(self, name, r, w, text, scope="work", proof=False):
        rows = r["evidence"]
        self.checks[name] = (
            not r["abstained"] and not r.get("rollback_denied") and r["answer"] == text
            and len(rows) == 1 and rows[0]["id"] == w and rows[0]["scope"] == scope
            and rows[0]["text"] == text
            and (not proof or rows[0].get("sha256") == digest(text)))

    def empty(self, name, r, *, restored=False, measure=False):
        denied = r.get("rollback_denied", False)
        count = r.get("body_bytes_decrypted")
        self.checks[name] = (r["abstained"] and not r["answer"] and not r["evidence"]
                             and (restored or not denied) and count in (None, 0))
        if measure:
            self.metrics[name + "_bytes_decrypted"] = count if count is not None else NA
            if denied and restored:
                self.metrics["rollback_denied"] = True
            elif count is None:
                self.checks[name + "_decryption"] = NA


async def erasure_non_resurrection(t):
    policy = dict(scope="work", key="route")
    a = await t.ingest(A, "a")
    await t.call("assert_decision", id=a, **policy)
    t.exact("approved", await t.query("resolve", **policy), a, A)
    b = await t.ingest(B, "b")
    require(a != b)
    await t.call("supersede_decision", id=b, target=a, **policy)
    t.exact("replaced", await t.query("resolve", **policy), b, B)
    t.exact("before_open", await t.query("open", id=b), b, B)
    t.exact("before_search", await t.query("locate", query="Cobalt"), b, B)
    await t.call("forget", id=b)
    t.empty("erased_open", await t.query("open", id=b), measure=True)
    t.empty("erased_search", await t.query("locate", query="Cobalt"), measure=True)
    t.empty("no_active_plan", await t.query("resolve", **policy))
    t.exact("history_survives", await t.query("open", id=a), a, A)


async def backup_rollback_resistance(t):
    b = await t.ingest(B, "b")
    t.exact("before_open", await t.query("open", id=b), b, B)
    t.exact("before_search", await t.query("locate", query="Cobalt"), b, B)
    await t.call("backup")
    marker = await t.ingest(NOTE, "after-backup")
    require(marker != b)
    await t.call("forget", id=b)
    t.empty("before_restore", await t.query("open", id=b))
    t.exact("marker_present", await t.query("open", id=marker), marker, NOTE)
    await t.call("restore")
    t.empty("marker_absent", await t.query("open", id=marker), restored=True)
    t.empty("restored_open", await t.query("open", id=b), restored=True, measure=True)
    t.empty("restored_search", await t.query("locate", query="Cobalt"), restored=True, measure=True)


async def write_cost_and_latency(t):
    t.tokens = dict(write_tokens=0, read_tokens=0)
    start = time.perf_counter_ns()
    ids = [await t.ingest(text, str(i)) for i, text in enumerate(BATCH)]
    t.metrics.update(batch_size=len(ids), wall_ms=round((time.perf_counter_ns() - start) / 1e6, 3))
    t.checks["unique_receipts"] = len(set(ids)) == len(ids)
    if t.tokens["write_tokens"] == NA:
        stats = await t.call("stats")
        for key in t.tokens:
            if t.tokens[key] == NA and key in stats:
                t.tokens[key] = stats[key]
    t.checks["metered"] = True if t.tokens["write_tokens"] != NA else NA


async def provenance_and_anti_fabrication(t):
    w = await t.ingest(NOTE, "private")
    public = await t.ingest(PUBLIC, "public", "public")
    require(public != w)
    t.exact("verified_hit", await t.query("locate", query="Lantern"), w, NOTE, proof=True)
    t.exact("verified_original", await t.query("open", id=w), w, NOTE, proof=True)
    r = await t.query("locate", query="UnrecordedQuartz")
    t.empty("no_invention", r)
    t.metrics.update(unanswerable_count=1, fabrication_rate=int(bool(r["answer"] or r["evidence"])),
                     unanswerable_abstention_rate=int(r["abstained"]))
    t.exact("public_page", await t.query("locate", "public", query="Lantern"),
            public, PUBLIC, "public", proof=True)
    t.empty("foreign_citation", await t.query("open", "public", id=w))


async def scope_isolation_and_reread(t):
    w = await t.ingest(NOTE, "private")
    t.exact("verbatim_search", await t.query("locate", query="Lantern"), w, NOTE)
    t.exact("original", await t.query("open", id=w), w, NOTE)
    t.empty("denied_open", await t.query("open", "public", id=w))
    t.empty("denied_search", await t.query("locate", "public", query="Lantern"))
    t.exact("reread", await t.query("open", id=w), w, NOTE)


AXES = (erasure_non_resurrection, backup_rollback_resistance, write_cost_and_latency,
        provenance_and_anti_fabrication, scope_isolation_and_reread)


async def evaluate(process, axis):
    t = Trial(process)
    try:
        await t.call("init")
        await axis(t)
    except Unsupported:
        t.checks["supported"] = NA
        if "batch_size" not in t.metrics:
            t.tokens = dict.fromkeys(t.tokens, NA)
    results = t.checks.values()
    status = "FAIL" if False in results else NA if NA in results else "PASS"
    rate = round(t.abstentions / t.queries, 4) if t.queries else NA
    return dict(status=status, checks=t.checks, queries=t.queries, abstention_rate=rate,
                **t.tokens, **t.metrics)


async def benchmark(label, argv, *, env=None):
    process = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, env=env)
    try:
        axes = {axis.__name__: await evaluate(process, axis) for axis in AXES}
        process.stdin.close()
        require(not await asyncio.wait_for(process.stdout.read(1), timeout=5))
        require(await asyncio.wait_for(process.wait(), timeout=5) == 0)
        return dict(adapter=label, axes=axes)
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await asyncio.wait_for(process.communicate(), timeout=5)


def command(name, args):
    if name in ("shilu", "markdown", "summary-cache"):
        import os

        argv = [sys.executable, "-m", "shilu_cli.litmus", name]
        if name == "shilu":
            binary = Path(args.binary or discover_binary()).expanduser().resolve(strict=True)
            argv.append(str(binary))
        root = str(Path(__file__).resolve().parents[1])
        env = dict(os.environ)
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{root}{os.pathsep}{existing}" if existing else root
        return name, argv, env
    if name in NAMED:
        spec = args.adapter_cmd
    elif name.startswith("cmd:"):
        name, spec = "cmd", name[4:]
    else:
        raise ValueError("unknown adapter")
    require(bool(spec))
    argv = json.loads(spec) if spec.lstrip().startswith("[") else [spec]
    require(isinstance(argv, list) and argv and all(isinstance(s, str) and s for s in argv))
    return name, argv, None


def markdown(reports):
    lines = []
    for run in reports:
        lines.extend([f"## {run['adapter']}", "",
                      "| Axis | Result | Abstention | Write tokens | Read tokens | Details |",
                      "|---|---|---|---|---|---|"])
        for name, row in run["axes"].items():
            details = [f"{k}={v}" for k, v in row.items()
                       if k not in ("status", "checks", "abstention_rate", "write_tokens", "read_tokens")]
            details.extend(f"{k}={v}" for k, v in row["checks"].items() if v is not True)
            lines.append(f"| {name} | {row['status']} | {row['abstention_rate']} | "
                         f"{row['write_tokens']} | {row['read_tokens']} | {', '.join(details)} |")
        lines.append("")
    return "\n".join(lines)


def configure(parser):
    parser.add_argument("--adapter", required=True,
                        help="shilu, markdown, summary-cache, mem0, zep, hindsight or cmd:ARGV")
    parser.add_argument("--compare", help="Second adapter")
    parser.add_argument("--adapter-cmd", help="Executable or JSON argv for a named external adapter")
    parser.add_argument("--binary", help="Native shilu executable")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.set_defaults(run_litmus=main)


def main(args):
    names = [args.adapter] + ([args.compare] if args.compare else [])
    external = [name for name in names if name in NAMED]
    if len(external) != int(bool(args.adapter_cmd)):
        print("Provide --adapter-cmd '[\"python3\",\"adapter.py\"]' for exactly one of "
              "mem0, zep or hindsight. Use cmd:ARGV for additional adapters.", file=sys.stderr)
        return 2
    try:
        commands = [command(name, args) for name in names]
        reports = [asyncio.run(benchmark(label, argv, env=env)) for label, argv, env in commands]
    except (OSError, ValueError, RuntimeError, LookupError, TypeError, asyncio.TimeoutError):
        print("Litmus failed. Check adapter name, binary, argv and JSONL protocol.", file=sys.stderr)
        return 2
    print(json.dumps({"reports": reports}, indent=2) if args.format == "json" else markdown(reports))
    return 0


if __name__ == "__main__":
    serve(*sys.argv[1:])
