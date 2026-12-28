#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Replay three offline conformance cases against an explicitly supplied native binary."""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import monotonic

HERE = Path(__file__).resolve().parent
LIMIT = 120
TOTAL = 300
EXCLUDE = {"seconds", "write_s", "forget_s", "bytes_scanned"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def semantic(value):
    if isinstance(value, list):
        return [semantic(v) for v in value]
    if isinstance(value, dict):
        return {k: semantic(v) for k, v in value.items() if k not in EXCLUDE}
    return value


def worker(binary):
    from adapters.native import Failure
    from cases import time, erase, chain

    def measure(label, case):
        start = monotonic()
        try:
            observed = case.run(binary, Path.cwd() / label)
        except Failure as exc:
            return dict(passed=False, failure=str(exc), seconds=monotonic() - start)
        except Exception as exc:
            return dict(passed=False, failure=type(exc).__name__, seconds=monotonic() - start)
        return dict(observed, passed=True, seconds=monotonic() - start,
                    scenario_sha256=sha(Path(case.__file__).read_bytes()))

    build = dict(binary_sha256=sha(binary.read_bytes()), python=sys.version.split()[0])
    cases = {"L1": time, "L2": erase, "L3": chain}
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = {label: pool.submit(measure, label, case) for label, case in cases.items()}
        tests = {label: job.result() for label, job in jobs.items()}
    print(json.dumps(dict(build=build, tests=tests)))


def isolated(binary, root, deadline):
    env = dict(PATH=os.defpath, HOME=root, TMPDIR=root, TEMP=root, TMP=root, SQLITE_TMPDIR=root,
               XDG_CONFIG_HOME=root, XDG_CACHE_HOME=root, XDG_DATA_HOME=root, TZ="UTC")
    code = ("import sys; sys.path.insert(0,sys.argv[1]); "
            "from run_litmus import worker,Path; worker(Path(sys.argv[2]))")
    child = subprocess.Popen([sys.executable, "-I", "-B", "-c", code, HERE, binary],
                             cwd=root, env=env, start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        output, _ = child.communicate(timeout=max(0, deadline - monotonic()))
        if child.returncode:
            return dict(failure="worker exit")
        return json.loads(output)
    except BaseException:
        # The worker, native CLI processes and local action all share this process group.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()
        raise


def one_round(args, total_deadline):
    start = monotonic()
    root = None
    try:
        with tempfile.TemporaryDirectory(dir=args.tmp_root, prefix="shilu-litmus-") as work:
            root = Path(work).resolve()
            result = isolated(args.binary, root, min(total_deadline, start + LIMIT))
    except subprocess.TimeoutExpired:
        result = dict(failure="timeout")
    except (OSError, ValueError) as exc:
        result = dict(failure=type(exc).__name__)
    result["cleaned"] = root is not None and not root.exists()
    result["wall_s"] = monotonic() - start
    if not result["cleaned"]:
        result["failure"] = "sandbox cleanup"
    elif result["wall_s"] > LIMIT:
        result["failure"] = "timeout"
    if "tests" in result:
        comparable = json.dumps(semantic(result["tests"]), sort_keys=True)
        result["semantic_sha256"] = sha(comparable.encode())
    return result


def passed(row):
    tests = row.get("tests", {})
    return ("failure" not in row and row["cleaned"] and set(tests) == {"L1", "L2", "L3"}
            and all(t["passed"] for t in tests.values()))


def emit(card, output):
    payload = json.dumps(card, indent=2, sort_keys=True) + "\n"
    if output is None:
        sys.stdout.write(payload)
        return
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as stream:
        path = Path(stream.name)
        try:
            stream.write(payload.encode())
            stream.flush()
            os.fsync(stream.fileno())
            if json.loads(path.read_bytes()) != card:
                raise ValueError("scorecard readback")
            os.replace(path, output)
        finally:
            path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--rounds", choices=[1, 2], type=int, default=2)
    parser.add_argument("--strict", action="store_true", help="require two successful matching rounds")
    parser.add_argument("--out", type=Path, help="write JSON atomically instead of stdout")
    parser.add_argument("--tmp-root", type=Path, help="existing parent for unique round directories")
    args = parser.parse_args()
    if args.strict and args.rounds != 2:
        parser.error("--strict requires --rounds 2")
    if os.name != "posix":
        parser.error("POSIX process groups required")
    args.binary = args.binary.resolve()
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error("expected an executable --binary")
    if args.tmp_root and not args.tmp_root.is_dir():
        parser.error("--tmp-root must be an existing directory")
    if args.out and (args.out.resolve() == args.binary or args.out.is_symlink()):
        parser.error("unsafe output destination")
    os.umask(0o077)
    start = monotonic()
    runs = []
    for number in range(1, args.rounds + 1):
        row = one_round(args, start + TOTAL)
        runs.append(row)
        print(f"Round {number}: {row['wall_s']:.3f}s, cleaned={row['cleaned']}, "
              f"passed={passed(row)}", file=sys.stderr, flush=True)
        if not passed(row):
            break
    agreement = None
    if len(runs) == 2:
        agreement = all(k in runs[0] and runs[0][k] == runs[1].get(k)
                        for k in ("semantic_sha256", "build"))
    elapsed = monotonic() - start
    ok = (len(runs) == args.rounds and all(map(passed, runs))
          and agreement is not False and elapsed <= TOTAL)
    card = dict(schema="shilu-litmus/1", rounds=runs, semantic_agreement=agreement,
                semantic_exclusions=sorted(EXCLUDE), total_wall_s=elapsed,
                strict_pass=ok and agreement is True)
    emit(card, args.out)
    return int(not (card["strict_pass"] if args.strict else ok))


if __name__ == "__main__":
    def terminate(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, terminate)
    sys.exit(main())
