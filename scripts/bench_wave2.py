"""Compare two local release binaries on disposable inputs. No external stores."""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


def run(binary, root, *args, data=b"", timing=False, host=False):
    env = dict(HOME=str(root), USERPROFILE=str(root), PATH=os.defpath)
    if os.name == "nt":
        env.update(SystemRoot=os.environ["SystemRoot"], APPDATA=str(root))
    if timing:
        env["SHILU_TIMING_STDERR"] = "1"
    db = [] if host else ["--db", "db", "--trust", "trust"]
    start = time.perf_counter_ns()
    p = subprocess.run([binary, *db, *args], cwd=root, input=data, capture_output=True, env=env, check=True)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    return elapsed, p.stdout, p.stderr


def report(label, samples):
    before, after = map(statistics.median, samples)
    print(f"{label} ({len(samples[0])} runs, median ms) {before:.3f} -> {after:.3f}  {before/after:.2f}x",
          flush=True)


def compare(binaries, root, label, *args, write=False, repeats=5):
    samples = [[], []]
    for i in range(repeats):
        outputs = []
        for j in (i % 2, 1 - i % 2):
            work = shutil.copytree(root, root.parent / "copy") if write else root
            elapsed, output, _ = run(binaries[j], work, *args)
            samples[j].append(elapsed)
            outputs.append(output)
            if write:
                # Each clone has a distinct mutation clock. Check its signed history with both readers.
                assert run(binaries[0], work, "verify")[1] == run(binaries[1], work, "verify")[1]
                shutil.rmtree(work)
        if not write:
            assert outputs[0] == outputs[1], label
    report(label, samples)


def native(binaries, root, count):
    old, new = binaries
    for name, n in (("many", count), ("hot", 1)):
        d = root / name
        d.mkdir()
        run(old, d, "init")
        text = "owner budget apples test" if name == "many" else "0123456789abcdef" * 65536
        raw = "".join(json.dumps(dict(namespace="file", text=text, source=f"topic{i}", observed_us=i)) + "\n"
                      for i in range(n))
        run(old, d, "import", "--jsonl", "-", data=raw.encode())
        if name == "many":
            compare(binaries, d, "verify", "verify")
            compare(binaries, d, "rebuild", "index", "--rebuild")
            opts = ["forget", "--witness", "1", "--format", "json"]
            compare(binaries, d, "preview", *opts)
            plan = json.loads(run(old, d, *opts)[1])["plan"]
            opts.extend(["--expected", plan])
            compare(binaries, d, "forget", *opts, repeats=3, write=True)
            for args in [["verify"], ["index", "--rebuild"], opts]:
                print(run(new, d, *args, timing=True)[2].decode().strip())
        else:
            request = dict(changes_since=dict(after_seq=0, revocation_epoch=0))
            for start in (0, 200):
                if start:
                    request.update(start=start, cursor=body["cursor"])
                opts = ["locate", "--json", json.dumps(request)]
                compare(binaries, d, f"1MiB hot {start}", *opts)
                _, out, stats = run(new, d, *opts, timing=True)
                body = json.loads(out)
                assert json.loads(stats)["decrypt_units"] == 1
                print(stats.decode().strip())


def hosts(binaries, root, count):
    for mode in ("gemini-cli", "codex", "markdown"):
        samples = [[], []]
        for j, binary in enumerate(binaries):
            d = root / f"{mode}-{j}"
            d.mkdir()
            src = d / ("sample.md" if mode == "markdown" else "sample.jsonl")
            args = ["sync", "--json", "--source", f"{mode}:{src}"]
            if mode == "gemini-cli":
                args.append("--dry-run")
                src.write_text("".join(json.dumps(dict(id=str(i), type="user", content=f"topic{i}")) + "\n"
                                       for i in range(count)))
            else:
                folder = d / ".shilu"
                folder.mkdir()
                run(binary, d, "--db", folder / "canonical.db", "--trust", folder / "trust", "init", host=True)
                if mode == "codex":
                    src.write_text("".join(json.dumps(dict(role="user", content=f"topic{i}")) + "\n"
                                           for i in range(count)))
                else:
                    src.write_text("orchid " * 300000)
                initial = json.loads(run(binary, d, *args, host=True)[1])["sync"]
                assert sum(v["imported"] for v in initial["namespaces"].values()) == (count if mode == "codex" else 1)
                if mode == "markdown":
                    time.sleep(1.1)
            for i in range(3):
                if mode == "codex":
                    with src.open("a") as f:
                        f.write(json.dumps(dict(role="user", content=f"appended{i}")) + "\n")
                elapsed, output, _ = run(binary, d, *args, host=True)
                stats = next(iter(json.loads(output)["sync"]["namespaces"].values()))
                assert stats["scanned"] == 1 and stats["errors"] == 0
                assert stats["imported"] == int(mode == "codex")
                assert stats["unchanged"] == int(mode == "markdown")
                samples[j].append(elapsed)
        report(mode, samples)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--count", type=int, default=5000)
    parser.add_argument("--only", choices=("hosts", "native"))
    options = parser.parse_args()
    binaries = (options.baseline.resolve(strict=True), options.candidate.resolve(strict=True))
    target = Path(__file__).resolve().parents[1] / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        if options.only != "hosts":
            native(binaries, Path(tmp), options.count)
        if options.only != "native":
            hosts(binaries, Path(tmp), options.count)
