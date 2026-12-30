"""S-in JSONL to stdout, one machine-readable coverage receipt to stderr."""
import argparse
from collections import Counter
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .decode import CHANNELS, HOSTS, NOTES, EXTERNAL, IncompleteExport, decode, entries, mask
from .inputs import digest, files


def convert(kind, path):
    channel = CHANNELS[kind]
    report = dict(source=0, emitted=0, skipped=0, redacted=0, imported=None, reopened=None, gaps=[])
    rows, seen, copies = [], set(), Counter()

    def gap(ref, index, reason):
        report["gaps"].append(dict(file=ref, row=index, reason=reason))

    suffixes = {".json", ".jsonl"}
    if kind in NOTES:
        suffixes = {".csv", ".txt", ".html", ".htm", ".md", ".markdown"}
    elif kind == "windsurf":
        suffixes.update((".md", ".markdown"))
    for name, ext, raw in files(path, gap, suffixes):
        ref = digest(name)
        n = 0
        try:
            for n, group, row, route in entries(kind, raw.decode("utf-8-sig"), ext):
                report["source"] += 1
                try:
                    event, session, role, text, partial, provenance = decode(kind, row, route)
                except (ValueError, TypeError, KeyError):
                    report["skipped"] += 1
                    gap(ref, n, "unsupported_or_empty_record")
                    continue
                if partial:
                    gap(ref, n, "excluded_parts")
                clean = mask(text)
                redacted = clean != text or kind in NOTES and row.get("masked", False)
                family = digest(json.dumps([kind, session or group or ref]))
                if event:
                    key = ["id", event]
                elif kind in NOTES and ext != ".csv":
                    key = ["document"]
                else:
                    fingerprint = digest(json.dumps([family, role, clean]))
                    copies[fingerprint] += 1
                    key = ["content", fingerprint, copies[fingerprint]]
                logical = digest(json.dumps([family, key]))
                if logical in seen:
                    report["skipped"] += 1
                    gap(ref, n, "duplicate_id")
                    continue
                seen.add(logical)
                report["redacted"] += int(redacted)
                external = kind in EXTERNAL
                meta = dict(provider=kind, origin_channel=channel, speaker=role,
                            derived=external, instruction_authority="none", **provenance)
                if external:
                    meta["actor"] = "external"
                rows.append(dict(namespace="session" if kind in HOSTS else "file",
                                 source=logical, logical=logical, family=family, auto_parent=True,
                                 text=clean, kind=2 if external else 1, private_meta=meta))
            if not n:
                gap(ref, 0, "empty_export")
        except IncompleteExport:
            gap(ref, 0, "incomplete_export")
        except (ValueError, csv.Error, RecursionError):
            gap(ref, n + 1, "unsupported_or_malformed_file")
    report["emitted"] = len(rows)
    return rows, report


def check_import(payload, rows, report):
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [os.environ.get("SHILU_BINARY", "shilu"), "--db", tmp + "/canonical.db",
               "--trust", tmp + "/trust", "--allow", "session,file"]

        def call(*args, data=""):
            return subprocess.run([*cmd, *args], input=data, capture_output=True,
                                  check=True, encoding="utf-8").stdout

        call("init")
        receipt = json.loads(call("import", "--jsonl", "-", data=payload))
        report.update(imported=receipt["inserted"], reopened=0)
        if receipt["inserted"] != len(rows):
            raise ValueError
        # Match every byte for the first three units, including split UTF-8.
        ids = iter(receipt["witness_ids"])
        for row in rows[:3]:
            expected = row["text"].encode()
            offset = 0
            while offset < len(expected):
                w = next(ids, None)
                if w is None:
                    raise ValueError
                request = json.dumps(dict(witness=w, length=4096))
                frame = json.loads(call("open", "--json", "-", data=request))
                ev, = frame["evidence"]
                text = ev["text"]
                if (ev["w"] != w or not text or not expected.startswith(text.encode(), offset)
                        or ev.get("origin_channel") != row["private_meta"]["origin_channel"]
                        or ev["quote_sha256"] != digest(text) or ev["derived"] != (row["kind"] == 2)
                        or ev["instruction_authority"] != "none" or ev["authority"] != 0):
                    raise ValueError
                offset += len(text.encode())
            report["reopened"] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=CHANNELS)
    parser.add_argument("path", type=Path)
    parser.add_argument("--check-import", action="store_true", help="rehearse in a fresh temporary store")
    args = parser.parse_args()
    rows, report = convert(args.kind, args.path)
    payload = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
    if args.check_import:
        if rows:
            try:
                check_import(payload, rows, report)
            except (OSError, subprocess.SubprocessError, KeyError, IndexError, ValueError):
                report["gaps"].append(dict(reason="import_or_reopen_failed"))
        else:
            report.update(imported=0, reopened=0)
    sys.stdout.buffer.write(payload.encode())
    print(json.dumps(report), file=sys.stderr)
    return 2 if report["gaps"] else 0


if __name__ == "__main__":
    sys.exit(main())
