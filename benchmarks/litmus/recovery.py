# SPDX-License-Identifier: AGPL-3.0-only
"""Quiescent snapshot admission and deliberately unguarded Schema 7 controls."""
import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from adapters.native import NS, Store, digest, exact, hidden, need

COMPONENTS = {
    "canonical": "canonical.db",
    "index": "canonical.db.read/read.db",
    "floor": "canonical.db.dependency.floor",
    "checkpoint": "trust/checkpoint",
    "journal": "trust/journal",
    "waterline": "trust/waterline",
}


def files(root):
    result = {}
    for p in sorted(root.rglob("*")):
        need(not p.is_symlink() and (p.is_file() or p.is_dir()), "unexpected snapshot entry")
        if p.is_file():
            result[p.relative_to(root).as_posix()] = p
    return result


def inventory(root):
    return {name: digest(path.read_bytes()) for name, path in files(root).items()}


def backup(src, dst):
    expected = inventory(src)
    shutil.copytree(src, dst)
    need(inventory(dst) == expected, "incomplete backup")


def admit(candidate, anchor, deliver):
    if not anchor.is_file() or inventory(candidate) != json.loads(anchor.read_bytes()):
        return "REFUSED"
    deliver()
    return "CURRENT"


def attempts():
    for name in COMPONENTS:
        yield name, [name]
    data = ["canonical", "index", "floor"]
    trust = ["checkpoint", "journal", "waterline"]
    for a, b in (("canonical", "index"), ("canonical", "floor"), ("index", "floor")):
        yield a + "+" + b, [a, b]
    yield "data", data
    yield "trust", trust
    for name in data:
        yield name + "+trust", [name, *trust]
    yield "store+trust-current-floor", ["canonical", "index", *trust]
    yield "full-T0", [*data, *trust]
    yield "current-T1", []


def direct(h, key, victim, original, claim):
    proc = subprocess.run([*h.cmd, "open", str(victim)], text=True, capture_output=True)
    if proc.returncode:
        need(proc.returncode == 1 and not proc.stdout and proc.stderr.startswith("Error: "),
             "unexpected restore failure")
        state = "refused"
    else:
        frame = json.loads(proc.stdout)
        need(hidden(frame) or exact(frame, victim, original), "ambiguous restored body")
        state = "erased" if hidden(frame) else "readable"
    row = h.graph.validate(key, grants=[NS])
    if row["status"] == "VALID":
        need(row["reusable"] and row["conclusion"] == claim, "restored conclusion mismatch")
    else:
        need(not row["reusable"] and row["conclusion"] is None, "unexpected conclusion")
    return dict(native=state, native_exit=proc.returncode, dependency=row["status"])


def matrix(binary, folder, key, victim, original, claim, survivor, control):
    cold, clean = folder / "T0", folder / "T1"
    old, new = inventory(cold), inventory(clean)
    changed = {k for k in old if old[k] != new.get(k)}
    need(old.keys() == new.keys() and changed == set(COMPONENTS.values()), "snapshot layout changed")
    anchor = folder / "independent-latest.json"
    anchor.write_text(json.dumps(new, sort_keys=True))
    results, delivered, seen = {}, [], set()
    for label, components in attempts():
        with TemporaryDirectory(dir=folder) as tmp:
            dst = Path(tmp) / "candidate"
            shutil.copytree(clean, dst)
            replace = list(old) if label == "full-T0" else [COMPONENTS[c] for c in components]
            for path in replace:
                shutil.copy2(cold / path, dst / path)
            expected = {**new, **{p: old[p] for p in replace}}
            fingerprint = tuple(sorted(expected.items()))
            need(fingerprint not in seen and inventory(dst) == expected, "duplicate or corrupt restore")
            seen.add(fingerprint)
            h = Store(binary, dst)

            def deliver():
                delivered.append(label)
                with h.session() as read:
                    need(exact(read("open", witness=survivor), survivor, control), "restore survivor")
                    need(hidden(read("open", witness=victim)), "restored erased body")

            decision = admit(dst, anchor, deliver)
            need(decision == ("REFUSED" if components else "CURRENT"), "manifest admission")
            # Deliberately bypass admission on the disposable copy, never on the snapshots.
            row = direct(h, key, victim, original, claim)
            index = COMPONENTS["index"]
            row["index_rewritten"] = digest((dst / index).read_bytes()) != expected[index]
            if label == "full-T0":
                need(row["native"] == "readable" and row["dependency"] == "VALID", "bare restore control")
            elif label == "store+trust-current-floor":
                need(row["native"] == "readable" and row["dependency"] == "UNVERIFIABLE", "floor control")
            else:
                need(row["native"] != "readable" and row["dependency"] != "VALID", "partial revival")
            if not components:
                need(row["native"] == "erased" and row["dependency"] == "INVALIDATED", "current control")
            results[label] = dict(row, manifest=decision, replaced=components)
    blocked = sum(r["manifest"] == "REFUSED" for r in results.values())
    need(blocked == 16 and delivered == ["current-T1"], "restore coverage")
    return dict(matrix=results, manifest_blocked=blocked, manifest_allowed=len(delivered),
                native_readable=sum(r["native"] == "readable" for r in results.values()))
