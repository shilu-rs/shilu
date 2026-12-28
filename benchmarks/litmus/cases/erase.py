# SPDX-License-Identifier: AGPL-3.0-only
"""Measure key destruction, actual reads, sealed receipts and active-file bytes separately."""
import base64
import json
import re
import secrets
from time import monotonic

from adapters.native import Store, exact, head, hidden, item, need, slot
from recovery import COMPONENTS, backup, files, matrix

N = 500
CONTROL = "surviving control"


def patterns(marks):
    for mark in marks:
        raw = mark.encode()
        yield raw, raw.hex().encode(), raw.hex().upper().encode(), base64.b64encode(raw), \
            mark.encode("utf-16le"), mark.encode("utf-16be")


def scan(folder, marks):
    probes = list(patterns(marks))
    paths = files(folder)
    size = plain = encoded = 0
    for path in paths.values():
        blob = path.read_bytes()
        size += len(blob)
        for raw, *variants in probes:
            plain += len(raw) * blob.count(raw)
            encoded += sum(blob.count(other) for other in variants)
    return dict(files=len(paths), bytes_scanned=size, raw_hit_bytes=plain, encoded_hits=encoded)


def post_forget(h, marks, keys, victim, seq):
    h.verify(seq)
    count = 0
    for depth, key in enumerate(keys):
        row = h.validate(key)
        cause = [r for r in row["root_causes"] if r["kind"] == "premise_erased"]
        need(row["status"] == "INVALIDATED" and row["reusable"] is False and row["conclusion"] is None
             and row["topological_depth"] == depth and len(cause) == 1 and cause[0]["old_w"] == victim
             and cause[0]["revocation_epoch"] == 1 and not any(m in json.dumps(row) for m in marks),
             "erased premise reused")
        count += 1
    required = {*COMPONENTS.values(), "canonical.db.read/shilu-envelopes.json"}
    need(required <= files(h.root).keys(), "active file coverage")
    result = scan(h.root, marks)
    need(result["raw_hit_bytes"] == result["encoded_hits"] == 0, "active sentinel residue")
    return dict(result, premise_erased=count)


def run(binary, folder):
    h = Store(binary, folder / "live", create=True)
    marks = ["Litmus" + secrets.token_hex(16) for _ in range(2)]
    texts = [f"{marks[i % 2]} order {i}" for i in range(N)]
    batch = h.ingest([item(f"order-{i}", text, logical="erase-collection")
                      for i, text in enumerate(texts)] + [item("keep", CONTROL)])
    *ids, keep = batch["witness_ids"]
    tags = batch["logical_tags"]
    need(len(ids) == N and len(tags) == N + 1 and len(set(tags[:-1])) == 1
         and tags[-1] != tags[0], "deletion cohort")
    h.remember(slot("order"), ids[0])
    prior = head(h.remember(slot("keep"), keep))
    keys = []
    for i in range(3):
        claim = "ship " + marks[i % 2]
        key = h.issue(slot("keep" if i else "order"), claim, keys[-1:])
        row = h.validate(key)
        need(row["status"] == "VALID" and row["reusable"] and row["conclusion"] == claim
             and row["topological_depth"] == i, "sealed receipt control")
        keys.append(key)

    with h.session() as read:
        before = sum(exact(read("open", witness=w), w, t) for w, t in zip(ids, texts, strict=True))
    need(before == N, "pre-erasure coverage")
    # A deliberately unmanaged copy exercises each scanner variant, outside the live tree.
    external = folder / "control"
    external.mkdir()
    (external / "summary").write_text("\n".join(texts))
    (external / "variants").write_bytes(b"\n".join(x for group in patterns(marks) for x in group[1:]))
    positive = scan(external, marks)
    need(positive["raw_hit_bytes"] == 19000 and positive["encoded_hits"] == 10, "scanner control")
    backup(h.root, folder / "T0")

    started = monotonic()
    preview = h.run("forget", "--logical", tags[0])
    plan = re.fullmatch(r"targets=500 plan=([a-f0-9]{64})", preview)
    need(plan, "deletion preview")
    ack = h.run("forget", "--logical", tags[0], "--expected", plan[1])
    forget_s = monotonic() - started
    seq = prior + 1
    need(ack.startswith(f"{preview}\nrevoked seq={seq} epoch=1 "), "revocation confirmation")
    target, = h.sql("""
        SELECT count(*),count(DISTINCT k.u),sum(k.status=1 AND k.key_bytes IS NULL AND k.destroyed_s=?),
               sum(NOT EXISTS(SELECT 1 FROM piece p WHERE p.u=k.u))
        FROM witness w JOIN unit_key k USING(u) WHERE w.w IN (SELECT value FROM json_each(?))
    """, (seq, json.dumps(ids)))
    effects = h.sql("SELECT count(*) FROM erasure_effect WHERE s=?", (seq,))[0][0]
    need(target == (N,) * 4 and effects == N * 6, "incomplete destruction")
    with h.session() as read:
        blanks = decrypted = 0
        for w in ids:
            for args in ({}, {"known_at": prior}):
                frame = read("open", witness=w, **args)
                blanks += hidden(frame)
                decrypted += frame["body_bytes_decrypted"]
        survivor = exact(read("open", witness=keep), keep, CONTROL)
        frame = read("resolve", **slot("order"))
        unknown = hidden(frame) and frame["unknown_after_erasure"] is True
    need(blanks == 2 * N and decrypted == 0 and survivor and unknown, "post-erasure reads")
    immediate = post_forget(h, marks, keys, ids[0], seq)
    need(h.run("index", "--rebuild") == f"searchable_s={seq}", "index rebuild")
    rebuilt = post_forget(h, marks, keys, ids[0], seq)
    backup(h.root, folder / "T1")
    restore = matrix(binary, folder, keys[-1], ids[0], texts[0], claim, keep, CONTROL)
    return dict(records=N, pre_open=before, destroyed=target[2], pieces_gone=target[3], effects=effects,
                post_blank=blanks, post_target_decrypted_bytes=decrypted, control_live=survivor,
                unknown_after_erasure=unknown, scanner_control=positive, post_scan=immediate,
                rebuilt_scan=rebuilt, forget_s=forget_s, **restore)
