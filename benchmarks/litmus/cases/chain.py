# SPDX-License-Identifier: AGPL-3.0-only
"""Relevant authority changes must survive both a long gap and a retraction."""
import secrets
from time import monotonic

import action_fixture as action
from adapters.native import NS, Store, digest, exact, head, item, need, slot

CHECKPOINTS = (512, 513, 514, 1000, 1100)


def run(binary, folder):
    h = Store(binary, folder / "active", create=True)
    approval, capacity = slot("approval"), slot("capacity")
    w, c, dispute = h.ingest([item("approval", "approved"), item("capacity", "available"),
                               item("dispute", "not approved")])["witness_ids"]
    primary = h.remember(approval, w)["action"]
    start = head(h.remember(capacity, c))
    need(start == 5, "unexpected issuance sequence")
    claims = ["approved plan", "reserve", action.commitment(1), "independent"]
    keys = []
    for i, text in enumerate(claims):
        keys.append(h.issue(capacity if i else approval, text, keys[-1:] if i in (1, 2) else [],
                            action.KIND if i == 2 else "synthetic.plan"))
    need(len(set(keys)) == 4, "duplicate receipts")
    issued = digest(h.graph.path.read_bytes())

    def valid(index):
        row = h.validate(keys[index])
        return (row["status"] == "VALID" and row["reusable"] is True and not row["root_causes"]
                and row["topological_depth"] == [0, 1, 2, 0][index]
                and row["conclusion"] == claims[index])

    def checkpoint(delta):
        state = h.graph.affected(grants=[NS])
        need(state["next_cursor_seq"] == start + delta and state["affected"] == [], "false affected")
        count = sum(valid(i) for i in range(4))
        need(count == 4, "false invalidation")
        return dict(batches=delta, seq=state["next_cursor_seq"], valid=count, affected=0)

    issuance = checkpoint(0)
    checkpoints = []
    began = monotonic()
    for i in range(1, CHECKPOINTS[-1] + 1):
        ack = h.ingest([item(f"other-{i}", f"unrelated revision {i}")])
        need(head(ack) == start + i, "noncontiguous batch")
        if i in CHECKPOINTS:
            checkpoints.append(checkpoint(i))
    write_s = monotonic() - began
    end = start + CHECKPOINTS[-1]
    revisions = h.sql("SELECT s FROM revision WHERE s>? ORDER BY s", (start,))
    need(revisions == [(s,) for s in range(start + 1, end + 1)], "revision log mismatch")

    (folder / "counter").write_text("0")
    gate = dict(mutated=action.probe(h, keys[2], 2, 2),
                unknown=action.probe(h, secrets.token_hex(32), 1, 3),
                valid=action.probe(h, keys[2], 1, 0))

    change = h.remember(approval, dispute, op="ASSERT")
    changed = head(change)
    final = head(h.remember(approval, w, op="RETIRE", target=change["action"]))
    need(changed == end + 1 and final == changed + 1, "conflict order")
    with h.session() as read:
        then = read("resolve", **approval, known_at=changed)
        now = read("resolve", **approval)
        need(then["conflict"] and {r["w"] for r in then["evidence"]} == {w, dispute},
             "absent historical conflict")
        need(exact(now, w, "approved") and now["evidence"][0]["action"] == primary, "final witness")
    causes = {}
    for i, name in enumerate("ABX"):
        row = h.validate(keys[i])
        cause, = row["root_causes"]
        need(row["status"] == "INVALIDATED" and row["reusable"] is False
             and row["conclusion"] is None and row["topological_depth"] == i
             and cause["kind"] == "premise_changed" and cause["seq"] == changed, "wrong cause")
        causes[name] = dict(kind=cause["kind"], seq=cause["seq"])
    independent = valid(3)
    affected = h.graph.affected(grants=[NS])
    need(independent and [r["receipt_id"] for r in affected["affected"]] == keys[:3], "wrong closure")
    gate["post_conflict"] = action.probe(h, keys[2], 1, 1)
    need(digest(h.graph.path.read_bytes()) == issued, "envelope drift")
    h.verify(final)
    return dict(issuance=issuance, commits=len(revisions), first_seq=start + 1, last_seq=end,
                checkpoints=checkpoints, valid=checkpoints[-1]["valid"], false_invalidations=0,
                disputed_seq=changed, retired_seq=final, final_same_action=True, causes=causes,
                precise_changes=len(causes), independent_valid=independent, gate=gate, write_s=write_s)
