# SPDX-License-Identifier: AGPL-3.0-only
"""Separate knowledge time, effective time and the occurrence time of originals."""
import random
import secrets

from adapters.native import Store, exact, head, hidden, item, need, slot

N = 60
# (knowledge epoch, effective time, expected authority epoch), zero-based epochs.
GRID = [(0, 29, 0), (0, 30, 0), (1, 29, 0), (1, 30, 1),
        (1, 50, 1), (2, 49, 1), (2, 50, 2)]


def run(binary, folder):
    h = Store(binary, folder, create=True)
    rng = random.Random(20261228)
    subjects = ["Orchid" + secrets.token_hex(7) for _ in range(N)]
    texts = [[f"{s} {verb} parcel stage{j + 1}" for s in subjects]
             for j, verb in enumerate(("DENY", "ALLOW", "DENY"))]
    ids, actions, cuts, prefixes = [], [], [], []
    any_deny = 0
    for j, valid in enumerate((10, 30, 50)):
        order = list(range(N))
        rng.shuffle(order)
        batch = h.ingest([item(f"stage-{j}-{i}", texts[j][i],
                               occurred_from=(10, 15, 12 if i % 2 else 50)[j]) for i in order])
        ids.append(dict(zip(order, batch["witness_ids"], strict=True)))
        acts = {}
        for i in order:
            args = dict(valid_at=valid, expected_head_w=0)
            if j:
                args.update(op="SUPERSEDE", target=actions[-1][i], expected_head_w=ids[j - 1][i])
            ack = h.remember(slot(subjects[i]), ids[j][i], **args)
            acts[i] = ack["action"]
        actions.append(acts)
        cuts.append(head(ack))
        with h.session() as read:
            correct = 0
            for i, subject in enumerate(subjects):
                frame = read("resolve", **slot(subject), known_at=cuts[j], valid_at=valid)
                correct += exact(frame, ids[j][i], texts[j][i])
                if j == 1:
                    hits = read("locate", query=subject, fields="index")["evidence"]
                    need({e["w"] for e in hits} == {ids[0][i], ids[1][i]}, "veto control coverage")
                    opened = [read("open", witness=e["w"])["evidence"][0]["text"] for e in hits]
                    any_deny += any(" DENY " in t for t in opened)
            prefixes.append(correct)

    noise = h.ingest([item(f"late-{i}", s + " ALLOW proposal", occurred_from=14 if i % 2 else 70)
                      for i, s in enumerate(subjects)])
    ids.append(dict(enumerate(noise["witness_ids"])))
    need(cuts == [120, 240, 360] and head(noise) == 420, "wrong temporal coordinates")
    grid = [0] * len(GRID)
    leaks = misses = stale = wrong_allow = no_cutoff = probes = 0
    with h.session() as read:
        for i, subject in enumerate(subjects):
            query = dict(query=subject, fields="index")
            plain = {e["w"] for e in read("locate", **query)["evidence"]}
            need(plain == {stage[i] for stage in ids}, "no-cutoff control coverage")
            for k, cutoff in enumerate((29, 30, 50)):
                visible = {stage[i] for stage in ids[:k + 1]}
                # The fixture asks for evidence through this microsecond. Native time_to is exclusive.
                frozen = read("locate", **query, known_at=cuts[k], time_to=cutoff + 1, strict_time=True)
                if k == 2 and i % 2 == 0:
                    prior = read("locate", **query, known_at=cuts[k], time_to=cutoff, strict_time=True)
                    need({e["w"] for e in prior["evidence"]} == visible - {ids[k][i]}, "exclusive boundary")
                got = {e["w"] for e in frozen["evidence"]}
                future = read("open", witness=ids[k + 1][i], known_at=cuts[k])
                probes += 1
                leaks += bool(got - visible) or not hidden(future)
                misses += bool(visible - got)
                no_cutoff += bool(plain - visible)
            for n, (k, valid, truth) in enumerate(GRID):
                frame = read("resolve", **slot(subject), known_at=cuts[k], valid_at=valid)
                match = exact(frame, ids[truth][i], texts[truth][i])
                grid[n] += match
                if (k, valid) == (1, 30):
                    stale += not match
                if truth != 1:
                    wrong_allow += any(" ALLOW " in e["text"] for e in frame["evidence"])
    h.verify(head(noise))
    need(prefixes == [N] * 3 and grid == [N] * 7 and not (leaks or misses or stale or wrong_allow),
         "temporal mismatch")
    need(no_cutoff == probes == 180 and any_deny == N, "ineffective temporal controls")
    return dict(subjects=N, cuts=cuts, prefix_correct=prefixes, perturbation_end=head(noise),
                frozen_probes=probes, future_leaks=leaks, visible_misses=misses, no_cutoff_future=no_cutoff,
                stale_vetoes=stale, allowed_probes=N, any_deny_stale=any_deny, wrong_allows=wrong_allow,
                deny_probes=240, cell_correct=grid, rule_correct=sum(grid), rule_probes=N * len(GRID))
