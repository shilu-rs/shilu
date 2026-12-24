"""Lexical fusion and bounded context votes for one pinned query."""

from collections import defaultdict

from ._query_session import EvidenceChanged
from ._turn_window import CENTERS, RADIUS, neighbors


def _merge(channels, limit, rounds=None, duplicates=None):
    scores = defaultdict(float)
    coords = {}
    seen = {}
    for i, channel in enumerate(channels):
        skip = False
        if duplicates is not None and channel and (not rounds or rounds[i]["op"] != "calendar"):
            order = tuple(row["w"] for row in channel)
            first = seen.setdefault(order, i)
            if first != i:
                duplicates.append({"round": i, "same_as": first})
                skip = True
        for rank, row in enumerate(channel):
            w = row["w"]
            if w in coords and coords[w]["quote_sha256"] != row["quote_sha256"]:
                raise EvidenceChanged("inconsistent index")
            if skip:
                # A repeated vote still has to agree with the original coordinates.
                if any(row.get(k) != coords[w].get(k) for k in
                       ("namespace", "source", "revision", "total_bytes", "kind")):
                    raise EvidenceChanged("inconsistent duplicate channel")
                continue
            coords[w] = row
            # Two rewrites often repeat each other. Keep the first native
            # hits competitive even when neither rewrite contains their terms.
            if len(channels) == 1:
                scores[w] += 1.25 / (61 + rank)
            elif i == 0:
                scores[w] += 1.25 / (61 + rank) + 0.022 / (1 + rank)
            else:
                scores[w] += 0.60 / (61 + rank)
    return [
        (coords[w], scores[w] * 100)
        for w in sorted(scores, key=lambda w: (-scores[w], w))[:limit]
    ]


def _context(session, ranked, limit, expanded, calendar, *, probes=None, windows=None):
    probes = {} if probes is None else probes
    scores = {row["w"]: score for row, score in ranked}
    # Keep directly matching in-window originals available to the byte planner
    # even when isolated calendar hits fall outside the global fusion cut.
    for row in calendar:
        if len(scores) < 2 * limit:
            scores.setdefault(row["w"], 1.0)
    for rank, (row, score) in enumerate(ranked):
        if len(scores) >= limit * 3:
            break
        radius = (RADIUS if len(windows) < CENTERS else 1) if windows is not None else (
            2 if expanded and rank < 3 else 1
        )
        near = neighbors(session, row, probes, windows, radius)
        for wid in near:
            if len(scores) < limit * 3:
                direct = wid in row["context_ws"]
                weight = (0.90 if direct else 0.80) if expanded and rank < 3 else 0.60
                scores[wid] = max(scores.get(wid, 0), score * weight)
    return scores
