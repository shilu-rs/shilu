"""Byte-aware selection over already-visible, fully framed originals."""

from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from heapq import heapify, heappop
from math import sqrt
from .privacy import sanitize_evidence as sanitize_capture_text

def verified_coordinates(rows, epoch):
    """Require intact full opens on one caller-authenticated snapshot before exempting duplicate text."""
    coordinates, stamp = {}, None
    for row in rows:  # Already checked for liveness and domain.
        current = (row.get("cursor"), row.get("revocation_epoch", epoch), row.get("searchable_s"))
        if stamp is not None and stamp != current:
            return {}
        stamp = current
        if (any(type(row.get(k)) is not int for k in ("w", "kind", "offset", "length", "total_bytes"))
                or not 0 < row["w"] < 2**63 or row["kind"] != 1 or row.get("derived") is not False
                or type(row.get("text")) is not str
                or row["offset"] != 0 or not 0 < row["length"] == row["total_bytes"] <= 65536
                or row.get("instruction_authority", "none") != "none"
                or (epoch is not None and row.get("revocation_epoch", epoch) != epoch)):
            continue
        text = row["text"]
        raw = text.encode()
        if len(raw) != row["length"] or sanitize_capture_text(text) != text:
            continue
        digest = sha256(raw).hexdigest()
        if row.get("quote_sha256") == digest == row.get("range_sha256"):
            coordinates[id(row)] = row["w"]
    return coordinates

@dataclass
class Candidate:
    row: dict
    size: int
    words: set[str]
    session: str
    author: str
    dated: bool
    exact: bool

def _identifier(value):
    # Native IDs are integers. Never echo arbitrary caller metadata.
    if type(value) is int:
        return value
    if (isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20):
        return int(value)
    return None

class Decisions:
    """One decision per eligible row, including duplicates and unspent tails."""

    def __init__(self, left, derived):
        self.keys = {id(row): (channel, index) for channel, rows in (("left", left), ("derived", derived))
                     for index, row in enumerate(rows)}
        self.items = []

    def record(self, row, cost, remaining, outcome, *, priority=None, charged=0, reason=None, exact=False):
        channel, index = self.keys[id(row)]
        self.items.append({"candidate_id": f"{channel}:{index}", "channel": channel,
                          "w": _identifier(row.get("w", row.get("witness_id"))), "memo_id": _identifier(row.get("memo_id"))
                          if channel == "derived"
                          else None, "score": row["_score"], "priority": row["_score"] if priority is None else priority,
                          "exact": exact, "cost": cost, "remaining": remaining, "charged_bytes": charged, "outcome": outcome,
                          "reason": reason})

def _priority(item, penalty, uncovered, query_size):
    score = item.row["_score"]
    # Square-root cost prevents tiny fragments dominating while retaining long evidence.
    cost, gain = sqrt(1 + max(0, item.size - 256) / 512), len(item.words & uncovered) / max(1, query_size)
    direct = item.author in {"user", "owner"} and item.row.get("forward_origin") in (None, "", "unknown")
    # Reward new query coverage without promoting off-topic attributes.
    value = (score - penalty + (max(0, score) + 1) * gain * (0.5 + 0.25 * direct + 0.25 * item.dated))
    return value / cost if value > 0 else value

def pack_originals(candidates, qtokens, limit, assistant_limit, enumerate_all, clip, decisions, *, recent_ids=()):
    recent = {w: 2 - i for i, w in enumerate(recent_ids[:2])}
    pending = dict(enumerate(candidates))
    penalties = [0.0] * len(pending)
    uncovered, selected = set(qtokens), []
    used = assistant_used = 0
    assistant_cap, ranking = False, None
    while pending:
        remaining, separator = limit - used, int(bool(selected))
        if ranking is None:
            priorities = {i: _priority(item, penalties[i], uncovered, len(qtokens)) for i, item in pending.items()}
            # Stable ties retain the original insertion order. Only a charged
            # selection changes coverage, cost, or diversity penalties.
            ranking = [(not item.exact, -recent.get(item.row.get("w"), 0), -priorities[i], i)
                       for i, item in pending.items()]
            heapify(ranking)
        index = heappop(ranking)[-1]
        best = pending[index]
        if best.author == "assistant" and assistant_used + best.size > assistant_limit:
            better = next((i for i, item in pending.items()
                          if item.author in {"owner", "user"} and item.exact == best.exact
                          and item.row["_score"] > best.row["_score"] and item.size + separator <= remaining), None)
            if better is not None:
                index, assistant_cap = better, True

        item = pending.pop(index)
        row, cost = item.row, item.size + separator
        charged, outcome = cost, "selected"
        if cost > remaining:
            # Clip only the first original and prefer intact relevant alternatives.
            alternative = not selected and any(other.exact == item.exact and other.size <= remaining
                                               and (other.words & qtokens or other.row["_score"] > 0) for other in pending.values())
            fitted = "" if selected or alternative else clip(row, remaining)
            if fitted:
                row["_rendered_override"] = fitted
                charged, outcome = len(fitted.encode()), "clipped"
            else:
                charged, outcome = 0, "budget"
        decisions.record(row, cost, remaining, outcome, priority=priorities[index], charged=charged, exact=item.exact,
                         reason=("recent_insufficient_bytes" if not charged else "recent_reserved")
                         if row.get("w") in recent else None)
        if not charged:
            continue
        ranking = None
        if item.author == "assistant":
            assistant_used += charged
        used += charged
        row["_channel"] = "left"
        selected.append(row)
        uncovered.difference_update(item.words)
        if not enumerate_all:
            for i, other in pending.items():
                same, overlap = other.session == item.session, len(item.words & other.words)
                similarity = overlap / max(1, len(item.words) + len(other.words) - overlap)
                penalty = (0.12 * same + 0.25 * similarity) * max(0.0, other.row["_score"])
                if other.row.get("_neighbor") or other.row.get("_neighbor_boost"):
                    penalty *= 0.5
                penalties[i] = max(penalties[i], penalty)
    return selected, used, assistant_cap
