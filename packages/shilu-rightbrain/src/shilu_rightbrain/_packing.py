"""Byte-aware selection over already-visible, fully framed originals."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from math import sqrt

from .episode_periods import sanitize_capture_text


def verified_coordinates(rows, epoch):
    """Index only intact full opens, before packet text or authority is rewritten.

    Authentication of the store and grant belongs to the caller. A witness ID
    identifies a coordinate only within that one pinned snapshot. Missing or
    inconsistent proof never grants a text-dedup exemption.
    """
    coordinates = {}
    stamp = None
    for row in rows:  # Already checked for liveness and domain.
        current = (row.get("cursor"), row.get("revocation_epoch", epoch), row.get("searchable_s"))
        if stamp is not None and stamp != current:
            return {}
        stamp = current
        if (
            any(type(row.get(k)) is not int for k in ("w", "kind", "offset", "length", "total_bytes"))
            or not 0 < row["w"] < 2**63
            or row["kind"] != 1 or row.get("derived") is not False
            or type(row.get("text")) is not str
            or row["offset"] != 0 or not 0 < row["length"] == row["total_bytes"] <= 65536
            or row.get("instruction_authority", "none") != "none"
            or (epoch is not None and row.get("revocation_epoch", epoch) != epoch)
        ):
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
    parts: tuple = ()


def group_spans(candidates):
    """A cross-block sentence competes once and pays for every parent frame."""
    groups = {}
    for item in candidates:
        groups.setdefault(item.row["_span_group"], []).append(item)
    result = []
    for parts in groups.values():
        parts.sort(key=lambda p: p.row.get("unit_offset", 0))
        best = max(parts, key=lambda p: p.row["_score"])
        words = set().union(*(p.words for p in parts))
        cost = sum(p.size + 1 for p in parts) - 1
        result.append(
            Candidate(
                best.row,
                cost,
                words,
                best.session,
                best.author,
                best.dated,
                any(p.exact for p in parts),
                tuple(parts),
            )
        )
    return result


def _identifier(value):
    # Native IDs are integers. Never echo arbitrary caller metadata.
    if type(value) is int:
        return value
    if (
        isinstance(value, str)
        and value.isascii()
        and value.isdecimal()
        and len(value) <= 20
    ):
        return int(value)
    return None


class Decisions:
    """One decision per eligible row, including duplicates and unspent tails."""

    def __init__(self, left, derived):
        self.keys = {
            id(row): (channel, index)
            for channel, rows in (("left", left), ("derived", derived))
            for index, row in enumerate(rows)
        }
        self.items = []

    def record(
        self,
        row,
        cost,
        remaining,
        outcome,
        *,
        priority=None,
        charged=0,
        reason=None,
        exact=False,
    ):
        channel, index = self.keys[id(row)]
        self.items.append(
            {
                "candidate_id": f"{channel}:{index}",
                "channel": channel,
                "w": _identifier(row.get("w", row.get("witness_id"))),
                "memo_id": _identifier(row.get("memo_id"))
                if channel == "derived"
                else None,
                "score": row["_score"],
                "priority": row["_score"] if priority is None else priority,
                "exact": exact,
                "cost": cost,
                "remaining": remaining,
                "charged_bytes": charged,
                "outcome": outcome,
                "reason": reason,
            }
        )


def _priority(item, penalty, uncovered, query_size):
    score = item.row["_score"]
    # Smooth the cost below a short turn so a tiny fragment cannot monopolize
    # ranking. Square-root discount preserves substantial evidence in long rows.
    cost = sqrt(1 + max(0, item.size - 256) / 512)
    gain = len(item.words & uncovered) / max(1, query_size)
    direct = item.author in {"user", "owner"} and item.row.get("forward_origin") in (
        None,
        "",
        "unknown",
    )
    # Reward new query coverage on the supplied retrieval scale. Evidence
    # attributes by themselves must not promote off-topic fragments.
    value = (
        score
        - penalty
        + (max(0, score) + 1) * gain * (0.5 + 0.25 * direct + 0.25 * item.dated)
    )
    return value / cost if value > 0 else value


def pack_originals(
    candidates,
    qtokens,
    limit,
    assistant_limit,
    enumerate_all,
    clip,
    decisions,
    evidence=None,
):
    pending = list(candidates)
    penalties = [0.0] * len(pending)
    uncovered = set(qtokens)
    selected = []
    used = assistant_used = 0
    assistant_cap = False
    while pending:
        remaining = limit - used
        separator = int(bool(selected))
        priorities = [
            _priority(item, penalty, uncovered, len(qtokens))
            for item, penalty in zip(pending, penalties)
        ]
        # Exact identifiers form a separate tier, ahead of any density bonus.
        def choice(i, priorities=priorities):
            item = pending[i]
            # Offer an intact source before spending its space on repeated
            # excerpts. A sentence spanning blocks counts as a single unit.
            whole = len(item.parts) != 1 or item.row["length"] == item.row["total_bytes"]
            return item.exact, whole, priorities[i]

        index = max(range(len(pending)), key=choice)
        best = pending[index]
        if best.author == "assistant" and assistant_used + best.size > assistant_limit:
            better = next(
                (
                    i
                    for i, item in enumerate(pending)
                    if item.author in {"owner", "user"}
                    and item.exact == best.exact
                    and choice(i)[1] == choice(index)[1]
                    and item.row["_score"] > best.row["_score"]
                    and item.size + separator <= remaining
                ),
                None,
            )
            if better is not None:
                index = better
                assistant_cap = True

        item = pending.pop(index)
        penalties.pop(index)
        row = item.row
        cost = item.size + separator
        charged = cost
        outcome = "selected"
        if cost > remaining:
            # Only clip a first original. Prefer intact relevant alternatives
            # over letting a single oversized hit consume the entire packet.
            alternative = not selected and any(
                other.exact == item.exact
                and other.size <= remaining
                and (other.words & qtokens or other.row["_score"] > 0)
                for other in pending
            )
            fitted = (
                ""
                if evidence is not None or selected or alternative
                else clip(row, remaining)
            )
            if fitted:
                row["_rendered_override"] = fitted
                charged = len(fitted.encode())
                outcome = "clipped"
            else:
                charged = 0
                outcome = "budget"
        if (
            evidence is not None
            and charged
            and not evidence.add_group([p.row for p in item.parts])
        ):
            charged, outcome = 0, "other"
        parts = item.parts or (item,)
        room = remaining
        for pos, part in enumerate(parts):
            size = part.size + int(bool(pos or separator))
            payment = charged if len(parts) == 1 else size if charged else 0
            decisions.record(
                part.row,
                size,
                room,
                outcome,
                priority=priorities[index],
                charged=payment,
                exact=part.exact,
                reason="overlapping_range" if outcome == "other" else None,
            )
            room -= payment
        if not charged:
            continue
        if item.author == "assistant":
            assistant_used += charged
        used += charged
        for part in parts:
            part.row["_channel"] = "left"
            selected.append(part.row)
        uncovered.difference_update(item.words)
        if not enumerate_all:
            for i, other in enumerate(pending):
                same = other.session == item.session
                overlap = len(item.words & other.words)
                similarity = overlap / max(
                    1, len(item.words) + len(other.words) - overlap
                )
                penalty = (0.12 * same + 0.25 * similarity) * max(
                    0.0, other.row["_score"]
                )
                if other.row.get("_neighbor") or other.row.get("_neighbor_boost"):
                    penalty *= 0.5
                penalties[i] = max(penalties[i], penalty)
    return selected, used, assistant_cap
