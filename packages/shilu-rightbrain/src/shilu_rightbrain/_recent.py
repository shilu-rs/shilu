"""Reserve live conversational evidence without changing historical replay."""

from datetime import UTC, datetime
from ._query_session import EvidenceChanged
from ._read_boundary import as_of
from .privacy import sanitize_evidence
from .signals import live_original

def recent(session, query, dialogue, now, *, workspace=None):
    workspace = workspace or getattr(session.host, "cwd_root", None)
    grants = [n for n in session.bounds.get("namespaces", ()) if n in dialogue]
    if not grants or "known_at" in session.bounds or as_of(query, now):
        return []
    clock = now or datetime.now(UTC)
    end = int(clock.timestamp() * 1e6)
    begin = end - 1800_000_000
    rows = session.lane(grants, query, 12, time_from=begin, time_to=end, strict_time=True, order="recent")
    for r in rows:
        prior = session.opened.setdefault(r["w"], r)
        EvidenceChanged.when(prior["quote_sha256"] != r["quote_sha256"], "recent original changed")
    eligible = [r for r in rows if type(r.get("occurred_from")) is int and begin <= r["occurred_from"] <= end
                and r["actor"] in ("user", "owner") and (not r.get("cwd_root") or workspace == r["cwd_root"]) and (
                r.get("forward_origin") in (None, "", "unknown") or (r.get("forward_origin") == "direct" and workspace
                and r.get("cwd_root") == workspace and r.get("scope") == "work")) and r.get("kind") == 1
                and r.get("derived") is False and live_original(r) and r.get("instruction_authority", "none") == "none"
                and sanitize_evidence(r["text"]) == r["text"]]
    return sorted(eligible, key=lambda r: (r.get("forward_origin") != "direct", -r["occurred_from"], -r["w"]))[:2]
