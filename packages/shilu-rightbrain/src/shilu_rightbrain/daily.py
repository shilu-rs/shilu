"""Opt-in local briefing. No effect on first packets or the evaluation reader."""

import json
import re
from hashlib import sha256
from types import SimpleNamespace
from ._query_session import EvidenceChanged, _Session
from .episode_navigation import display_summary, ordered_cards
from .privacy import sanitize_evidence as sanitize_capture_text
from .query import _original
from .s4_briefing import build_entity_page
from ._validation import invalid_if

_ENGINEERING = re.compile(r"代码|编程|仓库|工程|构建|部署|单测|补丁|脚本|接口|开发|编译|调试|"
                          r"\b(?:git|github|pull request|commit|repo|repository|ci|pytest|cargo|rust|python|api|code|debug|build|deploy|sdk|bug)\b",
                          re.I)
_META = re.compile(r"工具调用|工作树|子代理|提交哈希|运行测试|系统提示词|上下文窗口|"
                   r"\b(?:tool_call|worktree|git (?:status|diff|commit)|pytest|cargo test|subagent|system prompt|token budget)\b", re.I)
_WEEK = re.compile(r"周报|本周|上周|一周|周回顾|weekly|this week|last week", re.I)
_DUE = re.compile(r"待办|承诺|到期|截止|提醒|跟进|commitments?|due|deadlines?", re.I)

def _citation(row):
    return f"[w={row['w']} quote_sha256={row['quote_sha256']}]"

def decision(rows, waterline, *, gaps=(), weeks=()):
    """Quote evidence as data. Never infer an approval from a match."""
    lines = []
    for row in rows:
        text = row["text"]
        if (type(row.get("w")) is not int or row["w"] < 1 or sha256(text.encode()).hexdigest() != row.get("quote_sha256")):
            raise EvidenceChanged("unbound briefing claim")
        excerpt = text[:240] + ("…" if len(text) > 240 else "")
        lines.append(json.dumps(excerpt, ensure_ascii=False) + " " + _citation(row))
    first = lines[0] if lines and not gaps else "未确认"
    for week in weeks:
        refs = " ".join(map(_citation, week["proof"]))
        lines.append("密封周摘要（仅导航） " + json.dumps(week["text"], ensure_ascii=False) + " " + refs)
    limits = "、".join(gaps) or "是否仍适用及是否存在反例"
    return dict(derived=True, instruction_authority="none", evidence=rows, waterline=waterline,
                text="\n".join([f"结论（原件摘录）　{first}", "原件依据", *(lines or ["未确认"]), f"适用边界/水位　{waterline}",
                                f"未确认项　{limits}", "下一步　核对原件、适用时间和授权范围。"]))

def daily_read(host, query, *, config, scope, waterline, dialogue=(), memo=None,
               commitments=None, curated=None, active_curated=None, isolate_meta=True, workspace=None, source_freshness=None):
    invalid_if(not isinstance(query, str) or not query.strip() or len(query.encode()) > 4096, "invalid daily query")
    before = host.coordinates()
    grants = tuple(host.plan.namespaces)
    session = _Session(host, grants, None)
    session.stamp = (before["prefix_root"], before["revocation_epoch"], before["searchable_s"])
    engineering = bool(_ENGINEERING.search(query))
    filtered = isolate_meta and not engineering
    gaps, rows, weeks = [], {}, []
    view = SimpleNamespace(config=config, revocation_epoch=before["revocation_epoch"])

    verified_curated = None

    def include(row, expected=None, *, output=rows):
        nonlocal verified_curated
        EvidenceChanged.when(expected and row["quote_sha256"] != expected, "daily proof changed")
        if not _original(row) or sanitize_capture_text(row["text"]) != row["text"]:
            return False
        if row["namespace"] in dialogue and row.get("cwd_root") and row["cwd_root"] != workspace:
            return False
        if row["namespace"] == curated:
            # Check active self assertions for project and scope. Sealed bytes alone cannot prove current authority.
            if not expected or active_curated is None:
                return False
            if verified_curated is None:
                verified_curated = {head.w: head.digest for _, head, _ in active_curated()}
            if verified_curated.get(row["w"]) != expected:
                return False
        if filtered and (_META.search(row["text"]) or (row["namespace"] in dialogue and _ENGINEERING.search(row["text"]))):
            return False
        output[row["w"]] = {k: row[k] for k in ("w", "quote_sha256", "text", "namespace")}
        return True

    if commitments and _DUE.search(query):
        for card in commitments():
            source, = session.open([card["w"]])
            EvidenceChanged.when((not _original(source) or source["namespace"] != curated or source["text"] != card["title"]
                                  or source["quote_sha256"] != card["quote_sha256"]), "commitment proof changed")
            rows[card["w"]] = dict(w=card["w"], quote_sha256=card["quote_sha256"], text=card["title"])
    if memo and _WEEK.search(query):
        EvidenceChanged.when((tuple(memo.namespaces) != grants or
                              tuple(map(str, (host.binary, host.db, host.trust))) != tuple(memo._prefix[i] for i in (0, 2, 4))), "foreign daily memo")
        from datetime import datetime

        from .query import _window
        window = _window(query, datetime.now().astimezone())
        items = memo.view(limit=100)["items"]
        for item in reversed(ordered_cards(items, window, granularity="week")):
            proof = item["proof"]
            opened, support = session.proofs(proof), {}
            if len(opened) == len(proof) and all(include(r, p["quote_sha256"], output=support)
                                                  for r, p in zip(opened, proof, strict=True)):
                if (summary := display_summary(item)):
                    rows.update(support)
                    weeks.append(dict(text=summary, proof=proof, derived=True, instruction_authority="none"))
            if len(weeks) == 3:
                break
        if not weeks:
            gaps.append("未找到范围内的完整周摘要")
    from ._recent import recent
    reserved = {}
    for row in recent(session, query, dialogue, None, workspace=workspace):
        include(row, output=reserved)
    ordered = {**reserved, **rows}
    rows.clear()
    rows.update(ordered)
    # Reserve an independent non-dialogue lane before dense chat histories can fill the pool.
    ordinary = [ns for ns in grants if ns not in dialogue and ns != curated]
    if filtered and ordinary and len(ordinary) < len(grants):
        for row in session.lane(ordinary, query, 8):
            include(row)
    page = build_entity_page(view, session, query, scope=scope)
    if page.get("disabled"):
        gaps.append("实体简报未启用")
    points = {int(p["w"]): p["quote_sha256"] for p in page.get("evidence", [])}
    for row in session.open(list(points)):
        include(row, points[row["w"]])
    if session.conflict or session.unknown_after_erasure or page.get("conflict") or page.get("unknown_after_erasure"):
        gaps.append("存在冲突或擦除后的信息缺口")
    EvidenceChanged.when(before != host.coordinates(), "daily snapshot changed")
    if (truncated := max(0,len(rows)-20)):
        gaps.append(f"省略 {truncated} 条原件")
    if source_freshness is not None:
        if source_freshness.get("waterline_status")!="available" or not source_freshness.get("latest_evidence_date"):
            gaps.append("来源水位不可验证")
        for key in ("missing_sources","degraded_sources"):
            gaps.extend(f"{name} 未确认" for name in source_freshness.get(key,()))
    result = decision(list(rows.values())[:20], waterline, gaps=gaps, weeks=weeks)
    result.update(truncated_count=truncated,decision_eligible=bool(rows) and not gaps,
                  confidence="verified" if rows and not gaps else "unconfirmed")
    result.update(snapshot=before, weekly=weeks, gaps=gaps, meta_filter=filtered)
    return result
