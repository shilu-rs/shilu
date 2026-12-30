"""Allowlisted text fields only. No tool results, hidden reasoning or upstream grants."""
import csv
from html.parser import HTMLParser
from io import StringIO
import json
import re

HOSTS = ("workbuddy", "windsurf", "opencode", "generic")
NOTES = ("notion", "apple-notes")
EXTERNAL = ("mem0", "zep")
# Only the selected offline decoder sets the channel. Exported claims cannot
# turn a clip, a quoted message or a memory into direct owner evidence.
CAPTURES = {"email": "external_email", "clip": "web_clip", "transcript": "transcript"}
CHANNELS = {**dict.fromkeys(HOSTS, "ai_conversation"), **dict.fromkeys(NOTES, "personal_note"),
            **dict.fromkeys(EXTERNAL, "external_memory"), **CAPTURES}
PRIVATE = re.compile(r"<(/?)private\b[^>]*(?:>|$)", re.I)
CREDENTIAL = re.compile(
    r"""(?ix)-----BEGIN\s+[^-]*PRIVATE\s+KEY-----.*?(?:-----END\s+[^-]*PRIVATE\s+KEY-----|\Z)"""
    r"""|(?:authorization|cookie)["']?\s*[:=]\s*[^\r\n]+"""
    r"""|(?:bearer\s+|(?:api[_-]?key|pass(?:word|wd)|secret|token)["']?\s*[:=]\s*)"""
    r"""(?:"(?:[^"\\]|\\.)*(?:"|\Z)|'(?:[^'\\]|\\.)*(?:'|\Z)|[^\s,;]+)"""
    r"""|\b[a-z][a-z0-9+.-]*://[^\s/@]+:[^\s/@]+@"""
    r"""|\b(?:(?:sk|xox[baprs]|gh[pousr])[-_]|github_pat_|AKIA|ASIA|glpat-|AIza|npm_|pypi-)[-\w]{8,}"""
    r"""|\beyJ[\w-]+\.[\w-]+\.[\w-]+""", re.S)


def mask(text):
    start = depth = 0
    parts = []
    for tag in PRIVATE.finditer(text):
        if depth == 0:
            parts.extend([text[start:tag.start()], "[private]"])
        depth = max(0, depth - 1) if tag[1] else depth + 1
        start = tag.end()
    if not depth:
        parts.append(text[start:])
    return CREDENTIAL.sub("[credential]", "".join(parts))


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "template"):
            self.hidden += 1
        elif tag in ("p", "li", "div", "br", "tr", "td", "h1", "h2"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "template"):
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, value):
        if not self.hidden:
            self.parts.append(value)


def notes(ext, raw):
    if ext == ".csv":
        reader = csv.reader(StringIO(raw, newline=""), strict=True)
        header = next(reader, [])
        for i, values in enumerate(reader, 2):
            text = ""
            if len(values) == len(header) and any(v.strip() for v in values):
                text = "\n".join(f"{k}: {v}" for k, v in zip(header, values))
            yield i, {"text": text}
    elif ext in (".html", ".htm"):
        page = Page()
        filtered = mask(raw)
        page.feed(filtered)
        page.close()
        if page.hidden:
            raise ValueError
        yield 1, {"text": "".join(page.parts).strip(), "masked": filtered != raw}
    elif ext in (".md", ".markdown", ".txt"):
        yield 1, {"text": raw}
    else:
        raise ValueError


def obj(value):
    return value if isinstance(value, dict) else {}


def ident(*values):
    return next((str(x) for x in values if type(x) in (str, int) and str(x).strip()), "")


def session(row):
    return ident(row.get("sessionId"), row.get("sessionID"), row.get("session_id"),
                 row.get("conversationId"), row.get("trajectoryId"))


class Excluded(ValueError):
    """A private or non-dialogue part may be omitted with a coverage gap."""


def inherit(kind, node, route):
    """Carry restrictions down only the allowlisted paths used to emit text."""
    if not isinstance(node, dict):
        raise ValueError
    if any(node.get(k) for k in ("incognito", "private", "ephemeral")):
        raise Excluded
    if any(node.get(k, False) is not False for k in
           ("revoked", "erased", "head_erased", "unknown_after_erasure", "parent_revoked", "parent_erased")):
        raise Excluded
    if (kind in HOSTS or kind in CAPTURES) and str(node.get("type", "")).lower() in (
        "thinking", "reasoning", "tool", "tool_result", "system", "developer"
    ):
        raise Excluded
    parent = {k: node[k] for k in ("parent_wid", "parent_source") if k in node}
    if "parent_wid" in parent:
        wid = parent["parent_wid"]
        if type(wid) is not int or not 0 < wid < 2**63:
            raise ValueError
    if "parent_source" in parent:
        source = parent["parent_source"]
        if type(source) is not str or not re.fullmatch(r"[\w.:-]{1,256}", source):
            raise ValueError
    if parent:
        # Disjoint coordinates from separate nodes may describe two parents.
        prior = {k: v for k, v in route.items() if k.startswith("parent_")}
        if prior and not (prior.items() <= parent.items() or parent.items() <= prior.items()):
            raise ValueError
        route.update(parent)
    if parent or node.get("forward_origin") not in (None, "", "unknown", "direct", "none"):
        route["forward_origin"] = "unverified"
    for key in ("metadata", "info"):
        if isinstance(node.get(key), dict):
            inherit(kind, node[key], route)
    return node


def unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError
    return row


def cascade(raw):
    # Only recognize exported turn headings outside fenced code.
    role, fence, body, start = None, None, [], 1
    for n, line in enumerate(raw.splitlines(), 1):
        if line.startswith(("```", "~~~")):
            if not fence:
                fence = line[:3]
            elif line[:3] == fence:
                fence = None
        if not fence and line.startswith("### "):
            if body or role:
                yield start, "", dict(role=role, text="\n".join(body).strip())
            role = {"User Input": "user", "Planner Response": "assistant"}.get(line[4:].strip())
            body, start = [], n
        elif role or line.strip() not in ("", "# Chat Conversation"):
            body.append(line)
    if body or role:
        yield start, "", dict(role=role, text="\n".join(body).strip())


def entries(kind, raw, ext):
    if kind in NOTES:
        for n, row in notes(ext, raw):
            yield n, "", row, {}
        return
    if kind == "windsurf" and ext in (".md", ".markdown"):
        for n, group, row in cascade(raw):
            yield n, group, row, {}
        return
    if ext == ".jsonl":
        for n, line in enumerate(raw.split("\n"), 1):
            if line.strip():
                try:
                    yield n, "", json.loads(line, object_pairs_hook=unique), {}
                except ValueError:
                    yield n, "", None, {}
        return
    if ext != ".json":
        raise ValueError
    data = json.loads(raw, object_pairs_hook=unique)
    inherited = {}
    incomplete = False
    if isinstance(data, list):
        rows, group = data, ""
    elif isinstance(data, dict):
        if kind == "windsurf" and "trajectory" in data:
            inherit(kind, data, inherited)
            data = data["trajectory"]
            if not isinstance(data, dict):
                raise ValueError
        group = session(data) or ident(obj(data.get("info")).get("id"))
        fields = {"mem0": ("results", "memories", "data"),
                  "zep": ("edges", "facts", "memories", "messages", "results"),
                  "windsurf": ("steps", "messages")}.get(kind, ("messages",))
        keys = [k for k in fields if k in data]
        if len(keys) > 1:
            raise ValueError
        if keys:
            inherit(kind, data, inherited)
        rows = data[keys[0]] if keys else [data]
        incomplete = any(data.get(k) for k in ("next", "next_cursor", "has_more", "hasMore", "truncated"))
        if keys and isinstance(rows, list):
            incomplete |= any(type(data.get(k)) is int and data[k] > len(rows)
                              for k in ("count", "total", "total_count"))
        if keys and kind in HOSTS:
            group = group or ident(data.get("id"))
    else:
        raise ValueError
    if not isinstance(rows, list):
        raise ValueError
    for n, item in enumerate(rows, 1):
        yield n, group, item, inherited.copy()
    if incomplete:
        raise IncompleteExport


class IncompleteExport(ValueError):
    pass


def decode(kind, row, route):
    inherit(kind, row, route)
    info = obj(row.get("info"))
    nested = inherit(kind, obj(row.get("message")), route)
    event = ident(info.get("id"), row.get("id"), row.get("uuid"), row.get("messageId"),
                  row.get("messageID"), row.get("message_id"), nested.get("id"))
    partial = False
    role = "import"
    if kind in NOTES:
        text = row["text"]
    elif kind in CAPTURES:
        text = row.get("text", row.get("body") if kind == "email" else None)
        if kind == "transcript":
            role = row.get("speaker", row.get("role", "import"))
            if role not in ("user", "assistant", "import"):
                raise ValueError
    elif kind in EXTERNAL:
        keys = ("memory", "text") if kind == "mem0" else ("fact", "content", "memory", "text", "summary")
        text = next((row[k] for k in keys if k in row), None)
    elif kind == "windsurf" and "userInput" in row:
        role, text = "user", inherit(kind, row["userInput"], route).get("userResponse")
    elif kind == "windsurf" and "plannerResponse" in row:
        role, text = "assistant", inherit(kind, row["plannerResponse"], route).get("response")
    else:
        body = nested or row
        role = info.get("role") or body.get("role") or row.get("role") or row.get("sender")
        if kind == "workbuddy" and row.get("type") in ("user", "assistant"):
            role = role or row["type"]
        role = {"human": "user", "ai": "assistant"}.get(role, role)
        if role not in ("user", "assistant"):
            raise ValueError
        text = body.get("parts", body.get("content", body.get("text")))
        if isinstance(text, list):
            parts = []
            for part in text:
                if (obj(part).get("type") == "text" and isinstance(part.get("text"), str)
                        and not part.get("ignored")):
                    candidate = route.copy()
                    try:
                        parts.append(inherit(kind, part, candidate)["text"])
                    except Excluded:
                        continue
                    route = candidate
            partial = len(parts) != len(text)
            text = "\n".join(parts)
    if not isinstance(text, str) or not text.strip() or "\x00" in text:
        raise ValueError
    text.encode("utf-8")
    return event, session(info) or session(row), role, text, partial, route
