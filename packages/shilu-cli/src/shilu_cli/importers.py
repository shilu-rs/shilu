"""Deterministic first-minute importers for local text and transcript assets."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
import stat
import zipfile
import zlib
from collections.abc import Iterable

from .process import require_success, run_shilu, writer_lock

PRIVATE = re.compile(r"<(/?)private\b[^>]*(?:>|$)", re.IGNORECASE)
SECRET = re.compile(
    r"""(?ix)(?:bearer\s+|(?:api[_-]?key|access[_-]?token|pass(?:word|wd)|secret|token|"""
    r"""authorization|cookie)["']?\s*[:=]\s*(?:bearer\s+)?)"""
    r"""(?:"(?:[^"\\]|\\[\s\S])*(?:"|$)|'(?:[^'\\]|\\[\s\S])*(?:'|$)|[^\s,;]+)"""
    r"""|\b(?:(?:sk|xox[baprs])-|gh[pousr][_-])[-_A-Za-z0-9]{8,}"""
    r"""|-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)"""
)
WIKILINK = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|([^\]]+))?\]\]")
MARKER = re.compile(r"(?im)^\s*(Decision|Preference|拍板|决定|偏好)\s*[:：]\s*(.+?)\s*$")


def clean_text(value: str) -> str:
    parts = []
    start = depth = 0
    for tag in PRIVATE.finditer(value):
        if depth == 0:
            parts.extend((value[start:tag.start()], "[private content removed]"))
        depth = max(0, depth - 1) if tag[1] else depth + 1
        start = tag.end()
    if not depth:
        parts.append(value[start:])
    return SECRET.sub("[credential masked]", "".join(parts))


def _now_us() -> int:
    return int(dt.datetime.now(dt.timezone.utc).timestamp() * 1_000_000)


def _record(namespace: str, source: str, text: str, family: str, *, logical: str | None = None, private_meta: dict | None = None, occurred_from: int | None = None, actor: str | None = None, auto_parent: bool = False) -> dict:
    meta = dict(private_meta or {})
    meta.setdefault("family_kind", family)
    if actor:
        meta["actor"] = actor
    body = {"namespace": namespace, "source": source, "version": hashlib.sha256(text.encode()).hexdigest(), "family": source, "logical": logical or source, "text": text, "observed_us": _now_us(), "occurred_from": occurred_from, "private_meta": meta}
    if auto_parent:
        body["auto_parent"] = True
    return body


def import_jsonl(binary: str, db: pathlib.Path, trust: pathlib.Path, records: Iterable[dict]) -> dict:
    payload = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in records)
    namespaces = "file,clip,obsidian,session,decisions,chatgpt,claude,inbox"
    with writer_lock(db):
        result = run_shilu(binary, db, trust, ["--allow", namespaces, "import", "--jsonl", "-"],
                           input_text=payload)
        return json.loads(require_success(result))


def _session_text(row: object) -> str:
    if isinstance(row, str):
        return row
    if not isinstance(row, dict):
        return str(row)
    for key in ("text", "content", "message", "prompt", "response"):
        value = row.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, dict) and isinstance(value.get("content"), str):
            return value["content"]
    return json.dumps(row, ensure_ascii=False, sort_keys=True)


def _finish(binary, db, trust, records, skipped):
    result = import_jsonl(binary, db, trust, records) if records else {"inserted": 0, "records": 0}
    counts = {}
    for row in skipped:
        counts[row["reason"]] = counts.get(row["reason"], 0) + 1
    return dict(result, skipped=skipped, skipped_counts=counts, status="partial" if skipped else "complete")


def import_sessions(binary: str, db: pathlib.Path, trust: pathlib.Path, paths: Iterable[pathlib.Path], *, actor: str = "local-session") -> dict:
    records, skipped = [], []
    for path in paths:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                skipped.append(dict(path=str(path),line=line_no,reason="invalid_json"))
                continue
            text = clean_text(_session_text(row))
            if not text.strip():
                skipped.append(dict(path=str(path),line=line_no,reason="empty_text"))
                continue
            occurred = row.get("timestamp") if isinstance(row, dict) else None
            if isinstance(occurred, str):
                try:
                    occurred = int(dt.datetime.fromisoformat(occurred.replace("Z", "+00:00")).timestamp() * 1_000_000)
                except ValueError:
                    occurred = None
            records.append(_record("session", f"{path}:{line_no}", text, "append_container", occurred_from=occurred, actor=actor))
    return _finish(binary, db, trust, records, skipped)


def _frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        return {}, text
    parts = text.split("\n---", 1)
    if len(parts) != 2:
        return {}, text
    meta = {}
    for line in parts[0].splitlines()[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        value = value.strip().strip("'\"")
        if value.startswith("[") and value.endswith("]"):
            value = [v.strip().strip("'\"") for v in value[1:-1].split(",") if v.strip()]
        meta[key.strip()] = value
    return meta, parts[1].lstrip("\n")


def import_obsidian(binary: str, db: pathlib.Path, trust: pathlib.Path, vault: pathlib.Path) -> dict:
    records, skipped = [], []
    for path in sorted(vault.rglob("*.md")):
        raw = path.read_text(encoding="utf-8")
        front, body = _frontmatter(raw)
        links = [{"target": m.group(1), "label": m.group(2) or m.group(1)} for m in WIKILINK.finditer(body)]
        decisions, preferences = [], []
        for match in MARKER.finditer(body):
            label, value = match.groups()
            if label in {"Decision", "拍板", "决定"}:
                decisions.append(value)
            else:
                preferences.append(value)
        meta = {"tags": front.get("tags", []), "aliases": front.get("aliases", []), "date": front.get("date"), "wikilinks": links, "decisions": decisions, "preferences": preferences}
        text = clean_text(body)
        if not text.strip():
            skipped.append(dict(path=str(path),line=1,reason="empty_text"))
            continue
        row = _record("obsidian", str(path), text, "revision_chain", private_meta=meta, auto_parent=True)
        row["version"] = hashlib.sha256(json.dumps([text,meta],sort_keys=True,ensure_ascii=False,
                                                    separators=(",",":")).encode()).hexdigest()
        records.append(row)
    return _finish(binary, db, trust, records, skipped)


def _cells(line: str) -> list[str]:
    fields,word,code=[],[],False
    for token in re.findall(r"\\.|\x60+|.",line.strip().removeprefix("|").removesuffix("|")):
        if token.startswith(chr(96)):
            code=not code
        if token=="|" and not code:
            fields.append("".join(word).strip())
            word=[]
        else:
            word.append(token)
    return fields+["".join(word).strip()]


def import_decisions(binary: str, db: pathlib.Path, trust: pathlib.Path, paths: Iterable[pathlib.Path]) -> dict:
    records, skipped = [], []
    for path in paths:
        lines = path.read_text(encoding="utf-8").splitlines()
        found=False
        for index, line in enumerate(lines[:-1]):
            if "|" not in line or not re.search(r"\|\s*:?-{3,}", lines[index + 1]):
                continue
            found=True
            headers = _cells(line)
            if len(set(headers))!=len(headers) or not all(headers):
                skipped.append(dict(path=str(path),line=index+1,reason="invalid_header"))
                continue
            for row_num, row_line in enumerate(lines[index + 2:], start=index + 3):
                if not row_line.strip() or "|" not in row_line:
                    break
                if row_num<len(lines) and re.search(r"\|\s*:?-{3,}",lines[row_num]):
                    break
                cells = _cells(row_line)
                if len(cells) != len(headers):
                    skipped.append(dict(path=str(path),line=row_num,reason="column_count"))
                    continue
                row = dict(zip(headers, cells))
                if not any(row.values()):
                    skipped.append(dict(path=str(path),line=row_num,reason="empty_row"))
                    continue
                supersede = next((v for k, v in row.items() if "supersede" in k.lower() or "取代" in k), "")
                append_only = next((v for k, v in row.items() if "append" in k.lower() or "追加" in k), "")
                text = " | ".join(f"{key}: {value}" for key, value in row.items() if value)
                meta = {"provenance": str(path), "row": row_num, "append_only": append_only, "supersedes": supersede}
                records.append(_record("decisions", f"{path}:{row_num}", text, "revision_chain", private_meta=meta, auto_parent=True))
        if not found:
            skipped.append(dict(path=str(path),line=1,reason="no_table"))
    return _finish(binary, db, trust, records, skipped)


def _string(value):
    return value if isinstance(value, str) else ""


def _objects(values):
    return [v for v in values if isinstance(v, dict)] if isinstance(values, list) else []


def _micros(value):
    try:
        if isinstance(value, str):
            moment = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if not moment.tzinfo:
                moment = moment.replace(tzinfo=dt.timezone.utc)
            value = moment.timestamp()
        if type(value) in (float, int) and 0 <= value < 253402300800:
            return int(value * 1_000_000)
    except (ValueError, OverflowError, OSError):
        pass
    return None


def _text_blocks(parts, *, typed=False):
    if not isinstance(parts, list):
        return ""
    texts = []
    for part in parts:
        if isinstance(part, dict):
            part = part.get("text") if not typed or part.get("type") == "text" else None
        if _string(part).strip():
            texts.append(part)
    return "\n".join(texts)


def _chatgpt_turns(conv):
    nodes = conv.get("mapping")
    if not isinstance(nodes, dict):
        return
    nodes = {k: v for k, v in nodes.items() if isinstance(v, dict)}
    current = _string(conv.get("current_node"))
    if current not in nodes:
        parents = {_string(n.get("parent")) for n in nodes.values()}

        def rank(key):
            msg = nodes[key].get("message")
            ts = _micros(msg.get("create_time")) if isinstance(msg, dict) else None
            return ts or 0, key

        current = max(nodes.keys() - parents, key=rank, default="")
    branch = {}
    while current and current in nodes and current not in branch:
        node = nodes[current]
        branch[current] = node.get("message")
        current = _string(node.get("parent"))
    for key, msg in reversed(branch.items()):
        if not isinstance(msg, dict) or not isinstance(msg.get("author"), dict):
            continue
        meta = msg.get("metadata")
        if msg.get("hidden") or msg.get("is_visually_hidden_from_conversation") or (isinstance(meta, dict) and
                                 (meta.get("is_visually_hidden_from_conversation") or meta.get("hidden"))):
            continue
        content = msg.get("content")
        if not isinstance(content, dict):
            continue
        text = _text_blocks(content.get("parts")) or _string(content.get("text"))
        yield key, msg["author"].get("role"), text, _micros(msg.get("create_time"))


def _claude_turns(conv):
    rows = conv.get("chat_messages")
    if not isinstance(rows, list):
        return
    turns = []
    for i, msg in enumerate(rows):
        if not isinstance(msg, dict):
            continue
        text = _string(msg.get("text"))
        if not text.strip():
            text = _text_blocks(msg.get("content"), typed=True)
        key = _string(msg.get("uuid")) or str(i)
        turns.append((key, msg.get("sender"), text, _micros(msg.get("created_at"))))
    yield from sorted(turns, key=lambda t: t[3] if t[3] is not None else float("inf"))


def _conversations(namespace, data):
    gpt = namespace == "chatgpt"
    for conv in _objects([data] if isinstance(data, dict) else data):
        if isinstance(conv.get("conversations"), list):
            yield from _conversations(namespace, conv["conversations"])
            continue
        key = (_string(conv.get("id")) or _string(conv.get("conversation_id"))) if gpt else _string(conv.get("uuid"))
        if not key:
            # Avoid inventing an ordinal identity that could refer to another chat on replay.
            continue
        cid = clean_text(key)
        logical = f"{namespace}:{cid}"
        title, speaker = ("title", "role") if gpt else ("name", "sender")
        for node, role, text, stamp in (_chatgpt_turns if gpt else _claude_turns)(conv):
            if role not in ("user" if gpt else "human", "assistant") or not text.strip():
                continue
            meta = {title: clean_text(_string(conv.get(title))), "conversation_id": cid, speaker: role}
            yield _record(namespace, f"{logical}:{clean_text(node)}", clean_text(text), "append_container",
                          logical=logical, private_meta=meta, occurred_from=stamp,
                          actor="assistant" if role == "assistant" else "owner")


def _memories(namespace, data, group="memory"):
    if isinstance(data, list):
        for entry in data:
            yield from _memories(namespace, entry, group)
        return
    ident = ""
    if isinstance(data, dict):
        ident = _string(data.get("uuid")) or _string(data.get("id")) or _string(data.get("project_uuid"))
        for key in ("conversations_memory", "project_memories", "memories"):
            value = data.get(key)
            if key == "project_memories" and isinstance(value, dict):
                for project, memory in sorted(value.items()):
                    yield from _memories(namespace, memory, f"project:{clean_text(project)}")
            elif value is not None:
                yield from _memories(namespace, value, group)
        data = next((_string(data.get(k)) for k in ("content", "memory", "text")
                     if _string(data.get(k)).strip()), "")
    if not _string(data).strip():
        return
    text = clean_text(data)
    key = clean_text(ident) or hashlib.sha256(text.encode()).hexdigest()
    yield _record(namespace, f"{namespace}:{group}:{key}", text, "revision_chain",
                  auto_parent=True, actor="owner")


def _export_records(name, namespace, data):
    if name == "conversations.json":
        parser = _conversations
    elif name == "memories.json":
        parser = _memories
    else:
        rows = data if isinstance(data, list) else [data]
        conversation = any(isinstance(row, dict) and
                           row.keys() & {"mapping", "chat_messages", "conversations"} for row in rows)
        parser = _conversations if conversation else _memories
    for record in parser(namespace, data):
        json.dumps(record, ensure_ascii=False).encode("utf-8")
        yield record


_EXPORT_NAMES = ("conversations.json", "memories.json")
_MAX_EXPORT_BYTES = 512 * 1024 * 1024


def _zip_records(path, namespace):
    # No extraction, path joins or attachment reads. Reject ambiguous export sets.
    try:
        with zipfile.ZipFile(path) as archive:
            members = {}
            remaining = _MAX_EXPORT_BYTES
            for item in archive.infolist():
                parts = item.orig_filename.replace("\\", "/").split("/")
                name = parts[-1].lower()
                if name not in _EXPORT_NAMES:
                    continue
                if (any(part in ("", ".", "..") or ":" in part or "\0" in part for part in parts)
                        or stat.S_ISLNK(item.external_attr >> 16) or item.flag_bits & 1
                        or name in members):
                    raise ValueError("unsafe or duplicate export member")
                remaining -= item.file_size
                if remaining < 0:
                    raise ValueError("export JSON exceeds 512 MiB")
                members[name] = item
            if not members:
                raise ValueError("no supported JSON in export")
            budget = _MAX_EXPORT_BYTES
            for name in _EXPORT_NAMES:
                if name in members:
                    with archive.open(members[name]) as stream:
                        raw = stream.read(budget + 1)
                    if len(raw) > budget:
                        raise ValueError("export JSON exceeds 512 MiB")
                    budget -= len(raw)
                    yield from _export_records(name, namespace, json.loads(raw.decode("utf-8-sig")))
    except (zipfile.BadZipFile, EOFError, RuntimeError, zlib.error) as exc:
        raise ValueError("unreadable export ZIP") from exc


def _json_records(path, namespace):
    with path.open(encoding="utf-8-sig") as stream:
        yield from _export_records(path.name, namespace, json.load(stream))


def _export(binary, db, trust, path, namespace):
    path = pathlib.Path(path).expanduser()
    if path.is_symlink():
        raise PermissionError("symlinked export")
    records, errors = [], []
    if path.is_dir():
        for name in _EXPORT_NAMES:
            file = path / name
            if file.is_symlink() or not file.is_file():
                continue
            try:
                records.extend(_json_records(file, namespace))
            except (OSError, ValueError, RecursionError):
                errors.append(name)
    else:
        if not path.is_file():
            raise ValueError("regular export file required")
        try:
            reader = _zip_records if path.suffix.lower() == ".zip" or zipfile.is_zipfile(path) else _json_records
            records.extend(reader(path, namespace))
        except RecursionError as exc:
            raise ValueError("export nesting too deep") from exc
    result = import_jsonl(binary, db, trust, records) if records else {"inserted": 0, "records": 0}
    if errors:
        result["unreadable"] = errors
    return result


def import_chatgpt(binary, db, trust, path):
    return _export(binary, db, trust, path, "chatgpt")


def import_claude(binary, db, trust, path):
    return _export(binary, db, trust, path, "claude")
