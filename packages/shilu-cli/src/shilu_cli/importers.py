"""Deterministic first-minute importers for local text and transcript assets."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
from typing import Iterable

from .process import require_success, run_shilu

PRIVATE = re.compile(r"<private>.*?</private>", re.IGNORECASE | re.DOTALL)
SECRET = re.compile(r"(?i)(bearer\s+|api[_-]?key\s*[:=]\s*|access[_-]?token\s*[:=]\s*|p(?:assword)\s*[:=]\s*|secret\s*[:=]\s*|password\s*[:=]\s*|token\s*[:=]\s*)([^\s,;]+)|\b(?:sk|ghp|xox[baprs])-[-_A-Za-z0-9]{8,}")
WIKILINK = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|([^\]]+))?\]\]")
MARKER = re.compile(r"(?im)^\s*(Decision|Preference|拍板|决定|偏好)\s*[:：]\s*(.+?)\s*$")


def clean_text(value: str) -> str:
    value = PRIVATE.sub("[private content removed]", value)
    return SECRET.sub(lambda m: (m.group(1) + "[credential masked]") if m.group(1) else "[credential masked]", value)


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
    return json.loads(require_success(run_shilu(binary, db, trust, ["--allow", "file,clip,obsidian,session,decisions", "import", "--jsonl", "-"], input_text=payload)))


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


def import_sessions(binary: str, db: pathlib.Path, trust: pathlib.Path, paths: Iterable[pathlib.Path], *, actor: str = "local-session") -> dict:
    records = []
    for path in paths:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            text = clean_text(_session_text(row))
            if not text.strip():
                continue
            occurred = row.get("timestamp") if isinstance(row, dict) else None
            if isinstance(occurred, str):
                try:
                    occurred = int(dt.datetime.fromisoformat(occurred.replace("Z", "+00:00")).timestamp() * 1_000_000)
                except ValueError:
                    occurred = None
            records.append(_record("session", f"{path}:{line_no}", text, "append_container", occurred_from=occurred, actor=actor))
    return import_jsonl(binary, db, trust, records) if records else {"inserted": 0, "records": 0}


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
    records = []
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
        records.append(_record("obsidian", str(path), clean_text(body), "revision_chain", private_meta=meta, auto_parent=True))
    return import_jsonl(binary, db, trust, records) if records else {"inserted": 0, "records": 0}


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def import_decisions(binary: str, db: pathlib.Path, trust: pathlib.Path, paths: Iterable[pathlib.Path]) -> dict:
    records = []
    for path in paths:
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines[:-1]):
            if "|" not in line or not re.search(r"\|\s*-{3,}", lines[index + 1]):
                continue
            headers = _cells(line)
            for row_num, row_line in enumerate(lines[index + 2:], start=index + 3):
                if not row_line.strip() or "|" not in row_line:
                    break
                cells = _cells(row_line)
                if len(cells) != len(headers):
                    continue
                row = dict(zip(headers, cells))
                if not any(row.values()):
                    continue
                supersede = next((v for k, v in row.items() if "supersede" in k.lower() or "取代" in k), "")
                append_only = next((v for k, v in row.items() if "append" in k.lower() or "追加" in k), "")
                text = " | ".join(f"{key}: {value}" for key, value in row.items() if value)
                meta = {"provenance": str(path), "row": row_num, "append_only": append_only, "supersedes": supersede}
                records.append(_record("decisions", f"{path}:{row_num}", text, "revision_chain", private_meta=meta, auto_parent=True))
            break
    return import_jsonl(binary, db, trust, records) if records else {"inserted": 0, "records": 0}
