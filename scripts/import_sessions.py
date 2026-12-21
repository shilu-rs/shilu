#!/usr/bin/env python3
"""Preview Codex/Claude Code JSONL or Markdown. Use --emit to write Shilu JSONL."""
import argparse
import hashlib
import json
from pathlib import Path


def messages(rows, kind):
    if kind == "codex":
        # Rollouts may mirror the same messages in event_msg and response_item.
        items = [r.get("payload", {}) for r in rows if r.get("type") == "response_item"]
        turns = [m for m in items if m.get("type") == "message"
                 and m.get("role") in ("user", "assistant")]
        if not turns:
            roles = {"user_message": "user", "agent_message": "assistant"}
            for row in rows:
                event = row.get("payload", {})
                if row.get("type") == "event_msg" and event.get("type") in roles:
                    yield roles[event["type"]], event.get("message")
            return
    else:
        turns = [r.get("message", {}) for r in rows
                 if r.get("type") in ("user", "assistant") and not r.get("isMeta")]
    for turn in turns:
        role = turn.get("role")
        if role not in ("user", "assistant"):
            continue
        body = turn.get("content")
        if isinstance(body, str):
            yield role, body
        elif isinstance(body, list):
            for part in body:
                if isinstance(part, dict) and part.get("type") in ("text", "input_text", "output_text"):
                    yield role, part.get("text")


def convert(path, kind, namespace):
    raw = path.read_bytes().decode("utf-8")
    if kind == "auto" and path.suffix.lower() in (".md", ".markdown"):
        kind = "markdown"
    if kind == "markdown":
        turns = [("notes", raw)]
    else:
        rows = [json.loads(line) for line in raw.split("\n") if line.strip()]
        if kind == "auto":
            kind = "codex" if any(r.get("type") in ("response_item", "event_msg")
                                  for r in rows) else "claude-code"
        turns = messages(rows, kind)
    identity = hashlib.sha256(str(path.resolve()).encode()).hexdigest()
    records = []
    for role, text in turns:
        if isinstance(text, str) and text.strip():
            source = f"{kind}:{identity}:{len(records)}:{role}"
            records.append((path.name, dict(namespace=namespace, source=source, text=text,
                                            private_meta={"format": kind, "role": role})))
    if not records:
        raise ValueError(f"No supported text in {path.name}")
    return records


def excerpt(text, width=96):
    collapsed = " ".join(text.split())
    safe = "".join(ch if ch.isprintable() else " " for ch in collapsed)
    return safe if len(safe) <= width else safe[: width - 1] + "…"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", type=Path, nargs="+")
    parser.add_argument("--format", choices=["auto", "codex", "claude-code", "markdown"], default="auto")
    parser.add_argument("--namespace", default="file")
    parser.add_argument("--role", action="append", choices=["user", "assistant", "notes"],
                        help="Keep only records with the given role (repeatable)")
    parser.add_argument("--contains", help="Keep only records containing this case-insensitive text")
    parser.add_argument("--limit", type=int, help="Cap the number of matched records")
    parser.add_argument("--samples", type=int, default=0,
                        help="In preview mode, print up to N truncated single-line samples")
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    if not args.namespace.strip():
        parser.error("Empty namespace")
    if args.limit is not None and args.limit <= 0:
        parser.error("--limit must be a positive integer")
    if args.samples < 0:
        parser.error("--samples must be non-negative")
    try:
        items = [item for path in args.paths for item in convert(path, args.format, args.namespace)]
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        parser.error(str(exc))
    if args.role:
        allowed = set(args.role)
        items = [item for item in items if item[1]["private_meta"]["role"] in allowed]
    if args.contains:
        needle = args.contains.casefold()
        items = [item for item in items if needle in item[1]["text"].casefold()]
    if args.limit is not None:
        items = items[: args.limit]
    if not items:
        parser.error("No records matched the current filters")
    if args.emit:
        for _, record in items:
            print(json.dumps(record, ensure_ascii=True))
    else:
        size = sum(len(record["text"].encode()) for _, record in items)
        print(f"Preview: {len(args.paths)} files, {len(items)} records, {size} UTF-8 bytes. "
              "Review for sensitive content before using --emit.")
        for idx, (filename, record) in enumerate(items[: args.samples], 1):
            meta = record["private_meta"]
            nbytes = len(record["text"].encode())
            print(f"  [{idx}] {filename} ({meta['format']}/{meta['role']}, {nbytes}B): "
                  f"{excerpt(record['text'])}")


if __name__ == "__main__":
    main()
