"""Scoped, stateless access to the Rust memo boundary."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import islice
from typing import Any

_HEX = re.compile(r"[0-9a-fA-F]{64}")
_AUTHORITY = {"derived", "instruction_authority"}
_RECEIPT = _AUTHORITY | {"memo_id", "theta", "merkle_root"}


class MemoError(RuntimeError):
    """Safe to report without disclosing process input, output or diagnostics."""


def _digest(value: Any) -> bool:
    return isinstance(value, str) and _HEX.fullmatch(value) is not None


def _identifier(value: Any) -> bool:
    return type(value) is int and 0 < value < 2**63


def _derived(row: Any, keys: set[str]) -> bool:
    return (
        isinstance(row, dict)
        and row.keys() == keys
        and row["derived"] is True
        and row["instruction_authority"] == "none"
    )


def _receipt(row: Any, *, item: bool = False) -> bool:
    keys = _RECEIPT | {"result_kind", "text", "proof"} if item else _RECEIPT
    return (
        _derived(row, keys)
        and _identifier(row["memo_id"])
        and _digest(row["theta"])
        and _digest(row["merkle_root"])
    )


def _kind(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and "\0" not in value


def _item(row: Any) -> bool:
    if not _receipt(row, item=True) or not _kind(row["result_kind"]) or not isinstance(row["text"], str):
        return False
    proof = row["proof"]
    if not isinstance(proof, list) or not 1 <= len(proof) <= 32:
        return False
    seen = set()
    for entry in proof:
        if not isinstance(entry, dict) or entry.keys() != {"w", "quote_sha256"}:
            return False
        if not _identifier(entry["w"]) or entry["w"] in seen or not _digest(entry["quote_sha256"]):
            return False
        seen.add(entry["w"])
    return True


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _path(value: str | os.PathLike) -> str:
    path = os.fspath(value)
    if not isinstance(path, str) or not path.strip() or "\0" in path or path.startswith("-"):
        raise ValueError("invalid memo path")
    return path


@dataclass(frozen=True, slots=True, repr=False)
class MemoClient:
    """Use exactly the caller's explicit grants. Rust alone opens storage and keys."""

    _prefix: tuple[str, ...]
    namespaces: tuple[str, ...]

    def __init__(
        self,
        binary: str | os.PathLike,
        db: str | os.PathLike,
        trust: str | os.PathLike,
        namespaces: Iterable[str],
    ):
        if isinstance(namespaces, (str, bytes, bytearray, Mapping)) or not isinstance(namespaces, Iterable):
            raise ValueError("expected an explicit list of namespaces")
        grants = tuple(namespaces)
        if not grants or any(
            not isinstance(ns, str)
            or not ns
            or ns.startswith("-")
            or not ns.isprintable()
            or any(c.isspace() or c in ",*?[]" for c in ns)
            for ns in grants
        ):
            raise ValueError("invalid memo namespace")
        object.__setattr__(self, "namespaces", grants)
        object.__setattr__(
            self,
            "_prefix",
            (
                _path(binary),
                "--db",
                _path(db),
                "--trust",
                _path(trust),
                "--allow=" + ",".join(grants),
            ),
        )

    def _run(self, *args: str, payload: dict | None = None) -> dict:
        # No shell, temporary file, inherited stdin, ambient API keys or stderr replay.
        env = {"PATH": os.defpath}
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SystemRoot"]
        try:
            result = subprocess.run(
                [*self._prefix, *args],
                env=env,
                capture_output=True,
                check=False,
                encoding="utf-8",
                timeout=30,
                input=json.dumps(payload, ensure_ascii=False) if payload is not None else "",
            )
            if not result.returncode:
                return json.loads(result.stdout, object_pairs_hook=_unique_object)
        except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
            pass
        raise MemoError("Shilu memo command failed or returned invalid JSON")

    def view(self, query: str = "", limit: int = 20) -> dict:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer from 1 to 100")
        if not isinstance(query, str) or "\0" in query:
            raise ValueError("invalid query")
        if query:
            result = self._run("view", "--query-stdin", "--limit", str(limit), payload={"query": query})
        else:
            result = self._run("view", "--limit", str(limit))
        if not _derived(result, _AUTHORITY | {"items"}):
            raise MemoError("invalid view envelope")
        items = result["items"]
        if not isinstance(items, list) or len(items) > limit or not all(map(_item, items)):
            raise MemoError("invalid view items")
        return result

    def seal(self, theta: str, result_kind: str, witnesses: Iterable[int], text: str) -> dict:
        if not _digest(theta) or not _kind(result_kind) or not isinstance(text, str) or not text.strip():
            raise ValueError("invalid memo input")
        if isinstance(witnesses, (str, bytes, bytearray, Mapping)) or not isinstance(witnesses, Iterable):
            raise ValueError("expected witness IDs")
        ids = list(islice(witnesses, 33))
        if not 1 <= len(ids) <= 32 or not all(map(_identifier, ids)) or len(set(ids)) != len(ids):
            raise ValueError("expected 1 to 32 distinct positive witness IDs")
        result = self._run(
            "memo",
            "seal",
            "--json",
            "-",
            payload={
                "theta": theta,
                "result_kind": result_kind,
                "witnesses": ids,
                "text": text,
            },
        )
        if not _receipt(result) or result["theta"].lower() != theta.lower():
            raise MemoError("invalid memo seal receipt")
        return result
