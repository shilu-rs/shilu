# Shilu for Python

Python 3.10+. Use a verified distribution for your platform or build from this checkout.
Supply the matching native executable explicitly unless its bundled version has been verified.
For 0.4.1 record both package and native SHA-256, tag, commit and platform.
Check `shilu --version` and `verify --dependencies` protocol 1 with a minimal PATH.
The native release workflow does not distribute SDKs or optional platform packages.

```python
from shilu import Memory
m = Memory("./memory")
r = m.ingest("Project Orchid launches Friday.", namespace="file", source="plan-a")
a = m.read("When does Orchid launch?")
assert m.verify(a)
```

A new directory gets `canonical.db` and `trust/`. Pair them at runtime. Supply
`allow=["file", "clip"]` to change the host grants from these defaults. The
executable search order is `binary=`, a bundled `shilu/_bin/shilu`, the
`SHILU_BINARY` path, then `shilu` on PATH. To build a platform wheel, stage
the matching executable in `src/shilu/_bin/` (use `shilu.exe` on Windows)
before building in a clean tree. Without a binary the wheel is portable.

Use `with Memory("./memory") as m:` or call `m.close()` to reap the lazy
read-only stdio process. Native administration and writes run separately.

Preserve the latest trust state, host floors and projection authentication files
independently of database restores. Quarantine restores of unknown freshness.
Rolling everything back together can expose old data.

## Originals and readers

The SDK exposes `collect`, `locate`, `open` and
`resolve` directly. Its `read` helper uses one search page and does not certify
coverage. Use native frames and continuation fields for exhaustive review.

`read` uses one native search page, reopens each text witness under that
snapshot and checks the UTF-8 bytes against the range and full quote hashes.
Without a reader, `Answer.text` joins the originals. `Answer.evidence` holds
`Evidence` objects and `Answer.citations` holds their witness IDs.

```python
def my_reader(question, evidence):
    return {"text": evidence[0].text, "citations": [evidence[0].w]}

a = m.read("When does Orchid launch?", reader=my_reader, namespaces=["file"])
assert m.verify(a)
```

A string or a dict with `text` or `answer` cites all supplied witnesses by
default. Explicit IDs must be unique and present. Empty results skip the
reader and fail verification. `verify_store()` checks only native store
integrity. `verify(a)` also reopens every citation against that verified
root and compares the original bytes, SHA-256, namespace, source and revision.
It verifies evidence provenance. It cannot certify a reader's prose or
detect edits to that prose. Treat originals as untrusted data. External
readers receive the question and original text.

`locate(query, **options)`, `open(witness, **options)` and
`resolve(subject, scope=..., key=...)` return native JSON frames. Use
`confirm("Friday", subject="orchid", scope="team", key="release")` for an
explicit Owner-approved decision. To supersede it, pass `witness=new["witness"]`,
`op="SUPERSEDE"` and `target=old["action"]` with the same slot.
Native `remember --json` uses process arguments. For sensitive text, prefer
`ingest` over stdin and pass a witness ID to `confirm`.

Use `remember` for ordinary agent notes. Their authority is zero and they
cannot authorize an action. Use `confirm` only after explicit Owner approval.
The `diagnostics` property reports the binary, version, store and capabilities.

## Erasure

Zero body bytes refers only to reopens of the listed witnesses. Check interrupted
rebuilds, host caches, exports and backups separately.

```python
plan = m.forget_preview(r["logical"])
# Review target_count and approve this exact plan before continuing.
receipt = m.forget_confirm(r["logical"], plan["plan"])
assert receipt["bytes_decryptable"] == 0
assert not m.verify(a)
```

Confirmation is irreversible. The SDK checks the JSON erasure receipt against
the store heads and counts, then opens only the erased witnesses to verify
zero decrypted bytes. Native store audits can still scale with store size.
Concurrent writes or inaccessible witnesses can prevent proof. An error saying erasure committed means the
write succeeded and the proof is incomplete. Previously exported copies,
including in-memory answers, remain with their recipients.

## Integrations

`m.mcp_config()` supplies the read-only stdio server's `command` and `args`.
`shilu.adapters` exposes `openai_reader`, `anthropic_reader`, `gemini_reader`
and `ollama_reader`. Pass a bound synchronous chat or generation method
and its keyword arguments. For example, use
`openai_reader(client.chat.completions.create, model=model)`.
`langgraph_tools()`, `openai_tools()` and `anthropic_tools()` return JSON
definitions for locate, open and resolve. Bind them to a scoped instance.

## Receipt checks

Use `check_receipt` for a single decision and `validate_chain` with the complete, authenticated
envelope set and host-maintained floor for a dependency chain. Both verify
the original prefix and use the matching native executable for sparse replay.
Only intervening batches touching the premise count toward the 512-batch bound.
A withdrawn conflict still invalidates the decision. Missing proof blocks reuse.
Registered envelopes require the current `dependency_versions` map in the
protected floor. Rebuild from the trusted complete set to upgrade a legacy
floor. A parent reissue at the same head invalidates children pinned to its old
version. Keep reasons private. They may include replacement text or summarized causes.
A native head alone cannot distinguish a complete older set reissued at the same head.
The SDK calls stateless `verify --dependencies` and does not advance the floor.
A single receipt check cannot establish the current envelope set.

The exported `check_exit` accepts a check or chain. It returns 0 for reusable
`VALID` results, 1 for `INVALIDATED` or `MUST_REREAD`, and 3 for
`UNVERIFIABLE` or inconsistent status flags. Keep the floor separate from
backups. Recheck the exact approved envelope immediately before use.

An empty list also maps to 0. Before every action authenticate the current
version, target and entire expected ancestor closure. Require an explicit
`VALID`, reusable row for that exact target. Stop on missing or incomplete
responses and exceptions. Authorization remains a separate host decision.
