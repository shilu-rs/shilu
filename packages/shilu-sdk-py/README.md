# Shilu for Python

Install a released package with `pip install shilu` on Python 3.10+. From this
directory use `pip install .`. The SDK has no runtime dependencies beyond Python
and the native Shilu executable.

```python
from shilu import Memory
m = Memory("./memory")
r = m.ingest("Project Orchid launches Friday.", namespace="file", source="plan-a")
a = m.read("When does Orchid launch?")
assert m.verify(a)
```

A new directory gets `canonical.db` and `trust/`. Keep them together. Supply
`allow=["file", "clip"]` to change the host grants from these defaults. The
executable search order is `binary=`, a bundled `shilu/_bin/shilu`, the
`SHILU_BINARY` path, then `shilu` on PATH. To build a platform wheel, stage
the matching executable in `src/shilu/_bin/` (use `shilu.exe` on Windows)
before building in a clean tree. Without a binary the wheel is portable.

## Originals and readers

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
`remember("Friday", subject="orchid", scope="team", key="release")` for an
explicit decision. To supersede it, pass `witness=new["witness"]`,
`op="SUPERSEDE"` and `target=old["action"]` with the same slot.
Native `remember --json` uses process arguments. For sensitive text, prefer
`ingest` over stdin and pass a witness ID to `remember`.

## Erasure

```python
plan = m.forget_preview(r["logical"])
# Review target_count and approve this exact plan before continuing.
receipt = m.forget_confirm(r["logical"], plan["plan"])
assert receipt["bytes_decryptable"] == 0
assert not m.verify(a)
```

Confirmation is irreversible. It compares paged native index snapshots,
cross-checks the revoked unit and quote counts and reopens every removed
witness for zero decrypted bytes. Cost scales with visible index size.
Use a quiet store. Incomplete scans, concurrent writes or unavailable
witnesses can prevent proof. An error saying erasure committed means the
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
