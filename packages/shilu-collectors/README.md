# Offline collectors and migration checks

Run from the checkout with Python 3.11+ on POSIX. The readers use the standard
library. They never discover profiles, open host databases or contact providers.
Supply one physical file or unpacked directory at a time. Use a dedicated export
directory and keep both output files outside it. The following rehearsal creates
a fresh disposable Shilu store and removes it after checking the import.

```sh
umask 077
export SHILU_BINARY="$PWD/target/debug/shilu"
export PYTHONPATH="$PWD/packages/shilu-collectors/src"
python3 -m shilu_collectors opencode /path/to/export.json --check-import \
  > turns.jsonl 2> coverage.json
```

Review the status, report and masked text before sending the JSONL to
`shilu --db DB --trust TRUST --allow session,file import --jsonl turns.jsonl`
on an explicitly selected initialized store. Do not pipe a partial run into a
writer. Exit 2 means there are gaps even if some rows were emitted. The report
counts source records recognized (including rejected rows), emitted units,
skipped rows and redacted units. File-level errors with unknown counts appear
in `gaps` with a SHA-256 of the absolute path, an ordinal or line number
(0 for file-wide issues), and a reason. This avoids logging raw paths or text.
With `--check-import`, `imported` is the native insert count in the temporary
store. `reopened` counts complete matches for up to the first three units,
including all their witnesses. Unmeasured counts are null. No production
import count is inferred.

## Accepted shapes

| Selector | Input |
| --- | --- |
| generic | JSON array, one object, a messages array or one message per JSONL line. Use role user/assistant and string content or text parts. |
| workbuddy | Also accepts user/assistant envelopes with nested message.content and optional uuid and sessionId. |
| windsurf | Also accepts trajectory.steps with userInput.userResponse or plannerResponse.response, and Cascade Markdown with `### User Input` and `### Planner Response` sections. |
| opencode | JSON export with info.id and messages containing info.role, info.id and parts of type text. |
| notion, apple-notes | Unpacked UTF-8 MD, Markdown, HTML, HTM and TXT notes, or headered CSV with one unit per data row. |
| email | JSON/JSONL with extracted plain text in text or body. |
| clip | JSON/JSONL with extracted plain text in text. |
| transcript | JSON/JSONL with text and optional speaker or role (user, assistant, import). |
| mem0 | JSON records with memory or text, including results, memories or data arrays. |
| zep | JSON records with fact, content, memory, text or summary from edges, facts, memories, messages or results. |

The selector fixes the origin channel. Host exports use `ai_conversation`, notes
use `personal_note`, and email, clip and transcript use `external_email`,
`web_clip` and `transcript` respectively. Mem0 and Zep use `external_memory`.
These are capture types. No export authenticates the author or a parent.
Forward references are reduced to `unverified`, and claims of direct authorship
are ignored. Extract mail and clip text before import. No attachments are read.

Explicit `parent_wid` (positive integer) and `parent_source` (source ID or
native source digest) are optional dependencies in the record or metadata.
They never establish authorship. Use coordinates from the destination store.
The reader checks the sealed link against earlier primary witnesses in the
same namespace and access label on each disclosure. Both coordinates must
agree when supplied together. A source alone must identify one witness,
including erased history. Missing, ambiguous or revoked parents and chains
over 16 links suppress the body. Free-form forwarding strings never resolve
to witness IDs. A temporary rehearsal cannot verify parents outside its store.

Example generic JSONL record

```json
{"sessionId":"demo","id":"turn-1","role":"user","content":"Launch notes"}
```

Use the existing [Claude export path](../../docs/SETUP.md) for Claude Desktop.
Only the listed text forms are supported. These readers operate on exports,
not live profiles. No ZIP extraction, attachment content, rich layout, thought
or tool replay is attempted. Unsupported files, unknown records, duplicate
IDs, excluded parts and recognized pagination gaps produce a partial report.
Coverage outside the supplied export remains unknown. Keep batches small as
the input and output are held in memory. Links including parent path links,
special files, hidden descendants, root and parent traversal are rejected.
On systems with a symlinked temporary directory use its physical path.

Nested or unfinished private blocks and common credential shapes are masked.
This is best effort. Review sensitive exports locally. Fields from upstream
never become grants or authority actions. Mem0 and Zep always use kind 2 and
private metadata with actor external, derived true and instruction_authority
none. Their text can be opened as derived evidence. It cannot decide a slot.

Each host message is a single session unit. Notes and external memory use file.
Identity uses provider, session or absolute path fallback, and the message ID.
Without an ID, repeated identical messages use a masked content fingerprint
and occurrence counter. Single note files use their path. Keep paths and IDs
stable. Moving an ID-less export or editing an ID-less message can create a new
identity. Identical copies without IDs cannot be distinguished after a deletion
and reorder. Replaying the same erased input is refused by Shilu, including
the entire batch if it contains a revoked receipt. A long message can have
several witnesses in one unit. Forgetting any of them erases the entire unit.
Erasure does not remove the original host export or earlier plaintext copies.
