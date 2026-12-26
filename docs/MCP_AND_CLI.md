# CLI and MCP reference · v0.3.2

Shilu provides **Evidence-First AI Memory** across Codex, Claude Code, Cursor,
WorkBuddy, Claude Desktop, and Windsurf. Use the [installed connector](../README.md#connect-other-mcp-hosts)
for each host, and verify an existing setup with `connect.py --host HOST --status`.
The schema 7 store owns evidence and decisions. Disposable search and memo
projections help retrieve them without changing authority.

Use the same database and independently retained trust directory on every
invocation. Place global flags before the subcommand.

```text
shilu --db PATH --trust DIR [--allow file,clip] COMMAND
shilu --version
shilu --help
```

Examples use a shell function for a new, synthetic store. Use private parent
directories. `init` creates the trust directory itself.

```sh
umask 077
work=$(mktemp -d)
memory() { shilu --db "$work/canonical.db" --trust "$work/trust" "$@"; }
memory init
memory clip 'Orchid ships on Friday.' --source schedule
memory locate Orchid
memory collect Orchid
memory open 1 --offset 0 --length 6
memory remember --json '{"scope":"team","subject":"Orchid","key":"launch","witness":1,"valid_at":0}'
memory resolve Orchid --scope team --key launch
memory verify
```

## Commands

| Command | Behavior |
| --- | --- |
| `doctor` | Check binding, integrity, waterline, projections and optional memo data without repairing the store. |
| `memo` / `view` | [Seal, authenticate and read disposable derived notes](memo.md). |
| `init` | Create a fresh store and trust root. Existing stores are refused. |
| `clip TEXT [--source ID] [--namespace NS]` | Commit text. Defaults to namespace `clip` and a content digest as source. |
| `import FILE [--source ID] [--namespace NS]` | Read UTF-8. Defaults to namespace `file` and the canonical path as source. |
| `import --dir DIR [--namespace NS]` | Recursively import regular .md, .markdown, .txt and .text files in sorted order. Skip symlinks and empty files. Each file commits independently. |
| `import --jsonl PATH` | Commit a batch of revisions atomically. Use `-` for stdin. |
| `locate [QUERY]` | Return ranked hits with short previews (128 bytes by default). |
| `collect [QUERY]` | Search the same candidates with longer excerpts (768 bytes by default). |
| `open [ID]` | Read a witness byte range (default length 1024) or window. |
| `resolve [SUBJECT] [--scope S] [--key K]` | Return bound evidence or resolve a scoped key at the requested time. |
| `remember --json OBJECT` | Record an action with an existing local witness or atomically capture text and act. |
| `forget --logical TAG [--expected DIGEST]` | Preview an erasure or irreversibly commit the matching plan. |
| `verify [--proof PATH]` | Inspect canonical integrity. Optionally check a signed proof against the live content root, chain root and public key. |
| `index [--rebuild] [--recover]` | Sync built-in indexes, rebuild them, or resume an interrupted erasure before syncing. |
| `index --pending-vectors [--vector-profile NAME]` | List visible witness coordinates missing an embedding. |
| `index --vectors PATH [--vector-profile NAME]` | Append externally encoded vectors from a file or stdin (`-`). |
| `serve --stdio [--allow-write]` | Serve MCP over standard input and output. Write authority is opt-in. |

The global `--allow` grant defaults to `file,clip`. It limits reads, vector
access and supporting evidence for actions. Grant each import namespace explicitly on both ingestion and read commands. For example, use
`shilu --db "$work/canonical.db" --trust "$work/trust" --allow notes locate Orchid`
to search only `notes`. Treat local CLI access as privileged.

## Reads and state

All four reads accept `--json OBJECT` or `--json -` (up to 256 KiB from
stdin). Positional values and explicit `--subject`, `--scope`, `--key`,
`--offset` and `--length` flags override corresponding JSON fields.

```sh
memory locate --json '{"query":"Orchid","namespaces":["clip"],"candidate_pool":96,"limit":5}'
memory collect --json '{"query":"Friday","length":256,"budget":6000,"external_coverage":"gap"}'
memory open --json '{"witness":1,"before":2,"after":2,"limit":5}'
memory resolve --json '{"subject":"Orchid","scope":"team","key":"launch","known_at":2,"valid_at":10}'
```

- `query` accepts up to 4096 UTF-8 bytes. `candidate_pool` is 1–512 per
  channel (default 96). `kind` restricts witness type, e.g. 1 for primary text.
  `fields` supports `"excerpt"`, `"index"`, or `"outline"` (deterministic source time/turn outline).
  `order` supports `"relevance"`, `"recent"`, or `"scan"` (time-cursor scan returning `exhausted`).
  `namespaces` narrows host grants. `external_coverage` is a caller-supplied
  label of up to 1024 bytes, default `unknown`.
- `valid_at` is a UTC microsecond timestamp, default now. `known_at` is a
  commit sequence, default latest. For CLI JSON, `alias` or a hex
  `subject_tag` may select a subject. Ambiguous aliases fail closed. Without
  a key, resolve returns bound evidence. With a key, use the original scope.
- Read `evidence[].w` for the witness ID. `offset`, `length` and `total_bytes`
  are in bytes relative to the witness. Check the returned offset and length after UTF-8 alignment. Binary ranges
  may return `bytes_hex` in place of `text`. `range_sha256` covers the returned bytes,
  `quote_sha256` the full witness. For primary text, `before` and `after`
  request up to 16 neighboring turns per side in one revision, with offset 0.
- The 6000-byte frame budget includes transport overhead. Search and window
  pages default to three entries. `limit` accepts 1–32. Repeat the same
  request with its `cursor` and `start` set to `next_start` until null.
  A nonzero start requires the cursor and cannot exceed 1024. Restart on
  head change. Reduce `length` if no entry fits.
- Inspect `reason` for `no_evidence`, `weak_relevance`, `budget_truncated`
  or `blocked_by_policy_or_conflict`. Conflict groups stay together. Check
  `conflict` and `unknown_after_erasure` before using an answer.

### Verified ranges

Use `memory open --json '{"ranges":[{"w":1,"offset":0,"length":6}]}'` for explicit witness-relative UTF-8 byte ranges. A request accepts 1–32 ranges. For query-centered windows, use `query` with `witness` or `witnesses`. Keep the query and grants fixed across pages and send the returned `cursor`, `next_start` as `start`, and `next_page_token` as `page_token`. Verify each part of a split quotation against its parent.

## Recording and retiring a decision

Use `remember` only after explicit user confirmation. CLI and write-enabled
MCP share the same object. Supply nonempty `scope`, `subject`, `key` and
exactly one of the following inputs.

- `witness` is an existing integer ID for local primary text in an allowed namespace.
- `text` is the user's exact nonblank wording. Optional `namespace` defaults
  to `clip` and must be in the host's `--allow` grant. Optional `source`
  defaults to the content digest. Use distinct source IDs for independent
  erasure boundaries. The clip and action commit in one transaction. An
  identical live clip is reused. A repeated call still appends a new action.
  Text decisions accept up to 4096 UTF-8 bytes. Import longer documents first and select the relevant witness.

`op` defaults to `ASSERT`. For `RETIRE`, `CHALLENGE` or `REINSTATE`, pass
the original assertion's **action** ID as `target` and match its scope,
subject and key. Set `valid_at` explicitly for reproducible times. Omission defaults to the current time for text and 0 for existing witnesses. Explicit `0` means the Unix epoch. Optional `valid_to` is exclusive.
The receipt includes `action`, `committed_s` and `searchable_s`.
Text receipts also include `witness` and the `logical` tag for erasure. Index sync follows
commit. Check state before retrying an interrupted write.

In a separate fresh test store, run the following after `memory init`.
Here the first assertion has action ID 1. In a populated store use its
actual receipt. Each object is also a valid MCP `remember` argument.

```sh
memory remember --json '{"scope":"eng","subject":"tenant","key":"cleanup","text":"Approve A: purge","valid_at":10}'
memory remember --json '{"scope":"eng","subject":"tenant","key":"cleanup","text":"Withdraw A","op":"RETIRE","target":1,"valid_at":20}'
memory remember --json '{"scope":"eng","subject":"tenant","key":"cleanup","text":"Approve B: archive","source":"review-b","namespace":"clip","valid_at":20}'
memory resolve tenant --scope eng --key cleanup
memory resolve --json '{"scope":"eng","subject":"tenant","key":"cleanup","valid_at":15,"known_at":2}'
```

The current answer is B. The replay returns A. Erasing B using its logical
tag leaves `unknown_after_erasure=true` for the current decision and never
reinstates A. Test this in a disposable store with
`python3 ~/.local/share/shilu/scripts/litmus_benchmark.py ~/.local/bin/shilu`.

## Session import

The Python 3.10+ standard-library helper previews counts and byte size.
Inspect files for sensitive content before emitting data. Imported text
remains evidence without any authority action.

```sh
sessions=~/.local/share/shilu/scripts/import_sessions.py
python3 "$sessions" rollout.jsonl chat.jsonl minutes.md
python3 "$sessions" rollout.jsonl chat.jsonl minutes.md --samples 3
python3 "$sessions" --role user --contains cleanup --emit rollout.jsonl | memory import --jsonl -
```

Default preview prints counts and byte sizes only (no transcript text). Pass
`--samples N` to inspect up to `N` truncated single-line excerpts, and optionally
filter with `--role user|assistant|notes`, `--contains TEXT`, or `--limit N`
before emitting. Filtering preserves each record's original turn index in its
source ID so later full imports stay idempotent.

Auto-detection handles Codex response messages (event messages as a
fallback), Claude Code user/assistant text blocks and UTF-8 Markdown.
Force a single format with `--format codex`, `--format claude-code` or
`--format markdown`. Tool results, thinking blocks and non-text parts are
skipped. Original files are needed for full context. Each text block is a
separate record with encrypted format and role metadata. A source ID
includes a digest of the absolute path, block position and role. Repeating
unchanged input at the same path reuses receipts. Moving files changes
identity. The default namespace is `file`. For a custom `--namespace`,
grant import and read access explicitly with `--allow`.

## Offline JSONL ingestion

```sh
memory import --jsonl - <<'JSONL'
{"namespace":"file","source":"log","version":"1","text":"Snow in Oslo.","observed_us":12,"occurred_from":8,"occurred_to":10,"bindings":[{"subject":"Oslo","role":1,"grade":2}],"private_meta":{"origin":"example"},"idempotency_key":"log-1"}
{"namespace":"file","source":"meeting","records":[{"logical":"turn-a","text":"Morning."},{"logical":"turn-b","text":"Hello."}]}
JSONL
```

Each UTF-8 line describes one revision. Do not combine `--jsonl` with other
import options. The batch is parsed in memory. Keep batches small and consume
output only after successful exit.

- Supply `namespace`, `source` and nonempty `text`, or replace `text` with
  nonempty `records`. Each packed item requires `logical` and `text`. Items
  concatenate without separators and have separate keys. The same logical ID
  in a namespace shares an erasure boundary across revisions.
- `version` defaults to the lowercase hex SHA-256 of the raw text, `access`
  to `local`, `format` to 1. Per item, `logical` defaults to the single
  source ID, `family` to its logical ID and `kind` to 1. Text is split at
  UTF-8 boundaries into witnesses of at most 4096 bytes.
- `observed_us` defaults to 0. Occurrence bounds and binding validity bounds
  (`valid_from`, `valid_to`) are optional integer microseconds. Bindings
  require `subject`, with `role` and `grade` defaulting to 1. `private_meta`
  is encrypted JSON. Unknown fields, blank lines and empty bodies fail.
- The default identity is namespace, source and version. An explicit
  `idempotency_key` must be nonempty and unique within its namespace.
  Identical replays return the original IDs. Conflicting reuse and replay
  of erased evidence fail. The transaction commits before index sync.
- The JSON receipt contains `committed_s`, `searchable_s`, `inserted`,
  `skipped_idempotent`, flattened `witness_ids` and one `logical_tags` entry
  per unit. The two sequence fields distinguish committed and indexed data.

## External vectors

```sh
memory index --pending-vectors --vector-profile sample
memory open 1
printf '%s\n' '{"witness_id":1,"vector":[0.25,-0.75]}' |
  memory index --vectors - --vector-profile sample
memory locate --json '{"query":"launch","vector":[0.25,-0.75]}'
```

The pending JSONL contains `witness_id`, `kind`, revision `start_byte` and
`end_byte`, witness `offset` and `length`, and `revocation_epoch`. Read the
authorized bytes with `open`, then encode locally or through your own provider.
The numbers above only exercise the interface.

Supply distinct IDs per batch and 1–65536 finite f32 components per vector.
The first feed fixes dimension and profile (default `default`). Omission
thereafter reuses the profile. Existing IDs are skipped. The receipt reports
`inserted`, `skipped_idempotent` and `searchable_s`. Feed missing witnesses
until pending output is empty. Run `index` if the text index lags. An empty
feed can advance a vector manifest after erasure. A query requires a current
manifest and compatible vector. Hybrid search uses reciprocal rank fusion.

## MCP over stdio

Use the [host configuration example](../README.md#connect-other-mcp-hosts).
Send one UTF-8 JSON-RPC object per line. Requests fit in 6000 bytes including
the newline. Notifications have no response. The server also accepts `ping`.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"example","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"locate","arguments":{"query":"Orchid"}}}
```

The default tools are `locate`, `resolve`, `collect` and `open`. Their
arguments follow the read fields above. Use `tools/list` for advertised
schemas and CLI JSON for large vectors. Read `result.structuredContent`
or its serialized text in `result.content`. An invalid or unavailable call
returns error code `-32602`. With `serve --stdio --allow-write`, the client
also gets `remember`. Only grant this to clients authorized to change state.

## Erasure and recovery

Use the `logical=` tag from clip or file import, the `logical` field from a
text action, or a JSONL logical tag.

```sh
memory forget --logical "$tag"
# Review targets and copy the displayed plan hash into digest before proceeding.
memory forget --logical "$tag" --expected "$digest"
memory verify
```

Confirmation is irreversible. If interrupted, `memory index --recover` may
complete the authorized erasure. Run `memory verify` afterward. See
[erasure boundaries](M1_FORMAT.md).
