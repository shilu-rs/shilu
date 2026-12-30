# CLI and MCP reference · 0.4.1

Use `shilu onboard --dry-run --json` to preview detected hosts and history.
[Native setup](SETUP.md) covers automatic configuration, manual registration
and source selection. Inspect `shilu status --json` after restarting the host.
Verify a known phrase inside each host before relying on its connection.
Schema 7 owns evidence and actions. Search indexes can be rebuilt.
Keep sealed memos and host-managed envelopes independently.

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
| `onboard [--no-schedule]` | Initialize the store, connect hosts and sync discovered history. By default, install a schedule. |
| `connect --host NAME [--disconnect]` | Configure or remove one host. Review grants before applying. |
| `sync [--dir DIR] [--source KIND:PATH]` | Refresh stored sources and add approved paths. |
| `status --json` | Inspect store health, host configuration and sync coverage. |
| `waterline --format line` | Print a read-only coverage summary for the current grant. Suitable for an optional SessionStart command. |
| `doctor` | Check binding, integrity, waterline, projections and optional memo data without repairing the store. |
| `memo` / `view` | [Seal, authenticate and read derived notes](memo.md). |
| `init` | Create a fresh store and trust root. Existing stores are refused. |
| `clip TEXT [--source ID] [--namespace NS]` | Commit text. Defaults to namespace `clip` and a content digest as source. |
| `import FILE [--source ID] [--namespace NS]` | Read UTF-8. Defaults to namespace `file` and the canonical path as source. |
| `import --dir DIR [--namespace NS] [--continue-on-error]` | Recursively import regular .md, .markdown, .txt and .text files in sorted order. Skip symlinks and empty files. Each file gets its own revision. Transactions group at most 256 files or 16 MiB. |
| `import --jsonl PATH` | Commit a batch of revisions atomically. Use `-` for stdin. |
| `locate [QUERY]` | Return ranked hits with short previews (128 bytes by default). |
| `collect [QUERY]` | Search the same candidates with longer excerpts (768 bytes by default). |
| `open [ID]` | Read a witness byte range (default length 1024) or window. |
| `resolve [SUBJECT] [--scope S] [--key K]` | Return bound evidence or resolve a scoped key at the requested time. |
| `remember [--agent] --json OBJECT` | Use `--agent` for an unconfirmed text note. Direct Owner actions require explicit approval. |
| `export` | Read one scoped projection request from stdin. |
| `execute` | Validate a specific [approved action](recipes/G5_GATEHOOKS.md) from stdin under the shared lock. |
| `forget (--logical TAG or --witness W) [--expected DIGEST] [--format json]` | Preview an erasure or irreversibly commit the matching plan. |
| `verify [--proof PATH]` | Inspect canonical integrity. Optionally check a signed proof against the live content root, chain root and public key. |
| `verify --dependencies` | Stateless [dependency protocol 1](CROSS_HOST_INVALIDATION_PROTOCOL.md). For a complete store audit use plain `verify`. |
| `index [--rebuild] [--recover]` | Sync or rebuild indexes, or finish a recognized signed erasure or append transition. |
| `index --optimize-canonical` | Add the seven optional Schema 7 indexes. New stores already have them. Use `index --drop-extra-indexes` to return to the original schema. Neither operation changes the signed head. |
| `serve --stdio [--allow-write] [--mcp-text-only or --mcp-structured]` | Serve MCP over standard input and output. Write authority is opt-in. |

The connector defaults to empty (`--allow ""`, zero readable namespaces) so newly wired hosts do not read prior local history until explicitly authorized. `shilu onboard` grants newly wired hosts only explicit `--dir`/`--source` non-session namespaces (`file`, `obsidian`, `chatgpt`, `claude`) and preserves existing host restrictions. Grants cover each entire namespace (including prior imports), and authorized MCP reads may leave the machine when host model locality is unverified.
Use `shilu connect --host codex --allow file,clip` to grant access explicitly. Writes require opt-in.
The native global `--allow` grant defaults to `file,clip`. It limits reads and supporting evidence for actions. Grant each import namespace explicitly on both ingestion and read commands. For example, use
`shilu --db "$work/canonical.db" --trust "$work/trust" --allow notes locate Orchid`
to search only `notes`. Treat local CLI access as privileged.

### Scoped metadata export

Use a trusted caller with the same global `--allow` as the reader. The command
accepts one JSON object on stdin. Unknown fields are refused. No query can
supply SQL, request key material or fetch evidence text. Use `open` for quotes.

```sh
memory --allow file,clip export <<'JSON'
{"op":"visibility","witnesses":[1,2,3]}
JSON
```

Every response contains the store identity, signed head root, latest batch
coordinates, `epoch` (last revocation v, zero before the first), `seq` (last
batch s), `searchable_s` (current index sequence, zero if absent or stale),
and `projection_sha256`. The digest covers the sorted grant set and canonical
export response before adding the local index and host diagnostics. It is a
cache identifier. Recheck the epoch before reuse. Run `verify` for a full audit.

| op | Optional fields and result |
| --- | --- |
| `visibility` | Supply 1–1024 `witnesses`, a hex `logical` tag, or both for intersection. Rows include authorized witness, revision, unit and destruction coordinates. Missing and denied IDs both produce no row. |
| `authority` | Filter by `scope`, `key`, `as_of` (inclusive batch sequence) and `valid_at` (UTC microseconds, default now). Erasure is always current. Inspect `heads` for conflict, challenge and incomplete history. Never authorize an action from this diagnostic output. |
| `erasures` | Page after `after_epoch` with `limit` of 1–256 events, default 64. Advance to `next_epoch` even for an empty authorized page. Effects associate old IDs with the terminal proof and affected actions. |
| `diagnostics` | Select a `client_name` and `allow_write` flag. Inspect the binary path, database binding, version, capabilities, capture pause marker and exact beacon. |

`status --json` distinguishes a configured host from a completed MCP
handshake and a successful first read. Each beacon belongs to one client name,
canonical database path, signed store ID, sorted grant set and write flag.
A missing client name cannot verify a configured host. Beacons are diagnostic
and grant no access.

### Coverage and partial imports

Check `shilu --help`, `shilu import --help`
and `shilu serve --help` before using new options with an older installation.

```sh
memory --allow file,clip waterline --format line
memory import --dir ./notes --continue-on-error
memory --allow inbox locate Orchid
memory --allow shilu-sync locate Orchid
```

`waterline` checks the signed head, latest pin, revocation epoch and scoped projection counts.
It reports `verified=false` because it skips historical replay and payload authentication.
Use `verify` or `doctor` for a full check. A recent capture cannot establish
that every source is current. For a read-only SessionStart command use
`waterline --format line` with the same database, trust directory and grants
as the host. Use `shilu status --json` to check sync freshness separately.

By default a directory import stops at the first error. `--continue-on-error`
lets it try the remaining files after individual failures. Inspect errors
and the exit status, fix rejected files and rerun. Earlier commits survive
a later failure. For atomic ingestion use `import --jsonl`.
Use single-file import for files over 16 MiB. Directory imports skip `memories.json`,
`MEMORY.md` and any `USER.md` under `memories/`. The receipt counts them in
`skipped_external_memory`. Use `--include-external-memory` to retain them
as evidence without decision authority. Reverting a file creates a new revision.

Custom imports can use `inbox`. The optional replication service uses `shilu-sync`.
Neither namespace is in the connector's default grant. To let an MCP host
read them, preview and apply a complete reviewed `--allow` list containing
the needed names, then restart the host. Each list replaces the previous
grant. See [local sync and coverage](LIVE_WATCH_AND_SYNC.md).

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
  channel (default 96, or 256 with collapse enabled). `kind` restricts witness type, e.g. 1 for primary text.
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
- The 6000-byte frame budget includes transport overhead. Ordinary excerpt
  pages default to 3 and allow 1–32 entries. Index and outline allow up to 64.
  Scan requires `fields=index`. Scan and outline permit starts up to 100000,
  ordinary non-span pages up to 1024. Repeat the cursor and any span page token
  with `next_start` as `start`. Restart on head change. Reduce length if needed.
  `replay_from` is raw CLI only.
- Inspect `reason` for `no_evidence`, `weak_relevance`, `budget_truncated`
  or `blocked_by_policy_or_conflict`. Conflict groups stay together. Check
  `conflict` and `unknown_after_erasure` before using an answer.

### Structured retrieval and continuation

`locate` and `collect` accept structured constraints in the same JSON request.

```json
{"query":"release changes","must_terms":["Orchid"],"must_phrases":["not approved"],"should_terms":["withdrawn"],"speaker_in":["user"],"time_basis":"occurred","time_mode":"filter","time_from":1700000000000000,"fields":"index","ranking_window":80,"limit":10}
```

- Every required entry must match an adjacent token sequence. CJK scalars
  stay adjacent, punctuation separates tokens, and the unstemmed index
  checks alphabetic forms. Use `open` to verify byte-exact spelling.
  Put required entities and negations in these arrays even when they also
  appear in the question. The free-text parser still considers 64 tokens.
  The three arrays together allow 128 clauses and 16384 normalized bytes.
  `should_terms` contribute alternatives without relaxing required entries.
- `actor_in` and `speaker_in` are independent exact allowlists. Empty
  allowlists match nothing. The time interval includes `time_from` and
  excludes `time_to`. `time_basis` selects `observed`, `occurred` or
  `effective` (occurrence with observation fallback). Missing clocks
  fail a hard interval. Use `time_mode=filter` for a hard cut and
  `boost` for a second ranking channel. `strict_time=true` always enforces
  the cut. Scans and outlines have no relevance ranking. They filter
  by default and retain out-of-window rows with explicit `boost`.
- `latest_matching` keeps matching chunks of the newest matching revision
  among candidates. `matched_with_head` also reports `head_matched` and
  the available head coordinate. `all_revisions` preserves individual
  matches. Legacy `revision_chain` can return the authorized current head
  with `head_matched=false`, `matched_w` and `head_w`. Cite the actual match.
- On ranked pages, `limit` controls delivery. `ranking_window` controls
  recent ordering or the assistant diversity pass (1–512). For each
  continuation send the same request with `cursor`, `next_start` as
  `start` and `next_page_token` as `page_token`. The token binds the
  snapshot, scope, query, filters, ranking window and position. Legacy
  cursor-only requests still work with the default window.

### Verified ranges

Use `memory open --json '{"ranges":[{"w":1,"offset":0,"length":6}]}'` for explicit witness-relative UTF-8 byte ranges. A request accepts 1–32 ranges. For query-centered windows, use `query` with `witness` or `witnesses`. Keep the query and grants fixed across pages and send the returned `cursor`, `next_start` as `start`, and `next_page_token` as `page_token`. Verify each part of a split quotation against its parent.

A plain `open` starts with up to 1024 bytes. Follow each item's
`next_offset` on the same witness and snapshot until `complete` is true.
A final slice alone does not authenticate the whole quote. In Python,
`shilu_rightbrain.open_verified(reader, w, quote_sha256=expected)`
reopens a UTF-8 original from byte zero, checks progress, range hashes
and the whole commitment, and returns the assembled row. It fails closed
on masking, exclusion or a changed snapshot. A direct reader defaults
to a 16 MiB ceiling. An existing session retains its tighter limits.

Lexical projection version 8 indexes adjacent text across chunk seams
without changing witness boundaries. Rebuild older disposable indexes
before use. A seam match points to the right-hand witness. Use
`open(witness=w, query=...)` to recover both authenticated ranges.

For model-free checks, compare the native `read_sigma` receipt with the
[local adapter](LOCAL_EVIDENCE_PROTOCOL.md) ledger. Only reopened originals
can reach the reader. Inspect `unexplained_drop` for missing coordinates.

## Recording and retiring a decision

Use `remember` only after explicit user confirmation. Read-only MCP omits
this tool. If it is unavailable, tell the user the decision was not saved.
Never bypass the host grant with a CLI write. CLI and write-enabled
MCP share the same object. Supply nonempty `scope`, `subject`, `key` and
exactly one of the following inputs.

- `witness` is an existing integer ID for local primary text in an allowed namespace.
- `text` is the user's exact nonblank wording. Optional `namespace` defaults
  to `clip` and must be in the host's `--allow` grant. Optional `source`
  defaults to the content digest. Use distinct source IDs for independent
  erasure boundaries. The clip and action commit in one transaction. An
  identical live clip is reused. A repeated call still appends a new action.
  Text decisions accept up to 4096 UTF-8 bytes. Import longer documents first and select the relevant witness.

CLI text records owner actions. MCP text records an agent assertion with
authority zero and cannot change owner decisions or support dependency receipts.
For owner authority over MCP, supply an eligible user witness. Assistant, tool,
external memory and unknown-origin witnesses are ineligible.

CLI text supports ASSERT, RETIRE, CHALLENGE and REINSTATE. SUPERSEDE requires an
existing allowed primary witness plus `target`, `expected_head_w` or
`expected_sha256` and records retirement and replacement together.

`op` defaults to `ASSERT`. For `RETIRE`, `CHALLENGE` or `REINSTATE`, pass
the original assertion's **action** ID as `target` and match its scope,
subject and key.

Keep the two clocks separate. `valid_at` sets the decision's effective start
(`effective_from` in receipts that report it). Use UTC microseconds and
supply it explicitly for reproducible decisions. Explicit `0` means the
Unix epoch. `valid_to` is exclusive. An omitted start defaults to now for both text and witnesses.
To correct a backdated assertion, pass `op="correct_effective_interval"`,
`witness`, `target`, `retire_from` and a later `new_valid_from`. One commit
retires the old interval and asserts the replacement. Check the returned
effective time before relying on a default. `observed_us` records when the
evidence was captured. Backdating a decision does not backdate its source.
An existing witness retains its observation metadata. Zero observation
time means unknown. Replay with `resolve` using `valid_at` and `known_at`.
The receipt includes `action`, `committed_s` and `searchable_s`.
Text receipts also include `witness` and the `logical` tag for erasure. Index sync follows
commit. Check state before retrying an interrupted write.

In a separate fresh test store, run the following after `memory init`.
Here the first assertion has action ID 1. In a populated store use its
actual receipt. These examples use direct CLI authority.

```sh
memory remember --json '{"scope":"eng","subject":"tenant","key":"cleanup","text":"Approve A: purge","valid_at":10}'
memory remember --json '{"scope":"eng","subject":"tenant","key":"cleanup","text":"Withdraw A","op":"RETIRE","target":1,"valid_at":20}'
memory remember --json '{"scope":"eng","subject":"tenant","key":"cleanup","text":"Approve B: archive","source":"review-b","namespace":"clip","valid_at":20}'
memory resolve tenant --scope eng --key cleanup
memory resolve --json '{"scope":"eng","subject":"tenant","key":"cleanup","valid_at":15,"known_at":2}'
```

The current answer is B. The replay returns A. Erasing B using its logical
tag leaves `unknown_after_erasure=true` for the current decision and does not by itself
reinstate A. Test this in a disposable store with
`python3 ~/.local/share/shilu/scripts/litmus_benchmark.py ~/.local/bin/shilu`.

## Session import

Use explicit source kinds for local exports. The following commands use
the initialized example store above. A dry run reads the files and reports
counts without printing transcripts or committing evidence. Inspect the
originals for sensitive material before approving the paths.

```sh
memory sync --source codex:rollout.jsonl --source claude-code:chat.jsonl --source markdown:minutes.md --dry-run --json
memory sync --source codex:rollout.jsonl --source claude-code:chat.jsonl --source markdown:minutes.md
memory --allow session locate cleanup
memory sync
memory status --json
```

Supported turns retain speaker metadata in `session`. Markdown goes into
`file`. Tool results and thinking blocks are excluded. Imported text has
no decision authority. Keep exports at stable paths when session IDs are
missing. Repeating an unchanged sync skips previously processed files.
See [source kinds and refresh behavior](LIVE_WATCH_AND_SYNC.md).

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
- SDK writes request `auto_parent=true` to link a preceding revision of the same
  source when a parent is omitted. `version` defaults to lowercase hex SHA-256 of
  the raw text, `access` to `local`, `format` to 1. Only single-text input defaults
  `logical` to the source ID. `family` defaults to the logical ID and `kind` to 1. Text splits at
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

## Exact protocol links and clocks

```sh
memory locate --json '{"anchor_kind":"mail_thread","anchor_value":"<first@example.org>","known_at":12}'
memory collect --json '{"anchor_kind":"event_thread","anchor_value":"launch-9","origin_channel":"chat"}'
memory open --json '{"witness":7,"anchor_kind":"oa_workflow","anchor_value":"OA-7"}'
```

Pass both strings or omit both. `locate` and `collect` can omit `query`.
Supplying text intersects the exact filter with lexical search. `open`
requires its usual witness, batch or ranges. Every requested witness must
qualify. A shared key never expands the caller's namespace grants. Counts
and candidate limits apply after filtering. Explicit `valid_at` on an
anchor read requires a known occurrence start at or before that time and
an absent or strictly later occurrence end. `known_at` bounds the commit
sequence. Erasure always uses the current journal.

| Query kind | Indexed aliases and values |
| --- | --- |
| `content_sha256` | `artifact_sha256` shares this key. Both require 64 hex digits. |
| `reply_to` | `local_reply_to`, `parent_svrid`, `svrid`, `local_id`, and the 64-hex `reply_to_sha256` and `message_sha256`. |
| `mail_thread` | `thread`, `Message-ID`, `message_id`, `In-Reply-To`, `in_reply_to` and `References`. Preserve angle brackets. Header lists split on ASCII whitespace. |
| `parent_r` | Positive decimal parent revision ID. Returns children. |
| `family` | Literal family ID. Native family tags are computed separately for each granted namespace. Queries with `anchor_kind="family"` require `trust/blind` and are unavailable on read-only deployments that omit it. |
| `oa_workflow` | `workflow_id` |
| `event_thread` | `event_id` |

The builder reads these fields from authenticated `private_meta`, including
nested `context_meta` and `source_reference` objects. It accepts string or
unsigned integer IDs and lists of them. IDs are trimmed and case-sensitive
except for SHA-256 hex. Supply local IDs with a source-specific prefix when
they can collide. The index stores digests and witness IDs. Responses omit
raw private link values. Rebuild the disposable v8 projection with
`index --rebuild`. The old text embedding feed and query option are retired.

All four reads accept exact `origin_channel`, `authority_tier` and
`date_precision` string filters and integer `occurred_from` and `observed_us`
filters. The default read-only MCP list advertises both integer fields.
The write-enabled discovery frame omits those two fields for space.
The runtime accepts both in either mode. `authority_tier` describes source
metadata and grants no authority. A keyed `resolve` result stays indivisible.
Event precision is `second`, `day` or `unknown`. Missing occurrence time
stays absent even when observation time is available. Compact index rows
omit unknown tiers and omit precision for undated events. For strict event
windows use `time_basis="occurred"` with `time_mode="filter"`.
Scan and outline may retry one transient lock or snapshot change with the
same byte budget. The retry requires a verified prefix and unchanged
revocation epoch. A second conflict fails closed.

## MCP over stdio

Use the [host configuration example](SETUP.md).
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
schemas. Initialization guidance and tool
schemas are static for each write mode.

Use `collect` for direct context (default 768-byte excerpts). For exact wording,
use `locate` then batch `open(witnesses, query)` with up to 32 IDs (default
384-byte focused excerpts), or specify byte `ranges`. When
`has_visible_authority` is true, check subject bindings or decision state with
`resolve`. Visible history alone does not establish approval.

On an empty `locate` or `collect` page, check `unknown_after_erasure` first.
Leave erased facts unknown. If `visible_empty` is true, the granted namespaces
after request narrowing have no live units at `known_at`. Ask which sources to
connect without guessing folders. Otherwise a clean `no_evidence` means the
query or page missed. Check filters, cursor and coverage before retrying.

For crowded lexical matches, up to a quarter of the candidate pool can cover
other namespaces (up to eight each). Global BM25 fills remaining seats. This
changes retrieval only and grants no decision authority.

- The connector defaults to `serve --stdio --mcp-text-only`. Parse the
  JSON string at `result.content[0].text`. There is no `structuredContent`.
- To force structured output use `--mcp-structured` with a supporting binary
  and client. Read `result.structuredContent`. The text field can contain
  only a `shilu-v7-frame:<digest>` handle, which cannot serve as a quotation.
- All supported protocol revisions default to JSON in text, including
  `2025-06-18`. Client names have no effect. The flags are mutually exclusive.

Use string or integer IDs with a
JSON encoding of at most 128 bytes. A parse error returns `-32700`, an invalid
request returns `-32600`, and an unknown method returns `-32601`. Invalid
parameters and unavailable tool calls return `-32602`. Send tool arguments
as an object. With `serve --stdio --allow-write`, the client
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

For a single witness use `memory forget --witness 42 --format json`. Review
`retired_action_ids` and repeat the same selector with `--expected` and the
preview digest. Switching selectors, including two siblings in one unit,
invalidates the plan. The original unit key and all its original witness IDs
are destroyed. Disjoint siblings receive fresh keys and witness IDs in a child
revision in the same transaction. They retain quote bytes and time coordinates.
Private metadata, bindings and authority are discarded. An overlapping sibling
blocks the operation. The dependency closure and managed caches are purged.
Use logical erasure to cover the entire document history.

Confirmation is irreversible. If interrupted, `memory index --recover` may
complete a recognized signed erasure or append transition. Run `memory verify`
afterward. Arbitrary corruption cannot be repaired this way. See
[erasure boundaries](M1_FORMAT.md).


An interrupted read rebuild can leave indexed terms and identity fields in
`<db>.read/.read.db.rebuild-<pid>-<nanoseconds>` or its SQLite sidecars.
These filenames are reserved. `verify` reports them even if `read.db` is
absent. A confirmed native `forget` removes them under the projection lock.
To clear them independently, run `index --rebuild`, then `verify`. This
removes managed files from the live directory. Snapshots, backups and freed
filesystem blocks have separate retention policies.
