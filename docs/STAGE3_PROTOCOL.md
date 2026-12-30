# Stage 3 local protocol freeze · Schema 7

This contract binds the existing [CLI and MCP](MCP_AND_CLI.md), [read
semantics](M2_READ.md) and [dependency protocol 1](CROSS_HOST_INVALIDATION_PROTOCOL.md).
Stage 3 adds no MCP tools, SQL access, model requirement or new schema version.
Callers pin the binary, parser executable and grants. A successful process
exit and a complete, validated reply are both required. Additive response
fields are allowed. Changes to authority, erase scope, clocks, frame
interpretation or the meaning of an existing field require a new protocol.

## Reads

All four operations accept a CLI JSON object or MCP tool arguments. A host
grant can only be narrowed by `namespaces`. UTC microseconds `valid_at` and
inclusive batch sequence `known_at` select different clocks. Current
revocations apply to every historical cut.

| Operation | Input and result |
| --- | --- |
| `locate` | Search `query` for ranked candidates. Duplicate quotations may fold into `also_in`. Distinct origins can have identical bytes. |
| `collect` | Request longer excerpts or `fields=index` with `order=scan`. Preserve distinct witnesses even for repeated wording. Use `exhausted` for scan completion. |
| `open` | Supply `witness`, `witnesses` or explicit `ranges`. Offsets and lengths are witness-relative UTF-8 bytes. Use the returned bounds, `range_sha256` for the range and `quote_sha256` for the entire witness. Binary slices may return `bytes_hex`. |
| `resolve` | Select `subject`, `scope`, `key` and both clocks for decision state. Without a key, retrieve bindings. Preserve conflict groups and leave `unknown_after_erasure` unknown. |

A consumer checks `reason`, `evidence`, `conflict`, `unknown_after_erasure`,
coverage and pagination before quoting. `no_evidence`, `weak_relevance`,
`budget_truncated` and `blocked_by_policy_or_conflict` cannot establish absence.
An empty authorized collection differs from an empty query page. A witness
identifier `w` is local to a store. Only a visible primary witness can support
a new owner assertion under the normal authority rules. OCR and schema cards
are `kind=2, derived=true, instruction_authority=none`.

### Transport and waterlines

Use `serve --stdio`. Exchange one UTF-8 JSON-RPC 2.0 object per line, at most
6,000 bytes including newline and envelope. Use `initialize`,
`notifications/initialized`, `tools/list` and `tools/call`. Notifications have
no reply. IDs are strings or integers encoded in up to 128 bytes. By default
parse JSON from `result.content[0].text`. With `--mcp-structured`, consume
`result.structuredContent`. A digest handle has no quote text. Only
`--allow-write` adds `remember`. An agent text assertion carries zero owner
authority.

Keep query, grant, cursor and snapshot fixed. Pass `next_start` as `start`
and `next_page_token` as `page_token` when present. Restart on head or epoch
change. Compare `committed_s` to `searchable_s` before promising search
visibility. Never substitute the time of a directory scan for the signed
head. Recheck a cached disclosure against the current revocation epoch.

## Local controls

| Contract | Wire and failure rule |
| --- | --- |
| verify | `verify` validates canonical history and integrity. `verify --proof PATH` checks a proof. Use `verify --dependencies` for authenticated receipt collections and the independent floor. |
| erase | Preview `forget --format json --witness W` or `--logical TAG`. Confirm the same selector with `--expected PLAN`. A changed plan or failed purge blocks success. Check `erased_witness_ids`, `keys_destroyed`, `epoch` and `projections_purged`. A witness targets its unit and associated derived units in that revision. A logical tag spans revisions. Disjoint siblings may be reissued. External originals, logs, exports and prior copies remain outside this receipt. |
| coverage | Use `waterline` for signed store progress and `status --json` or `sync --json` for source coverage. The host records per-namespace counters, `synced_at_utc` and `valid_until_utc` (one hour). Honor stale, failed, unknown, missing files, omitted attachments, unsupported formats and parser gaps even when other sources succeeded. MCP `external_coverage` is grant-filtered, bounded to 1,024 bytes and can be unknown. |
| export | Pass one JSON object on stdin to `export` with `op=visibility`, `authority`, `erasures` or `diagnostics`. Protocol 1 returns scoped metadata and `store_id, root, seq, epoch, searchable_s, projection_sha256`. Use visibility rows for logical tags. An unavailable index reports zero searchable sequence. Advance erasure pages by `next_epoch`. |
| execute | Follow the [approval binding](recipes/G5_GATEHOOKS.md). Check exact argv digest, authorization version, both clocks, target receipt, expected dependency digest, stored collection and independent floor under the read lock. Only exit zero with `VALID` and `reusable=true` permits the trusted host to dispatch the pinned action. The verifier launches nothing. |

## Out-of-process document adapter

Install `shilu-parsers[pdf,vision]` for the macOS path. Run `sync --dir DIR`
or provide a markdown or obsidian source. The host resolves the same absolute
PATH executable for discovery and execution. Only the selected file's bytes
travel to `shilu-parsers parse-v1 EXT` on stdin. The worker accepts up to
64 MiB, uses a private temporary descriptor and returns one UTF-8 JSON
object of at most 16 MiB within 35 seconds. Example response shape for a
native slide follows.

```json
{"sha256":"<input SHA-256>","blocks":[{"coordinate":"[Slide 2]","kind":"text","text":"Orchard"}],"gaps":[]}
```

The host checks the digest and constructs the revision itself. PDF pages,
slides, notes, document paragraphs and sheet rows keep their coordinates
in private metadata. Empty page labels produce no primary evidence. The
adapter uses the local Apple Vision bridge for scans and images. OCR blocks
also carry the PNG digest, backend and a local 8×8 luminance descriptor.
When reopening an authorized original, verify its input digest and use
`open_png` with the physical page or embedded member. Compare the rendered
digest to the visual slot. A text `open` alone retrieves the stored quote.

No heavy parsing runs inside the CLI writer lock. The host submits one
ordered revision through the kernel port, then refreshes the index. The
version commits to the actual parent, input digest, format and ordered
blocks. Moving a page boundary changes the version even if the concatenated
text matches. A repeat skips an unchanged live head. A → B → A has three
revisions. The store-scoped file identity uses volume, file ID and available
birth time. A unique move precedes a same-path replacement in a scan.
The watcher cursor preserves logical identity through atomic saves. Keep
that cursor with its store. An unobserved move combined with a new inode
cannot be proven by content equality. Hard links are refused.

Failures appear as `sync.namespaces.<namespace>.parser_gaps` by extension
and reason, including `pdf:missing_parser`, `png:ocr_unavailable`,
`pdf:parser_crash`, `pdf:parser_timeout` or `cache_failure`. Partial results
can retain real native blocks. Unresolved gaps are retried. The worker has
no model endpoint. This process boundary assumes a trusted installed tool.

The optional projection lives at `DB.parsers-STORE_ID/pages.db`. Only after a
live commit does `retain` write OCR variants and visual slots under the decimal
revision ID. Cache creation is announced before commit so even an empty cache
can be fenced. A confirmed forget sends affected revision IDs to `purge`,
which withdraws both tables, fences late inserts and reads back the result.
Both projection operations have five-second deadlines. A failed or missing
worker with a registered cache prevents a success receipt. Before first
cache use, erase requires only the binary. A failed later canonical operation
may leave disposable rows already removed. Inspect the live plan and retry
the confirmed withdrawal. The cache is a local plaintext derivative and
must stay within the store's access boundary.

## Acceptance and the three litmus cases

The [strict litmus suite](../benchmarks/litmus/README.md) independently checks
L1 time isolation and valid supersession, L2 key destruction, projection
withdrawal and restore denial, and L3 dependency invalidation through
intervening changes and execution checks. A fast document smoke cannot
certify those separate measurements.

On macOS with Python 3.11+, pip, setuptools ≥77, Pillow, PyMuPDF, PyObjC
Vision, python-pptx and openpyxl installed locally, use an exported source
tree and cached Cargo dependencies.

```sh
cargo build --locked --offline -p shilu
python3 scripts/smoke_180s.py --binary target/debug/shilu
```

The timer includes offline installation of the exported parser into a
temporary environment, onboarding, native and OCR searches, physical page
readback, both erase selectors, rename, rescan and integrity verification.
The build is measured separately. A missing prerequisite or elapsed time
of 180 seconds or more fails acceptance.
