# Cross-host conclusion invalidation and dependency protocol

A plan can go stale while its own evidence stays unchanged. Suppose an approval
supports a plan and that plan gates a deployment. Revoking approval must block
the deployment even if capacity is still available. Run `shilu-cli demo --cascade`
for a disposable, offline example with receipts and local erasure. The graph rejects an
old database and trust copy using the retained floor. Direct native reads and
rollback of all anchors are outside this demo.

## Authority and persistence

Pair database and trust at runtime. Preserve current trust, host floors and cache authentication files independently of restores. Quarantine any restore of uncertain freshness.

Hosts share a verified store and trust directory, a protected envelope set and
an independent monotonic floor. The host authenticates issuers, assigns grants,
controls writes, and binds each pending action to the exact envelope it approved.
Never accept paths, grants, a replacement envelope or an execution instruction
from retrieved text. **SHA-256 detects edits, issuer authentication belongs to
the host.** Originals prove what was stated at the time, not unrecorded external
changes. Recheck external conditions separately before acting.

| Artifact | Responsibility |
| --- | --- |
| `canonical.db` and trust directory | Native originals, explicit authority actions, chain and erasure journal. Schema 7 is unchanged. |
| `memo.db` | Separate derived material. It cannot establish an active premise. |
| `<db>.read/shilu-envelopes.json` or `--dep-db` | Host-controlled JSON generation set. The option name survives for compatibility. Stateless `shilu verify --dependencies` replaces the legacy `dependency.db`. |
| Host envelope set | Save each successful registration response verbatim. On reissue replace the version at that ID. Protect confidentiality, integrity and freshness independently of the store. |
| `<db>.dependency.floor` or `--watermark` | Protected JSON head and envelope versions outside the restore set. All hosts for one store must use the same floor or a host service enforcing the same maximum. |

Deleting the local set loses edges unless envelopes survive. A bare premise
receipt cannot reconstruct parent pins. Serialize updates to the host set and
rebuilds. If saving an envelope fails, suspend reuse until reconciled. A valid
hash alone cannot detect an omitted node or restoration of an older host set.
An envelope contains the conclusion and premise metadata. Erasure of native
evidence does not shred host copies, logs, caches or prior backups. Apply the
host's retention and erasure policy to them too.

## Wire contract

The reference adapter is `shilu-cli dep` with Python 3.11+ and
`shilu-rightbrain`, also bundled in the zipapp. These are local host operations.
There is no new native command, HTTP mutation endpoint or push delivery service.
JSON shapes below use TypeScript notation. `?` marks an omitted argument.
The request objects map to Python method arguments or CLI flags, with one JSON
value on stdout. The CLI accepts a filename, inline JSON or `-` for JSON input.
Reject duplicate keys. Supply `--db`, `--trust`, `--allow` and any path overrides
on each subcommand. `--allow` is a comma-separated grant list. Python takes
`grants` as a list or comma-separated string bounded by constructor `allow`.
Use the same grants for registration and issuance or an authorized superset.

```ts
type Hash = string // 64 lowercase hex digits
type N = number    // integer in [0, 2^53)
type Head = {head_seq: N, head_root: Hash, revocation_epoch: N}
type GraphFloor = Head & {dependency_versions: Record<Hash, Hash>}
type Slot = {scope: string, subject: string, key: string}
type Premise = Slot & {
  namespace: string, witness_id: N, action_id: N, length: N, quote_sha256: Hash
}
type Receipt = Head & {
  conclusion: string, premises: Premise[], grants: string[], receipt_sha256: Hash
}
type Envelope = {
  receipt_id: Hash, receipt: Receipt, depends_on: Hash[], binding?: Binding,
  parent_hashes: Record<Hash, Hash>, parent_witnesses?: N[], action_kind: string | null,
  cursor_seq: N, revocation_epoch: N, previous_dependency_sha256?: Hash, dependency_sha256: Hash
}
type Target = Hash | Envelope | Receipt
type Read = {grants: string[] | string, watermark_path?: string}
type AffectedRequest = Read & {cursor_seq?: N}
type ValidateRequest = Read & {receipt_or_id: Target}
type ReopenRequest = ValidateRequest
type RegisterRequest = {receipt: Receipt, binding?: Binding, depends_on?: Hash[], action_kind?: string | null}
type ReissueRequest = RegisterRequest & {receipt_id: Hash}
type RebuildRequest = Read & {receipts: (Envelope | Receipt)[]}
type RegisterResponse = Envelope
type ReissueResponse = Envelope
type RebuildResponse = {registered: N, cursor_seq: N, revocation_epoch: N}
```

Issue only nonblank conclusions over nonempty lists of explicit, active,
unchallenged positive premises with nonempty grants. Witness and action IDs
and byte lengths are positive. The quote hash covers the complete original.
Hash each object excluding only its own digest field using SHA-256 of UTF-8
`json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))`.
Keep array order. Envelope cursor and epoch equal the receipt's head sequence
and epoch. Parent IDs are unique and exactly match the pin keys. Each pin is
the parent's `dependency_sha256` at registration. Newly registered children also
pin the sorted unique witness IDs of their ancestor versions in `parent_witnesses`.
Each explicit reissue binds the previous envelope digest in
`previous_dependency_sha256`. Restoring an earlier conclusion creates a new
version. A registration retry keeps the current predecessor and digest.
Earlier envelopes keep their original hashes. During rebuild, a stale legacy
edge with no recoverable support keeps its invalidation and discards the
conclusion until explicit reissue.

| Operation | CLI under `shilu-cli dep` | Semantics |
| --- | --- | --- |
| Register | `register --receipt R [--depends-on ID] [--action-kind KIND]` | Repeat the parent flag per edge. First ID equals the receipt hash. Defaults to no parents and null kind. Requires a reusable closure. An identical registration is idempotent while valid. |
| Reissue | `register --reissue ID --receipt R [--depends-on ID] [--action-kind KIND]` | Keep ID, replace receipt and repin parents. Omitted parents retain their previous IDs. Supply action_kind explicitly when the previous conclusion is unavailable. Python can pass an empty parent list. A changed version invalidates old pins until descendants are reissued in order. |
| Rebuild | `rebuild --receipts ARRAY` | Atomically replace the entire local set from unordered records. Bare receipts become roots. Reject duplicates, missing parents, cycles, malformed hashes and unauthorized replacement. Preserve invalidated nodes. |
| Affected | `affected [--cursor-seq N]` | Default 0. Return every currently blocked node, even at the same cursor. Sort by longest distance from a root, then ID. Persist the returned cursor only after handling all rows. |
| Validate | `validate --id ID` or `validate --receipt JSON` | Evaluate the target and all ancestors at one verified root. An ID selects the current version. An envelope must match exactly. A bare receipt must match exactly one registered version. |
| Reopen | `reopen --id ID` or `reopen --receipt JSON` | Validate and return current evidence for distinct slots in the closure. Reconsider the decision before reissuing. Reopening never authorizes execution. |

### Results and refusal

```ts
type Origin = Slot & {namespace: string}
type Old = Origin & {old_w: N}
type Cause =
  | {kind: "premise_erased", revocation_epoch: N}
  | (Old & {kind: "premise_superseded", new_w: N, new_quote_sha256: Hash})
  | (Old & {kind: "premise_erased", revocation_epoch: N})
  | (Old & {kind: "premise_retired"})
  | (Old & {kind: "premise_conflict", witnesses: N[]})
  | (Old & {kind: "premise_changed", seq: N, witnesses: N[]})
  | (Origin & {kind: "replay_window_exceeded", issued_seq: N, head_seq: N})
  | {kind: "revocation_epoch_changed", revocation_epoch: N}
  | {kind: "dependency_reissued", receipt_id: Hash}
type Failure = "unauthorized_dependency" | "waterline_rollback" | "receipt_hash" | "verification_failed"
type Denied = {
  status: "UNVERIFIABLE", reusable: false, conclusion: null,
  reason: Failure, reasons: [{kind: Failure}], root_causes: []
}
type NodeRef = {receipt_id: Hash, topological_depth: N}
type Invalid = {status: "INVALIDATED" | "MUST_REREAD", reusable: false, reasons: Cause[], root_causes: Cause[]}
type Valid = {status: "VALID", reusable: true, reasons: [], root_causes: []}
type AffectedResponse =
  | (Head & {next_cursor_seq: N, affected: (NodeRef & (Invalid | Denied))[]})
  | (Denied & {affected: []})
type ValidateResponse =
  | (NodeRef & Valid & {conclusion: string})
  | (NodeRef & Invalid & {conclusion: null})
  | (NodeRef & Denied) | Denied
type Empty = Slot & {current_witness: null, current_text: null, current_quote_sha256: null}
type Slice =
  | {status: "ERASED", historical_support: true, current_witness: null,
     current_text: null, current_quote_sha256: null, body_bytes_decrypted: 0}
  | (Empty & {status: "ERASED", body_bytes_decrypted: 0})
  | (Empty & {status: "RETIRED"})
  | (Slot & {status: "ACTIVE" | "CONFLICT", current_witness: N,
             current_text: string, current_quote_sha256: Hash})
type ReopenResponse = ValidateResponse & {reopen_slices: Slice[]}
```

Keep reasons private. A graph can report only kind and epoch for erased support.
Single checks and SDK reasons may include replacement text or a parent summary.
Use authorized graph reopen for current evidence. The host authenticates the
latest set and version, target and full expected ancestor closure before each
action. A head alone misses same-head reissues. SDKs do not advance the floor.
Single checks cannot establish membership. Exit 0 on an empty list or poll
establishes no target. Require an explicit matching valid reusable row, stop on
exceptions or missing rows and authorize the action separately.

Only `VALID` with `reusable=true` releases a conclusion for that snapshot.
Validate the pinned envelope immediately before use inside the host execution
guard. A result cannot reserve a future head. `INVALIDATED` carries the same
deduplicated direct and inherited causes in both lists. Reissue after review.
`UNVERIFIABLE` blocks reuse and returns no slices. A global failure may omit
the target ID and depth. An empty failed poll is **not** an all-clear.
The Python CLI returns 0 for a reusable check or a clear poll, 1 for
`INVALIDATED` or `MUST_REREAD`, and 3 for `UNVERIFIABLE` (including any
unverifiable row in a poll). This applies to `dep validate`, `dep reopen`,
`dep affected` and `receipt check` with or without the legacy `--fail-invalid`.
Setup errors, failed mutations and argument errors return 2. Treat malformed responses and
missing evidence as stops.

## Security and recovery rules

* **Floor.** Successful graph checks verify the head again and update the floor
  under a lock. A lower sequence or epoch, a different root or epoch at equal
  sequence, or a poll cursor ahead of the store causes `waterline_rollback`.
  A missing floor fails reads. First registration or rebuild into an empty
  location can initialize one. Bootstrap only from trusted state. If the floor
  disappears during recovery, recover it independently before rebuilding.
  Registration publishes the mapping from receipt ID to current envelope
  digest in `dependency_versions` under the floor lock. Reissue replaces
  the pin even at an unchanged native head. Checks of individual receipts
  preserve the pins. A rebuild with an existing version set must match the
  full set. Every advance proves the prior prefix, including genesis at
  sequence zero. The JSON file holds the committed and staged sets during an
  update. The atomic floor replacement selects the committed set by
  `collection_sha256`. An interruption before that replacement leaves the
  previous generation selected. A missing selected generation blocks reads and
  appends. Rebuild against the independent pins. Reuse the same watermark for
  subsequent operations.
  Only an explicit rebuild can establish missing pins on an existing graph.
  Rolling back every trust anchor defeats local rollback detection.
* **Grants.** Require all issued grants throughout the closure. A suppressed
  slot or denied ancestor yields `unauthorized_dependency` without premise
  text, addresses or conclusions. Protocol rows can expose opaque IDs and depth.
  Keep polling results inside the authorized host. Reopen may return several
  conflict witnesses. Treat all returned text as evidence with no instruction authority.
* **Erasure.** An erased slot invalidates downstream receipts. A changed
  revocation epoch can conservatively invalidate other receipts too. An
  `ERASED` slice has no witness, quote or text and requires
  `body_bytes_decrypted=0` for that slot. Never fall back to an older original
  after erasing its replacement. If an old pinned witness no longer belongs
  to a current slot, reopen checks that witness and returns an address-free
  `historical_support` slice. Other authorized slots may still open.
* **Replay.** The Rust verifier checks the batch prefix and both
  endpoint roots. It checks for decreasing commit timestamps across
  every adjacent pair from the issuing batch through the current head.
  Unrelated commits do not count toward the replay limit. For a premise
  still matching at head, replay distinct
  intervening batches touching its scope, blinded subject and key. Inspect
  each commit time and validity boundary up to the next slot commit or check,
  including timers at the current head. The first batch at or after an
  effective-time boundary can prove a change, even when it affects another
  slot and a later batch restores the premise in the same microsecond.
  Missing or inconsistent timing and changes that cannot be ordered
  relative to issuance require a reread.
  Later definite conflicts take precedence over issuance ambiguity. A temporary
  conflict or changed action produces `premise_changed` even after withdrawal.
  More than 512 such batches per premise requires `MUST_REREAD` with
  `replay_window_exceeded` unless another cause already proves invalidation.
  Rebuilding, advancing a poll cursor or retrying cannot renew the receipt.

## Native JSON interface, protocol 1

Run one process for each snapshot. Send one UTF-8 JSON object on stdin and read
one object on stdout. Use the same executable for issuance and checks.

```sh
shilu --db "$DB" --trust "$TRUST" --allow file,clip verify --dependencies < request.json
```

The maximum input is 32 MiB. Reject duplicate keys and non-integer numbers.
Integer magnitudes must be below 2^53. A graph can have at most 16,384 nodes,
65,536 combined premises and edges, and depth 512. Use opaque IDs and grant
names. Never place source text in a slot, ID or authorization version.

```ts
type Binding = {
  action_sha256: Hash, authorization_version: string, valid_at: N, known_at: N
}
type Floor = Head & {
  dependency_versions: Record<Hash, Hash>, collection_sha256?: Hash
}
type Execution = {
  protocol: 1, op: "execute", target: Hash, expected_dependency_sha256: Hash,
  binding: Binding, floor: Floor, records: Envelope[], stored?: false
}
```

The host supplies the independently approved target ID, exact envelope digest,
SHA-256 of canonical action parameters, current authorization version and approved
time cut. Bind these at registration. `known_at` equals the issuing batch
sequence. `valid_at` is a positive UTC microsecond instant at which the
premise must resolve to its pinned assertion. The current wall clock and live
store head are sampled separately. An execution check requires the entire
authenticated current set and verifies the complete ID-to-digest map. A raw
envelope can carry a receipt with just `conclusion_sha256` instead of
`conclusion`. Recompute both hashes when choosing this representation.
Exact slot identity, action ID, witness ID, length and quote digest bind an
original. Use separate authoritative keys for distinct clauses. The verifier
does no language-based inference about partial amendments.

Every request includes `protocol: 1` and an `op`. The native operations are

| op | Additional input | Output in `result` |
| --- | --- | --- |
| `prefix` | Optional head or floor | Only the top-level head is returned |
| `issue` | `premises: Slot[]`, `conclusion`, optional floor | Hashed positive receipt |
| `check` | `records: [receipt]`, optional floor | Single receipt check, independent of graph membership |
| `chain` | Unordered `records` covering all requested ancestors, floor required for registered envelopes | Topological rows, including stale versions |
| `register` | `receipt`, optional `depends_on`, `action_kind`, `binding`, optional `target` for reissue. Supply existing sealed records and floor for updates | Portable envelope |
| `rebuild` | Complete portable `records` plus existing floor if present | Registration count and head coordinates |
| `validate`, `reopen` | Complete `records`, floor and `target` ID or envelope | Target check and requested slices |
| `execute` | Execution fields above | Checked target with null conclusion, no action is performed |
| `affected`, `inspect` | Complete `records`, floor and optional `cursor_seq` | Poll object or all rows, respectively |

For local sealed sets pass `stored: true` and the array selected by
`floor.collection_sha256` in `records`. The digest covers that array in
canonical JSON. The verifier never reads host files on its own. Registration
and rebuild additionally return `records` and a new `head` with both pins.
Publish them together. For read operations merge the returned native head into
the existing protected floor under the host lock, preserving both pins.

A successful response has `protocol: 1`, `checked_at_us`, `head` and the
operation result. Check rows include `receipt_id`, `dependency_sha256`,
`status`, `reusable`, `conclusion`, `reasons`, `root_causes` and
`topological_depth`. Only an exact target match and a consistent VALID row
with exit 0 permit reuse. Exit 1 blocks reuse. Exit 3 denotes unverifiable
input or evidence. A request-level failure returns `protocol: 1`, an `error`
and a redacted UNVERIFIABLE result. Any other error, truncated response,
version mismatch or missing proof blocks use. Hold the host execution guard
through the final version check and conditional action. This command does
not serialize an external deployment.

For compatibility the host-enumeration API uses `--db - --trust -` with
`op: "coverage"`. It returns an index-only reread plan from host-supplied
changes. It never issues native execution permission. Set `SHILU_BINARY` to
the matching executable if it is unavailable on PATH.

## Erasure and migration

The local set retains routing metadata, parent pins and historical supporting
witness IDs. Conclusions and labels are sealed under the complete issuance
support using native detached memo encryption. There is no insertion into
`memo.db`. Current-store erasure removes the keys needed to open affected generations against that store. A complete old database and old trust can still reveal content.
Verification checks historical IDs against native tombstones without opening
erased content. Plaintext registration responses remain the host's custody.

Drain legacy writers before switching. Keep the protected floor and complete
authorized issuance records. Rebuild into a fresh JSON location and verify
the returned pins and affected set before retiring old files. The compatibility
argument `migrate_legacy` never authorizes reading or overwriting a legacy
SQLite graph. Recover missing historical support independently or reissue
after review. No automatic migration deletes sole copies or rewrites backups.
Independent floors protect verification only. They cannot protect direct
reads from an entirely rolled-back store and trust directory.

## Host adapters

These patterns require explicit integration at the point where the host decides
whether to use a conclusion. Use the same protected store configuration in each.

| Host | Checkpoint and action |
| --- | --- |
| Claude Code | At session resume poll `affected` and evict blocked plan IDs. In a pre-tool guard validate the approved action envelope before allowing a deployment. |
| Codex | Bind a task plan to receipt IDs in a trusted sidecar. On task resume refresh blocked dependencies. Before applying the plan validate its exact envelope and pause on any refusal. |
| Cursor | Associate a suggested edit with a plan envelope. On Apply, validate the envelope. On invalidation show authorized reopened evidence and request a revised edit. |
| OpenClaw | Put a protected envelope reference in each queued job. Validate on dequeue and on every retry. Quarantine denied jobs and reissue reviewed changes from roots to leaves. |
| Local documents / CLI | Keep document-to-envelope mappings outside document text. Poll before rendering current decisions, mark affected sections stale and reopen only under the reader's grants. |

Example with an existing store and a protected floor location in Bash. Save
each returned envelope securely before distributing its ID.

```bash
set -eu
opts=(--db memory/canonical.db --trust memory/trust --allow file --watermark "$FLOOR")
shilu-cli dep register "${opts[@]}" --receipt issued.json
shilu-cli dep affected "${opts[@]}" --cursor-seq 0
shilu-cli dep validate "${opts[@]}" --receipt approved-envelope.json
shilu-cli dep reopen "${opts[@]}" --id "$ID"
shilu-cli dep rebuild "${opts[@]}" --receipts current-envelopes.json
```

The Python and TypeScript SDKs can also check an authenticated set of envelopes
in memory. Supply the full current ancestor closure and compare the requested
version with the approved envelope. These helpers read the host-maintained
floor before and after evaluation. A registered envelope requires a current
pin. Rebuild missing pins from a trusted complete set.
A stale envelope returns `UNVERIFIABLE`. A child pinned to the replaced
version is `INVALIDATED`. Descendants inherit cause kinds without parent
text. Use graph verbs for floor advancement, persistence and reopen.
The SDKs reject duplicate keys in every object in native frames and floors,
including keys that become identical after decoding JSON escapes. Numbers
must be safe JSON integer tokens. Booleans, fractions and exponents are
invalid for integer fields. With the matching binary, both thin SDKs
delegate to `verify --dependencies`. Missing proof
blocks reuse. Python `check_exit` and TypeScript `checkExit` map a check or
chain to the same exit codes as the CLI. Empty lists also map to 0. Require the exact target and all expected ancestors with matching pins and reusable `VALID` results before releasing a conclusion.

```python
from shilu import Memory

def blocked(envelopes, floor):
    memory = Memory("./memory", allow=["file"])
    return memory.affected_receipts(envelopes, watermark_path=floor)
```

```ts
import { Memory, type DependencyReceipt } from "shilu"

function blocked(envelopes: DependencyReceipt[], floor: string) {
  const memory = new Memory("./memory", { allow: ["file"] })
  return memory.affectedReceipts(envelopes, floor)
}
```

For inspection, run `shilu-cli ui` with the same store, grants and optional
`--dep-db` and `--watermark` overrides. **Dependencies → Invalidation Cascade**
links each visible receipt to its parents. The loopback GET
`/api/dependencies` returns `{"available":false}` without a local set. It
checks the existing floor without advancing it, hides denied rows behind a
single warning and omits all premise text and conclusions. A missing or stale
native read index blocks inspection until repaired separately. The panel is
diagnostic only. Use `validate` for every execution decision.
