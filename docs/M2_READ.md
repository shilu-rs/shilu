# M2 reads and recovery

Use the same private database and independently retained trust path for every invocation. The shell examples assume the wrapper in the [README](../README.md).

```sh
shilu import --dir ./notes
shilu locate '星际Project'
shilu collect --json '{"query":"星际Project","namespaces":["file","clip"],"external_coverage":"gap"}'
shilu remember --json '{"scope":"personal","subject":"self","key":"topic","witness":1}'
shilu resolve self --scope personal --key topic
shilu open 1 --offset 2 --length 12
shilu index --rebuild
shilu serve --stdio
```

The default namespace grants are `file,clip`. Set the global `--allow ns1,ns2` before the subcommand. A tool request can narrow the grants. Directory import recursively visits regular Markdown and text files in sorted order and skips empty files and symlinks. The canonical file path and version digest define the idempotency identity. Each nonempty file commits independently. A failed import can be resumed by repeating the command. A clip accepts an explicit source or uses its content digest.

## Issuing a read

The four read commands support `--json` with the same fields as MCP tool arguments. MCP returns the frame under `result.structuredContent`. The stream uses one UTF-8 JSON-RPC object per line. Only an explicit `--allow-write` exposes `remember`. It records an authorized assertion from an existing allowed text Witness. For RETIRE, CHALLENGE or REINSTATE supply `op` and the target action ID. Treat this option as delegation of local authority. OCR output and generated media descriptors never carry instruction authority.

The Rust host builds a plan with `Request::plan`, calls `Index::prepare`, and calls `Pending::emit` directly on its final writer. A caller that buffers the response for later transmission must move the gate to that last writer. Keep database handles, encoder callbacks, raw candidate APIs and trust paths inside the trusted process. External integrations only receive the read primitives. The gate checks the current signed head, revocation generation and dependency liveness under a shared journal lock through the final flush. An invalidated response must be discarded.

* `valid_at` is a UTC microsecond instant. `known_at` is the v7 batch sequence. Erasure always applies, including to historical reads. A valid RETIRE survives its lost evidence. A resulting empty state carries `unknown_after_erasure`.
* A subject plus key uses the materialized interval index. Historical knowledge queries replay just that key. A subject without a key reads bound evidence. An incomplete or ambiguous alias fails closed. A cursor is the canonical head digest. A stale cursor requires a fresh query.
* The budget covers serialized bytes including the newline and reserves room for the RPC envelope and external coverage. The default page has three evidence slots. A search or window can request a larger page within the same 6,000-byte ceiling. Conflicts consume a single atomic group. If the requested budget cannot carry even the mandatory fields, the request fails closed.
* `open` uses witness-relative byte offsets. A partial UTF-8 sequence is returned as hex. `range_sha256` commits exactly the returned bytes. `quote_sha256` comes from the authenticated parent commitment. Body and metadata decryption are metered separately.
* `no_evidence`, `weak_relevance`, `budget_truncated` and `blocked_by_policy_or_conflict` are distinct responses. The last reason can accompany a complete conflict group.

## Natural-language search and bounded delivery

`locate` and `collect` search the same candidate set. Short previews default to 128 bytes and longer excerpts to 768. FTS5 searches the whole quote. The excerpt selector looks for distinct search terms within the first 4,096 bytes, or the requested length if larger. A very late match may therefore be outside the excerpt. Read `offset`, `length` and `total_bytes` before using `open` for a different range.

The query accepts up to 4,096 UTF-8 bytes. The analyzer uses the first 64 tokens, overlapping CJK pairs, mixed-script boundaries, English word prefixes and a small stop list. Exact phrases remain eligible when all terms are stop words. Scope and knowledge checks precede the BM25 candidate cutoff. Distinct term coverage, phrase matches and mixed-script matches affect rank. Nested anchor witnesses are retained in the document projection for lineage and `open`, but they are excluded from FTS5. A lexical locate request with `kind: 3` returns an explicit error directing the caller to `open(witness=...)`. Use `kind: 1` for primary text or `kind: 4` for migrated memory items. A supplied query vector joins the lexical ranking by reciprocal rank fusion with constant 60. Large vectors require a Rust caller or CLI JSON because the MCP input frame is bounded too.

After the cutoff, each term and the exact phrase use one FTS5 posting-list scan bounded by the lowest and highest candidate IDs. SQLite intersects each scan with the exact scoped ID set. The unary plus on `+rowid IN` keeps the planner from opening a new MATCH cursor for every candidate. The plan and score parity tests in `lexical.rs` cover this optimization. No additional index or persistent cache is required.

```sh
shilu collect --json '{"query":"Where was the harbor picnic held?","candidate_pool":96,"limit":12,"length":256,"budget":6000}'
shilu locate --json '{"query":"北辰项目 Aurora 的评审安排在哪里？","limit":5}'
shilu open --json '{"witness":7,"before":2,"after":2,"limit":5,"length":320}'
```

* `candidate_pool` is per retrieval channel and ranges from 1 to 512, default 96. `limit` ranges from 1 to 32, or up to 64 with `fields: "index"`. The byte budget can reduce the number returned.
* `time_from`, `time_to`, `strict_time`, `order`, `collapse`, `max_per_family`, `fields` and positive-only `perspective_in` control the VERSION 3 read projection. `fields: "index"` returns authenticated coordinates without decrypting witness bodies. `witnesses` opens up to 32 visible witnesses under one disclosure gate.
* Repeat the same request with the returned `cursor` and `start` set to `next_start` until the latter is null. The cursor pins the current head. Repeat the original search terms, grants, ranking parameters and vector for every page. An empty truncated page means the evidence did not fit. Reduce the requested length or increase the frame budget within its ceiling.
* The host can assemble a larger evidence budget across calls. Charge each included excerpt and its metadata to that budget, deduplicate witness IDs and keep the final disclosure gate on each frame. The public evaluation uses a 24,000-byte evidence packet, with a separate budget for explicit windows.
* A window on a primary text witness accepts up to 16 turns on each side and zero offset. It emits the center, previous turns nearest first, then following turns. Only live primary witnesses in the same revision qualify. Each turn goes through the regular scope and disclosure checks. Single-witness range reads retain byte-exact behavior.

## Disposable data

The sibling directory with suffix `.read` contains sensitive, disposable projections. Protect it with the same access controls as the database and exclude it from backups. The text and interval indexes share one SQLite transaction and input manifest. A media extractor registers a named projection under `media/`. The standard OCR extractor consumes existing OCR text in a media manifest. It runs no external recognition service.

`index` syncs the built-in text, state and OCR builders. Other extractors and vector builders require their registered Rust providers to regenerate output. A vector provider supplies its profile, document chunk digests and f32 values through `vector::Encoder`. Use `Vector::sync` with the same cached Vector instance across commits and `Vector::rebuild` after changing the profile. Supply the matching query vector and read view for vector search. The CLI never connects to v6 or invokes a remote model. Old immutable views can retain old allocations until readers drop them. Their output remains subject to the current denial gate.

To discard all projections, close local readers and remove only the sibling projection directory. Rebuild using the canonical file, trust root and the same providers. Preserve the trust files separately. The manifest rejects an incompatible store, version or prefix.

## Revocation

Run `forget` first without confirmation to obtain the plan digest. Supply `--expected` only to commit that plan. A signed intent pins the prepared plan before journal publication. Once the journal entry is durable, ordinary opens reject stale state. Projection cleanup runs after the brief exclusive journal lock. Physical purge removes target memberships, rewrites affected vector segments and clears obsolete files before completing the erasure receipt. The registered projection directory must be shared by all processes managing the same store.

After a process crash, `shilu index --recover` resumes the signed intent, verifies the checkpoint or finishes its publication and syncs built-in indexes. An already planned authorized erasure may finish even if the process exited before the denial was published. Do not replace trust files to clear an error. This recovery protocol covers erasures. It does not repair arbitrary interrupted ordinary imports, restore external snapshots or sanitize filesystem history.

## Destructive offline gates

The ignored tests run separately from the lightweight workspace suite. The harness requires an isolated M1 shadow, a stable read-only v6 vector source and a new measurements directory on the designated APFS evidence volume. It checks the volume against the preconfigured `M2_VOLUME_UUID`, uses private copy-on-write clones and verifies the M1 signature. The offline vector adapter accepts only matching text digests for real Witness ownership. Legacy rendered memory embeddings contribute to the matrix load through segregated digest fixtures with no user read grant. New delta fixtures use synthetic f32 values. The cold latency metric includes reopening the connections and trust root, with normal OS caches.

```sh
python3 scripts/m2_shadow.py "$M1_SHADOW" "$V6_VECTOR_DB" "$M2_EVIDENCE"
python3 scripts/m2_acceptance.py "$M2_EVIDENCE"
```

The receipt consolidates the raw logs, both erasures, connection and concurrent timings, per-case decryption counters, segment hashes, host parity and the exact local commit. Run acceptance from a clean checkout for the measured revision. These experiments leave the active host and v6 writer unchanged.

## M3 offline packet adapter

The comparison harness maps the frozen conversation identifiers to migrated witness IDs and verifies every returned quote hash. [Turn ordering](../scripts/m3_packet.py) accepts only the permitted revision membership, speaker metadata and ranked centers. Repeated hybrid hits on long assistant responses can consume the packet before the initial request is visible. The adapter includes that session's opening user turn before another assistant hit, then adds local neighbours. This logic belongs to the offline packet host. The four public primitives continue to return individually gated frames. Run the examples with `python3 -m doctest scripts/m3_packet.py`.
