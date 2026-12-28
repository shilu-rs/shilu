# M2 reads and recovery

Use the same private database and independently retained trust path for every invocation. The shell examples assume the wrapper in the [README](../README.md).

```sh
memory import --dir ./notes
memory locate '星际Project'
memory collect --json '{"query":"星际Project","namespaces":["file","clip"],"external_coverage":"gap"}'
memory remember --json '{"scope":"personal","subject":"self","key":"topic","witness":1}'
memory resolve self --scope personal --key topic
memory open 1 --offset 2 --length 12
memory index --rebuild
memory serve --stdio
```

The default namespace grants are `file,clip`. Set the global `--allow ns1,ns2` before the subcommand. A tool request can narrow the grants. Directory import recursively visits regular Markdown and text files in sorted order and skips empty files and symlinks. The canonical file path and version digest define the idempotency identity. A transaction groups up to 256 files or 16 MiB. A failed import can be resumed by repeating the command. A clip accepts an explicit source or uses its content digest.

## Issuing a read

The four reads accept CLI JSON. `replay_from` is raw CLI only. MCP sends one UTF-8 JSON-RPC object per line. Parse JSON from `result.content[0].text` by default. For `result.structuredContent` use `--mcp-structured`. Only `--allow-write` exposes `remember`. Use exactly one of text or an existing allowed primary witness. MCP text has zero authority. Its receipt carries `authority_level=agent_asserted` and a `promote_hint`. An eligible owner action returns `authority_level=owner_authoritative`. Use eligible user witnesses for ASSERT, RETIRE, CHALLENGE and REINSTATE. For the latter three specify the target action ID. SUPERSEDE requires a witness and `target`, `expected_head_w` or `expected_sha256`. It retires and replaces together. Delegate writes only to trusted clients. OCR and media descriptors carry no instruction authority.

The Rust host builds a plan with `Request::plan`, calls `Index::prepare`, and calls `Pending::emit` directly on its final writer. A caller that buffers the response for later transmission must move the gate to that last writer. Keep database handles, encoder callbacks, raw candidate APIs and trust paths inside the trusted process. External integrations only receive the read primitives. The gate checks the current signed head, revocation generation and dependency liveness under a shared journal lock through the final flush. An invalidated response must be discarded.

* `valid_at` is a UTC microsecond instant. `known_at` is the v7 batch sequence. Erasure always applies, including to historical reads. A valid RETIRE survives its lost evidence. A resulting empty state carries `unknown_after_erasure`.
* A subject plus key uses the materialized interval index. Historical knowledge queries replay just that key. A subject without a key reads bound evidence. An incomplete or ambiguous alias fails closed. A cursor is the canonical head digest. A stale cursor requires a fresh query.
* The budget covers serialized bytes including the newline and reserves room for the RPC envelope and external coverage. The default page has three evidence slots. A search or window can request a larger page within the same 6,000-byte ceiling. Conflicts consume a single atomic group. If the requested budget cannot carry even the mandatory fields, the request fails closed.
* `open` uses witness-relative byte offsets. The reader aligns UTF-8 boundaries when possible and returns binary fragments as hex. `range_sha256` commits to the original byte range, including any redacted bytes. `quote_sha256` comes from the authenticated parent commitment. Body and metadata decryption are metered separately.
* `no_evidence`, `weak_relevance`, `budget_truncated` and `blocked_by_policy_or_conflict` are distinct responses. The last reason can accompany a complete conflict group.

## Natural-language search and bounded delivery

`locate` and `collect` search the same candidate set. Short previews default to 128 bytes and longer excerpts to 768. FTS5 searches the visible portions of the quote. The excerpt selector looks for distinct search terms within the first 4,096 bytes, or the requested length if larger. A very late match may therefore be outside the excerpt. Read `offset`, `length` and `total_bytes` before using `open` for a different range.

A leading or trailing run of complete `system-reminder`, `environment_context`, `user_instructions` or `user_memories` elements on separate lines is omitted from search. The canonical original stays intact. By default previews and opens replace these spans with a labeled byte count. For byte verification, use `open` with `include_injected: true` and hash the raw range. Treat any host-supplied text as untrusted. The same option changes display on `locate` without broadening search. External memory and fully injected turns are excluded from search.

The `speaker` field distinguishes users, assistants, agent writes and imports. Assistant replies remain searchable. They record what an AI said and cannot establish a user decision. The first two relevance seats stay open to either speaker. Later seats favor competitive alternatives after the assistant allowance is used. Echoes of injected text rank last. When available, use `prev_user_w` to inspect the preceding user turn. Identical quotes from different speakers retain distinct witnesses.

The query accepts up to 4,096 UTF-8 bytes. The analyzer uses the first 64 tokens, overlapping Han and kana pairs, Korean words, Thai clusters, mixed-script boundaries, English word prefixes and a small stop list. Standalone Chinese particles are suppressed. Case and accent folding preserve original byte offsets. Dates, ordinals and quantities can boost a match without requiring the number to appear. Scope and knowledge checks precede the BM25 candidate cutoff. Distinct term coverage, phrase matches and mixed-script matches affect rank. Nested anchor witnesses are retained in the document projection for lineage and `open`, but they are excluded from FTS5. A lexical locate request with `kind: 3` returns an explicit error directing the caller to `open(witness=...)`. Use `kind: 1` for primary text or `kind: 4` for migrated memory items. A supplied query vector joins the lexical ranking by reciprocal rank fusion with constant 60. Large vectors require a Rust caller or CLI JSON because the MCP input frame is bounded too.

For relevance ordering, up to two distinct structured identifiers get an independent phrase probe. Each must contain ASCII letters, digits and at least one dot, hyphen or underscore, with no empty segment and a length of 4–96 bytes. For example, the phrase for the synthetic code `D-00000000-01` keeps both the initial stop word and the leading zero in `01`. Each probe selects at most one witness from the original authorized match set before its BM25 cutoff. These witnesses occupy the first available lexical positions within the existing candidate pool. Total counts, recency ordering, and index-only decryption budgets are unchanged. The unstemmed index normalizes case and separators. Verify the literal identifier, its boundaries and the selected revision using `open` before relying on an exact match.

After the cutoff, each term and the exact phrase use one FTS5 posting-list scan bounded by the lowest and highest candidate IDs. SQLite intersects each scan with the exact scoped ID set. The unary plus on `+rowid IN` keeps the planner from opening a new MATCH cursor for every candidate. The plan and score parity tests in `crates/shilu-read/tests/unit/lexical.rs` cover this optimization. A single in-memory slot reuses lexical candidate ranks for repeated index and excerpt requests. Each response reopens evidence as needed and passes the disclosure gate.

```sh
memory collect --json '{"query":"Where was the harbor picnic held?","candidate_pool":96,"limit":12,"length":256,"budget":6000}'
memory locate --json '{"query":"北辰项目 Aurora 的评审安排在哪里？","limit":5}'
memory open --json '{"witness":7,"before":2,"after":2,"limit":5,"length":320}'
```

* Search pools range from 1 to 512 per channel, default 96 or 256 with collapse enabled. Ordinary excerpt pages default to 3 and allow 1–32. Index and outline allow up to 64. Scan requires `fields=index`. Scan and outline permit starts up to 100000, ordinary non-span pages up to 1024. Repeat any span page token with the cursor. Use `index --pending-vectors --limit N` to bound output.
* `time_from`, `time_to`, `strict_time`, `order`, `collapse`, `max_per_family`, `fields` and positive-only `perspective_in` control the version 5 lexical projection. Vector and media projections remain at version 4. `fields: "index"` returns authenticated coordinates without decrypting witness bodies. `witnesses` opens up to 32 visible witnesses under one disclosure gate.
* Time bounds use UTC Unix microseconds in `[time_from, time_to)`. Equal bounds yield an empty result and reversed bounds are invalid. Use `strict_time: true` to require the window for ranked search. Otherwise the window contributes a separate ranking channel. Scan and outline apply the window before grouping. The optional `event_only: true` on these two paths excludes rows without an occurrence timestamp. This keeps undated rows from masking dated turns in as-of queries.
* Repeat the same request with the returned `cursor` and `start` set to `next_start` until the latter is null. The cursor pins the current head. Repeat the original search terms, grants, ranking parameters and vector for every page. An empty truncated page means the evidence did not fit. Reduce the requested length or increase the frame budget within its ceiling.
* The host can assemble a larger evidence budget across calls. Charge each included excerpt and its metadata to that budget, deduplicate witness IDs and keep the final disclosure gate on each frame. The public evaluation uses a 24,000-byte evidence packet, with a separate budget for explicit windows.
* A window on a primary text witness accepts up to 16 turns on each side and zero offset. It emits the center, previous turns nearest first, then following turns. Only live primary witnesses in the same revision qualify. Each turn goes through the regular scope and disclosure checks. Single-witness range reads retain byte-exact behavior.

## Native indexes and host state

The sibling directory with suffix `.read` contains sensitive indexes and host-managed state. Protect it with the same access controls as the database and separate rebuildable data from protected host backups. The text and interval indexes share one SQLite transaction and input manifest. A media extractor registers a named projection under `media/`. The standard OCR extractor consumes existing OCR text in a media manifest. It runs no external recognition service.

`index` syncs the built-in text, state and OCR builders. Other extractors and vector builders require their registered Rust providers to regenerate output. A vector provider supplies its profile, document chunk digests and f32 values through `vector::Encoder`. Use `Vector::sync` with the same cached Vector instance across commits and `Vector::rebuild` after changing the profile. Supply the matching query vector and read view for vector search. The CLI never connects to v6 or invokes a remote model. Old immutable views can retain old allocations until readers drop them. Their output remains subject to the current denial gate.

Use `index --rebuild` for native indexes with matching providers. Never discard the entire directory indiscriminately. Preserve current complete authenticated host envelopes, versions, dependency edges and calibration labels along with independently retained floors, authentication files and trust. Suspend reuse if any are missing. Stateless `verify --dependencies` consumes supplied records. It cannot reconstruct missing host inputs.

The CLI checks a current read index during `verify`. It compares witness identities, quote hashes, source and family metadata, and the ordered FTS witness IDs with live canonical documents. This adds a streaming pass over the originals. Missing, obsolete or lagging projections can still be rebuilt after canonical verification. A successful canonical check alone makes no claim about their coverage.

## Revocation

A source may group independent records tagged `append_container`. A later revision supersedes an append member only when it writes the same logical record in that source. Forgetting that record removes every version of it. Other live append members remain discoverable by scan, outline and ranked search, including at historical cuts. Ordinary replacement chains still suppress an erased head under revision collapse.

Run `forget` first without confirmation to obtain the plan digest. Supply `--expected` only to commit that plan. A signed intent pins the prepared plan before journal publication. Once the journal entry is durable, ordinary opens reject stale state. Projection cleanup runs after the brief exclusive journal lock. Physical purge removes target memberships, rewrites affected vector segments and clears managed obsolete files before completing the erasure receipt. The registered projection directory must be shared by all processes managing the same store.

After a process crash, `shilu index --recover` resumes the signed intent, verifies the checkpoint or finishes its publication and syncs built-in indexes. An already planned authorized erasure may finish even if the process exited before the denial was published. Do not replace trust files to clear an error. Recovery also handles recognized signed append transitions. Check interrupted rebuild files, host caches, exports and backups separately. Verify after recovery. It does not repair arbitrary interrupted ordinary imports, restore external snapshots or sanitize filesystem history.

## Destructive offline gates

The ignored tests run separately from the lightweight workspace suite. The harness requires an isolated M1 shadow, a stable read-only v6 vector source and a new measurements directory on the designated APFS evidence volume. It checks the volume against the preconfigured `M2_VOLUME_UUID`, uses private copy-on-write clones and verifies the M1 signature. The offline vector adapter accepts only matching text digests for real Witness ownership. Legacy rendered memory embeddings contribute to the matrix load through segregated digest fixtures with no user read grant. New delta fixtures use synthetic f32 values. The cold latency metric includes reopening the connections and trust root, with normal OS caches.

```sh
python3 scripts/m2_shadow.py "$M1_SHADOW" "$V6_VECTOR_DB" "$M2_EVIDENCE"
python3 scripts/m2_acceptance.py "$M2_EVIDENCE"
```

Use independent packed and repeated groups in the M1 proof. Set positive `M2_BATCHES`, `M2_MIN_MEDIA` and `M2_MIN_VECTORS` consistently for the measurement and acceptance commands to change synthetic expansion and minimum coverage.

The receipt consolidates the raw logs, both erasures, connection and concurrent timings, per-case decryption counters, segment hashes, host parity and the exact local commit. Run acceptance from a clean checkout for the measured revision. These experiments leave the active host and v6 writer unchanged.

## M3 offline packet adapter

The comparison harness maps the frozen conversation identifiers to migrated witness IDs and verifies every returned quote hash. [Turn ordering](../scripts/m3_packet.py) accepts only the permitted revision membership, speaker metadata and ranked centers. Repeated hybrid hits on long assistant responses can consume the packet before the initial request is visible. The adapter includes that session's opening user turn before another assistant hit, then adds local neighbours. This logic belongs to the offline packet host. The four public primitives continue to return individually gated frames. Run the examples with `python3 -m doctest scripts/m3_packet.py`.
