# Changelog

## [0.4.1] · 2026-12-30

**Upgrade from v0.4.0.** Schema 7 requires no migration. Keep the existing database and current trust directory. Run `shilu verify`, `shilu index` and `shilu doctor` with those paths. On large stores, finish the one-time rebuild of the disposable `read.db` v8 before switching MCP clients.

- Follow exact [protocol links](docs/MCP_AND_CLI.md#exact-protocol-links-and-clocks) through the native `anchor_link` index, including replies, mail threads and content digests. Keep occurrence and observation times separate. Retire the text embedding feed and query option.
- Use [`changes_since`](docs/M2_READ.md#committed-changes-and-delivery-receipts) on `locate` and `open` to follow committed changes even when the search index lags. Recheck the current revocation epoch and withhold erased bodies.
- Bind G5 `verify --dependencies` receipts to positive premises and an optional [coverage scope](docs/CROSS_HOST_INVALIDATION_PROTOCOL.md#optional-native-coverage-basis). New evidence in scope can require a reread even if every premise still holds.
- Record seven fields in `read_sigma` to distinguish requested, located, authorized, opened, selected and delivered witnesses and identify missing byte ranges.
- Add an independent local evidence protocol v1 client. Keep `shilu-adapter` and `shilu-ui` independently versioned at 0.1.0.
- Default the [local adapter](docs/LOCAL_EVIDENCE_PROTOCOL.md) to `thin`. Empty reads return an explicit abstention policy. Chapter delivery and counter-search require separate opt-ins.
- Retire background synthesis, episode navigation, card planning, Stop hooks, precedents, calibration and the legacy refutation API. Use `multi_round_read` for explicit follow-ups. Hosts supply repository grants and retain their existing exclusion roots.
- Import Python premise receipt helpers from `shilu_rightbrain.dependency_graph`. The native verifier remains responsible for decisions and invalidation. The local client retains sealed generations and the independent floor.
- Harden erasure recovery by rechecking ownership before replay and keeping withdrawn parser revisions inaccessible. Bound link previews, account for overlapping ranges and check delivery after fitting frames.
- Stream canonical verification, accelerate incremental indexing and hot directory reads, and reuse host sync checkpoints tied to the store and source. Full verification still audits canonical history.

## [0.4.0] · 2026-12-29

- Move host discovery, MCP configuration, onboarding, sync, status and disconnect into the Rust binary. The 15 host profiles include manual configurations. Nine session adapters differ in discovery, export requirements and refresh behavior. Inspect coverage gaps before relying on a result.
- Import local notes, Obsidian vaults and ChatGPT or Claude exports. Report sync health through `external_coverage`, warn about competing memory and recommend hardware profiles. Document parsing, synthesis and visual models remain optional.
- Keep MCP text writes as `agent_asserted` notes outside G5 authority. Add pre-push and deployment recipes using protocol 1. Preserve Schema 7. Erasure destroys current keys in the same file and leaves prior copies outside its scope.
- Reuse one read-only stdio process in Python and offer an asynchronous Node session alongside the synchronous API. Validate compact conflicts without treating them as quotations. Both SDKs check the native erasure receipt and reopen only affected witnesses. Native store audits still run.
- Align workspace, Python and Node packages at 0.4.0. Remove unpublished Node platform pins. Prepare six native archives for macOS, Linux musl and Windows on x64 and ARM64, checksums, provenance and a generated Homebrew formula. Publication and tap updates are separate operations.
- Exclude legacy Python host tools and the CLI zipapp from public source exports. Review existing schedules before switching to the native writer. Preserve current trust and dependency floors independently of restores.

## [0.3.4]

- Align the native, host and SDK manifests at 0.3.4. Ship GNU AGPL-3.0-only license text with packages.
- Check dependency records with stateless `verify --dependencies` protocol 1. Hosts retain current sealed envelope sets and independent version floors. Rebuild from authenticated envelopes before retiring a legacy dependency cache.
- Check verified prefixes and signed revocations on dependency reads. Use ordinary `verify` for a full audit.
- Document scoped erasure, recovery limits and MCP frame encodings. Require manual release dispatch.

## [0.3.3]

- Python and Node SDK manifests identify the 0.3.3 integration with premise receipts and dependency checks.

## [0.3.2]

- Python host packages added pinned deep reads, regional detail and dialogue support.

## [0.3.1]

- Native maintenance baseline for Schema 7. This was the kernel version used alongside later host packages.

## [0.3.0] · 2026-12-24

Historical Core and Full scope. The native executable handles evidence and scoped reads. Default text search requires no vectors. Native writes need no model. Optional host packages provide dialogue, parsing and synchronization. Validate each packaged platform separately.
- Reuse the database and trust directory from 0.2.x. Run `verify`, `index --rebuild` and `doctor` in that order. The disposable v2 read index is replaced (builder version 4). A missing or invalid trust root requires investigation.
- Restore the six-host connector and its status checks, session sample and filter options, offline installer tests, tag packaging and atomic text decisions. Windows uses file locks and inherits parent ACLs. Native Windows execution remains to be checked in CI.
- Bind reader inputs and follow-ups to the same cursor, revocation epoch and sequence. Authenticate final probe bytes, preserve distinct verified coordinates and enforce session and topic boundaries. Suppress split private captures before model dispatch.
- See the [historical protocol](README.md#historical-233-question-protocol) for the distinction between traceable sources and answer quality.

### Read interface & deterministic retrieval

- Request verified sentence windows or explicit UTF-8 byte ranges through `open`. A window spanning storage chunks carries ordered parent witnesses. Every part has a quote hash and a range hash.
- Add deterministic packet assembly with session-aware ranking, Porter stemming + unstemmed exact index, single-character CJK search, occurrence-window + recency fusion, scoped lexical counts before truncation, and `also_in` / `context_ws` metadata.
- Apply strict time, revision and family filters consistently to lexical and dense candidates. Keep derived text and automatic span selection out of normal delivery; use verified episode references for navigation by default.
- Simplify default retrieval. External vectors and derived memos are optional.

### Cryptographically sealed memos & disposable cache

- Seal derived text against one to 32 live witnesses with fresh per-write nonces. Disclosures require current grants for every witness and a verified store and domain.
- Keep ciphertext and proof coordinates in a separate five-table `memo.db`; keep local search data in a disposable `ephemeral.db` cache that never grants access.
- Restoring memo.db alone cannot restore a removed canonical key. Sealed notes require separate retention decisions. Restoring all old trust and data can expose old content.

### Multimodal ingestion, encrypted sync & proactive signals

- Stream text, document sections and table rows from verified sources with page/slide coordinates, compact schema cards for large tables, and physical page lookup/cropping (up to 5–8 pages). Keep OCR and audio transcripts separate from originals.
- Add optional HTTPS/JSON single-primary encrypted synchronization (`shilu-sync`) with Ed25519-authenticated devices, durable offline outbox, erasure-tombstone enforcement, and non-destructive conflict branching.
- Add low-friction explicit remember/undo, provenance-checked handoff/commitment signals with dismissal memory, and explicit-only style preference lookup.

## [0.2.1] · 2026-12-18

- Packaged host setup, import tools and a deterministic cross-session decision check alongside the binary.

## [0.2.0] · 2026-12-18

- Introduced the Rust and SQLite evidence store, separate trust state and local erasure. Older 0.1.x stores require separate handling.
