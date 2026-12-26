# Changelog

## [0.3.2] · 2026-12-27

Scale-invariant unified reading engine (`unified_read`), zero-LLM Rust `outline`/`scan` read operators, single-step capture (`shilu-cli drop`), incognito/precedent ergonomics, and strict budget & visual page-binding guarantees — keeping schema 7, four public read primitives, zero text vectors, and zero write-time LLM calls unchanged.

### Verified Benchmarks (`e702c1266a72`, `5,406` evaluations, `227/227` blind J3)

- **Same-model 1:1 head-to-head vs Hindsight 1.4.0 (`gpt-6.2-sol medium`)**: **`7:0`** clean sweep across all 7 completed suites (**`76.99%`** vs **`61.46%`**, **`+15.54 pp`**; 5 full suites `1,880` items **`78.59%`** vs **`62.04%`**, **`+16.55 pp`**) with **`1.7×–6.6×`** faster query P95 (`8.8s–25.9s` vs `28.5s–58.3s`) and **`0`** write-time LLM tokens (`0 + 71.4M` read total across the 5 full suites vs `88.55M` ingest-only tokens / `27.35 h` on Hindsight). On the 8th suite (`LongMemEval-S`), Hindsight hit an ingest wall (~`58.4 min` / `4.41M` tokens per item), while Shilu finished all 500 items at **`92.80%`** (`Sol`) / **`95.20%`** (`Astra`) with `0` write-time LLM tokens.
- **Full 8-suite zero-reingest symmetric evaluation (`2,670` items per reader)**: Same frozen 0-LLM store upgrading `gpt-6.2-sol medium → gpt-6.3-astra medium` lifts 8-suite macro **`78.97% → 83.27%`** and weighted **`86.25% → 89.21%`** without touching a single stored byte: LongMemEval-S **`92.80% → 95.20%`**, HaluMem **`92.22% → 95.00%`** (`bleed 0.56%`, no-evidence FMR `2/30`), MemoryAgentBench **`87.00% → 90.00%`**, LoCoMo-10 **`87.73% → 89.94%`**, PerLTQA-ZH **`91.00% / 89.00%`**, PersonaMem-v2 **`48.00% → 72.00%`**, MMLongBench-Doc **`74.00% / 72.00%`** (text-only control `56.00%`, `0` write-time VLM tokens, `0` OOMs), BEAM-100K **`59.00% → 63.00%`**.
- **Integrity & erasure**: `derived_bytes_to_reader = 0`, `10/10` cryptographic hard-erasure probes passed, `10/10` offline litmus checks and `0.45 s` offline smoke passed, real `v0.3.1 → v0.3.2` store upgrade verified.

### Unified Reading Engine & Rust Read-Only Operators

- **Zero-LLM Rust `outline` and `scan` (`crates/shilu-read`)**: Add deterministic source time/turn outline summaries (`fields="outline"`) and cursor-based exhaustive time scans (`order="scan"` with explicit `exhausted` flag), all bound to the same snapshot, scope grants, and post-erasure revocation checks.
- **Scale-invariant `unified_read` (`shilu-rightbrain`)**: Keep daily `fast` reading within a `≤16 KiB` seed and two actions; in opt-in `deep` mode, read authorized stores `≤450 KiB` whole without fragmentation, and run concurrent two-pass verbatim ID coordinate sieving (`derived_bytes_to_reader = 0`, mandatory B0 seed retention) for larger stores, strictly bounded and asserted at `≤36 KiB` (`standard`) or `≤32 KiB` (`decision`).
- **Adjacent visual page binding & clearer standard answer bounds**: Pair each supplied physical-page PNG directly with its `[Physical Page N]` label while preserving full `≤450 KiB` PDF text context; refine `STANDARD` prompt boundaries for concise atomic facts, partial answerability, unresolved-conflict confirmation, and avoiding global negative claims from limited scope.

### Daily Capture & Ergonomics

- **Single-step `inbox` capture (`shilu-cli drop`)**: Capture text, files, or images directly into `inbox` with local OCR sharing the original's hard-erasure group.
- **Precedent checks, incognito boundaries & cross-session pulse**: Add `shilu-cli precedents`, `decide_with_precedents`, optional single-pass `hook stop`, session incognito boundaries, and `turn_pulse` cross-session hints; unify documentation under a single `Shilu` product with optional multimodal/OCR extensions.

## [0.3.1] · 2026-12-25

Cross-platform reliability, daily memory ergonomics, and deep `shilu-rightbrain` subtraction on top of `v0.3.0`, keeping schema 7, the four public read primitives (`locate`, `resolve`, `collect`, `open`), and zero text vectors unchanged.

### Reliability & Cross-Platform Fixes

- **Windows stdio MCP lock ownership (`crates/shilu`)**: Only unlock the store gate after it was acquired, fixing Windows `ERROR_NOT_LOCKED (os error 158)` on invalid JSON-RPC frames and adding cross-frame recovery assertions.
- **Overlapping neighbor-window proofs (`shilu-rightbrain`)**: Accept legitimate prefix-length differences across overlapping 8-byte neighbor probes when immutable metadata, `quote_sha256`, `offset`, `total_bytes`, `range_sha256`, and exact byte-prefix checks all match; retain the longer verified proof and continue rejecting any tampering with `EvidenceChanged`.

### Daily Memory Experience & Upstream Unification

- **Explicit remember & refusal receipts**: Allow ordinary quotes and book titles inside remembered content, support direct phrasing without separators, and emit an explicit one-line refusal whenever a remember command is blocked by safety or scope rules instead of silently falling through.
- **Unified numbered view, scoped corrections & two-step confirm erasure**: Combine active L1 explicit records and verified sealed memos into one numbered view with duplicate-summary folding, project-qualified preference keys (`project:<cwd_root>:<key>`), targeted `SUPERSEDE` corrections, one-turn exceptions, and fail-closed two-step delete confirmation bound to exact logical record and `plan_hash`.
- **Compound style reference & notification controls**: Recognize natural spoken compound preference requests while yielding 100% to explicit current-turn formatting or neutrality directives; add mute status inspection, explicit restore (clearing both permanent mute and passive backoff), and skip-once feedback.
- **On-demand daily briefing & upstream scheduler**: Add opt-in `daily_read` with verified weekly rollups, entity coordinates, non-engineering meta-dialogue filtering, and cited decision output; move the generic stateless experience router (`experience.py`) and cross-tick `PersistentHttpBudget` incremental memo scheduler (`scheduler.py`) into `shilu-rightbrain`.

### Architecture Subtraction

- Reduced `shilu-rightbrain` source from `9,160` to `6,991` LOC (net `-2,169` LOC even after adding the unified experience router, daily briefing, and incremental scheduler) by retiring superseded planner shells (`agentic.py`, `evidence_set.py`), standalone timeline engines (`shilu_timeline.py`, `_timeline_read.py`), and unused legacy modules (`episode_map.py`, `handoff_worker.py`, `s3_rules.py`, `profile_focus.py`), while preserving `read_full`, `execute_query`, and `region.py` (`render_region`) behavior intact.

## [0.3.0] · 2026-12-24

First unified release continuing directly from `v0.2.1` with two clear editions (**Shilu Core** and **Shilu Full**), combining all offline milestones built after `v0.2.1` (retrieval, cryptographically sealed memos, read-first dialogue, multimodal parsers, encrypted sync, and proactive signals) into one clean, cross-platform release.

### Core and Full

- Shilu Core keeps local text search, verification and erasure in Rust with zero vectors and zero write-time LLM calls. Shilu Full adds the optional read-first dialogue, explicit as-of filtering and a 16 KiB search window. Both use the same schema 7 store and four public reads (`locate`, `resolve`, `collect`, `open`).
- Reuse the database and trust directory from 0.2.x. Run `verify`, `index --rebuild` and `doctor` in that order. The disposable v2 read index is replaced (builder version 4). A missing or invalid trust root requires investigation.
- Restore the six-host connector and its status checks, session sample and filter options, offline installer tests, tag packaging and atomic text decisions. Windows uses file locks and inherits parent ACLs. Native Windows execution remains to be checked in CI.
- Bind reader inputs and follow-ups to the same cursor, revocation epoch and sequence. Authenticate final probe bytes, preserve distinct verified coordinates and enforce session and topic boundaries. Suppress split private captures before model dispatch.
- The archived 233-question run verified 233/233 answers against their sources and recorded zero explicit safety violations. Across 204 public questions the eight-suite macro was 74.81%, including HaluMem 86% (bleed 1/42), LoCoMo 85% and MAB 70%. Public reads used 3.01M tokens, 61.5% below the prior recorded input lower bound, with a 22.3 s P95. See the [six-column ledger and limitations](README.md#what-the-233-question-run-measured). The 5,224-question run, separate flagship reader ceiling and time-bounded Hindsight 1.4.0 comparison are planned on the same locked revision.

### Read interface & deterministic retrieval

- Request verified sentence windows or explicit UTF-8 byte ranges through `open`. A window spanning storage chunks carries ordered parent witnesses. Every part has a quote hash and a range hash.
- Add deterministic packet assembly with session-aware ranking, Porter stemming + unstemmed exact index, single-character CJK search, occurrence-window + recency fusion, scoped lexical counts before truncation, and `also_in` / `context_ws` metadata.
- Apply strict time, revision and family filters consistently to lexical and dense candidates. Keep derived text and automatic span selection out of normal delivery; use verified episode references for navigation by default.
- Retire superseded write-time semantic prose tables, permanent text-vector projections, independent planner trimming, and single-brain self-critique loops after controlled ablations showed negative net value or excessive erasure/token cost.

### Cryptographically sealed memos & disposable cache

- Seal derived text against one to 32 live witnesses with fresh per-write nonces. Disclosures require current grants for every witness and a verified store and domain.
- Keep ciphertext and proof coordinates in a separate five-table `memo.db`; keep local search data in a disposable `ephemeral.db` cache that never grants access.
- Reopen authenticated proof in memory using `shilu view` and loopback UI; invalidate local indexes and remove dependent memos on normal erasure and recovery so restoring an old memo backup cannot revive a destroyed canonical key.

### Multimodal ingestion, encrypted sync & proactive signals

- Stream text, document sections and table rows from verified sources with page/slide coordinates, compact schema cards for large tables, and physical page lookup/cropping (up to 5–8 pages). Keep OCR and audio transcripts separate from originals.
- Add optional HTTPS/JSON single-primary encrypted synchronization (`shilu-sync`) with Ed25519-authenticated devices, durable offline outbox, erasure-tombstone enforcement, and non-destructive conflict branching.
- Add low-friction explicit remember/undo, provenance-checked handoff/commitment signals with dismissal memory, and explicit-only style preference lookup.

## [0.2.1] · 2026-12-18

- Packaged host setup, import tools and a deterministic cross-session decision check alongside the binary.

## [0.2.0] · 2026-12-18

- Introduced the Rust and SQLite evidence store, separate trust state and local erasure. Older 0.1.x stores require separate handling.
