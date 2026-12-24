# Changelog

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
