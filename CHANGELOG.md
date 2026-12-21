# Changelog

All notable changes to Shilu are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Shilu uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `scripts/connect.py --status` health check: verifies host MCP config, binary version, companion skill state, `shilu verify`, and a live stdio MCP `initialize` + `tools/list` handshake without printing unrelated config values.
- MCP host connector support for `claude-desktop` (macOS, Linux, Windows) and `windsurf`, alongside `codex`, `claude-code`, `cursor`, and `workbuddy`.
- Opt-in inspection and filtering flags for `scripts/import_sessions.py`: `--samples N` (truncated single-line preview while keeping default previews text-free), `--role`, `--contains`, and `--limit`.
- Repository hygiene and contributor ergonomics: unified `CHANGELOG.md`, GitHub issue/PR templates, Dependabot configuration, and `Cargo.toml` package metadata.

### Changed
- Streamlined `README.md` and `README.zh-CN.md` with an end-to-end cross-host session walkthrough, `--status` verification step, and collapsible benchmark caveats.
- Updated `.github/workflows/release.yml` to extract release notes directly from the matching `CHANGELOG.md` version section.

### Removed
- Removed four unused ~2.5 MB `v0.2.0` hero/benchmark PNG assets from `docs/assets/` and consolidated root `RELEASE_NOTES_v0.2.*.md` files into `CHANGELOG.md`.

## [0.2.1] - 2026-12-18

For developers and technical leads moving between Codex, Claude Code, Cursor, and WorkBuddy, this patch connects installation, source capture, and decision replay. Approve A in one session, retire A and approve B in another, then erase B's evidence. A fresh client sees `unknown_after_erasure`. A stays retired.

### Install and check locally
- Each of the five macOS, Linux, and Windows archives includes the binary, connector, session importer, offline litmus suite, and recall skill. Installers verify archive digests against GitHub's `SHA256SUMS.txt`. Helpers use Python 3.10+.
- Ten synthetic offline checks (`scripts/litmus_benchmark.py`) run in a disposable store and compare decision state with last-note Markdown overwrite across fresh stdio processes.

### Behavior and compatibility
- The connector supports `codex`, `claude-code`, `cursor`, and `workbuddy`. Omit `--write` for a preview. MCP defaults to read-only. Existing different skill files are protected against replacement.
- For a trusted client, opt in with `--allow-write`. Once the user confirms, `remember` accepts either an existing integer `witness` or the exact `text` under a granted namespace. New text and its action commit together. Use `target` with an assertion's action ID to `RETIRE`, `CHALLENGE`, or `REINSTATE` it. The receipt includes witness, action, committed, and searchable sequence numbers.
- **Default change** for CLI and MCP writes: omitted `valid_at` now uses UTC microseconds at the time of the call. Pass `valid_at: 0` explicitly to retain the old epoch behavior. Existing stored times are unchanged.
- `import_sessions.py` previews Codex or Claude Code JSONL and Markdown notes. Use `--emit` to pipe selected text into `shilu import --jsonl -`. Imports grant no decision authority.
- Imported UTF-8 OCR transcripts are stored review text. Core `Media<Ocr>` results are disposable and have no instruction authority.
- No schema, dependency, or CLI command additions. The v0.2 store retains its separate trust directory. The fresh-store requirement for 0.1.x still applies.

### Evaluation context and direction
- Historical **v0.2.0** LoCoMo reader accuracy was 85.84% T2 vs 85.65% for Hindsight 1.3.2 (within three answers), with 0 vs 8.10M+ write-side LLM tokens, 2.56× fewer total tokens (4.14× uncached), and 48.7 ms vs 18,225 ms retrieval medians (different configurations; hardware/caches not established as identical). LME-S reached 90.20% T0 / 90.80% T2, PerLTQA-ZH 90.00% T0, and LoCoMo Cat 5 91.26% T0.
- Separately, the OCR + WeMM pipeline scored 78.2% on MMEnterprise-Bench at k=20 (public repository omits the original question set and one-command reproduction script). See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for reader, judge, and cost limits.
- **Canonical Truth (v0.2) + Disposable Brains (v0.3+)** keeps source evidence independent of replaceable projections.

## [0.2.0] - 2026-12-18

**Clean-slate rewrite. Start with a new database and trust directory.** There is no in-place migration from `0.1.x`. Keep existing stores and trust files separate. If you need earlier evidence, import authorized original sources into a fresh `0.2.0` store after reviewing prior erasures.

### Added
- **Minimal verifiable Rust + SQLite kernel**: 4 production crates (5,145 production LOC at release), ~5.17 MB macOS ARM64 binary, 12 `STRICT` SQLite tables, and 12 CLI commands—enforced by `scripts/arch_ratchet.py`.
- **Five primitives**: `SourceRevision`, `Witness`, `AuthorityAction`, `Dependency`, and `Revocation`.
- **Zero write-time LLM, 100% disposable projections**: Lexical search (`T0`) runs completely offline on CPU; external vectors (`T2`) plug in through `index --pending-vectors` / `index --vectors` and the optional Apache-2.0 WeMM bridge in `extras/wemm-omni-embed/`.
- **Cryptographic integrity & irreversible local erasure**: Per-unit random 32-byte DEK + zstd + ChaCha20-Poly1305, RFC 9162 Merkle chain, external Ed25519 anti-rollback trust directory, and two-step confirmed `forget --logical` key destruction.
- **Zero-dependency onboarding & host bridges**: Verified GitHub Release installers (`scripts/install.sh`, `scripts/install.ps1`), preview-first MCP/skill connector (`scripts/connect.py`), cross-host `skills/shilu-memory/SKILL.md`, and `docs/HARDWARE_AND_PLATFORM_GUIDE.md`.

### Removed
- Deliberate removals from `0.1.x`: built-in Web UI, background discovery/sync daemon, and write-time LLM reflection were intentionally stripped out of the core binary so the storage and verification kernel stays small, fast, and auditable.

### Benchmark summary (same DeepSeek V4.1 Flash reader)
- On full **LoCoMo-10 (1,540 questions)** against **Hindsight 1.3.2 (`recall_reader`)**: Shilu `T2` 85.84% (1,322/1,540) vs Hindsight 85.65% (1,319/1,540), zero-vector `T0` 84.35% (1,299/1,540); 0 vs 8.10M+ write-time LLM tokens; 2.56× fewer end-to-end tokens (4.14× uncached); 48.7 ms vs 18,225 ms retrieval P50.
- Other public sets: LongMemEval-S 90.20% (`T0`) / 90.80% (`T2`), PerLTQA-ZH 90.00% (`T0`, 11.15 ms P50), LoCoMo Cat 5 refusal 91.26%. Weak spots (`BEAM-100K 55.25%`, `MAB CR 58.00%`, `STALE 79.33%`) and comparison limits are documented in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
