# Shilu 0.2.0

**Clean-slate rewrite. Start with a new database and trust directory.**  
There is no in-place migration from `0.1.x`. Keep existing stores and trust files separate. If you need earlier evidence, import authorized original sources into a fresh `0.2.0` store after reviewing prior erasures.

## What changed in 0.2.0

- **Minimal verifiable Rust + SQLite kernel**: 4 production crates (**5,145 production LOC**), **5.17 MB** macOS ARM64 binary, **12 `STRICT` SQLite tables**, and **12 CLI commands**—enforced by `scripts/arch_ratchet.py`.
- **Five primitives**: `SourceRevision`, `Witness`, `AuthorityAction`, `Dependency`, and `Revocation`.
- **Zero write-time LLM, 100% disposable projections**: Lexical search (`T0`) runs completely offline on CPU; external vectors (`T2`) plug in cleanly through `index --pending-vectors` / `index --vectors` and the optional Apache-2.0 WeMM bridge in `extras/wemm-omni-embed/`.
- **Cryptographic integrity & irreversible local erasure**: Per-unit random 32-byte DEK + zstd + ChaCha20-Poly1305, RFC 9162 Merkle chain, external Ed25519 anti-rollback trust directory, and two-step confirmed `forget --logical` key destruction.
- **Zero-dependency onboarding & host bridges**: Verified GitHub Release installers (`scripts/install.sh`, `scripts/install.ps1`), preview-first MCP/skill connector (`scripts/connect.py` for Codex, WorkBuddy, Claude Code, and Cursor), cross-host `skills/shilu-memory/SKILL.md`, and Mac/Windows sizing guide (`docs/HARDWARE_AND_PLATFORM_GUIDE.md`).
- **Deliberate removals from `0.1.x`**: Built-in Web UI, background discovery/sync daemon, and write-time LLM reflection were intentionally stripped out of the core binary so the storage and verification kernel stays small, fast, and auditable.

## Benchmark summary (same DeepSeek V4.1 Flash reader)

On full **LoCoMo-10 (1,540 questions)** against **Hindsight 1.3.2 (`recall_reader`)**:
- **Accuracy**: Shilu `T2` **85.84%** (`1,322/1,540`) vs Hindsight **85.65%** (`1,319/1,540`) — statistically level (`+0.19 pp`), with zero-vector `T0` at **84.35%** (`1,299/1,540`).
- **Cost & speed**: **0** write-time LLM tokens vs **8.10M+** tokens (`3.89h` consolidation), **2.56×** fewer end-to-end tokens (**4.14×** fewer uncached net tokens), and **374×** faster retrieval P50 (**48.7 ms** vs **18,225 ms**).
- **Other public sets**: LongMemEval-S **90.20%** (`T0`) / **90.80%** (`T2`), PerLTQA-ZH **90.00%** (`T0`, `11.15 ms` P50), LoCoMo Cat 5 adversarial refusal **91.26%**. Weak spots (`BEAM-100K 55.25%`, `MAB CR 58.00%`, `STALE 79.33%`) and all comparison limits are documented in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Getting started

Install via `scripts/install.sh` (macOS/Linux) or `scripts/install.ps1` (Windows), or verify a release archive against `SHA256SUMS.txt` and check `shilu --version` (`shilu 0.2.0`). See [README.md](README.md) ([简体中文](README.zh-CN.md)) and [SECURITY.md](SECURITY.md).

Licensed under [GNU AGPL-3.0-only](LICENSE).
