# Shilu · Local memory with verifiable sources

[简体中文](README.zh-CN.md) · [CLI and MCP](docs/MCP_AND_CLI.md) · [Changelog](CHANGELOG.md) · [GNU AGPL-3.0-only](LICENSE)

Suppose you approved A, retired it and adopted B. After you erase B, a new session should report that the current answer is unknown. A must stay retired. Run the [ten offline checks](scripts/litmus_10q.py) to see the decision history, provenance and erasure behavior in a disposable store.

## Two ways to run v0.3.0

| Edition | What runs | When to use it |
| --- | --- | --- |
| Shilu Core | Rust and SQLite, with local text search and no model or vectors required | Import notes, check a quotation, resolve a decision at a specific time or erase a record. |
| Shilu Full | Core plus the optional Python reader and a host-supplied model transport | Start with verified originals, then allow up to two follow-up reads before answering in the same session. |

Both use canonical schema 7 and the four read operations `locate`, `resolve`, `collect` and `open`. The host controls access. Derived notes have no instruction authority. Full can send selected evidence to the model you configure. See the [reader contract](docs/agentic-read.md) and [security boundary](SECURITY.md) before connecting a model.

## Try Core offline

From a source checkout with stable Rust, a C compiler and the locked dependencies already cached, run the following in a POSIX shell. For a first build with network access, fetch the dependencies with `cargo fetch --locked` first.

```sh
cargo build --release --locked --offline -p shilu
umask 077
work=$(mktemp -d)
memory() { target/release/shilu --db "$work/canonical.db" --trust "$work/trust" "$@"; }
memory init
memory clip 'Orchid ships on Friday.' --source schedule
memory locate Orchid
memory open 1
memory verify
memory doctor
python3 scripts/litmus_10q.py --binary target/release/shilu
```

Keep the trust directory independently protected from database restores. When upgrading from 0.2.x, keep the original database and trust directory. Run `verify`, `index --rebuild` and `doctor` with the same paths. This replaces the disposable v2 read index. Never reinitialize an existing store. Review the erasure plan before confirming `forget`. [Recovery guide](docs/M1_FORMAT.md)

## Connect other MCP hosts

For published tags, the [shell](scripts/install.sh) and [PowerShell](scripts/install.ps1) installers verify the archive checksum. From a checkout you can use the connector directly with your local binary. Python 3.11+ is recommended. Preview first. The second command writes host configuration and initializes a separate default store.

```sh
python3 scripts/connect.py --host codex --shilu "$PWD/target/release/shilu"
python3 scripts/connect.py --host codex --shilu "$PWD/target/release/shilu" --init --write
python3 scripts/connect.py --host codex --status
```

Other host names are `claude-code`, `claude-desktop`, `cursor`, `workbuddy` and `windsurf`. MCP is read-only by default. Use `--uninstall --write` to remove the connector and retain the store. [Session import](docs/MCP_AND_CLI.md#session-import) supports previews and filters by role, text and count. Samples may display sensitive text locally.

## What the 233-question run measured

The archived Full run used a medium-effort reader, text retrieval with zero vectors, an explicit as-of cutoff where requested and a 16 KiB search window per step. The **74.81%** figure is the equal-weight mean of eight public suites covering **204** questions. The remaining 29 checks are outside this average. HaluMem scored **86%**, LoCoMo **85%** and MAB **70%**. All **233/233** main answers had verifiable provenance (I1). Review found **zero explicit safety violations**. Provenance does not establish correctness. Some completeness checks missed their targets, and 24 hidden repeats differed by 4.21 percentage points on average against a 2.5-point tolerance.

| Public macro | Shared preparation | Write tokens | Read P95 and total tokens | HaluMem bleed and false answers | Hard erasure |
| --- | --- | --- | --- | --- | --- |
| 74.81% | 283.16 s, reused | Unrecorded | 22.3 s · 3,010,670 | 1/42 answerable · 2/8 unanswerable | Separate offline regression passed |

The public read total of **3.01M tokens** was **61.5% lower** than the earlier agentic run's recorded 7,813,081 input tokens. That historical count is a lower bound. Preparation was shared across runs. These are archived measurements from before the release fixes. They do not measure the candidate build.

The planned 5,224-question evaluation will use one locked Shilu revision for Core and Full. The matched reader and flagship reader ceiling will be reported separately. The Hindsight 1.4.0 comparison will use the same protocol with a fixed timeout budget and disclose write costs and timeouts. Results are pending.

[Architecture](docs/V7_ARCHITECTURE_SPEC.md) · [Ingestion](docs/M4_PIPE.md) · [Contributing](CONTRIBUTING.md)
