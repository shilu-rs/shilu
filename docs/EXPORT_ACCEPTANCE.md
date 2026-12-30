# Scoped export and compatibility checks

Local run on macOS arm64, 2026-12-29. The release build used Cargo 1.100.1
and the checked-in lockfile. All stores were disposable synthetic fixtures.

## End-to-end export latency

```sh
cargo build --release --locked -p shilu
python3 scripts/bench_export.py target/release/shilu
```

The [benchmark](../scripts/bench_export.py) verifies 100,002 live witnesses
and one erased witness, 13 revisions, batch 17 and revocation epoch 1.
Each of the five cases runs five warm-ups and 100 measured calls. The clock
includes process startup, opening the store, checking the signed head, reading
the current index manifest, emitting JSON and decoding the reply. Percentiles
use nearest rank. The gate applies to each p95 separately.

| Request | p50 ms | p95 ms | p99 ms | Max ms |
| --- | ---: | ---: | ---: | ---: |
| Visibility by 32 IDs | 7.999 | 10.280 | 12.921 | 14.431 |
| Visibility by one logical tag | 7.614 | 12.503 | 14.010 | 15.798 |
| Authority history, three actions, two live heads | 6.758 | 7.601 | 7.984 | 8.684 |
| One erasure with its impact | 6.743 | 7.439 | 8.093 | 8.187 |
| Diagnostics and beacon lookup | 6.454 | 7.168 | 7.662 | 7.699 |

These are warm local reads. The run does not establish latency for a cold
cache, concurrent writers, large action histories or full-corpus exports.
The 100,003 count measures witnesses. A request returning many actions or
effects incurs additional work proportional to its history and reply size.

## Release checks

| Check | Result |
| --- | --- |
| `cargo test --workspace` | 212 passed, 12 ignored shadow tests requiring separate fixtures |
| `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` | Passed |
| `python3 scripts/test_foundation.py` | 9 passed, including the executable [G5 example](recipes/G5_GATEHOOKS.md) |
| Python 3.12.12, pytest per package | CLI 244, parsers 180, rightbrain 1,270, SDK 49, sync 48 passed |
| TypeScript build and Node tests | 45 passed |
| Bare MCP, smoke, two litmus runners, installer and public export checks | Passed |
| Local distribution validation | Five wheels, one optional source-tree zipapp and one npm archive passed |

The first checks reproduced the old Owner-authority default in both SDKs,
a missing witness selector, unsupported document snapshots and exports,
and no Antigravity turns. Regression coverage includes recovery after an
interruption during key destruction, replay denial, grant isolation, first read
after handshake, a substituted command and a changed dependency pin.

The isolated prior build used tag `v0.3.1`. With the two binary paths set:

```sh
python3 scripts/test_upgrade.py "$old" "$new" --sha256 "$(shasum -a 256 "$new" | cut -d' ' -f1)"
```

The candidate identified itself as 0.4.0. Its local SHA-256 was
`91a0d63b052322bae466ac95987bc7f173aedc9dd2c7f895f4369ffda537beb3`.
The lexical index rebuilt from 4 to 5. Signed history, erasure, denial after
rebuild, surviving evidence and doctor all passed. This digest identifies
the tested binary only. The workflow depends on the prior tag being available
in the CI repository. No remote CI or publication was performed.

## Source limits

`python3 scripts/v7_arch_ratchet.py --json` counted 19,008 of 20,000
production lines. The migration tool is separate. The Schema 7 SQL SHA-256
remained `38d6a2c63f6f68a5303a5628db38e155c00ecd53ccf7ba0843c978e02aac29f2`.

| Component | Lines | Limit |
| --- | ---: | ---: |
| shilu | 3,069 | 3,200 |
| shilu-core | 1,585 | 2,500 |
| shilu-host | 3,180 | 3,600 |
| shilu-read | 5,968 | 6,000 |
| shilu-store | 5,206 | 6,300 |
| shilu-migrate-v6 | 1,755 | 5,000 |
| shilu-parsers | 4,163 | 5,000 |
| shilu-rightbrain | 9,213 | 10,000 |

The optional collectors and UI packages were absent. See the
[CLI contract](MCP_AND_CLI.md) for limits on scope, redaction and recovery.
