# Contributing to Shilu / 实录

Each commit in a pull request needs a `Signed-off-by` trailer from its contributor. Use `git commit -s` after reading the [Developer Certificate of Origin 1.1](https://developercertificate.org/). Git records the name and email configured for the commit. Use a public contribution identity and a GitHub-provided noreply email if you prefer to keep a personal address private. A sign-off records your DCO certification. A cryptographic Git signature is a separate feature.

```sh
git add <changed-paths>
git commit -s -m "Describe the change"
git log -1 --format='%B'
```

If your latest unpublished commit needs your sign-off, use `git commit --amend --no-edit -s`. Confirm the trailer on each commit before opening the pull request. Sign off only when you can make the DCO certification for that contribution. Maintainers check sign-offs before merging and ask contributors to correct missing sign-offs themselves.

For Rust changes, run the repository gates and describe the behavior you verified.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace
python3 scripts/v7_arch_ratchet.py
python3 scripts/smoke.py target/debug/shilu
python3 scripts/litmus_benchmark.py target/debug/shilu
python3 scripts/litmus_10q.py --binary target/debug/shilu
python3 scripts/test_install.py
(cd packages/shilu-sdk-ts && npm run build && SHILU_TEST_BINARY="$PWD/../../target/debug/shilu" npm test)
```

Use synthetic test fixtures and demo evidence. For evaluation changes, include the scorer version, evaluation split, metric definition, denominator, and a reproducible command. Keep answer labels in the scorer. Leave restricted datasets, copied source text, screenshots, credentials, and private ledgers out of submissions. Retain required third-party license and attribution notices.

Report security issues via the process in [SECURITY.md](SECURITY.md).

## Release checks

Record the tag, commit, target, component versions and SHA-256 digests. Test the
actual unpacked binaries and SDK distributions in addition to synthetic fixtures.
Use `python3 scripts/release.py v0.3.4` for local tag and notes preflight. For an
upgrade supply `python3 scripts/test_upgrade.py OLD NEW --sha256 EXPECTED --builder 4`.
Use `--version 0.3.0` with the matching builder for the historical 0.2.x fixture.
Run the Node tests after installing development dependencies. The tests import dist.

For a local Unix archive remap source paths before building. For example,
`RUSTFLAGS="--remap-path-prefix=$HOME=build --remap-path-prefix=$PWD=source" CFLAGS="-ffile-prefix-map=$HOME=build" cargo build --release --locked --bin shilu`.
Use an isolated old binary via `SHILU_LEGACY_V031_BIN` for the optional compatibility test.

Only the Owner initiates a public release. Configure the repository variable
`SHILU_RELEASE_OWNER` with that person's GitHub login. Dispatch Release on the
reviewed tag ref with the same tag input. Publishing is disabled by default.
A tag push alone runs CI. Check repository protections, the public history,
attributions and corresponding source before any public distribution.
