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
```

Use synthetic test fixtures and demo evidence. For evaluation changes, include the scorer version, evaluation split, metric definition, denominator, and a reproducible command. Keep answer labels in the scorer. Leave restricted datasets, copied source text, screenshots, credentials, and private ledgers out of submissions. Retain required third-party license and attribution notices.

Report security issues via the process in [SECURITY.md](SECURITY.md).
