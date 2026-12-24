## Summary

<!-- Explain what this change does and why. -->

## Verification

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked --workspace`
- [ ] `python3 scripts/v7_arch_ratchet.py`
- [ ] `python3 scripts/smoke.py target/debug/shilu`
- [ ] `python3 scripts/litmus_benchmark.py target/debug/shilu`

## Contributor checklist

- [ ] All commits include a DCO `Signed-off-by:` trailer (`git commit -s`, see [CONTRIBUTING.md](CONTRIBUTING.md)).
- [ ] No private transcripts, credentials, or personal paths are included.
- [ ] Any derived state remains disposable (`derived=true`, `instruction_authority=none`) and erasure-safe.
