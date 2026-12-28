## Summary

<!-- Explain what this change does and why. -->

## Verification

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked --workspace`
- [ ] `python3 scripts/v7_arch_ratchet.py`
- [ ] `python3 scripts/smoke.py target/debug/shilu`
- [ ] `python3 scripts/litmus_benchmark.py target/debug/shilu`
- [ ] `python3 scripts/litmus_10q.py --binary target/debug/shilu`
- [ ] `python3 scripts/test_install.py` and unpacked release checks
- [ ] Python host suites and SDKs, including `cd packages/shilu-sdk-ts && npm run build && npm test` against compiled dist
- [ ] Verify packaged versions, license text and matching native digest separately from synthetic fixtures.

## Contributor checklist

- [ ] All commits include a DCO `Signed-off-by:` trailer (`git commit -s`, see [CONTRIBUTING.md](../CONTRIBUTING.md)).
- [ ] No private transcripts, credentials, or personal paths are included.
- [ ] Derived material has no instruction authority. Protect host envelopes, independent floors and authentication files before rebuilding any projection.
