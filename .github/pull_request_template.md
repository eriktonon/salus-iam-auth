## Summary

- Describe what changed and which bounded context (`kernel-*`, `bc-*`, `iam-pqc-sdk`, `bins/*`) is affected.

## Verification Checklist

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` pass
- [ ] `cargo test --workspace --locked` (including NIST FIPS 203/204/205 KATs) passes
- [ ] Zero `unsafe_code`, `unwrap_used`, `expect_used`, `panic`, or hexagonal `bc -> bc` boundary violations
- [ ] Bilingual documentation (`docs/en/` and `docs/`) updated if contracts or env vars changed
