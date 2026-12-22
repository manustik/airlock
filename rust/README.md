# Airlock Rust workspace

Rust implementation of Airlock, migrated in phases from the TypeScript codebase in `../src`. See [`../docs/rust-migration.md`](../docs/rust-migration.md) for the plan, parity strategy and status.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

The Node implementation remains authoritative until each Rust module reaches parity with the shared fixtures and normalized outputs.
