# AGENTS.md for bitwarden-gpui-poc

## Global Settings

- Common rules are inherited from `~/.agents/AGENTS.md`.
- This file records project-specific deltas only; if a rule here conflicts
  with global rules, this file takes precedence.
- The project TODO source of truth is [todo.md](todo.md).

## Overview

`bitwarden-gpui-poc` is a personal Bitwarden / Vaultwarden desktop client
PoC built with GPUI (`gpui-kit`) and `openwarden`. Architecture decisions are
recorded in [docs/adr/](docs/adr/adr-20261116-openwarden-integration.md).

## Entrypoints and Layout

- `Cargo.toml`: Rust 2021 crate (`rust-version = "1.100"`), with
  `[lints.clippy]` denying `unwrap_used`, `expect_used`, `panic`, and
  `undocumented_unsafe_blocks`.
- `src/lib.rs`: Core vault model, generator, TOTP (RFC 6238 / Steam), health
  audit, cache, auth, and settings modules.
- `src/main.rs`: Minimal application launcher.
- `src/ui/`: GPUI application state, actions, auth flow, clipboard handling,
  input/keybindings, rendering, and panels.
- `src/*_tests.rs` and `src/ui/keys_tests.rs`: Unit test suites included via
  `#[path]`.
- `tests/real_server_e2e.rs`: Opt-in `#[ignore]` E2E test against a test
  Vaultwarden instance (requires `E2E_*` env vars).
- `deny.toml`, `.betterleaks.toml`, `.pre-commit-config.yaml`,
  `package.json`: Dependency policy, secret scanning, and `markdownlint-cli`
  gates.

## Development and Verification

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo deny check
npx --no-install markdownlint README.md CHANGELOG.md todo.md 'docs/**/*.md'
betterleaks dir --redact --config .betterleaks.toml .
```

## Project Conventions and Constraints

- Never introduce `unwrap`, `expect`, `panic`, or `unsafe` in library or UI
  code (`Cargo.toml` denies them).
- Keep secrets (master password, client secret, TOTP secrets, clipboard
  snapshots) in `Zeroizing<String>`, mask sensitive fields in `Debug`, and
  never persist secrets to `settings.json` or commit them.
- Use test-only accounts when running `tests/real_server_e2e.rs`; never test
  against a production vault.
- CI checks version consistency between `.github/workflows/ci.yml`,
  `README.md` (`cargo-deny` / `cargo-audit`), and `.pre-commit-config.yaml`
  (`betterleaks`). Update matching references together when bumping tools.
- Markdown lines follow default `markdownlint-cli` rules (80-char line
  length).

## CI Delegation

`.github/workflows/ci.yml` delegates to the SHA-pinned
`Seduce0068/workflows` `rust-gates.yml` workflow with `rust_toolchain:
"1.100"`, `locked: true`, `timeout_minutes: 30`, `audit: true`, plus doc,
`cargo-deny`, `markdownlint`, and `betterleaks` checks in `extra_gates`.
