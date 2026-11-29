# Build Sigil from source

Same crate on Linux, Windows, and macOS. Rust 1.70+ (`rustup`).

```
cd crate/sigil
cargo build --release
```

| You are on | Output |
|---|---|
| Linux | `target/release/sigil` |
| Windows (PowerShell) | `target\release\sigil.exe` |
| macOS | `target/release/sigil` (same `cargo build --release`) |
| Linux → Windows | needs MinGW (`x86_64-w64-mingw32-gcc`). |

No extra libraries for the default build. Optional `--features passkey` (FIDO2 security keys) needs `libudev-dev` + `pkg-config` on Linux — see `docs/PASSKEY.md`. AGPL-3.0 for this program. Apache-2.0 for the `.sg1` layout (`LICENSE.SPEC` at the repo root).

Releases are tagged on GitHub; the first is [v0.9.0](https://github.com/Dastille/Sigil-protocol/releases/tag/v0.9.0). The release steps are in `docs/RELEASE.md`.

**CI**

Every push and PR to `main` runs `.github/workflows/ci.yml`: `cargo build --locked --all-targets` + `cargo test --locked` (lib + integration tests), plus a second job that installs libudev-dev + pkg-config, builds `--features passkey` headless, runs `cargo clippy --features passkey --all-targets -D warnings` (the lint job only covers default features), and runs the whole test suite with the feature on (passkey logic against the software authenticator). Separate jobs run `cargo fmt --check`, default-feature clippy, and `cargo audit`. `cargo audit` fails on any vulnerability advisory and nothing is ignored (there is no `.cargo/audit.toml`); the audit job also checks that the unmaintained GUI crates removed with the eframe 0.37 upgrade (paste, ttf-parser, zbus/zvariant) stay out of `Cargo.lock`. A `lab` job builds and lints `--features lab` and smoke-tests the `sigil-lab` window under Xvfb (`SIGIL_LAB_SMOKE_FRAMES=40` renders every page, then closes). Cargo deps and `target/` are cached. Tagged releases still use `release.yml`.

**Mount / FUSE (Linux)**

`sigil mount` links `fuser` on Unix. Runtime needs `/dev/fuse` and `fusermount3` (`fuse3` package). If the environment forbids FUSE (common in containers), use `--export-dir` instead — same read-only view, seal untouched.

