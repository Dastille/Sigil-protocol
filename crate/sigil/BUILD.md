# Build Sigil from source

Same crate on Linux, Windows, and macOS. Rust 1.88 or newer for a default build
(`sha2` 0.11, pulled in by `ed25519-dalek` 3, sets `rust-version = "1.88"`).
`--features passkey` needs Rust 1.89. `--features lab` needs Rust 1.95.
Checked with rustc 1.100.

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

The workflows in `.github/workflows/` are manual only (`workflow_dispatch`). They do not
run on push, pull request, tag, or a schedule. Local checks are the merge gate:
`cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test --all-features`, and `cargo audit`. The workflow files describe the same
commands for when someone starts them by hand. `cargo audit` fails on a vulnerability
advisory and nothing is ignored (there is no `.cargo/audit.toml`). The audit notes also
check that the unmaintained GUI crates removed with the eframe 0.37 upgrade (`paste`,
`ttf-parser`, `zbus` / `zvariant`) stay out of `Cargo.lock`. Tagged releases use
`release.yml`, also manual.

**Mount / FUSE (Linux)**

`sigil mount` links `fuser` on Unix. Runtime needs `/dev/fuse` and `fusermount3` (`fuse3` package). If the environment forbids FUSE (common in containers), use `--export-dir` instead — same read-only view, seal untouched.

