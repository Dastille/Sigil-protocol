# Fuzzing Sigil (manual only)

This crate is a cargo-fuzz / libFuzzer harness for the parse and recover
paths in `crate/sigil`. It is **not** a workspace member, it is **not** run
by CI or by `cargo test` / `cargo build` at the repo root, and it adds **no
default dependencies**.

The optional `fuzzing` feature on `sigil` exposes a few `pub(crate)` entry
points as thin wrappers in `sigil::fuzz_api`. That feature has no crate
dependencies and is off unless you pass `--features fuzzing` or build this
package, which turns it on through its path dependency.

Do not add this crate to `[workspace].members`. Do not turn `fuzzing` on in
the default test suite.

## Requirements

- Rust nightly (libFuzzer is nightly-only through cargo-fuzz)
- [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) (`cargo install cargo-fuzz`)
- clang (for the libFuzzer runtime)

On this tree, `cargo fuzz` 0.13 and a recent nightly have been enough.

## Targets

| Target | What it feeds |
|---|---|
| `sg1_parse` | `read_header`, `locate_header`, `gather_live_shards`, `verify`, `unseal`, `mend_bytes` (hard mend only) |
| `work_pack` | `fuzz_api::recover_work_pack` (capped guard scan, then facet list) |
| `tome` | folder-list / details probes, then `is_dir_pack`, `damaged_tome_head`, `scry_dir` and related peeks on a temp copy of the input |
| `vault_log_sgto` | `seglog::parse_index`, SGTO header probes |
| `pieces_mana` | `parse_report_for`, `mend_copies`, `mend_bytes` |

`sg1_parse` does not call soft mend. Soft mend is already time-capped in the
library, but the same search is much slower under AddressSanitizer; hard mend
is enough to exercise the header, shard, and repair parsers.

The `tome` target writes the input to a process-private temp file and deletes
it after each run. It does not unseal or restore a folder. Run one job
(`-jobs=1`, the cargo-fuzz default unless you raise it) so those temp names
do not collide.

## Running

From the repository root:

```sh
cargo +nightly fuzz run sg1_parse
```

Useful limits (pass them after `--`):

```sh
cargo +nightly fuzz run sg1_parse -- \
  -timeout=5 -rss_limit_mb=2048 -malloc_limit_mb=2048 \
  -max_len=262144 -print_final_stats=1
```

Replace `sg1_parse` with any target in the table. `cargo +nightly fuzz list`
prints them. Corpus, crash artifacts, and `fuzz/target/` stay untracked
(see `fuzz/.gitignore`).

## Seeds

Seeds must be **synthetic**: make them with `sigil seal`, `sigil seal --dir`,
`sigil log`, and the scatter / mana commands on made-up bytes. Do not commit
or feed personal files, key files, or anything taken from a real disk, mail
store, or account.

A short starter, from the repo root, after you have a release `sigil` on
`PATH`:

```sh
mkdir -p fuzz/corpus/sg1_parse
printf 'hello, sigil' > /tmp/sigil-fuzz-seed.txt
sigil seal /tmp/sigil-fuzz-seed.txt -o fuzz/corpus/sg1_parse/small-seal.sg1 -f
```

Leave generated corpora in `fuzz/corpus/` (ignored). Do not add them to git.

## What a finding is

Treat a crash, a hang past `-timeout`, an AddressSanitizer memory error, or an
RSS / malloc-limit kill as a finding. A fail-closed `Err` is not. If you
confirm a production bug, fix it in its own PR with a minimized input as a
regression test; do not land the crashing corpus in this crate.

## Default build

From `crate/sigil` or the repo root, `cargo test --locked` and
`cargo build --locked --all-targets` must not compile this crate or the
`fuzzing` feature. Confirm with:

```sh
# no fuzz/ in the default package set
cargo metadata --locked --format-version 1 --no-deps | grep -c sigil-fuzz
# expect 0

cargo check --locked --features fuzzing
```

The second command is the only default-toolchain check that compiles
`fuzz_api.rs`.
