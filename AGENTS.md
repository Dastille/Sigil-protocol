# Instructions for coding agents

Read this before changing anything. It applies to every automated contributor. The
rules below are the ones that checks cannot enforce on their own, so follow them even
when the tests pass.

## Failure memory

Read `docs/FAILURE-MEMORY.md` before starting. Check whether the files you
touch appear in it. Add a row for every new failure found by review, an audit,
or a test, in the same pull request as the fix. Reject a change that
reintroduces a listed pattern.

## Scope

- Make the smallest change that does the task. Do not refactor or reformat code you
  were not asked to touch. Read the nearest existing code and its tests first.
- Do not change the `.sg1` byte layout or any default (flags, modes, sizes, output) without
  both a measured reason and the owner's written OK, saying so at the top of the pull
  request. If you did not change either, write "No format change and no default change."
- Do not add a dependency unless the task needs it. A dev-dependency is fine; run
  `cargo audit` after adding one and report the result.
- Fixes should be simple and the defaults fast and friendly. Do not add options to
  avoid a decision.

## A test that fails first

Every fix and every feature needs a test that fails before the change and passes after it.
Show it, do not claim it: write the test first, run it and keep the failing output, make
the change, run it again and keep the passing output. For a change that only adds tests,
show the test failing against the code it guards (revert the guarded change or apply a
small deliberate break, and say which). A test that has never failed has not been shown
to test anything.

## Edge inputs

Any code that reads, writes, seals, repairs, parses, or classifies bytes is tested on
these inputs, not only on convenient ones:

- empty, 1 byte, tiny (smaller than one cipher block or one shard), and sizes one
  byte below, at, and one byte above each boundary: the block size (16), the shard
  counts `k` (8, 12, 16) times a small shard length, 64 KiB, 1 MiB, and 4 MiB;
- all zeros, all one other byte, a repeating pattern, and random bytes;
- large input; for streaming code, input bigger than the in-memory path takes (use a
  file-based test: the shared in-memory corpus stops at 4 MiB + 1);
- truncated, bit-flipped, wrong-key, wrong-recipient, and reordered or swapped blocks
  (where the format has blocks, shards, or chunks) input;
- parameter ranges, not only the defaults: shard counts from the minimum to the cap
  (`--shards 16` to `254`, for example 44 and 88), every mode, with and without a
  passphrase, and sizes on and around the points where padding shards appear (the shard
  count, half and double it, the block size). A default-settings test can pass while a
  high shard count breaks.

Tamper and damage must fail closed: an error, or the exact original bytes, never different
bytes and never a success message for a result that does not pass its own check
(see `docs/FAIL-CLOSED.md`).

When a rule infers a state from the data (blank, empty, wiped, constant, damaged), try the
shortest and most regular input that satisfies it by definition. A one-byte body is "all the
same byte" by definition; a rule that counts it as blank is wrong. Also check the rule
against everything a valid file contains: zero padding shards added after folding or
encrypting, all-zero parity, and all-zero input. Padding and a wiped shard can look
identical; the rule must not call a valid file damaged on that basis.

Any verdict the tool prints (`scry`, `verify`, the repair assessment) must agree with what
`mend` can actually do. Add a test that compares the two on the same damaged bytes, across
the inputs and parameter ranges above.

Mechanism: `crate/sigil/src/edge_inputs.rs` holds the shared corpus (`corpus`,
`large_corpus`) and damage helpers. `crate/sigil/src/edge_tests.rs` runs it, plus
`proptest` properties. New data-handling code adds its cases there or calls the helpers.
Two repair-verdict rules in that file must hold for every input and shard count: a file
that mend restores is never reported "not recoverable", and a file reported healthy, torn or
repairable does restore.

## Existing checks stay as strict as they are

Never weaken, skip, `#[ignore]`, delete, or loosen a timeout, threshold, tolerance, or
expected value of an existing test or check to make it pass. Fix the code. If a test is
wrong, say so in the pull request under "Changed checks", with the old and new value and
the reason. If nothing changed, write "Changed checks: none."

## Code

- Library code has no `unwrap`, `expect`, or `panic!` for bad or damaged input; return an
  error. Tests may use them.
- Every `unsafe` block has a `// SAFETY:` comment stating why it is sound.
- Document every public item.
- `cargo clippy -- -D warnings` and `cargo fmt` must be clean. Use only vetted
  cryptographic crates already in the tree; do not invent primitives or modes.

## Checks run locally, never in GitHub Actions

Run `scripts/local-checks.sh` on the exact commit you propose. It runs the 16 checks:
fmt, clippy, build, test; build, clippy and test with `--features passkey`; `cargo audit`;
the lock-file check; build and clippy with `--features lab`; the lab smoke test; `npm ci`;
the typecheck; the release build; and the web test. Everything must pass.
Workflows in `.github/workflows` stay manual-only; do not add triggers.

Keep memory bounded. The script runs under a memory cap (12 GB, no swap) with
`CARGO_BUILD_JOBS=4` and `RUST_TEST_THREADS=2`. Run any other build or test command the
same way, for example `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 nice -n 19 cargo test -- --test-threads=2`.
Run one such job at a time. Keep tests small: tiny inputs, a bounded number of cases, and
no deep repair at high shard counts unless the case needs it. If a capped run hits the limit,
shrink the test; do not raise the cap.

## Public text

This repository is public. Code, tests, docs, commit messages, and pull request text must
not contain personal names, machine or host names, home or other local paths, private
paths, or internal tool and team names. The privacy test in `cargo test` checks a list;
it does not replace reading your own diff.

## Commits

Use the git identity already configured in the checkout. Do not change it and do not add
`Co-authored-by`, `Signed-off-by`, or generated-by trailers.

## Report back

End the pull request description with:

1. The exact commands you ran and the end of their output.
2. The failing run and the passing run of each new test.
3. The result of `scripts/local-checks.sh` (steps passed of 16) for the head commit.
4. "Changed checks: none" or the list.
5. "No format change and no default change", or what changed and why.
6. Anything you did not run, and why.

## Gate exceptions

A gate may be relaxed only through an entry in `docs/EXCEPTIONS.md` with the
gate, the reason, approved by `owner`, and an expiry date. An expired entry
fails the check (`exceptions_file_is_current` in
`crate/sigil/tests/privacy_check.rs`). Crypto, key-handling, tamper, and
privacy gates can never be relaxed (`exceptions_never_relaxed_gates_fail`).
Every `#[allow]` and `#[ignore]` carries a reason.
