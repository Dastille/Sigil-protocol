#!/usr/bin/env bash
# The 16 local checks that gate a merge. Run them on the exact commit you propose to merge.
# Never run these in GitHub Actions: the workflows in .github/workflows are manual-only.
#
# Usage: scripts/local-checks.sh [LOG_FILE]
#   Prints every step and its exit code, then "TOTAL FAILED STEPS: N". Exit status is N.
#
# Environment:
#   CARGO_TARGET_DIR          build folder (default: <repo>/target). Keep one per project.
#   SIGIL_CHECK_MIN_FREE_GB   refuse to start with less free space than this (default 20).
#   SIGIL_PRIVACY_DENY_EXTRA  optional extra deny-list file for the privacy test.
#   SIGIL_CHECK_MEMORY_MAX    memory cap for the whole run when systemd-run is available
#                             (default 12G, no swap). If a step hits it, shrink the test;
#                             do not raise the cap.
#   CARGO_BUILD_JOBS (4) and RUST_TEST_THREADS (2) are set unless you set them.
#
# Needs: the rustc in Cargo.toml's rust-version or newer, cargo-audit, node and npm, libudev headers and pkg-config
# (passkey build), xvfb-run (lab smoke test).
set -u

# Run under a memory cap and at low priority, so a heavy test cannot take the machine down.
if [ -z "${SIGIL_CHECKS_CAPPED:-}" ] && command -v systemd-run >/dev/null 2>&1 \
  && systemd-run --user --scope -q true >/dev/null 2>&1; then
  export SIGIL_CHECKS_CAPPED=1
  exec systemd-run --user --scope -q -p "MemoryMax=${SIGIL_CHECK_MEMORY_MAX:-12G}" \
    -p MemorySwapMax=0 nice -n 19 "$0" "$@"
fi
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
export RUST_TEST_THREADS=${RUST_TEST_THREADS:-2}

ROOT=$(git rev-parse --show-toplevel) || exit 99
cd "$ROOT" || exit 99
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
MIN_FREE_GB=${SIGIL_CHECK_MIN_FREE_GB:-20}
CRATE=crate/sigil

# Dev and test builds keep line numbers only: full debug info makes each test program
# 100-300 MB. Set these yourself to override.
export CARGO_PROFILE_DEV_DEBUG=${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}
export CARGO_PROFILE_TEST_DEBUG=${CARGO_PROFILE_TEST_DEBUG:-line-tables-only}
export CARGO_TARGET_DIR=$TARGET
unset SIGIL_SUMMARY SIGIL_ASCII SIGIL_LAB_SMOKE_FRAMES SIGIL_COMBINED_NO_DEEP_RETRY COLUMNS NO_COLOR 2>/dev/null || true

free_gb() {
  local dir=$1
  while [ ! -d "$dir" ]; do dir=$(dirname "$dir"); done
  df -Pk "$dir" | awk 'NR==2 {print int($4 / 1048576)}'
}

fails=0
step() {
  local name=$1 dir=$2 cmd=$3 rc
  echo "===== [$name] $cmd"
  (cd "$dir" && bash -c "$cmd")
  rc=$?
  echo "===== [$name] exit=$rc"
  echo
  [ "$rc" -ne 0 ] && fails=$((fails + 1))
  return 0
}

run_all() {
  local free
  free=$(free_gb "$TARGET")
  if [ "$free" -lt "$MIN_FREE_GB" ]; then
    echo "refusing to start: ${free} GB free where the build folder lives, need ${MIN_FREE_GB} GB"
    return 98
  fi
  echo "Sigil local checks  $(date)"
  echo "commit: $(git -C "$ROOT" rev-parse HEAD)"
  echo "worktree clean: $([ -z "$(git -C "$ROOT" status --porcelain)" ] && echo yes || echo NO)"
  rustc --version; cargo --version; cargo audit --version; node --version; npm --version
  echo "CARGO_TARGET_DIR=$CARGO_TARGET_DIR  free=${free} GB"
  echo

  step fmt         "$CRATE" "cargo fmt --all -- --check"
  step clippy      "$CRATE" "cargo clippy --locked --all-targets -- -D warnings"
  step build       "$CRATE" "cargo build --locked --all-targets"
  step test        "$CRATE" "cargo test --locked --no-fail-fast"
  step pk-build    "$CRATE" "cargo build --locked --features passkey --all-targets"
  step pk-clippy   "$CRATE" "cargo clippy --locked --features passkey --all-targets -- -D warnings"
  step pk-test     "$CRATE" "cargo test --locked --features passkey --no-fail-fast"
  step audit       "." "cargo audit"
  step lockgrep    "." "! grep -E '^name = \"(paste|ttf-parser|zvariant|zvariant_derive|zbus_names)\"\$' Cargo.lock"
  step lab-build   "$CRATE" "cargo build --locked --features lab --all-targets"
  step lab-clippy  "$CRATE" "cargo clippy --locked --features lab --all-targets -- -D warnings"
  step lab-smoke   "$CRATE" "out=\$(mktemp) && SIGIL_LAB_SMOKE_FRAMES=40 timeout 120 xvfb-run -a cargo run --locked --features lab --bin sigil-lab | tee \"\$out\"; grep -q 'sigil-lab smoke: 40 frames rendered' \"\$out\"; rc=\$?; rm -f \"\$out\"; exit \$rc"
  step npm-ci      "." "npm ci"
  step typecheck   "." "npm run typecheck"
  step rel-build   "$CRATE" "cargo build --locked --release --bin sigil"
  step web-lab     "." "SIGIL_BIN=$TARGET/release/sigil npm run test:lab"

  echo "TOTAL FAILED STEPS: $fails"
  echo "finished $(date)"
  # Stale incremental output is the bulk of a build folder and is never reused.
  rm -rf "$TARGET"/debug/incremental "$TARGET"/release/incremental
  echo "free after cleanup: $(free_gb "$TARGET") GB"
  return "$fails"
}

if [ $# -ge 1 ]; then
  run_all 2>&1 | tee "$1"
  exit "${PIPESTATUS[0]}"
fi
run_all 2>&1
exit $?
