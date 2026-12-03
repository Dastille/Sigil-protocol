#!/usr/bin/env bash
# Run `cargo test --locked` (plus any extra args) with TMPDIR pointed at a
# fresh throwaway folder, then fail if anything remains in that folder.
# This is the leftover check for a full default suite; the 16-step local
# check uses it as the `test` step so the suite is not run a second time.
#
# Usage (from the repository root or crate/sigil):
#   scripts/check-default-suite-tmp.sh [extra cargo test args...]
#
# The throwaway folder is always removed afterwards (write permission is
# restored first; symbolic links are unlinked, not followed).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CRATE="$REPO_ROOT/crate/sigil"

cleanup_tree() {
  local root="$1"
  [[ -e "$root" || -L "$root" ]] || return 0
  python3 - "$root" <<'PY'
import os, sys, stat
root = sys.argv[1]
MAX_ENTRIES = 100_000
MAX_DEPTH = 64
seen = 0

def chmod_write(path, st):
    try:
        mode = st.st_mode
        add = 0o300 if stat.S_ISDIR(mode) else 0o200
        os.chmod(path, mode | add, follow_symlinks=False)
    except OSError:
        pass

def remove(path, depth):
    global seen
    if seen >= MAX_ENTRIES:
        return
    seen += 1
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    chmod_write(path, st)
    if stat.S_ISLNK(st.st_mode) or stat.S_ISREG(st.st_mode):
        try:
            os.unlink(path)
        except OSError:
            pass
        return
    if stat.S_ISDIR(st.st_mode):
        if depth > 0:
            try:
                for name in os.listdir(path):
                    if seen >= MAX_ENTRIES:
                        break
                    remove(os.path.join(path, name), depth - 1)
            except OSError:
                pass
        try:
            os.rmdir(path)
        except OSError:
            pass

remove(root, MAX_DEPTH)
PY
}

TMP=
cleanup() {
  if [[ -n "${TMP:-}" ]]; then
    cleanup_tree "$TMP"
  fi
}
trap cleanup EXIT

TMP="$(mktemp -d /tmp/sigil-suite-tmp.XXXXXX)"
export TMPDIR="$TMP"
# cargo / rustc scratch must not hide a test leak: they use CARGO_TARGET_DIR
# when set, otherwise a target/ folder next to the crate. Leave that alone.

echo "TMPDIR=$TMPDIR"
echo "running: cargo test --locked $*"
(
  cd "$CRATE"
  cargo test --locked "$@"
)
rc=$?

# What remains after the suite (and its process-exit cleaners) have finished.
mapfile -t left < <(find -P "$TMP" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
if ((${#left[@]})); then
  echo "TEMP LEAK: ${#left[@]} entries remain in TMPDIR after cargo test --locked:" >&2
  du -ah --apparent-size "$TMP" | sort -h >&2 || ls -la "$TMP" >&2
  exit 1
fi

echo "TMPDIR leftover check: 0 entries remain"
exit "$rc"
