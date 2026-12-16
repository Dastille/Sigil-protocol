#!/bin/sh
# An older sigil must refuse a container-3 (sealed shared-file) vault and write nothing.
#
# Usage: scripts/check-older-build-refuses.sh OLD_SIGIL NEW_SIGIL
#
# OLD_SIGIL is a build that does not know container 3. The recorded run is the
# public commit 5ea9035. NEW_SIGIL is a build that can create the sealed vault.
# Pass both binaries as arguments. This script contains no machine path.
#
# It checks every command below exits non-zero and that the Codex file hashes
# are unchanged. It also checks the three messages recorded for 5ea9035:
# `vault track` (default layout) and `tidy` say the layout is newer ("upgrade
# sigil"); `vault track --shared` says "already tracked".
set -eu

if [ $# -ne 2 ]; then
  echo "usage: scripts/check-older-build-refuses.sh OLD_SIGIL NEW_SIGIL" >&2
  exit 2
fi
old=$1
new=$2

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

"$new" keygen -o owner.sgk >/dev/null
mkdir -p photos
printf 'hi\n' > photos/a.txt
"$new" vault track --shared --to owner.sgk.pub --identity owner.sgk photos >/dev/null

hash_codex() {
  find photos.sigil -type f -print | sort | while IFS= read -r f; do
    sha256sum "$f"
  done
}
before=$(hash_codex)

# label, then the old sigil's arguments. A zero exit or a Codex change fails the script.
run_old() {
  label=$1
  shift
  set +e
  out=$("$old" "$@" 2>&1)
  rc=$?
  set -e
  printf '## %s (exit %s)\n%s\n' "$label" "$rc" "$out"
  if [ "$rc" -eq 0 ]; then
    echo "FAIL: $label exited 0" >&2
    exit 1
  fi
  now=$(hash_codex)
  if [ "$now" != "$before" ]; then
    echo "FAIL: $label changed the Codex" >&2
    exit 1
  fi
  printf '%s\n' "$out" > "$tmp/last.txt"
}

run_old "vault status" vault status photos
run_old "vault versions" vault versions photos
run_old "vault commit" vault commit photos
run_old "vault restore" vault restore photos
run_old "vault export" vault export -o out.sg1 photos
run_old "vault access" vault access photos
run_old "vault prune" vault prune photos --keep 1
run_old "vault remove" vault remove photos --version 1
run_old "vault recipients" vault recipients photos
run_old "vault retention" vault retention photos
run_old "vault track" vault track photos
if ! grep -q "upgrade sigil" "$tmp/last.txt"; then
  echo "FAIL: vault track did not say to upgrade sigil" >&2
  exit 1
fi
run_old "vault track --shared" vault track --shared photos
if ! grep -q "already tracked" "$tmp/last.txt"; then
  echo "FAIL: vault track --shared did not say already tracked" >&2
  exit 1
fi
run_old "tidy" tidy photos
if ! grep -q "upgrade sigil" "$tmp/last.txt"; then
  echo "FAIL: tidy did not say to upgrade sigil" >&2
  exit 1
fi

echo "OK: every older-sigil command refused and the Codex hashes were unchanged"
