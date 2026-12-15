# Shared-file vault (`vault track --shared`)

A folder vault normally saves each version as a whole Tome (`versions/vN.sg1`). When most
files stay the same between versions, that stores the same bytes again and again. The
**shared-file layout** stores each distinct file once and lets every version that holds
it point at that one stored copy. It is opt-in, for new folder vaults only. Existing
vaults and plain `.sg1` files are not changed and read exactly as before.

```
sigil vault track --shared photos/     # start a shared-file vault for a folder
sigil vault track --shared --to OWNER.pub photos/   # same layout, sealed to readers
sigil vault commit photos/             # save a new version (only new or changed files are stored)
sigil vault versions photos/
sigil vault restore --version 2 photos/
sigil vault export --version 2 -o photos-v2.sg1 photos/   # standalone Tome, opens without the vault
```

`vault status`, `commit`, `versions`, `restore` and `export` work the same way for both
layouts. The layout of an existing vault never changes: `--shared` on a folder already
tracked in the default layout is refused.

## Space

Test `shared_uses_less_space_than_default` (in `crate/sigil/tests/shared_vault.rs`)
saves the same five-version folder history in both layouts and checks that the shared
layout uses less than a third of the space.

One measured run with a release build, 8 versions of one folder (the Sigil source tree
at 8 points in its history, about 6 MB growing to 8 MB of mostly text files, plus an
album of incompressible 2 MB pictures, 40 at first, with 3 added and 1 renamed per
version; 86 MB growing to 130 MB in total):

| | Default layout | Shared-file layout |
|---|---|---|
| Vault size after 8 versions | 1,117 MB | 184 MB (83.5% smaller) |
| First version | 111 MB | 119 MB (+7%, the extra repair piece) |
| Each later commit | 8 to 13 s | about 0.6 s |
| Restore v1 (identical to the original) | 4.3 s | 2.1 s |
| Export one version to a `.sg1` | 0.1 s (a copy) | 11.7 s (builds a Tome) |

The saving comes from files that do not change. A file that changes is stored again in
full: there is no sharing of parts of a file (see
[CHUNK-SHARING.md](CHUNK-SHARING.md) for why that is left for later).

## Layout

```text
photos/                          the live folder, as before
photos.sigil/                    the vault Codex
  CONTAINER                      sigil-container=2, kind=vault, layout=shared
  SHARED                         the chart: one line per version
  lists/v1.sg1 v2.sg1 ...        one sealed list per version: file names, sizes,
                                 permission bits, times and fingerprints
  items/ab/ab12...ef.sg1         each distinct file once, named by its fingerprint
```

* The fingerprint is the SHA-256 of the file's bytes, the same hash Sigil already uses for
  every seal.
* Each list and each item is an ordinary Reflection `.sg1`; `sigil unseal` opens any of them
  on its own.
* The `CONTAINER` version is **2**. Earlier versions of sigil refuse a Codex newer than
  they understand with an "upgrade sigil" error and write nothing (test
  `older_readers_refuse_layout_2`). The shared layout has no `CHART` file, so code that
  looks for a default-layout vault does not mistake it for one.
* Version 1 Codex folders, `CHART`, `versions/` and the `.sg1` byte layout are unchanged
  (test `default_layout_unchanged`).

## One extra repair piece per item

One stored item can be used by many versions, so losing it would harm all of them. Every
item therefore carries one more repair piece than a normal seal of the same size: for
example any 12 of 17 pieces rebuild it, instead of 12 of 16. The measurement in [CHUNK-SHARING.md](CHUNK-SHARING.md#results) shows that
one extra piece keeps the expected harm of a shared item no higher than that of an
unshared one for up to 8 uses at a 1% loss chance per piece. The cost is at most about 6% more
space per item (less for large files, which already have more pieces). Version lists are used by one version only and keep the normal 12 of
16. Test `items_carry_one_extra_piece` checks the geometry and that every item opens
with the standard reader.

## Checks on every read

Restore and export check everything before the live folder or the output file is
touched. If any check fails, nothing is written and the command says which file failed.

* Each version list must match the fingerprint recorded for it in `SHARED`.
* Each stored file must have the size and fingerprint its list gives. A valid seal of
  some other file placed under that name is refused (test `swapped_item_fails_closed`).
* The rebuilt folder must match the version's folder fingerprint before it replaces the
  live folder.
* Small damage is repaired from the repair pieces. For files up to 64 MiB the repaired
  copy is also stored back, but only after its fingerprint check passes (test
  `bit_flip_is_repaired`). Larger files are read a window at a time, so memory use
  stays small, and are repaired on the way out with the same checks (test
  `large_items_stream_with_checks`); their stored copy is left as it is. Damage
  beyond repair, a cut-off file, a missing file, a swapped list or a wrong fingerprint
  is refused (tests `heavy_damage_fails_closed`, `truncation_fails_closed`,
  `missing_item_fails_closed`, `swapped_list_fails_closed`,
  `wrong_list_digest_fails_closed`, `wrong_tree_digest_fails_closed`).
* Unsaved edits in the live folder are saved as a new version before a restore
  replaces them, as in the default layout; `--force` discards them (test
  `restore_saves_unsaved_edits_first`).

## Limits on hostile folders

A Codex folder can come from anywhere, so reads are bounded and refuse instead of
guessing (test `hostile_codex_is_bounded`):

* Files are read only if they are regular files; a link in place of an item or a list is
  refused.
* Size caps: `CONTAINER` 64 KiB, `SHARED` 64 MiB and 100,000 versions, a sealed list
  1 GiB (512 MiB opened) and 5,000,000 entries, a path 4,096 bytes, an item at most twice
  its listed size plus 16 MiB. Reads stop one byte past the cap.
* Paths in a list are checked like Tome names: no `..`, no absolute paths, no
  duplicates.
* Unknown `key=value` lines in `SHARED` are ignored so later versions can add fields;
  any other unknown line is refused.

## What it does not do yet

These are refused with "not available for a shared-file vault yet" rather than guessed
(test `unsupported_commands_refuse`). On a sealed vault the same commands say "with readers
yet" (test `sealed_export_mount_and_pass_are_refused`):

* Locked vaults: `--pass`, `--pass-file`, `--talisman` and `--ward`. `track --shared --to`
  is the sealed layout in the next section. `commit --to` is still refused: readers are
  set at track and with `vault access`. `--pass` and `--ward` on a sealed vault are
  refused with "not available for a shared-file vault with readers yet" (test
  `sealed_export_mount_and_pass_are_refused`).
* Modes other than Reflection, and single-file vaults.
* `vault prune`, `remove`, `retention`, setting `recipients`, `commit --keep`,
  `--cold` and `--force-drop`, `gc`, `detect` and `tidy`.
* `mount`, so there is no export folder to bring back with `commit --from-export`.

Write rights (`sigil vault access`: signed writers, admins and write limits) work as in the
default layout, with `ACCESS` beside `SHARED`; see [ACCESS-RIGHTS.md](ACCESS-RIGHTS.md).
Read scopes on a container-2 vault are refused (that layout has no locks). On a sealed
vault they are the next section.

## Readers (`track --shared --to`)

`sigil vault track --shared --to OWNER.pub DIR` writes container **3** (`sigil-container=3`,
`layout=shared`). `OWNER` opens every file. An admin then adds path readers with the same
signed command as a folder vault:

```
sigil vault access DIR --add-reader photos=sam.pub --identity ADMIN.sgk
sigil vault commit DIR --identity ADMIN.sgk
sigil vault restore DIR --mine -o copy --identity sam.sgk
```

`track --shared` without `--to` still writes container 2, and that Codex is unchanged by
status, versions, restore and a no-change commit (test
`container2_is_unchanged_and_version4_is_refused`). The default manifest parser refuses a
container version above 1 with "upgrade sigil" and writes nothing (test
`older_readers_refuse_layout_2`); container 3 is accepted only by the shared-vault check,
so a build whose shared-vault check stops at 2 takes that refusal. This build refuses
container 4 the same way (test `container2_is_unchanged_and_version4_is_refused`, and
`shared::tests::unknown_container_version_is_refused`).

What is stored:

* `SHARED` gains `to=<x25519 hex>.<ed25519 hex>` lines under `tip=`, and only then. A
  sealed chart with no `to=` line is refused (`shared::tests::sealed_chart_without_readers_is_refused`).
  The version line's tree and permissions fields are HMAC-SHA256 of the real digests under
  sub-keys of a name key, not the plain digests.
* The name key is 32 random bytes drawn at track. It is stored only inside the version
  list. Sub-keys are HKDF-SHA256 (RFC 5869) with a fixed salt and the info strings
  `item name`, `tree` and `modes`. MACs are HMAC-SHA256 (RFC 2104), the same construction
  as `privacy::keyed_fingerprint`.
* The version list is `sigil-shared-list=2`: the name key, the real tree, the real
  permissions digest, then `F` lines that name both the content SHA-256 and the item.
  It is an encrypt-to seal for every full reader and every scoped reader. A sealed chart
  with a container-2 list, or the reverse, is refused.
* An item's file name is HMAC(item-name sub-key, reader-set digest || content SHA-256).
  The same bytes with the same readers are one item. Different readers are a different
  item, so the next commit after a reader is added or removed stores new items.
  `shared::tests::container2_names_match_sha256_sealed_names_do_not` checks that a
  container-2 name is the content hash and a sealed name is not, and that no `SHARED`
  field or item-header digest equals that hash or the plain tree digest. The same check
  on a vault with overlapping scopes is `no_plain_fingerprint_and_reader_size_cost`.
* Each item is an ordinary encrypt-to Reflection seal of those readers, still with one
  extra repair piece. The header digest is the per-file keyed fingerprint, not the plain
  SHA-256.

Who reads what. A file's readers are every `--to` key plus each signed scope whose path
covers it (the same rule as a Tome). `overlapping_scopes_restore_exactly_their_files`
checks three overlapping scopes: the `--to` key restores every file, a `photos/` key
restores only that tree, and a key for `photos/2026/` and `docs/` restores only those,
each with the original bytes. Anything else is listed `locked: PATH (no key for this file)`
and is not created, including when another path holds the same bytes. Exit code 7 when
anything is locked. A default restore that meets a locked file refuses with that sentence
and leaves the live folder untouched
(`scope_miss_locks_and_default_restore_writes_nothing`). A key in no reader set is refused
and writes nothing (`wrong_key_writes_nothing`). One-byte, all-zero, empty and block-sized
files round-trip (`shared::tests::sealed_edge_bytes_round_trip`, and
`shared::sealed_proptest_round_trip` for random bodies up to 48 bytes).

A commit on a sealed vault needs `--identity` with a key that opens the tip list, because
that is where the name key is. With write rights on, that key must also be a writer
(`unsigned_scope_edit_is_refused`). `commit --to` stays refused. The signed version's
recipient digest is the `to=` set. If those lines differ from the last signed version,
the commit refuses and writes nothing (same test).

Damage fails closed: a bit flip or a cut in an item or a list, a flipped first byte of a
list, two items swapped under each other's names, or an item re-sealed to the wrong key
is either repaired to the original bytes or refused, and a refusal writes nothing
(`item_and_list_damage_fails_closed`,
`swapped_items_and_wrong_recipient_fail_closed`,
`shared::tests::sealed_damage_uses_edge_helpers_and_fails_closed`). An `ACCESS` line edited
by hand to change a reader is refused on load (`unsigned_scope_edit_is_refused`).

After `--remove-reader` and a commit, that key cannot open a file saved after the removal,
and it still opens the copy saved before (`removed_reader_keeps_the_old_copy_only`).

`vault versions` needs no key. `vault status` on a sealed vault uses the `--identity` keys
and prints only the keyed digests. Track of a sealed vault does not print a status line,
because track has no key to open the list it just sealed.

Measured on the two-file folder in `no_plain_fingerprint_and_reader_size_cost` (release
numbers are not claimed; this is the test build): the Codex is 12,542 bytes with one
`--to` key, 13,281 with two, and 14,020 with three, 739 bytes more per added reader.

What this layout does not do:

* `export`, `mount`, `prune` and `gc` are refused ("not available for a shared-file vault
  with readers yet"), as are `--pass` and `--ward` (test
  `sealed_export_mount_and_pass_are_refused`).
* The full readers are fixed at `track --to`. `vault access` adds and removes path scopes
  only.
* Every reader of the version list sees every name, size and content fingerprint, and
  holds the name key. A removed reader keeps that key, so they can still test whether a
  guessed file is present. The key is not rotated on removal.
* Without write rights there is no write integrity: whoever can edit the Codex can change
  `SHARED`. With write rights on, a changed `to=` line or an unsigned scope is refused.

Other limits:

* `SHARED` itself has no repair data, the same as `CHART` in the default layout. If it is
  lost, the lists and items are still ordinary `.sg1` files that open on their own, but
  the version order has to be rebuilt by hand.
* Like the default layout, files and folders whose names start with a dot are not saved.
* Restore checks file contents and names against the folder fingerprint. Permission bits
  and times are restored from the list but are not part of that check.
* Fingerprints are not secret. Anyone who can read the Codex can tell whether it holds a
  file they already have.
