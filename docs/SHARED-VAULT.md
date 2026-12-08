# Shared-file vault (`vault track --shared`)

A folder vault normally saves each version as a whole Tome (`versions/vN.sg1`). When most
files stay the same between versions, that stores the same bytes again and again. The
**shared-file layout** stores each distinct file once and lets every version that holds
it point at that one stored copy. It is opt-in, for new folder vaults only. Existing
vaults and plain `.sg1` files are not changed and read exactly as before.

```
sigil vault track --shared photos/     # start a shared-file vault for a folder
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
(test `unsupported_commands_refuse`):

* Locked vaults: `--pass`, `--pass-file`, `--talisman`, `--to` and `--ward`. A shared
  layout for locked vaults needs fingerprints that do not reveal file contents and is a
  separate change.
* Modes other than Reflection, and single-file vaults.
* `vault prune`, `remove`, `retention`, setting `recipients`, `commit --keep`,
  `--cold` and `--force-drop`, `gc`, `detect` and `tidy`.
* `mount`, so there is no export folder to bring back with `commit --from-export`.

Write rights (`sigil vault access`: signed writers, admins and write limits) work as in the
default layout, with `ACCESS` beside `SHARED`; see [ACCESS-RIGHTS.md](ACCESS-RIGHTS.md).
Read scopes are refused (this layout has no locks).

Other limits:

* `SHARED` itself has no repair data, the same as `CHART` in the default layout. If it is
  lost, the lists and items are still ordinary `.sg1` files that open on their own, but
  the version order has to be rebuilt by hand.
* Like the default layout, files and folders whose names start with a dot are not saved.
* Restore checks file contents and names against the folder fingerprint. Permission bits
  and times are restored from the list but are not part of that check.
* Fingerprints are not secret. Anyone who can read the Codex can tell whether it holds a
  file they already have.
