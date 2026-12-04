# Per-file readers (`seal --for`, `unseal --mine`, `vault access --add-reader`)

**Status: roadmap step 11, Tier B: in a Tome, and inside a folder vault. Opt-in. No `.sg1`
change and no Tome layout change. Everything below is covered by tests in
`crate/sigil/tests/cli_tome_for.rs`, `crate/sigil/tests/cli_vault_readers.rs`,
`folder::tests::for_*` in `crate/sigil/src/folder.rs` and
`access::tests::read_scopes_replay_and_refusals` in `crate/sigil/src/access.rs`.
Self-reviewed only; no outside review yet.**

## Everyday use

```
$ sigil seal album --to me.pub --for photos/=sam.pub --for docs/plan.md=kim.pub
$ sigil unseal album.sg1 --identity sam.sgk --mine -o shared
locked: docs/plan.md (no key for this file)
locked: notes.txt (no key for this file)
de-scribed 2 files → shared (2 locked)
note: read access cannot be taken back from copies already opened
```

* `--to` (or `--pass`) opens every file, as before. One is required with `--for`.
* `--for PATH=KEY` gives `KEY` the files under `PATH` only: one file, or a folder (with or
  without a trailing `/`). Repeat it for more paths or keys. A path that matches no file is
  refused before anything is written, so a typo never seals a file to nobody.
* `unseal --mine` writes the files your key opens and lists the others as `locked`. The exit
  is 7 when any file is locked, 0 when none is. A key that opens none of the files is
  refused and nothing is written.
* Without `--mine`, a key that cannot open every file is refused and nothing is written,
  as before; the error suggests `--mine`.
* A Tome made without `--for` is made exactly as before.

## Roles as named groups

A role is a key of its own. Its members are the keys its secret half is sealed to:

```
$ sigil keygen -o editors.sgk
$ sigil seal editors.sgk --to sam.pub --to kim.pub        # editors.sgk.sg1 for the members
$ sigil seal album --to me.pub --for docs=editors.sgk.pub
$ sigil unseal editors.sgk.sg1 --identity kim.sgk -o editors.sgk
$ sigil unseal album.sg1 --identity editors.sgk --mine -o shared
```

Adding a member re-seals the small role file, not the Tome. A role key is an ordinary
identity file, so `sigil keysplit` works on it unchanged. Removing a member needs a new
role key and a new Tome: the old member may have kept the old role key.

## Inside a folder vault

A folder vault with write rights ([ACCESS-RIGHTS.md](ACCESS-RIGHTS.md)) and owner keys
(`vault track DIR --to OWNER`) can hold read scopes in its signed list. Every version
committed while a scope is there is sealed like `seal --for`:

```
$ sigil vault access team --add-reader photos/=sam.pub --identity me.sgk
$ sigil vault commit team --identity me.sgk
$ sigil vault restore team --mine -o shared --identity sam.sgk
locked: docs/plan.md (no key for this file)
locked: notes.txt (no key for this file)
note: read access cannot be taken back from copies already opened
restored v2: 2 files → shared (2 locked)
$ sigil vault access team --remove-reader photos=sam.pub --identity me.sgk
```

* Only an admin adds or removes a scope; each one is a signed entry in `ACCESS`. A writer
  or a reader that tries is refused ("not an admin"), and so is an entry edited, copied or
  added by hand. Then every read and commit of the vault is refused, as for any change to
  the signed list.
* A scope must name a plain path (no `..`, `.`, `\`, empty parts or control characters)
  that covers a file in the folder now, and the vault must be a folder vault sealed to
  owner keys and have write rights. Otherwise it is refused and nothing changes.
* A scope applies to versions committed after it is added, by any writer. A file it covered
  that is later deleted gives that key nothing. Removing a scope stops the key opening new
  versions; versions saved while it was there stay open to it.
* `vault restore --mine -o DIR` writes the files your keys open into a new folder `DIR`
  and lists the others as `locked`; exit 7 when any file is locked. It never writes into
  the live folder: a restore there would delete the files you cannot open. A key that opens
  none of a version's files is refused and nothing is written.
* A plain `vault restore` with a key that cannot open every file is refused, as before, and
  the live folder is left alone. A vault with no scopes is sealed exactly as before.
* Roles work the same way: give the role key a scope (`--add-reader docs=editors.pub`) and
  pass the role key with `--identity` (repeat `--identity` for several keys).

**Swapped or replaced files.** Every version in a vault with write rights has the SHA-256
of its seal file signed by its writer. A seal replaced by another one (for example a Tome
of the same folder with two files' contents exchanged) is refused by `restore --mine` and by
plain `restore` before anything is written. In a vault without write rights, plain restore
compares the restored tree with the tree recorded in `CHART` and refuses a swap. These are
vault checks only; plain `unseal` of a single `.sg1` outside a vault is unchanged.

## How it works

Every file in a Tome is already its own sealed file with its own key-wrap list
([PRIVATE-LABEL.md](PRIVATE-LABEL.md)). `--for` changes only who is on each file's list:
the `--to` keys plus each `--for` key whose path covers it. The folder list (names, sizes,
tree) is sealed to every key, so each reader sees the whole tree. When `--for` covers
every file for a key, each file lists the same keys as the Tome `--to` that key would make.

## What it does not do

* **It cannot un-read.** A key keeps every file it opened, and every copy of the Tome it
  holds. Dropping a key protects only Tomes sealed after that.
* **Names and sizes are not hidden per key.** Every reader sees every file name and size;
  the 8-byte key hint on each file's wrap shows which keys can open it.
* **It proves who can read, not who wrote.** Anyone with the public keys can make a Tome.
  Under `--mine`, the name sealed inside each file must match its place in the folder
  list, so a swapped or moved file refuses the whole Tome and nothing is written. A plain
  unseal does not add that check.
* **Older builds** open a `--for` Tome only with a key that opens every file; with any
  other key they refuse it and write nothing. They have no `--mine`.
* **Readers do not check the key lists against the scopes.** A writer holds every file in
  the clear and could seal a version to other keys; the signature shows which writer made
  it. Scopes limit what a reader's key opens, not what a writer can share.
* **Older builds** refuse a vault whose signed list holds a read scope: they refuse any
  entry kind they do not know.
* Write rights per path are in [ACCESS-RIGHTS.md](ACCESS-RIGHTS.md) (`--limit-writer`).
* `vault export` works with any key (it copies the sealed version; open the copy with
  `unseal --mine`). `mount --vault` needs a key that opens every file.
* Not yet: scopes in a single-file vault or the shared-file layout,
  `--for` with `--old-tome-layout`, `--mine` with `--json` or `--salvage`, and `mount`
  with a key that opens only some files.

## Cost

One key-wrap record of 101 bytes, stored twice (front and spare), per extra reader per
sealed file; a large file adds it once per part. Measured on a 5-file, 9.3 MB folder with
a 9 MB file: 2,412 bytes more than the same Tome sealed to its owner only, and 1,696 bytes
less than sealing every file to all three keys. Sealing and opening time did not change
measurably. In a vault, a scope on `photos/` (2 of 4 files, 3 MB) made the version seal
618 bytes larger (4,014,474 against 4,013,856 bytes).
