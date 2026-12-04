# Per-file readers in a Tome (`seal --for`, `unseal --mine`)

**Status: first slice of roadmap step 11, Tier B. Opt-in. No `.sg1` change and no Tome
layout change. Everything below is covered by tests in `crate/sigil/tests/cli_tome_for.rs`
and `folder::tests::for_*` in `crate/sigil/src/folder.rs`. Self-reviewed only; no outside
review yet.**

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
* Not yet: per-file readers inside a folder vault (`sigil vault`), per-file write rights,
  `--for` with `--old-tome-layout`, `--mine` with `--json` or `--salvage`, and `mount`.

## Cost

One key-wrap record of 101 bytes, stored twice (front and spare), per extra reader per
sealed file; a large file adds it once per part. Measured on a 5-file, 9.3 MB folder with
a 9 MB file: 2,412 bytes more than the same Tome sealed to its owner only, and 1,696 bytes
less than sealing every file to all three keys. Sealing and opening time did not change
measurably.
