# Write rights for a vault (`sigil vault access`)

**Status: first slice of roadmap step 11 (Tier A in [ACCESS-AND-MOUNT-DESIGN.md](ACCESS-AND-MOUNT-DESIGN.md)).
Opt-in. No `.sg1` change and no `CHART` change. Everything below is covered by tests in
`crate/sigil/src/access.rs`, `crate/sigil/tests/cli_access.rs` and, for write limits per
path, `crate/sigil/tests/cli_vault_writers.rs`, `crate/sigil/tests/cli_vault_gaps.rs` and
`vault::tests::forged_versions_by_a_limited_writer_are_refused_on_read`. The composition of
the signed list has had a self-review only; it has not had an outside review.**

## What it does

A vault can say which keys may **add versions** (writers) and which keys may **change who
holds which right** (admins). A key without the write right cannot make a version that
current `sigil` accepts:

* `vault commit` refuses before writing anything, and says why.
* Every reader (`vault restore`, `export`, `status`, `versions`, `access`, and `mount --vault`)
  checks that every version was signed by a key that was a writer when it was made, and
  refuses, naming the version, when one was not.

## What it does not do

* **Write rights do not limit reading.** Every key a version is sealed to (`--to`) still
  reads that version, whether or not it is a writer. To let a key read only some files, an
  admin adds a read scope (`--add-reader PATH=KEY`, below and in
  [PER-FILE-READERS.md](PER-FILE-READERS.md)).
* **"Execute" is not a right.** Sigil never runs anything. A key that can read a file can
  copy it and run it elsewhere; no setting in a vault can stop that.
* **It cannot un-read.** Removing a key stops it adding versions from then on. Versions it
  already read stay read, and versions it already signed stay valid.
* **It does not stop deletion.** Anyone who can change the folder can delete it, or put
  back an older copy of it, or replace the whole signed list with one of their own. These
  are caught only against a **head** you kept somewhere they cannot change (below). Without
  one, the check reports "cut short: not checkable", never "no".
* An **older `sigil`** does not know about write rights: it reads such a vault without
  checking, and a version it adds is unsigned, so current `sigil` refuses the vault until
  that version is dealt with.
* The checks run when a vault is opened as a vault. Opening one seal file directly
  (`sigil unseal notes.sigil/versions/v2.sg1`) reads it as any `.sg1`, without the list.
* `vault prune`, `vault remove`, light retention and `commit --keep` (also with
  `--from-export`) are refused in a vault with write rights, before anything is written:
  readers check every signed version, and the write-limit check opens the version before
  each one by a limited writer, so a dropped version would leave the vault unverifiable.
  To start smaller, export the tip and keep it in a new vault. `vault recipients` is
  refused too (it would change recipients without a signature).
* In the shared-file layout (`track --shared`) write rights and write limits work the
  same way. A sealed vault (`track --shared --to`) turns write rights on at track unless
  `--no-write-rights` is passed
  (`track_with_identity_signs_v1_before_the_codex_is_in_place`,
  `track_without_identity_refuses_and_writes_nothing`). A finished container-3 vault
  has either a signed `ACCESS` list or `write-rights=off` on `SHARED`. Neither marker
  is refused (test `sealed_vault_missing_access_and_opt_out_is_refused`). Both markers
  means `ACCESS` wins (test `access_wins_over_leftover_write_rights_off`). The default
  layout still uses the pin-based rule and does not record `write-rights=off`.
  `--rotate-key` is refused unless the vault is a sealed shared-file vault (test
  `rotate_key_refused_unless_sealed_shared_file_vault`). Read scopes work when the vault
  was sealed with `--to` (container 3); they stay refused on a container-2 vault (see
  "Shared-file vault" below).
* If the computer stops between the two writes of a commit (the signed list, then the
  `CHART`), the vault refuses to open until the `CHART` line for that version is put back.

## Everyday use

```
sigil vault access notes --start --identity me.sgk         # turn it on; I am admin and writer
sigil vault access notes --add-writer bob.sgk.pub --identity me.sgk
sigil vault commit notes --identity bob.sgk                  # bob signs his version
sigil vault access notes                                     # check, and show the head
sigil vault access notes --pin <head shown earlier>          # also check nothing was cut off
sigil vault access notes --remove bob.sgk.pub --identity me.sgk
sigil vault access notes --add-reader photos=sam.pub --identity me.sgk     # folder vault
sigil vault restore notes --mine -o shared --identity sam.sgk
sigil vault access notes --limit-writer photos=bob.sgk.pub --identity me.sgk # bob: photos only
```

`--start` signs the versions already in the vault with your key. Rights belong to the
signing half of an identity (`.sgk`, or its `.pub`); a bare encryption key (64 hex digits)
has no signing half and cannot be given a right. Writers and recipients are separate lists:
adding a writer does not seal anything to it.

## How it works

The Codex holds a text file `ACCESS` beside `CHART`:

```
sigil-access=1
vault-id=<32 random bytes, hex>
entry=1 op=start by=<key> prev=<zeros> sig=<signature>
entry=2 op=version version=1 seal=v1.sg1 digest=… size=… time=… modes=… file=… to=… by=… prev=… sig=…
entry=3 op=add-writer key=<key> by=… prev=… sig=…
```

* Each entry is signed with Ed25519 (`ed25519-dalek`, strict verification, small-order keys
  refused) over `sigil-vault-access-v1`, the vault id and the entry without its signature.
  `prev` is the SHA-256 of the previous entry's line. So an entry cannot be changed,
  removed from the middle, reordered or copied from another vault.
* `op=start` makes its signer the first admin and writer. `add-writer`, `remove-writer`,
  `add-admin` and `remove-admin` must be signed by a key that is an admin at that point;
  the last admin cannot be removed. `op=version` must be signed by a key that is a writer
  at that point, and version numbers only go up.
* A version entry signs what the `CHART` line says (number, seal name, contents digest,
  size, time, permissions digest), plus the SHA-256 of the seal file and of the recipient
  list it was sealed to. The `CHART` must list exactly the signed versions with exactly
  those details, and its tip must be the newest signed version.
* `mount --vault` and `vault export` check the seal file against its signed SHA-256. A
  damaged seal that `sigil mend` rebuilds to the signed bytes is accepted (repair rebuilds
  the same bytes); anything else is refused. `vault restore` checks the restored contents
  against the signed digest.
* An edit of the `CHART` `to=` lines does not decide who a writer's next version is sealed
  to: `vault commit` refuses until `--to` names the recipients again.
* A `CHART` that was shortened (the newest version's line removed, with or without
  its `tip=` lowered; an older version's line removed; or only `tip=` lowered) is refused
  by every reader (`vault access`, `status`, `versions`, `export`, `restore`,
  `mount --vault`) and by `vault commit`, naming the version, with nothing written (test
  `shortened_chart_is_refused_*` in `crate/sigil/tests/cli_access_scopes.rs`). Only
  cutting `ACCESS` and `CHART` back together is the "cut short" case that needs a pin.
* Only one form of each line is accepted (lower-case hex, no leading zeros, single spaces,
  a final newline), so a line has exactly one hash. Limits: 32 MiB file, 100,000 entries,
  1,024-byte lines, 256 keys per right; past them the file is refused, not read.
* The head is the SHA-256 of the last entry's line. `--pin HEAD` refuses when that entry is
  not in the list (cut short, rolled back or replaced), including when the list is gone.

The list is its own file, not extra `CHART` lines (as the design note first proposed),
because an older `sigil` rewrites `CHART` and would silently drop added lines; it leaves
other files in the Codex alone.

## Shared-file vault

The same commands work on a shared-file vault (`sigil vault track --shared`), with the same
`ACCESS` file beside `SHARED` and no change to any file of that layout:

```
sigil vault access album --start --identity me.sgk
sigil vault access album --add-writer bob.sgk.pub --identity me.sgk
sigil vault commit album --identity bob.sgk
sigil vault access album --limit-writer photos=bob.sgk.pub --identity me.sgk
```

* A version entry signs the `SHARED` line (number, tree digest, size, time, permissions
  digest) and the SHA-256 of `lists/vN.sg1`; the list fixes every file's contents by
  fingerprint, so one signature covers the version.
* Every load checks `SHARED` against the list, as `CHART` is checked in the default
  layout, and checks each list file against its signed SHA-256. A damaged list is
  accepted only when repair rebuilds exactly the signed bytes. Commit, restore and
  access write that rebuilt list back. Status and versions report it as repairable and
  write nothing (test `status_and_versions_do_not_mend_a_signed_list`).
* `vault restore` saves unsaved edits first only with a writer's key (`--identity`).
* Write limits are checked from the lists. On a container-2 vault that needs no key. On a
  sealed vault the list is encrypted, so the check uses the `--identity` keys.
* Read scopes (`--add-reader`) are refused on a container-2 vault: that layout has no
  locks. On a sealed vault (`track --shared --to`) they are built: the next commit seals
  each file to the `--to` keys plus every scope that covers it, and `vault restore --mine`
  writes only those files
  ([ACCESS-AND-MOUNT-DESIGN.md](ACCESS-AND-MOUNT-DESIGN.md), section 16.4;
  [SHARED-VAULT.md](SHARED-VAULT.md#readers-track---shared---to); tests
  `overlapping_scopes_restore_exactly_their_files` and
  `unsigned_scope_edit_is_refused` in `crate/sigil/tests/cli_shared_readers.rs`).

Tests: `crate/sigil/tests/cli_shared_access.rs` and
`shared::tests::forged_version_by_a_limited_writer_is_refused_on_read`.

## Write limits per path (folder vault)

An admin can let a writer change only some files:

```
sigil vault access team --limit-writer photos/=bob.pub --identity me.sgk    # bob: photos/ only
sigil vault commit team --identity bob.sgk
sigil vault access team --limit-writer docs=bob.pub --identity me.sgk       # and docs/
sigil vault access team --unlimit-writer docs=bob.pub --identity me.sgk
```

* `--limit-writer PATH=KEY` makes `KEY` a writer if it is not one yet, limited from that
  same signed entry, so no shorter copy of the list ever shows it as an unlimited writer.
  Repeat it for more paths. `--add-writer KEY` given with it adds no separate entry.
* A limited writer's commit is refused, with nothing written, when anything outside its
  paths was added, deleted, renamed (that is a delete and an add), changed, or given other
  permissions. Changes inside its paths are committed as usual. Admins and writers without
  limits are not affected, and a vault without limits works exactly as before.
* Names are compared exactly, byte for byte: `photos` does not cover `photos2/` or
  `Photos/`, and the same name in another Unicode form is another name. A trailing `/`
  makes no difference. Links are followed, as for every commit: a link outside the paths
  that now points somewhere else is a changed file.
* Only an admin adds or removes a limit. A limited writer cannot widen its own paths, take
  one away, or make itself an admin; a writer without limits cannot set limits either.
  The last path of a limited writer cannot be taken away (that would let it change
  everything); `--remove KEY` takes the write right and its limits away together, and a
  later `--add-writer KEY` gives an unlimited writer. An admin cannot be limited.
* A limit must name a plain path that covers a file in the folder now; a single-file vault
  has no write limits.
* Roles work as for readers: limit the role key, and its members commit with it.

**What a reader checks.** Before `vault restore` or `vault restore --mine` writes anything,
it takes every version up to the one asked for that was saved by a limited writer, back
to the last version saved by a writer without limits, and compares it file by file with
the version before it, opened with the reader's own keys. A version that changed anything
outside its writer's paths, as a changed build could sign, is refused, and nothing is
written; the versions before it still open. A version saved by an admin or an unlimited
writer is trusted for its whole tree, as before.

**Limits.**

* A limited writer must be able to open every file outside its paths (for example by
  being one of the vault's `--to` keys): its own commit compares them with the last
  version, and refuses when it cannot.
* Limiting a writer who could already change everything can be undone by cutting the list
  back to before the limit, like any removed right (see "What it does not do"); only a
  pinned head catches that. A writer added by `--limit-writer` was never unlimited.
* Empty folders are not compared.
* `vault export`, `mount --vault`, `vault status` and `vault versions` run the same check
  (`versions` for every version, the others up to the version they use), with the same
  cost. In a vault holding versions by limited writers they need `--identity` with a key
  that reads the vault (`--pass-file` for a passphrase); without one they refuse and write
  nothing. A key that opens only some files is enough to check and export: the export is
  the sealed version as it is, and `sigil unseal COPY --mine` opens that key's files.
  `mount --vault` with a key for some files needs `--mine` (only those files are
  shown), or use `vault restore --mine -o DIR`. Vaults without write limits need no key,
  as before.
* Cost: a limited writer's commit opens the last version once more. A restore opens each
  version since the last one by an unlimited writer once more. Measured on a 40 MB folder
  (release build): a commit took 6.2-6.8 s instead of 4.2-4.4 s; a restore after three
  limited versions took 11.7 s instead of 2.9 s. Each limit adds one entry (about 380
  bytes) to `ACCESS`.

The entries are `op=limit-writer` and `op=unlimit-writer` (`key=` the writer's signing
key, `path=` the path in hex). Read rights per path are `op=add-reader` /
`op=remove-reader` ([PER-FILE-READERS.md](PER-FILE-READERS.md)). A build that does not know
an entry refuses the vault rather than misreading it, as it does for any unknown `op=`.

## Review still needed

The signed list is a new composition of vetted parts and needs an outside review before
any release that includes it. What to check:

1. The signed message is unambiguous: domain string, vault id, then the canonical line; no
   two different entries can produce the same message or the same line hash.
2. Replay order: rights are taken from the state *before* each entry; a writer removed at
   entry N cannot sign at N+1 or later; the last admin cannot be removed.
3. The `CHART` check is complete: no version can be read that is not in the list with the
   same details, and the tip cannot point at an older version.
4. Pin semantics: a pin detects cutting, rollback and replacement of the list, and nothing
   else is claimed.
5. Every refusal writes nothing (commit, access changes, restore, export, mount).
