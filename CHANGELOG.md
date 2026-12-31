# Changelog

## Unreleased

### Upgrading: signed files now need --signer

Checking a signed file with `sigil verify` or `sigil scry` now exits 8 unless you pass `--signer`.
Use a public key you already trust, for example `sigil verify file.sg1 --signer me.sgk.pub`.
Do not take that key from the file being checked. Exit 8 means the signature is intact but
the signer is not pinned; 9 means a different signer; 10 means `--signer` was given and
the `.sig` is missing; 1 includes a changed file or signature. Update scripts that run these
commands. For boot hooks, copy the trusted public `.pub` file to `/etc/sigil/boot-signer.pub`,
run `sigil boot install` and rebuild the initrd (or run `sigil boot prepare` again).
Unsigned files are unchanged unless you pass `--signer`.

Building an initrd with the Sigil boot hooks fails if `/etc/sigil/boot-signer.pub` is missing.
Pin the signer before rebuilding:

```sh
sudo mkdir -p /etc/sigil
sudo sigil identity export-public ./me.sgk -o /etc/sigil/boot-signer.pub
sudo update-initramfs -u        # or: sudo dracut --force
```

`sigil identity export-public` accepts the signing `.sgk` or its `.pub` file and writes only the public key.
To build without a pinned signer, set `SIGIL_BOOT_ALLOW_UNPINNED=1` for that build, for example
`sudo env SIGIL_BOOT_ALLOW_UNPINNED=1 update-initramfs -u`. This prints a warning; a signed
boot image still stops at boot without a pinned signer.

### Changed

- `sigil path --pretty` now says when a file has an identity-key recipient list that
  its checks do not authenticate. Its STATUS badge reads
  `healthy, but the recipient list is not authenticated` instead of a plain `healthy`,
  and the line `recipient list: not authenticated (...)` follows it.
- `verify --json` and `scry --json` add `"recipients_authenticated": false` inside
  `status` for a single file with an identity-key recipient list. The field is additive
  and is left out for files without such a list, so existing readers see the same JSON
  as before for those files.
- When the recipient-list check cannot read the file, the caveat is now shown instead of
  left out.

- A detached `.sig` carries the signer's public key, so `verify` and `scry` and their summaries no longer describe an intact signature without saying whether its signer is trusted. Without `--signer` they print `signature valid for an embedded key that is NOT trusted` and exit with the new code 8. With `--signer <64-hex public key, .pub or .sgk>` a match prints `signature valid, signer … trusted` and exits 0. A signature by another key exits 9; a changed file or `.sig` exits 1; `--signer` with no `.sig` exits 10. `--json` adds `signer` and `signer_trusted`, and `recipients_authenticated` is unchanged. Signers are always shown as full 64-hex public keys. `boot mend` refuses an untrusted signer like a FAILED one unless `--signer` matches, and refuses a missing `.sig` when `--signer` is given. It exits 8, 9, 10, or 11 for an invalid signature or signer key. The boot hooks pass `/etc/sigil/boot-signer.pub` when it is present and stop on these codes. `scripts/make-recovery-kit.sh --check` warns and continues on exit 8, refuses 9 and 10, and accepts `--signer`. `log verify` keeps its exit code and status, and now says the signer is `pinned by the log's own manifest (not externally trusted)` unless `--signer` is given; its JSON adds `signer_source` (`manifest` or `external`).

- `verify` and `scry` on a file sealed to identity keys (`--to`) now add the line
  `recipient list: not authenticated (a removed or changed recipient is not detected by this check)`.
  The recipient list is protected by a CRC32 only, so a recipient removed without a key
  was not reported before. Files without identity-key recipients print the same output as before.
  No `.sg1` format or default change.

### Fixed

- `sigil log read` now streams segment plaintext into a hidden part file instead of
  holding each segment in memory, so reading a multi-GB classic segment no longer needs
  memory proportional to its size. The part file is renamed to `-o` (or copied to stdout)
  only after every segment passed its checks, and removed on any error, so a failed read
  writes no output and leaves an existing output file as it was. The temporary file is
  readable only by its owner and needs free disk space for the whole output, including
  when writing to stdout. Tests:
  `cli_seglog_read_stream`. No `.sg1` format or default change.
- The streaming read used by `sigil log read` and mount export now accepts a
  passphrase-locked or encrypt-to star that was adopted without a key, when it is
  opened with the right key. For such a segment the INDEX stores only the keyed
  fingerprint and size 0, so the old buffered read checked it by the star's own
  authentication and private label; the streaming read compared the plaintext size
  and SHA-256 with those placeholders and refused it. The streaming read now uses
  the same rule. A swapped star is still refused by the private-label check, and a
  wrong key still fails. Test: `adopted_locked_star_reads_but_a_swapped_copy_is_refused`.
- A named pipe (FIFO), socket or device node given where a Sigil Archive is
  expected is now refused by its file type before anything opens it, with
  `X is not a regular file` and exit 1, the message `drill` already used. Before,
  a named pipe with no writer made `scry`, `verify`, `unseal`, `mend`, `show`,
  `open`, `overture`, `scatter`, `path` and others wait forever, and `/dev/null`
  got a different message from each command. The check now covers every command
  that reads an archive, including `path` and each extra copy given to `mend`.
  `unseal` without `-o` no longer reads the input to pick an output name after
  the input was refused. `/dev/null` and other device nodes get the same refusal;
  a `/proc` file is a regular file and keeps its earlier message; a symlink to a
  regular file is still followed. `seal` refuses a named pipe or socket the same
  way and still seals a device such as `/dev/null`. Tests:
  `cli_special_inputs`. No `.sg1` format or default change.
- The same hang is fixed for the other commands that open a file named on the
  command line, such as `log append`, `deluge`, `import-pgp`, `identity info`,
  `keysplit`, `log check-card` and an `--identity` file: any argument that is an
  existing named pipe or socket is refused with `X is not a regular file` and
  exit 1 before anything opens it. Passphrase-file options (`--pass-file` and the
  other `*-pass-file` options, and `--ward-file`) still read a pipe that has a
  writer, such as `--pass-file <(pass show x)`; a named pipe that nobody is
  writing to is refused with a clear message instead of waiting. A writer that
  opens such a pipe only later is now refused too. Tests: `cli_special_inputs`.
- Deep repair (`sigil mend`) on a badly damaged file with many shards no longer uses
  about 10 GiB of memory, and no longer keeps building erasure guesses for minutes when
  the damage cannot be repaired. The guess enumeration is capped even when every subset
  would be tried, and one repair may spend a fixed amount of work building erasure
  guesses. Past that budget it stops with exit 2, says that deep repair stopped and that
  nothing was written, and writes no output. Repairs that succeeded before give the same
  result.
  No `.sg1` format or default change.

- `sigil gather` with several sources no longer writes a different file when the
  packets of the file held by the honest sources do not decode. When the pooled
  packets hold enough packets for more than one file, pooled gather and pooled
  `gather --report` now refuse with exit 2 and write nothing, the same rule a
  single folder already used. One stray packet of another file is still skipped.
  The refusal names the files found in each source (up to 10 sources), using the
  same file id as `gather --report`.
  No `.sg1` format or default change.

### Commands

- `sigil mount --names LOG MOUNTPOINT` (opt-in; default numbered view unchanged): mounts or
  exports (`--export-dir`) a segment log by each named member's original relative path,
  showing only the newest live version, hiding deleted members without resurrecting older
  copies, and exposing members packed in compaction holders as individual files
  (`names_view_shows_newest_hides_deleted_and_keeps_default_numbered`,
  `deleted_latest_version_does_not_resurrect_older_version`,
  `compacted_bundle_members_appear_as_individual_files`). Unsafe paths (`..`, absolute,
  NUL, control characters) are refused (`safe_log_rel_path_blocks_traversal_absolute_nul_and_controls`)
  and file-vs-directory collisions resolve deterministically
  (`colliding_log_names_resolve_deterministically`). Segment-log `--export-dir` streams
  uncompacted classic segments through `unseal_file_classic_verified` so peak RSS stays
  bounded instead of scaling with segment size (measured 64 MiB segment: 511 MiB → 12 MiB).
  Unix FUSE mounts now catch SIGINT, SIGTERM, and SIGHUP and unmount cleanly via
  `fusermount3` (`fuse_names_mount_read_only_and_clean_sigterm_unmount`).
  No `.sg1` format change and no default change.

- `sigil seal DIR` (and `inscribe`) accepts repeatable `--exclude PATTERN` and reads
  `DIR/.sigilignore` by default, using the same pattern language as `log add`. A matching
  folder is skipped unread. `--no-ignore-file` ignores `.sigilignore`. No `.sg1` change.
  A folder with neither flag nor ignore file packs as before
  (`no_exclude_and_no_sigilignore_packs_as_before`). `**/*.bak` now matches `*.bak` at
  every depth (`double_star_forms`).

- `sigil gather` can pool Channel packets (and pieces) from several folders or files:
  extra positional paths and `--sources FILE` (newline-separated, `#` comments and blank
  lines ignored). A missing, empty, unreadable, or junk source is skipped; valid packets
  from the rest are pooled and the rebuilt `.sg1` is still checked against the object
  SHA-256. Single-input `sigil gather INPUT -o OUT` is unchanged. `--report` and `--partial`
  work across the pool.

- **Format change, combined repair for folders:** `sigil seal` of a folder now wraps the folder
  body in combined repair by default when the body is 1 MiB or more (Tome versions 2 to 5,
  encrypted and unencrypted), so a cut-off end can be repaired from parity spread across the
  whole body. Smaller bodies, `--mode glyph` and `--old-tome-layout` keep the previous layout;
  `--standard-repair` opts out and `--combined-repair` wraps a smaller body too. New large folder
  bodies store the fixed inner name `folder.sgdr` instead of a scratch-file name. Earlier folders
  are still read and mended. Older builds refuse the new folders with an error and write nothing.
  See `docs/COMBINED-REPAIR.md`.

- Sealed shared-file vault: `sigil vault track --shared --to OWNER.pub DIR` writes container 3.
  Items are encrypt-to seals named by a keyed HMAC, and `vault access --add-reader` /
  `--remove-reader` set who can read which paths. `vault restore --mine` writes only the
  files the key opens (test `overlapping_scopes_restore_exactly_their_files`).
  `track --shared` without `--to` is still container 2, byte for byte (test
  `container2_is_unchanged_and_version4_is_refused`). A newer container value is refused
  and nothing is written (same test). `export`, `mount`, `prune`, `gc`, `--pass` and
  `--ward` are not available on the sealed layout yet (test
  `sealed_export_mount_and_pass_are_refused`). See `docs/SHARED-VAULT.md`.

- `sigil upgrade INPUT --repair combined` wraps an existing large-file `SGWK` work pack
  (plain or encrypted) in combined repair (`SGDRWRAP`) without a key or passphrase. The
  input is verified first, the combined file is written beside the output, checked, synced,
  and placed by hard link so an existing output is never overwritten; the parent directory
  is then synced. Default output is `INPUT.upgraded.sg1`. The input stays byte-identical
  unless `--in-place` is set. `--in-place` with keep-old (the default) moves `INPUT` to
  `INPUT.prev-<short-id>` and then places the new file at `INPUT`; a crash between those
  steps leaves the previous copy at the backup path. `--in-place --no-keep-old` replaces
  `INPUT` with one rename. `--in-place` on a symbolic link replaces the link itself and
  leaves the target untouched. Without `--repair`, upgrade is a no-op and writes nothing.
  `--dry-run` reports class (i) and `key_needed: false` and writes nothing. Classic single
  `SGIL` seals are refused (Gap 2). An already-combined file is a no-op. Tests:
  `cli_upgrade::plain_sgwk_upgrades_to_combined_with_matching_payload`,
  `cli_upgrade::encrypted_sgwk_upgrades_without_a_key`,
  `cli_upgrade::without_repair_is_a_clear_noop`,
  `cli_upgrade::dry_run_reports_class_i_and_writes_nothing`,
  `cli_upgrade::classic_single_sgil_seals_are_refused`,
  `cli_upgrade::already_combined_is_a_noop`,
  `cli_upgrade::hostile_and_broken_inputs_fail_closed`,
  `cli_upgrade::repairable_damaged_pack_is_mended_then_wrapped`,
  `cli_upgrade::in_place_keeps_or_drops_the_previous_copy`,
  `cli_upgrade::detached_sig_is_warned_and_fails_against_upgraded_file`,
  `cli_upgrade::existing_output_is_refused`,
  `cli_upgrade::already_combined_json_does_not_claim_unwritten_output`,
  `cli_upgrade::in_place_backup_refuses_existing_name_without_overwrite`,
  `cli_upgrade::new_output_placement_refuses_existing_target_without_overwrite`.

- Combined repair, the new default for `sigil seal` of a single file of 1 MiB or more: the
  parts carry no repair pieces and the whole pack is wrapped in two Reed–Solomon codes, one
  inside every 512-byte block (fixes scattered bit rot in place) and one long code across the
  file (rebuilds lost sectors, bursts and a cut-off end), sized to the exact stored size of the
  standard layout for the same file and options (never larger, and within 512 bytes of it;
  the one exception is data that compresses to a few KB, which pays the fixed 32 KiB of head
  copies). `unseal`, `verify` and `mend` repair it on their own, cheapest method first, and a
  failed mend says what could not be rebuilt and which parts were lost. Smaller files keep
  the standard layout. `--standard-repair` keeps the standard layout (for example
  for a build that predates this); `--combined-repair` asks for it on a smaller file. New file
  layout (marker `SGDRWRAP`: the Tome magic and reserved Tome version 87). The v0.9.0 release
  writes nothing for these files and says they were made by a newer sigil (`unknown Tome
  version 87`), not "NOT recoverable". Seal with `--standard-repair` for a reader on an older
  build. Files made before are read exactly as before. A layout version other than 1, or a
  seal mode other than 0..=3, is refused with "made by a newer sigil" by `unseal`, `scry`,
  `verify` and `mend`, not called damaged. Disagreeing head copies and a bad checksum stay
  damage. A file whose first bytes are damaged (even the version byte of the marker) is still
  read through its head copies. Mending a healthy 4 GiB file takes 169 s against 27 s for the standard layout,
  because the mended pack is wrapped again. See `docs/COMBINED-REPAIR.md`.

- `unseal --mine`, `mount --mine` and `vault restore --mine` no longer print the
  "read access cannot be taken back" note or the "add --mine" hint; the locked files, the
  count and exit code 7 are unchanged, and the explanation is in `--help` and
  `docs/PER-FILE-READERS.md`.

- Write rights in a shared-file vault: `sigil vault access` (`--start`, `--add-writer`,
  `--add-admin`, `--remove`, `--limit-writer`, `--unlimit-writer`, `--pin`) now works on a
  vault tracked with `--shared`, with the same signed `ACCESS` file beside `SHARED`. Every
  load checks `SHARED` against it; restore and export check each version list against its
  signed SHA-256. `vault commit` needs a writer's `--identity`. Read scopes stay refused
  there. No `.sg1`, `CONTAINER`, `SHARED` or list change. See `docs/ACCESS-RIGHTS.md`.

- Shared-file vault: restore and export refuse a version whose list holds a different
  number of files than its `SHARED` line says.

- New opt-in `sigil mount --mine` (with `--identity`): in a Tome or a folder vault's
  version, shows only the files your keys open and lists the rest once as `locked`; a
  folder left holding none of yours is not shown. With `--export-dir` it writes only those
  files and exits 7 when any is locked. Refused with `--writable`, `--json`, without a key,
  for anything that is not a Tome, and when the keys open none of the files. No `.sg1`
  change. See `docs/PER-FILE-READERS.md`.

- Read scopes in a single-file vault: `sigil vault access FILE --add-reader FILE=KEY`
  (the file's own name is its one path) seals versions committed afterwards to `KEY` as
  well; `KEY` restores them with a plain `vault restore`. Other paths are refused. No
  `.sg1` change.

- New opt-in `sigil mend --bad-map MAPFILE`: reads a GNU ddrescue mapfile and treats the
  bytes the disk could not read as known-missing when plain `mend` cannot repair the file.
  Plain `mend` runs first and is unchanged; a malformed map, or one past the end of the file,
  is refused and nothing is written. No `.sg1` change. See `docs/BAD-MAP.md`.

- New opt-in per-file readers in a Tome: `sigil seal DIR --to OWNER --for PATH=KEY` gives
  `KEY` the files under `PATH` only (a file or a folder; repeatable), and
  `sigil unseal --mine` writes the files the key opens and lists the rest as locked
  (exit 7). Without `--mine` such a key writes nothing, as before. Roles work as named
  groups (a role key sealed to its members). No `.sg1` or Tome layout change. See
  `docs/PER-FILE-READERS.md`.

- Per-file readers inside a folder vault with write rights: an admin runs
  `sigil vault access DIR --add-reader PATH=KEY` (signed into `ACCESS`; `--remove-reader`
  ends it), and versions committed afterwards seal the files under `PATH` to `KEY` as well
  as to the owners. `sigil vault restore DIR --mine -o OUT` writes the files your keys open
  into a new folder and lists the rest as locked (exit 7). A scope that matches no file, a
  non-admin, or an edited entry is refused. Vaults without scopes are unchanged. No `.sg1`
  change. See `docs/PER-FILE-READERS.md`.

- Write rights per path in a folder vault: `sigil vault access DIR --limit-writer PATH=KEY`
  (signed by an admin; adds `KEY` as a writer limited from the start if it is not one;
  `--unlimit-writer` takes a path away, never the last). A limited writer's commit is
  refused, with nothing written, when anything outside its paths was added, deleted,
  renamed, changed or given other permissions. `vault restore` and `restore --mine` check
  every version saved by a limited writer file by file and refuse one that changed
  anything outside. Admins, unlimited writers and vaults without limits are unchanged. No
  `.sg1` change. See `docs/ACCESS-RIGHTS.md`.

- `vault export`, `mount --vault`, `vault status` and `vault versions` now run the same
  write-limit check as `vault restore`. In a vault with versions by limited writers they
  take `--identity` (or `--pass-file`) and refuse, writing nothing, without a key that can
  check. Export works with a key that opens only some files. `vault prune`, `remove`,
  light retention and `commit --keep` (now also with `--from-export`) stay refused in a
  vault with write rights, with a plainer message.

- New `sigil selftest` (working name): checks the installed copy with published test vectors
  (SHA-256, AES-256-GCM, Ed25519, X25519), Reed-Solomon parity and every 12-of-16 and
  8-of-16 piece set, a seal / check / open / repair round trip in every mode and three
  refusals. Writes nothing; a failed check is named and the exit is non-zero.

- Sealing now refuses, before writing anything, one encrypted piece longer than the AES-GCM
  limit for one key and nonce (2^36 − 32 bytes after compression, about 64 GiB). Only a
  single file sealed with `--chunk` at least its size could reach it; the default
  large-file layout encrypts each part under its own key. Audit of every encryption path
  and nonce in `docs/research/GCM-LIMITS.md`; "any k of n" shard proof in
  `docs/research/ANY-K-PROOF.md`.

- New `sigil keysplit` / `sigil keyjoin` (working names): split any key file (identity,
  passphrase file, raw key; up to 4096 bytes) into up to 16 shares so that any `--need` of
  them rebuild it and fewer reveal nothing (Shamir secret sharing over GF(256), with a
  shared check value so a forged or foreign share is caught). Shares are owner-only text
  files with a checksum; too few, repeated, mixed, damaged or forged shares are refused and
  nothing is written. See `docs/KEY-SPLIT.md`.

- New opt-in `sigil vault access`: write rights for a vault. `--start --identity me.sgk`
  turns them on (you become admin and writer); `--add-writer`, `--add-admin` and `--remove`
  change who holds which right (an admin signs); `vault commit --identity` signs each new
  version. A signed list (`ACCESS`, beside the `CHART`) records every change and version,
  each signed with Ed25519 and linked to the one before. `vault commit` refuses a key that
  is not a writer before writing anything; `restore`, `export`, `status`, `versions` and
  `mount --vault` refuse, naming the version, a version not signed by a writer, a changed
  `CHART` line or a replaced seal file. `--pin HEAD` also catches versions cut off the end
  or a rolled-back list; without a pin that is reported as not checkable. Reading is not
  limited. Vaults without it are unchanged. See `docs/ACCESS-RIGHTS.md`.

- `sigil unseal --salvage` now takes `--json`: one JSON line on stdout with the input,
  output folder, restored / renamed / lost counts, each file (status, listed name, saved
  path, reason), whether a limit or Ctrl-C stopped it and how many listed files were not
  tried, the report file and the exit code. Exit codes (0, 7, 2, 130), the report file
  and the text output are unchanged; a refusal before salvage starts is the usual
  `"ok":false` error line.

- The health-check command is now `sigil detect`. The old name `doctor` still works
  as a hidden alias (same behaviour and exit codes), so existing scripts and scheduled
  jobs keep running. It is not listed in `sigil --help`. The report's first line starts
  with `detect` rather than `doctor`.

### Large-file packs

- New opt-in `sigil seal --cross-chunk-repair` for a single file larger than one part
  (`--mode reflection` or `seal`). The parts keep their own checks but carry no repair
  pieces; the same bytes go into Reed–Solomon parity across groups of parts, stored at
  the end of the same `.sg1` (pack head version 3, specified in `docs/sigil-v1.txt`).
  The stored size is never larger than the default seal of the same file. `unseal`,
  `mend`, `scry`, `verify`, `detect` and streaming to stdout read through the repair;
  `mend` writes the pack back byte for byte as it was sealed. The default seal is
  unchanged (version 2), and older builds refuse a version-3 file with nothing written
  (`unseal` exits 2, `mend` and `scry` exit 1).
- Measured against the default layout, RAR 7.12 recovery records and PAR2 0.8.1 at the
  same stored bytes (38 MB random file, 4.4 MB MP3, 39 MB MP4, Reflection and Seal,
  up to 4 seeds; `docs/CROSS-CHUNK-REPAIR.md`): repaired exactly in 570 of 576 trials
  (default layout 406, PAR2 best of three block counts 473, RAR 316), with no wrong
  output from any tool. In a heavier sweep (bit rot 2–5% of bytes, bursts of 25–30%)
  84 of 120 (default 7, PAR2 36, RAR 25). Not covered: a Reflection pack with more
  than about a quarter of its bytes lost in one place (a 25% end cut: none of the tools
  recovered it either), or 5% of its bytes bit-flipped.

- New opt-in `sigil seal --even-chunks` for a single file: the parts of a large-file
  pack are all the same size (at most `--chunk`) instead of full parts plus a small
  last part. Same number of parts, same stored size, no `.sg1` layout change, and the
  default is unchanged. Measured (Reflection, random data, 4 seeds): a 4,356,000-byte
  file with 5% or 10% cut off the end went from 0 of 4 repaired to 4 of 4; a
  38,000,000-byte file with 1% or 2% cut off went from 0 of 4 to 4 of 4; a 5% cut
  stays 0 of 4. Refused for folders and with `--cdc`, `--pieces` or Cauchy `--mds`;
  Vault versions do not use it.
- `sigil detect` now gives a large-file pack the same retry `sigil mend` uses: when
  the usual layout fails, it looks for the parts again after inserted or deleted
  bytes. A pack with several inserts, or with its part list or part lengths damaged,
  is reported as repairable when `mend` would repair it. A pack whose front was
  dropped and cannot be rebuilt is no longer reported as repairable when `mend`
  refuses it.
- A part that gained bytes is now described as longer than it was written ("extra
  bytes were added inside the file (part 2 of 4 is longer than it was written)")
  instead of "short". A part that lost bytes is still "short".

### Development

- A manual-only `fuzz/` crate (cargo-fuzz / libFuzzer) covers the parse and
  recover paths. It is not a workspace member, is not run by CI or
  `cargo test`, and adds no default dependencies. The no-dep `fuzzing`
  feature is only for that crate. See [fuzz/README.md](fuzz/README.md).

### Vaults

- New opt-in shared-file layout for folder vaults: `sigil vault track --shared FOLDER`
  stores each distinct file once and shares it between versions, with one extra repair
  piece per stored file (for example 12 of 17). On a measured 8-version folder history the vault was
  83.5% smaller than the default layout. Reads check every fingerprint first and write
  nothing if any check fails. Unlocked folders and Reflection only for now; commands that
  do not support it yet refuse it. Codex layout 2 (additive): earlier versions of sigil refuse it
  with "upgrade sigil". Existing vaults and `.sg1` files are unchanged.
  [docs/SHARED-VAULT.md](docs/SHARED-VAULT.md).
- `sigil vault export [--version N] -o FILE.sg1 PATH` writes one version as a standalone
  Tome, from either layout. It never overwrites.

### Safety

- `sigil mount` of a locked Tome whose folder list is held in one part showed every file
  as 0 bytes and read it as empty (the sizes are inside each file's lock). The sizes are
  now read with the keys given. A file no key opens is still listed as 0 bytes, and
  opening it fails with "permission denied" instead of reading as empty.
- A vault with write rights whose `CHART` was shortened (a version line removed, or the
  tip lowered) is refused by every reader and by commit, naming the version; tests now
  cover each command.
- The repair head-to-head against PAR2 and RAR (roadmap step 7) is published in
  [docs/REPAIR-HEAD-TO-HEAD.md](docs/REPAIR-HEAD-TO-HEAD.md): where Sigil wins, where it loses, and time and memory.
- `sigil mend` now repairs a large-file Sigil Archive (over 4 MiB) that has had bytes inserted or
  deleted inside it, or dropped from its front. Before, one inserted or deleted byte in a
  multi-MiB file, or a few hundred bytes dropped from the front, made `mend` refuse. It
  finds each part again by its own header and the part list, mends each part, and writes
  nothing unless every part checks out. Format unchanged. [docs/PACK-HEAD-REPAIR.md](docs/PACK-HEAD-REPAIR.md).
- `sigil frost place` and `sigil scatter` now warn on stderr when the archive is not
  locked (no passphrase and no encrypt-to key): anyone holding one drive or piece can read
  parts of it and see its name. `--json` adds `"locked"` and, when it is `false`, the
  same `"warning"` text. Pieces written and exit codes are unchanged; a locked archive gets
  no warning.
- `sigil deluge` and Channel mana (`deluge --channel`, including `--answer`) now give the
  same warning when the archive is not locked: anyone holding one piece, or some packets,
  can read parts of it and see its name. `--json` adds `"locked"` and, when it is `false`,
  the same `"warning"` text. Pieces or packets written and exit codes are unchanged; a
  locked archive gets no warning.
- `sigil detect --scrub` now checks Frost Rune / scatter pieces (`.sgp`) with the same
  verification as `sigil scry` on a piece. A damaged piece is listed as UNCORRECTABLE and
  left as it was (exit 2). A piece that cannot be checked, or a walk that hits the
  piece-count, total-bytes or time cap, is reported and exits 3 (fails closed). `.sg1`
  repair behaviour is unchanged.
- Commands that read a Sigil Archive (`scry`, `verify`, `unseal`, `mend`,
  and also `show`, `open`, `scatter`, `dispatch`, `overture`, `sign`,
  `seal-folder-names`) on an empty file, a file too short to hold a Sigil
  magic, or a key/identity file (`.sgk`, `.pub`, or the same bytes under any
  name) now say so in one plain sentence and exit 1. They no longer print a
  raw IO error (`failed to fill whole buffer`) or Keystone-damage wording
  for those inputs. A missing path and a folder given in place of a file
  were already plain on `scry` / `verify` / `unseal` / `mend`; `open` and
  `scatter` now use the same wording (and `show` on a missing path no longer
  prints a raw `os error`). The command writes nothing. No format change.

- `sigil scry` (and `verify`) on a valid scatter piece (`.sgp`) is facts only
  and exits 0, the same as a valid Channel mana packet. It no longer prints a
  green-ish ✔ / "ok" (or `about.status` "this piece checks out") and then fails
  the piece as a whole Sigil (`NOT recoverable` / `too damaged to restore from
  this copy alone`, exit 2, `--json` `"ok":false`). `--json` keeps the existing
  `about.piece` keys and adds `"complete":false`. A damaged piece still exits 1
  and says it is damaged, without that follow-on "NOT recoverable" error.
  `gather` is unchanged. No format change.

- `sigil scry` (and `verify`) on a valid Channel mana packet is facts only and
  exits 0. The title is `SIGIL · Mana`. It no longer prints a green-ish ✔ / "ok"
  and then fails the packet as a whole Sigil (`header damaged and no Keystone,
  trailer, or Ember survived`, exit 1, `--json` `"ok":false`). `--json` keeps
  the existing `about.mana` keys and adds `"complete":false` (one packet is not
  a whole Sigil). A damaged packet still exits 1 and says it is damaged, without
  that follow-on Keystone error. `gather` / `unseal` are unchanged. No format
  change.

- `sigil show` no longer leaves decrypted plaintext in the temp folder when
  you stop it with Ctrl-C, SIGTERM or SIGHUP. The copy is a mode-0600 file
  in an exclusive mode-0700 directory with an unguessable name
  (`sigil-showing-<pid>-<seq>-<random>/plain`), created with `create_new`
  so a planted symlink is never written through. Idle timeout and a normal
  return still delete it. SIGKILL cannot be handled: the next `show` or
  `open` sweeps leftover `sigil-showing-*` names owned by you, never
  following symbolic links, at most 64 entries, and never a still-running
  `show`. No format change.


- `sigil vault restore` now uses the same deeper / soft-salvage repair as
  `sigil mend` when a version seal is torn. Before, a bit-rotted tip with
  fewer than `need` CRC-good shards was refused (`need 12 live shards to
  mend, have 2`) even when `sigil mend` restored the file exactly. The
  healed seal is still written atomically only after it opens and matches
  the true name. A seal that the deeper repair cannot restore is still
  refused and the live file is unchanged. No format change.

- `sigil scry` on a classic mark whose official piece placements are short of
  `need` (for example two mid-file blocks swapped) now exits 5 and leads with
  `damaged`, not `ok`, when the copy will not open as-is and a repair probe
  confirms `sigil mend` restores it. Unlocked and Warded marks are treated the
  same. A torn mark that still opens (`live >= need`) is unchanged: exit 0,
  leading `ok`, and a `needs repair` line. Exit codes and their documented
  meanings are unchanged; this matches the existing table (exit 5: damaged,
  `sigil mend` repairs it, cannot open as-is). No format change.

- `sigil gather` on a Channel folder that holds complete mana for more than one
  file now refuses (exit 2, nothing written) and says to put each file's packets
  in its own folder. A single complete file with stray packets of an incomplete
  second file is unchanged (`skipped … belongs to another file`).
- A Warded or encrypt-to Tome whose folder header is dropped, or which is sitting
  inside other bytes, is no longer opened as one file. `unseal` (with the
  passphrase or identity) restores the folder and exits 0; `scry` with the key
  exits 5 and says the header is lost (and that the passphrase or identity is
  needed); `unseal -o -` refuses. `mend` still refuses when it can tell this is a
  Tome without a key; a rewritten locked body now unseals as the folder, not one
  `SGMT` file. A single Warded file with a damaged front is unchanged.
- Classic `scry --details` now says "piece list complete" or "piece list incomplete"
  instead of "merkle closed" / "merkle open" (the hash tree of pieces matches the
  label, or it does not). The `merkle=` field on the technical report line, and JSON
  field names, are unchanged. No format change.
- Default `scry` on a large-file Sigil now notices when the file is shorter than it
  was written (three small reads: the part list at the end of the file, then the last
  part's guard). A cut file no longer says "label checks out"; it says "the file is
  cut short (part 10 of 10)" and points at `sigil scry --details`. A whole file's
  default output is unchanged. No format change; the check does not read part bodies.
- Plainer wording for large-file Sigils, with no change to what is checked or written.
  Messages no longer say "archive", "star", "chunk star", "SGFC" or "work pack": a
  large-file Sigil that is cut short or damaged and cannot be rebuilt now says "the file
  is cut short or damaged at part 10 of 10 and can't be rebuilt" (part numbers start at
  1). `sigil mend` reports "healed 1 part(s): 10" and "10 parts verified, part list ok".
  `scry` on a cut file that can be restored leads with the reason ("needs repair: the
  end of the file is cut off (part 10 of 10 is short)", or "bytes are missing inside the
  file") instead of "torn but healable", and the `--details` lead reads "needs repair"
  (it said "is needs repair"). "Sigil Archive" in program output is now "Sigil file".
  JSON field names, the `--archive` option and file formats are unchanged.
- A large-file pack cut short by a few bytes now opens when its own repair can
  restore it. When the end of the file is cut off, or bytes are missing inside one
  part, and the pack head is intact, `unseal`, `mend` and `scry --details` find the
  next part, pad the short part with zeros and open it only if its length, SHA-256,
  fingerprint and the total length all check out. Before, any cut was refused even
  when the lost bytes were within repair range. A cut that is too large, a whole
  part gone, or a cut with the part list also gone is still refused and nothing is
  written. `mend` writes a clean full-length pack or refuses. Default `scry` output
  for intact files is unchanged. No format change.
- `unseal --salvage` no longer writes the first chunk of a big file as if it were the
  file. When a large file's pack head is damaged, salvage can find its first chunk on its
  own; that chunk was written under `recovered-names/` and listed as "renamed". It is now
  listed as lost ("it looks like one part of a large file whose pack head is damaged"),
  also when the chunk's stored name is cut at 16 bytes. The exit code still says
  something was lost. No format change.
- No command writes over a file that is already there unless you add `--force` (`-f`).
  Before, `inscribe` / `seal`, `unseal`, `gather -o`, `keygen` and `seal-folder-names`
  silently replaced an existing output, and `sigil inscribe -o notes.txt notes.txt`
  replaced the file being wrapped with its own Sigil. Now they stop with exit 1, name the
  file and write nothing. The input is never replaced, not even with `--force` (checked by
  device and inode, so a link to it counts too). `keygen` checks the key and its `.pub`
  before it makes anything.
- De-scribing a Tome into a folder that already holds some of its files lists them (up to
  ten) and writes nothing unless `--force` is given. Files that are not in the Tome are
  never touched, and the archive being opened is never replaced.
- Outputs are written into a hidden work folder (owner-only) next to the final name and
  moved into place only when complete. Without `--force` the move fails if the name was
  taken meanwhile, so a file that appears while Sigil runs is not replaced either. No format
  change.
- `vault restore` on a single file no longer throws away unsaved edits. When the live file
  matches no saved version, it is first committed as a new version (Reflection, the vault's
  remembered recipients, and the passphrase given to restore), and the output says
  `saved them first as vN`; `--json` adds `"saved_first"`. If that save fails, nothing is
  restored. `--force` discards the edits, as it already did for folder vaults. The restored
  file is now written in full and renamed into place instead of written over in place; a
  live path that is a symbolic link is refused instead of written through.
- `vault restore` on a folder vault now saves unsaved edits too, instead of refusing until
  you ran `vault commit`. When the live folder's files match no saved version, they are
  committed as a new version first (only after the version being restored has opened with
  the keys given, so a locked vault's edits are saved locked), and the output says
  `saved them first as vN`. If that save fails, nothing is restored. `--force` still
  discards them. A live folder with no files has nothing to save.
- `-o` is optional for `inscribe` and `unseal`. Inscribe writes `<input name>.sg1` next
  to the input (`photo.jpg` → `photo.jpg.sg1`, `album` → `album.sg1`; the whole name is kept
  so `photo.jpg` and `photo.png` never share a default). Unseal writes next to the archive
  under the file name stored in it, or the archive's name without `.sg1` when the stored
  name is hidden (locked), has folders or control characters, or starts with a dot. A Tome
  restores into a folder named after the archive. A taken default is refused as a whole
  (exit 1, "choose one with -o"); a Tome is never merged into an existing folder by
  default. `--json` reports the picked name. Data on stdin, `--salvage` and constellations
  still need `-o`.
- `sign`, `scatter`, `deluge` and `seal --pieces` no longer replace files that are already
  there with other contents. `sign` refuses an existing `file.sg1.sig` made by another key
  or for other contents; signing again with the same key gives the same bytes and is
  allowed. `scatter` and `deluge` refuse when a numbered piece or `manifest.txt` in the
  folder holds something else (another Sigil's pieces, or a damaged piece); pieces of the
  same Sigil are fine, and extra pieces still never replace a file. `seal --pieces` refuses
  a folder that already holds `star-*.sg1`, `manifest.txt` or `OVERTURE`. Each refusal
  exits 1, lists the names and writes nothing; `--force` (`-f`) replaces them. A new `.sig`
  is written to a private work path and moved into place. `unseal --salvage` and Channel
  mana already never replaced anything (now pinned by tests). Constellation restores keep
  their earlier behaviour.

### Messages

- `sigil scry --details` on a single file says its piece counts once, on the `pieces`
  (and, when some are damaged, `intact`) rows. The lead is just the file name and whether
  it is healthy or needs repair, as for a large-file pack, and the Details line no longer
  repeats "16/16 pieces intact · any 12 rebuild it". The report scripts read on stdout and
  `--json` are unchanged.
- The progress line of `sigil scry --details` on a large-file pack now names the step
  that is running: "reading part N of M" for the quick pass over the part list, "checking
  part N of M" while each part's pieces are read, and "checking for repairs, part N of M"
  at the end. Before, it said "checking part M of M" for the whole ~3.7 s check of a
  200 MiB file (50 parts) after a pass that took a few milliseconds. It is still cleared
  before the view is drawn; the default `scry` view is unchanged.
- `sigil scry --details` on a large-file pack says the part count once, on the `file`
  row (as in the default view); the lead is just the file name and whether it is healthy.
  The Details section is now plain rows: `parts` (the largest a part can be) and, when it
  is smaller than the whole file, `start-up` (how many of the first parts, and their size,
  open before the rest is copied). The repeated count and size, the internal words
  "overture", "follow parts" and "facets", and the `--json` pointer are gone. The report
  scripts read on stdout and `--json` are unchanged.
- `sigil scry --details` now starts with one plain line (the file name and whether it
  is healthy). The card under it states facts only: no
  "anyone with the file can open it", no 16-byte label note, and no command advice
  (`sigil gather`, `run: sigil mend`). Titles stay `SIGIL ·` and the type; they never
  say "Archive". Colour is still only for health and the brand title (the lead line
  and the lock are not coloured). The technical report scripts read on stdout is
  unchanged.
- `sigil scry --details` now uses the same typography as the default `scry` view
  (emerald `SIGIL` title and hairline, the same label column, the same pieces
  picture), not the boxed card. The plain lead is kept. Health and lock are each
  said once (in the lead, and in the `lock` row). A healthy status is uncoloured;
  section names are not coloured. Colour on the lead is only for a problem
  (`needs repair` amber, `not recoverable` red). The full part check is
  unchanged; at a terminal (not `--json`, and not when stderr is piped) a
  one-line progress indicator is written to stderr so a long check is not
  mistaken for a hang. When stdout is a terminal, the technical report is a short
  readable section; when stdout is piped, scripts still get the full report.
  `--json` is unchanged. The progress line is cleared before the view is written, so
  it never shares a line with the lead.

- Default `sigil scry` view: the title is `SIGIL ·` and the type in use (`Reflection`,
  `Seal`, `Glyph`, `Tome`, `Codex`, and the other kinds), not `Archive ·`. The word
  "Archive" is not used in the scry view (docs still say "Sigil Archive"). The
  `parts [1] [2] … [N]` row is omitted unless a named part is damaged. The `More:`
  line is `sigil scry --details <file>` and does not repeat the path.
- Default `sigil scry` of a large-file pack peeks the pack head and the first
  part's label, plus a lower-bound size check (a few bounded reads). It does
  not walk every part header and does not hash piece data. The status badge is
  "label checks out", not "healthy". Piece checksums stay on `sigil scry --details`,
  `sigil scry --json` and `sigil verify`. A deep read of the original bytes stays on
  `sigil verify --read-data`. Exit codes and `--json` for those commands are unchanged.

- `sigil COMMAND -h` now says what every option of the everyday commands does (`--pass`,
  `--talisman`, `--identity`, `--ward`, `--bind`, `--covenant`, `--pieces`, `--only`, `--key`,
  `-o` on keygen/scatter/deluge/gather, `gather --open`, and the `deluge` send options). A
  test fails if one of them has no description. Behaviour is unchanged.
- Less common commands (`vault` subcommands, `frost`, `log`, `constellation`, `mount`,
  `path`, `boot`, `identity`, and the others) also have a one-line description for every
  option. The global `--identity-pass-file` paragraph is no longer repeated on every help
  screen; commands that open an identity mention it at the end of their help. Behaviour
  is unchanged. A test walks every help screen.
- `sigil -h` / `--help`: the command list now starts with the everyday commands (`seal`,
  `unseal`, `scry`, `mend`, `open`, `verify`, `keygen`, `sign`, `scatter`, `gather`,
  `deluge`, `vault`, `frost`), each with a one-line description; the rest follow in their
  old order. The lab benchmark `bench-mds` is no longer listed (it still runs). `check` is
  another name for `scry`. The full text of each command is unchanged in `sigil COMMAND
  --help`. No format change; exit codes unchanged.
- `keygen` on a terminal now asks for a passphrase (twice, hidden) by default, because a
  locked key costs nothing and an unlocked one can be used by anyone who copies it. The
  prompt comes after the existing-file check, so nobody types a passphrase for a run that
  would be refused. New `--no-pass` writes the key without one. Scripts (no terminal) and
  `--json`, `--legacy` or `--passkey` are not asked, so existing scripts behave as before.
- `deluge --channel` with neither `--loss` nor `--extra` now plans for 10% packet loss (as
  `--loss 10%`) instead of 16 spare packets per block, which for a 3 MB file was about 6.5%
  and failed after ordinary loss. It says so (`planning for 10% packet loss (the default…)`),
  and every Channel run ends with a plain line such as `50 spare packets beyond the 245
  needed (20.4% extra): survives losing about 10.0% of the packets on the way`. `--extra N`
  and `--loss P` behave as before; plain `deluge` still adds 16 pieces. No format change.
- `sigil vault status` on a path that is not kept in a vault now exits 1 with
  `… is not kept in a vault` and the hint `Start one: sigil vault track …`, instead of
  exit 0 and `drift=missing-vault`. `--json` still carries the `status` fields
  (`"drift":"missing-vault"`) with `"ok":false`.
- `unseal` of a Tome that holds one file says `de-scribed 1 file`, not `1 files`.
- Docs and help agree with the program: the exit-code lists (`sigil --help`, START.md, the
  wiki Glossary) include 7 (`unseal --salvage` saved only part) and say that 2 is also a
  mistyped command or option; the vault help names the Codex (`NAME.sigil/`) instead of only
  the older `.sgv` folder; the README presents `inscribe` / `de-scribe` as the same
  commands under their own names rather than old names.
- The wiki home page and START.md now match the no-overwrite rule: a file that is already
  there is not replaced unless you add `--force`; the file you started from is never
  replaced, even with `--force`. The wiki pages no longer carry stale "Version 1.0" /
  "Version 1.1" stamps (the program is 0.9.0). START.md commands are written `sigil`,
  not `./sigil`.
- `verify --read-data` (and `--read-data-subset`) no longer prints `Status: healthy` before
  the deep read has run. The deep read now runs first, and the summary's status (and
  `--json` `about.status`) says what it found: `healthy; deep read opened N of M part(s)
  to their original bytes`, or, when a part would not open, a key problem or `NOT healthy`
  with the count. Exit codes and the `read-data` lines are unchanged. When the structure
  check already fails, no deep read runs, as before.
- `sigil scry` and `sigil verify` start with a plain summary of what the file is, read
  without a key and without asking for a passphrase. No format change; exit codes are
  unchanged.
  - Rows: `What it is` (Sigil Archive with its style Reflection / Seal / Glyph, a
    large-file archive and its part count, a Tome and its file count, a constellation or
    atlas bag, a vault or segment-log Codex, a scatter piece, a Channel mana packet),
    `Locked` (none; Ward with a passphrase or Talisman; Ward to N identity keys; either),
    `Opens without a key`, `Repair data` (for example "any 12 of its 16 pieces rebuild it
    (4 spare, so it survives losing about 25%)"; Glyph says it has none), `Signed`
    (checked against the `.sig`; the key is shown short, and whether to trust it is left to
    you), `Features` (Tome layout and file details, compression, spare label copies,
    hidden name and size) and `Status`.
  - A locked archive's name and size are never shown without the key; they are reported as
    hidden inside the lock, and so is any padding. Older encrypted archives (v1/v2), whose
    name and size are on the outside, now say they are locked and that their name is
    readable without the key; before, the text report did not mention the lock at all.
  - The summary goes to stderr, and only when stderr is a terminal, so scripts that read
    stdout or the first stderr line see the same output as before. `SIGIL_SUMMARY=1` always
    prints it, `SIGIL_SUMMARY=0` never. `--json` always adds the same facts as an `about`
    object (after `report`; existing fields are unchanged).
  - A scatter piece (`.sgp`) or a Channel mana packet given to `scry` / `verify` is named
    as one ("piece 3 of 16 of a Sigil Archive of photo.jpg; any 12 pieces rebuild it with
    `sigil gather`"), with its own checksum result, and the summary says that a piece is not
    a whole archive. The check below it and its exit code are unchanged (a lone piece still
    reports `NOT recoverable`, exit 2; a mana packet still exits 1).
  - Every read for the summary is bounded: at most 1 MiB from one place in a file, 64 KiB
    from its end for the spare label, 64 MiB for a piece's own checksum, 16 MiB for a Codex
    text file and 4 KiB for a `.sig`.
    Damaged, truncated or hostile input gives "unknown" rows, never a hang or a crash. A
    corpus of 506 damaged-archive runs gave the same exit codes and, apart from the added
    summary, the same output as before.
- The most common input mistakes now get a plain message that names the path and says what
  to do, instead of a raw system message such as `No such file or directory (os error 2)`.
  Exit codes are unchanged. No format change.
  - A missing input: `Can't find phot.jpg. Check the name (similar names here: photo.jpg)`
    for `inscribe`, `unseal`, `scry`, `verify` and `mend` (also a missing second copy for
    `mend`). Up to 3 similar names from the same folder are listed; at most 2048 folder
    entries are read. This is checked before any passphrase is asked for, so
    `--pass -` no longer prompts first, and a `--pass-file` pipe is not read.
  - A missing output folder: `cannot write out/m.sg1: the folder out does not exist.
    Create it first, or choose another output path`.
  - A folder where a Sigil Archive is expected: `album is a folder, not a file`, with
    `sigil inscribe album` and `sigil gather` as next steps. A Codex (`name.sigil/`) gets
    `This folder is a Codex. Check it with: sigil doctor essay.txt.sigil`.
  - A file that is not a Sigil Archive at all, given to `scry`, `verify`, `unseal` or a
    one-copy `mend`: `photo.jpg is not a Sigil Archive (.sg1). To wrap it: sigil inscribe
    photo.jpg`, instead of "too damaged" and a suggestion to combine copies. This only
    rewords the error after the normal read and all header recovery have already failed,
    and only when the first and last 1 MiB hold no Sigil marker and real content (not one
    repeated byte, as a zero-filled disk leaves), and the name does not end in `.sg1`,
    `.sga`, `.sgp`, `.mana`, `.sgwk`, `.sgk` or `.sig`. A damaged archive keeps its damage
    message; a corpus of 506 damaged-archive runs (header, Keystone, tail and middle wiped,
    bit flips, truncation, under `.sg1` and other names) gave the same output and exit code
    as before.

### Security

- `ed25519-dalek` and `x25519-dalek` are now version 3, which brings in `curve25519-dalek`
  5.1.0, the patched release for RUSTSEC-2026-0620 (wrong scalar multiplication results in
  the AVX-512 backend). In 0.9.0 (`curve25519-dalek` 4.1.3) that backend was used only by
  nightly builds on CPUs with AVX-512 IFMA. Release builds use stable Rust, so this is
  inferred from the advisory, not tested on such a CPU. Keys, signatures and Sigil
  Archives are unchanged.

### Repair

- `scry` and `verify` say "not recoverable" before the timed repair check only when fewer
  than `k` shards are present. They never judge a present shard empty from its contents: a
  shard body of one repeated byte can be valid, for example a whole last data shard of zero
  padding added after the fold or encryption (`--shards 88` and up). When fewer than `k`
  shards pass their checksum but enough are present, the timed repair check decides, and a
  check that is skipped or runs out of time says "damaged, repair not checked" (exit 6).
  No `.sg1` format change and no change to existing public items. The folder check adds
  the public `input_check` module with `InputKind`, `classify_input` and `class_of`.
- A repair that fails its own integrity check is now refused. `mend` (single archives and
  large-file packs) checks the repaired bytes against the sealed true name and Merkle root
  before writing; if they do not match, it exits 2 and writes nothing. Before, a Glyph
  archive with an edited digest could be "mended" (exit 0) into a file that then failed
  to open.
- `gather` refuses pieces whose CRC is valid but whose data is wrong (a forged or
  substituted shard). The rebuilt shard set must match the sealed Merkle root; otherwise
  `gather` exits 2 and writes nothing. Before, it wrote an archive that failed to open.
  A Glyph `gather` that is short of pieces still says how many it has and exits 2.
- Vow (companion lock) copies: `unseal`, `verify`, `mend` and `mend --scan` now use only
  the copies that pass their check and agree. Damaging the front copy and the copy after
  it no longer lets a `--bind` archive open without its companion. An archive whose vow
  copies parse but disagree (only possible by a deliberate edit or a CRC-32 collision) now
  refuses to open, fails `verify` and is not mended (exit 2, nothing written). Files that
  opened before because the copies disagreed now fail closed. `mend` rewrites damaged vow
  copies from the agreed copy, including in each part of a large-file pack.
- `mend --scan` exits 2 only when no vow copy can be trusted (every copy damaged, or the
  intact copies disagree). A body that is "probably too damaged", and a file with one bad
  vow copy while the others agree, still exit 0 and print the time estimate. `--json`
  adds `"vow_lost"`.
- Documented: the companion requirement (`--bind`) is a usage check, not access control.
  The vow is protected by a CRC-32, not a key, so anyone who can edit the file can
  rewrite every copy (`docs/sigil-v1.txt`, `--bind` help).
- Fewer plain copies of key material in memory: identity masters, unwrapped content keys,
  shared-secret wrap keys and segment keys are held in buffers that are wiped on drop.
  `Identity::from_master` now takes `Zeroizing<[u8; 32]>`.
- No `.sg1` format change. `rust-version = "1.88"` is now stated in `Cargo.toml`.
- A Tome whose first bytes are lost (the 17-byte folder header in front of its body, for
  example zeroed by a bad sector) no longer opens as one file. If the body can still be
  proven (its own hashes and labels), `unseal` restores every member it can verify and
  writes nothing it cannot; `scry` says the folder header is lost and exits 5; `mend`
  still refuses to rewrite the copy as a single archive and points at `unseal`. A Warded
  Tome with a large (chunked) body used to slip past the old "Tome head lost" check:
  `unseal` exited 0 and wrote the inner pack as one `SGMT` file. That path is closed.
  A v1 (`--old-tome-layout`) Tome whose list head is lost is still refused. Ordinary
  single archives with a damaged front open as before. In-memory pack readers
  (`unseal_bytes_into`, `mend_pack_to`) now use the same bounded resync a standalone
  large-file pack already had. When the folder header is lost, `scry` (default and
  `--details`) names the file and does not invent a file count or size of zero.
  `unseal` notes that the folder header was damaged and that every file was checked
  and rebuilt from the rest of the file. No format change.
- The same now holds for an older-layout Tome (`--old-tome-layout`, v1) whose first bytes
  are lost. Before, `scry` found the first surviving member and said "needs repair", and
  `unseal` and `mend` would have returned that one file instead of the folder. Now it is
  refused as "Tome head lost" too, and the `--no-file-details` case has its own test. A
  v1 Tome of a single file whose file name or member length (in front of the member) is
  also lost cannot be told apart from one archive behind damaged bytes; it opens as that one file, with its stored
  name and bytes.

### Measurements

- How fragile a Tome's folder list is (ROADMAP step 3): [docs/TOME-LIST-DAMAGE.md](docs/TOME-LIST-DAMAGE.md).
  625 damaged copies of a 48-file Tome, with bit flips, zero runs and cuts aimed at the list,
  went through `unseal`, `mend` and `unseal --salvage`. No file was ever written with wrong
  bytes. In the default plain Tome (v4) and in a Warded Tome (v5), up to 1024 flipped bits or
  a 32 KiB zero run in the list's shard still restored every file exactly, while a 128 KiB run
  (past the body's repair data) lost every file. With a chunked body, losing the first chunk
  loses every file, because salvage stops at the first chunk that does not open. In the older
  plain layout (`--old-tome-layout`), 1 of 10 single-bit flips was restored with exit 0 under
  a damaged name, the documented limit of that layout. Every other copy whose list bytes
  changed stopped `unseal` and `mend`, and salvage saved the intact files under
  `recovered-names/` (names longer than 16 bytes cannot be confirmed). Measurement code: `crate/sigil/src/tome_list_measure.rs`; no format
  or behaviour change.
- Chunk sharing between versions (ROADMAP step 6): [docs/CHUNK-SHARING.md](docs/CHUNK-SHARING.md).
  Over 8 versions of a 64 MiB file, content-defined chunks (FastCDC, 64 KiB / 256 KiB / 1 MiB)
  shared 85 to 87% of the bytes after inserts or removals (the most possible is 87.5%), while
  fixed-size chunks shared 0 to 21%. With in-place overwrites, fixed 64 KiB chunks did better
  (86.1% against 79.7%). In a model where each repair piece is lost independently with
  chance 1%, giving a shared chunk enough extra repair data that its expected harm equals an
  unshared chunk's costs one extra repair piece (at most 1.6 points of the full-copy size; two
  pieces for 8 uses at 5%). Making it as safe as separate copies costs up to 26 extra pieces
  for 8 uses at 1%. Measurement code: `crate/sigil/src/chunk_share_measure.rs`; no format or
  behaviour change.

## 0.9.0 (2026-11-27)

First public release: [v0.9.0](https://github.com/Dastille/Sigil-protocol/releases/tag/v0.9.0), built from commit `6fb643a`. `SHA256SUMS` is signed
with the release key (minisign id `6AA9D817CBAC87FA`). Linux arm64 is built but not run-tested,
Windows is tested only under Wine on Linux, and there is no macOS build. This is not 1.0.

### Security

- Salts, nonces and content keys for new seals, and new identity keys, now come from the
  operating system's secure random number generator through the `getrandom` crate (the
  `getrandom` system call on Linux, `BCryptGenRandom` on Windows, `getentropy` on macOS).
  Earlier builds read `/dev/urandom` and, if it could not be opened or read, silently kept
  all-zero bytes. `/dev/urandom` does not exist on Windows, so an encrypted seal made by a
  Windows build of earlier code had an all-zero content key and gave no protection. No
  Windows build was ever published. Now a failing random source refuses the seal, key or
  log append with a clear error, and nothing is written.
- `scry` warns when a seal (or a large-file pack's first star) has an all-zero salt or
  nonce, the mark of a seal made while the random source was failing. No format change.
- A large-file pack and a plain Tome are written through a hidden part file renamed into
  place at the end, so a seal that fails part way leaves no partial output.
- A padded log refuses an append when the random source fails, instead of padding with
  zeros (zeros would compress and show the entry's size).
- Library: `rain_lane()` returns `Result<u8>` (it fails when the random source fails).

### Version

- The crate and `sigil --version` now report `0.9.0`. The `.sg1` format version is unchanged.

### Naming

- User-facing text (CLI `--help`, messages, README, docs, wiki, and the desktop lab) uses the
  approved names: **Sigil Archive**, **Tome**, **Ward**, **Channel** / **mana**, **Inscribe**,
  **Mend**, **Scry**, **Frost Rune**. **Fire Rune** is reserved (not built). On-disk names
  (`CONTAINER`, `KIT`, `name.sigil/`) and machine-readable JSON keys (`kind`, `layout`, `cmd`)
  are unchanged. Hidden aliases `kit` and `cold-usb` still run `sigil frost`.
- The `name.sigil/` folder is called a **Codex** in user-facing text. A Codex holds a Vault, a
  Constellation, or a signed log. It is not a Sigil Archive (a `.sg1` file) and not a Tome
  (a `.sg1` of a whole folder). The on-disk `CONTAINER` manifest and the JSON value
  `"layout":"container"` are unchanged.

### Tomes

- **Fixed: names that contain `..` inside a part now restore.** A file named `a..b.txt`
  (or `x..y/z..w`, `..hidden`) sealed into a Tome or Constellation, but unseal, `mount
  --export-dir`, `open` and Vault restore refused it as an unsafe path (`constellation
  add` refused it outright). The check now looks at whole name parts: a part that is
  exactly `..` or `.`, an absolute name, an empty part or a NUL byte is still refused on
  every way out, with nothing written. Folder Inscribe now also refuses, before writing
  anything, a name that would be refused on restore (such as a file named `x\..\y`).
  No format change; existing Tomes are read as before, except that such names now restore.
- **Format change: new Tomes keep file details (Tome v4, v5 when encrypted).** Each
  file's permission bits and modified time, and each empty folder (name, permissions,
  modified time), are stored in a block at the start of the repair-protected body, before
  the files. On by default: measured on three folder shapes it adds 4 to 26 bytes per
  file (under 0.1% of the Tome). `seal --no-file-details` writes v3 (v2 when encrypted) as
  before. Restore is safe by default: set-user-ID, set-group-ID and sticky bits are
  dropped, permissions are limited by the umask, a file's mode is set before it is renamed
  into place, folders that already existed keep their own permissions, and on Windows
  only the modified time is applied. New `unseal --exact-modes` applies the stored bits
  exactly. `..` names, absolute names and writes through a link inside the output folder
  are refused, so a hostile Tome cannot write outside it (an unsafe empty-folder name
  refuses the whole restore). A details block of an unknown format, or one that does not
  match the folder list, is skipped with a note and the files still restore.
  `mend`, `--salvage`, `scry`, `ls`, `mount` and `--ward-names-visible` re-sealing handle
  v4 and v5. `mount --export-dir` gives exported files their stored permission bits
  (never set-ID, sticky or world-write; the owner's write bit added in a writable export,
  every write bit removed in a read-only one) and modified times, and creates the empty
  folders, so re-sealing an untouched export makes no new Vault version. Sigil builds before this change refuse v4 and v5 with "unknown Tome version"
  and write nothing (checked with two earlier builds); their `--salvage` restores the
  file contents without the details. `--old-tome-layout` now also works with `--pass` /
  `--to` (v2).
- **Dotfiles: new opt-in `seal --dotfiles`.** Files and folders whose names start with
  `.` stay out by default, because they often hold secrets (`.env`, `.ssh/`, `.git/`)
  and a sent Tome cannot be taken back, while a missing file is listed and can be added.
  The list of paths left out now says how to include them. Empty folders are no longer
  listed as left out when file details are kept (they are stored).
- **Vault records permission-only changes.** Each folder version records a digest of the
  files' permission bits and empty folders (` modes=` in the chart; older builds ignore
  the key), and `commit` makes a new version when only permissions or empty folders
  changed. A change of modified time alone does not make a new version, since every
  version is a full Tome. The first commit after updating makes one extra version of an
  unchanged folder. Restoring a version keeps modified times and empty folders, and a
  folder left empty in an export is kept as an empty folder in the new version.

- **Format change: new plain Tomes keep their folder list inside repair data (Tome v3).**
  A Tome made without `--pass` / `--to` now uses the Warded Tome layout without
  encryption (`SGDR` version 3): the list of names and sizes is inside the body, which
  has Reed-Solomon parity and a SHA-256 check, so `mend` repairs a damaged list and
  readers refuse one that cannot be repaired. Before, a bit flip in a name (`.dat` to `.dau`)
  could restore a file under the wrong name. Measured size on three folder shapes:
  8% to 48% smaller for many small or deeply nested files, at most 0.08% larger for a
  few big files. This protects against accidental damage only, not against someone who
  edits the file on purpose (use a Ward for that). Every existing Tome opens as before.
  Sigil builds before this change refuse a v3 Tome with an error and write nothing; seal
  with `--old-tome-layout` to make a v1 Tome for them. `mend` also rebuilds a damaged body
  length or file count in a v3 head.
- **Every new unlocked Tome is v3, not just `sigil seal`.** Vault folder commits (`sigil vault
  track` / `commit`, and the re-seal after a mount export) and the library writers
  (`inscribe_dir`, `inscribe_dir_to`, `inscribe_dir_to_names_visible`) now write v3 too.
  Opt out with `SIGIL_OLD_TOME_LAYOUT=1` (any writer, including Vault commits) or
  `sigil seal --old-tome-layout`; library code can call `inscribe_dir_old_layout`. Any other
  value of the variable is refused and nothing is written. Older Vault versions (v1 and v2)
  restore as before; a Vault can hold versions of every layout. `list_dir_pack` lists a v3
  Tome without a key, so `scry --json` reports `members` for it.
- **New `sigil unseal --salvage`: save what can be saved from a damaged Tome.** Opt-in;
  plain `unseal` stays all-or-nothing. It finds each file's stored data directly (past a
  damaged folder list, a cut-off end or a damaged head), repairs each file in scratch
  when it can, keeps only files that pass their own checks, never overwrites (`.salvaged-N`
  for a taken name) and writes `<output>.salvage-report.txt` listing restored, renamed and
  lost files. v1, v2 (with its key) and v3 Tomes; per-file Wards with `--ward-file`. In a
  plain v1 Tome a list name is used only when the file's own header confirms all of it;
  other files go under `recovered-names/`. New exit code **7**: partly saved. `--max-secs`
  bounds the run; Ctrl-C stops it and keeps what was already saved.
  Measured on three folder shapes, three Tome kinds and 1,881 damage cases, with no wrong
  file written (a file under a wrong name that is not marked as recovered counts as wrong):
  plain Tomes with a damaged folder list or head: `unseal` and `mend` restored nothing in
  all 288 cases, salvage saved 37,176 of 37,536 files (99.0%; 7,245 of them under
  `recovered-names/` because only the first 16 bytes of a name are kept in a file's own
  header). Plain Tomes cut to 99%: 1,158 of 1,173 files (98.7%). Tomes with a repair-protected
  list (v3 and Warded): salvage saves what `mend` can rebuild, plus the files in the front part
  of a cut-off body (cut to 99%: 784 of 1,173 files against 772 before); where the repair data
  cannot rebuild the body, nothing is saved from it.
- An unknown Tome version is refused by `scry` and `mend` with "unknown Tome version N:
  made by a newer sigil, or damaged", as `unseal` and `ls` already did.
- `sigil ls` and `sigil mount` check a v1 Tome's folder list (bad names, repeated names)
  as `scry` and `unseal` do.

- A folder Inscribe lists every path it leaves out of the Tome on stderr: names starting
  with `.` (a dot-folder is not entered), special files, links whose target is missing, and
  folders with nothing stored under them. The summary line counts them and `--json` adds
  `"not_packed": N`. At most 50 paths are printed by name, then a count. A note says how many
  executable files will restore without their executable bit (permissions are not stored).
  What is packed is unchanged, and the exit code stays 0.
- New `seal --fail-on-skip` (folders only): when any path would be left out, list them,
  write nothing and exit 1.
- `scry` and `path` list a member larger than `--chunk` (stored as a large-file pack inside
  the Tome) as `file`, not `nest`. A member is a `nest` when its name ends in `.sg1` or
  `.sgwk`, whatever its size. `path --json` reports `"nest": false` for such members.

### Mount

- `mount` (FUSE and `--export-dir`) reads a large-file member one chunk star at a time
  instead of decoding it whole into memory. This covers a large member of a plain Tome (read
  in place), of a Warded Tome with a large locked body (the body is decrypted a star at a
  time, never whole), a single large-file pack, and a Constellation star. The first read of
  a member checks every star once, as `unseal` does (each star, its facet position, the
  total), holding one star; later reads open only the stars they cover and check each again,
  so a pack changed after it was opened is refused, never served. At most three decoded
  stars are kept. `--export-dir` writes each file through a hidden part file renamed into
  place only after its checks pass.
- Classic members (one AES-GCM message, at most the Tome's `--chunk`) and log segments are
  still decoded whole; at most 256 MiB of them stay cached, oldest dropped first, and the
  member being read is always kept. A single file sealed whole with a large `--chunk` is
  still decoded whole by `mount`.
- Measured peak RSS of `mount --export-dir` with one 1 GiB member at the default `--chunk`
  (before -> after): plain Tome 2.37 GiB -> 43 MiB, Warded Tome 3.04 GiB -> 86 MiB, single
  large-file pack 1.04 GiB -> 43 MiB; every export byte-identical. Plain Tome and single pack
  exports took about the same time (33 s -> 30 s). A large Warded Tome export was slower
  (78 s -> 206 s): each member star is read through the locked body, and is checked when the
  member is opened and again when it is copied.
- Library: `VaultFs::read_range` and `VaultFs::copy_file_to` read part of a file, or copy
  it, without holding the whole file.

### Memory

- Tomes and Warded Tomes no longer load a member or the locked body into memory whole.
  `seal`, `unseal`, `list`, `scry`, `mend`, `status`, `doctor` and the repair assessment read
  large members in place or one chunk star at a time, and copy them 1 MiB at a time. The
  `.sg1` and Tome layouts are unchanged. With a fixed random source, seals of files and
  unencrypted Tomes are byte-identical to the previous build, and mend output is
  byte-identical for all Tomes.
- Measured peak RSS on a Tome holding one 2 GiB file and 20 small files (before -> after):
  plain Tome seal 2.7 GiB -> 32 MiB, scry 2.7 GiB -> 15 MiB, unseal 2.7 GiB -> 39 MiB,
  mend 5.4 GiB -> 42 MiB; Warded Tome seal 5.4 GiB -> 43 MiB, scry 2.7 GiB -> 13 MiB,
  unseal 6.7 GiB -> 66 MiB, mend 8.0 GiB -> 35 MiB. Wall times stayed within about 10%
  (most steps slightly faster). A plain 2 GiB file (large-file pack) was already bounded and
  is unchanged (15-43 MiB).
- `doctor` no longer writes a full mended copy of a large-file pack to the temp folder.
- Inflating a classic seal stops at the length its header states, so a small seal whose
  deflate stream would grow far larger is refused without first using that memory.
- `scrub` skips a large-file pack without reading it; `attest`, attestation checks and
  `--bind` hash files in a stream.
- A classic single seal (a file at or below `--chunk`, or forced with a larger `--chunk`,
  `--mds` or `--pad`) is now sealed, opened, scried and mended a window at a time. The
  `.sg1` format is unchanged: with a fixed random source, seals are byte-identical to the
  previous build, and each build opens the other's seals. The AES-GCM tag is checked over
  the whole ciphertext before anything is decrypted, and every later pass re-checks each
  1 MiB window against that pass, so no byte the tag did not cover is ever decrypted into
  the output. Plain seals sent to stdout are checked in full before the first byte is
  written. Scratch files are owner-only and removed afterwards; the deflate scratch is
  encrypted with a throwaway key.
- Measured peak RSS for one 2 GiB file sealed whole (before -> after): seal 12 GiB ->
  39 MiB, scry 2.7 GiB -> 40 MiB, unseal 15 GiB -> 12 MiB, mend 18 GiB -> 39 MiB; Warded:
  seal 13 GiB -> 39 MiB, scry 2.7 GiB -> 40 MiB, unseal 15 GiB -> 39 MiB, mend 13 GiB ->
  39 MiB. Wall times were within 10% except Warded unseal, about 25% slower (65 s -> 82 s)
  because of the window re-check.
- Still whole-file for a classic seal: the deeper (soft) repair, repair of the framing
  itself (a header recovered from its copies, shifted or extra bytes), version 1 seals,
  `unseal --repair`, opening a `--mds cauchy` seal, and mending several copies together.

### Repair

- `sigil mend` on a Warded Tome now runs the deeper bit-rot repair on its locked body when the
  quick repair fails, as it already did for a single `.sg1` and for the members of a plain Tome.
  Scattered bit flips that touch every part of the body used to leave a Warded Tome
  unrepairable even at one flipped bit in 100,000; with Reflection or Seal, copies with up to
  about one flipped bit in 10,000 are now healed (measured on three test folders). `--hard-only`
  keeps the quick repair only. `scry` assesses the body with the same repair, so it reports
  exit 5 (repairable) instead of 2 for such copies. The format is unchanged.

- A plain Tome's folder list (member count, names and lengths) has no repair data of its own,
  so one damaged byte there could give wrong output that still exited 0: a member restored
  under another name, two members sharing a name (one overwriting the other), or members
  silently dropped by a lowered count. `scry`, `verify`, `unseal` and `mend` now refuse
  such a copy with exit 2 and `folder list damaged: …`, and write nothing. They check each
  name against the path kept in that member's own protected header (its first 16 bytes; for
  a large-file member, its first chunk's name), refuse a name used twice or one that is not
  valid UTF-8, refuse a name out of the order Inscribe has always written names in (sorted,
  folder by folder), and refuse when a complete member follows the last counted one. A length that
  runs past the end while later members are still there is reported as list damage, not as
  "this copy is cut short"; a copy that really is cut short is still reported as cut short.
  Encrypted member headers keep no name, so names in those Tomes are checked for uniqueness,
  order and form only. Limit: a damaged name that keeps its first 16 bytes, stays valid and
  still sorts between its neighbours (for example `.dat` turned into `.dau`) cannot be told
  from the real name without protecting the list itself, which would change the format.
  The format is unchanged.
- `scry` / `verify` no longer report a Tome whose first bytes (`SGDR` and the version) are
  damaged as a healthy or repairable single archive; they exit 2 with `Tome head damaged`.

- `mend` and `unseal` rebuild damaged length prefixes in a large-file pack
  (the 8-byte length in front of each chunk star) when every star confirms
  against the facet list and any intact pack-head guard. Decoder-only: the
  `.sg1` layout is unchanged. A successful mend writes the same prefixes a
  clean pack already had.
- A rebuilt length is accepted only after that confirmation. Swapped stars, a
  forged length that points at a different valid-looking star, a truncated pack,
  and a wrong passphrase on a Warded large-file pack are still refused.
- When the prefixes are damaged but the facet list is intact, the refusal no
  longer blames the facet list. The facet list itself is still not
  Reed–Solomon coded; if it is damaged too, `mend` still refuses.
- Measured (same damage model as the 25 November 2026 GPU park, three seeds per
  case): 256 MiB Seal packs with 1–4% scattered bad sectors, previously often
  refused at once, were repaired in 12 of 12 sector-damage runs (about 12–20 s,
  about 105 MiB peak RSS). No run wrote a wrong file. Scans of untrusted input
  are capped (24 MiB per star, 64 MiB per rebuild, 3 seconds of CPU time
  excluding disk I/O wait, 64 magic hits, a reused 1 MiB window, Ctrl-C checks).
- `sigil mend` prints `length framing rebuilt` from one shared summary helper
  when that is what it did.
- Whole-file pack-head guard (`SGHG`) recovery runs in one linear pass bounded
  by file size (no 256 MiB scan cutoff), with a size-scaled `SGHG` hit cap
  (`max(size / 1024, 64)`), `(head, placed)` candidate deduplication, at most
  8 distinct candidate heads, a shared 3-second CPU-only budget (excluding disk
  I/O wait), Ctrl-C checks, and a reused 1 MiB read window, running streaming
  before `fs::read` in `mend`, `unseal`, `scry`, and recovery diagnostics.
  - Measured on a 2.52 GB (`450`-star) guarded pack with the head and first
    272.2 MiB of guards wiped: `mend` recovers all 50 missing guards and the
    head in 15.05 s at 13.2 MiB RSS, and `unseal` recovers byte-exact in
    44.59 s at 39.0 MiB RSS (exit 0).
  - Measured on a throttled 30 MB/s source: both guard scanning past 3 s wall
    clock and framing rebuild succeed without false refusal.
  - Measured on a 2.00 GiB crafted `SGHG`-flooded pack: `mend` dropped from
    194.5 s / 2.0 GiB RSS to 0.069 s / 12.0 MiB RSS (exit 2 with hints), and
    `unseal` dropped from 211.0 s / 2.0 GiB RSS (exit 1) to 0.199 s / 12.0 MiB
    RSS (exit 2 with hints).
- Additional bounds on untrusted input: `header::locate_from_ember` caps
  raw `SGEM` scans (4,096), valid Ember headers (512), and deduplicated prefix
  probes (1,024), cutting a 32 MiB dense-`SGEM` worst case from ~5 min
  (9.83 s per 1 MiB) to 0.03 s while preserving damaged-seal recovery;
  `work::index_pack` stops immediately on zero/short star lengths when `stars`
  is huge; `fountain::answer_with` enforces `ESI_MISS_LIMIT`; and `show::handle`
  caps HTTP request headers at 16 KiB and 64 lines (431 on excess).

### Recovery guidance

- When an archive will not open or cannot be repaired, `scry`, `verify`, `unseal`, `open`,
  `mend`, `gather` and `frost mend` print a short **What you can try:** list. Every line is
  a command that works for that kind of archive (placeholders are written `<like-this>`);
  with `--json` the same lines are in an optional `hints` array. Existing JSON fields are
  unchanged.
- `scry` / `verify` no longer call bit rot that `sigil mend` repairs `NOT recoverable`. When
  too few pieces are intact, they run the repair `sigil mend` would run, in memory: nothing
  is written, at most 2 CPU threads, seals over 32 MiB are skipped, and the check stops after
  3 seconds per command (`SIGIL_SCRY_PROBE_SECS=N`; `0` turns it off). Measured worst case
  on a crafted 32 MiB seal: 3.2 s, 290 MiB (it was 24 s, 764 MiB, 20 threads).
- Wording uses the approved names: Sigil Archive, Tome, Warded Tome, Channel / mana,
  Frost Rune. A wrong key now says `Wrong passphrase or key — this Sigil Archive is Warded
  (…)` instead of `could not unwrap CEK — need matching --identity or passphrase`.
- A Warded Tome never shows its member names in any of this guidance.
- Stored names are printed with control characters and invisible layout characters escaped
  (for example `\u{1b}`), so a crafted name in a Tome or `.sg1` cannot drive the terminal.
  This covers `scry`, `ls`, `unseal`, `mend` and every error and hint line. Files are still
  restored under their real names.

### Breaking changes

Scripts that branch on exit codes or match error text should check these (measured
against the previous release build):

| Command | Case | Before | Now |
|---|---|---:|---:|
| `scry`, `verify` | too few intact pieces, but `sigil mend` repairs it | 2 | **5** |
| `scry`, `verify` | too few intact pieces, repair not checked (time limit, `SIGIL_SCRY_PROBE_SECS=0`, over 32 MiB) | 2 | **6** |
| `unseal`, `open` | damaged, `sigil mend` repairs it | 1 | **5** |
| `unseal`, `open` | damaged, repair not checked | 1 | **6** |
| `unseal`, `open` | damaged beyond repair, or a cut-off Tome | 1 | **2** |
| `scry`, `verify` | a cut-off Tome | 1 | **2** |
| `frost mend` | not enough Frost Rune drives / pieces | 1 | **2** |
| `gather` | not enough `.sgp` pieces or Channel mana (without `--partial`) | 1 | **2** |

- New exit code **6** (damaged; whether `sigil mend` can repair it was not found out).
  Exit **5** is given only after the repair was checked in memory.
- `SIGIL_SCRY_PROBE_SECS` must be a whole number of seconds; anything else is an error
  (exit 1), never a silent default.
- Placeholders in the printed next steps are now in angle brackets, e.g.
  `sigil mend photo.sg1 <other-copy.sg1>` (was `other-copy.sg1`).
