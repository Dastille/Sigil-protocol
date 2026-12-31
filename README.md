<p align="center"><img src="assets/brand/original/og.jpg" alt="Sigil logo: gold tree of life in a circle over the SIGIL wordmark" width="600"></p>

# Sigil

Sigil wraps a file or folder into a `.sg1` file that carries its own repair data.
If part of the copy gets damaged (bad disk sectors, a cut-off download, bit rot),
`sigil` can usually rebuild the original from what is left. It also checks a hash
tree (Merkle root) over the pieces, so a swapped or altered copy is detected
instead of silently opened.

It is a file format plus a command-line tool. It is not a sync tool, network,
or key server.

New here? Read the plain-English wiki pages in [docs/wiki/](docs/wiki/Home.md)
(getting started, repairing a damaged file, keys, Frost Rune, archives, FAQ, glossary).
For the design, threat model and measured results, read the white paper:
[docs/WHITEPAPER.md](docs/WHITEPAPER.md) ([PDF](docs/WHITEPAPER.pdf)).

- Program (CLI, crate, web-lab code): [AGPL-3.0-or-later](LICENSE) ([notice](LICENSE.app))
- Byte layout ([docs/sigil-v1.txt](docs/sigil-v1.txt)): [Apache-2.0](LICENSE.SPEC), so others can write compatible readers and writers without the AGPL.

## Repository layout

| Path | What it is |
|---|---|
| `crate/sigil/` | Rust crate: the `sigil` CLI, library, integration tests, fixtures, boot hooks |
| `Cargo.toml` | Workspace root (one member, `crate/sigil`) |
| `docs/` | Format spec (`sigil-v1.txt`), everyday guide (`START.md`), feature notes |
| `src/lib/sigil/` | TypeScript codec used by the web lab, with tests against the Rust CLI |
| `scripts/` | `sigil-selftest.mjs` (standalone math self-test), `measure-repair.py` |
| `.github/workflows/` | CI and release workflows (see "CI" below) |
| `ROADMAP.md` | The order of planned work |

## Build

Ready-made programs for Linux (x86_64, arm64) and Windows (x86_64) are on the
[v0.9.0 release page](https://github.com/Dastille/Sigil-protocol/releases/tag/v0.9.0); check them as in [Verify a download](#verify-a-download).
To build from source instead, you need Rust (stable, via [rustup](https://rustup.rs)). From the repository root:

```
cargo build --release
# binary: target/release/sigil
```

`cargo install --path crate/sigil` puts `sigil` in `~/.cargo/bin`.
Optional features: `--features passkey` (FIDO2 keys; Linux needs `libudev-dev` and
`pkg-config`, see [docs/PASSKEY.md](docs/PASSKEY.md)) and `--features lab` (desktop GUI `sigil-lab`).

## Everyday use

Every command and output below was run against this tree on Linux
(output trimmed). `sigil --help` and `sigil <command> --help` list all options.

### Seal and unseal

```
$ sigil seal -o photo.sg1 photo.jpg
inscribed 3000000 bytes → photo.sg1

$ sigil unseal -o photo-back.jpg photo.sg1
de-scribed 3000000 bytes → photo-back.jpg
```

The default mode, `reflection`, makes the file about 1.3× larger and survives
losing about a quarter of it (a 3 MB file became 4.0 MB: 16 pieces, any 12 rebuild it).
`--mode seal` uses about 2× space for about half. Inscribe and de-scribe are the same
commands under their own names (`inscribe` = `seal`, `de-scribe` = `unseal`).

When a name is wrong, Sigil says which one and what to do (exit 1, nothing written):

```
$ sigil inscribe phot.jpg
Can't find phot.jpg. Check the name (similar names here: photo.jpg)

$ sigil scry photo.jpg
photo.jpg is not a Sigil Archive (.sg1). To wrap it: sigil inscribe photo.jpg

$ sigil scry notes.txt.sigil
notes.txt.sigil is a folder, not a file. This folder is a Codex. Check it with: sigil detect notes.txt.sigil
```

A missing input is reported before any passphrase is asked for.

### Check: scry / verify

```
$ sigil scry photo.sg1
ok  v2  live=16/16 need=12 merkle=closed keystone=intact orig=3000000 entropy=8000 name=photo.jpg
```

`live` is how many pieces are intact, `need` how many are required. Neither
command needs a passphrase. When too few pieces are left (`live` below `need`),
the line starts with `NOT recoverable` instead of `ok` and the command exits
with code 2:

```
$ sigil scry dead.sg1
NOT recoverable  v2  live=5/16 need=12 merkle=open keystone=intact ...
NOT recoverable (live=5/16 need=12): too damaged to restore from this copy alone

What you can try:
  - If you have another copy (backup, cloud, USB stick), combine them: sigil mend dead.sg1 <other-copy.sg1>
  - If you kept .sgp pieces or Channel mana for it, rebuild from them: sigil gather <folder> -o <rebuilt.sg1>
  - If it is on Frost Rune drives, rebuild from them: sigil frost mend <frost-folder> -o <rebuilt.sg1>
  - If it is kept in a Vault, restore an earlier version: sigil vault versions <vault>, then sigil vault restore --version <N> <vault>
```

A constellation (`sigil constellation scry Sky` or `sigil scry Sky.sigil`) gets
the same verdict: if any listed file's star is missing or damaged beyond repair,
the report ends with a `NOT recoverable: ...` line naming those files and the
command exits with code 2. A star that is damaged but still repairable does not
count; `sigil detect` lists it so you can mend it.

```
$ sigil constellation scry Sky
constellation  title=Sky  stars=2  unique=2
star  star  a.txt  17 bytes  d7db...
star  MISSING  sub/big.bin  200000 bytes  6705...
missing  sub/big.bin (6705...)
NOT recoverable: 1 star(s) missing: sub/big.bin
NOT recoverable (1 star(s) missing: sub/big.bin): too damaged to restore from this copy alone
```

`scry` checks per-piece checksums first; when bit rot touches so many pieces that too few
are intact (`live < need`), `scry` runs the same repair `sigil mend` would run, in memory
(nothing is written), to find out whether this copy can still be rebuilt. If it can, `scry`
reports `damaged — run sigil mend` and exits **5** (rather than falsely claiming
`NOT recoverable`), and prints the next steps (`What you can try:`). That check has a time
limit of 3 seconds per command (`SIGIL_SCRY_PROBE_SECS=N` to change it, `0` to turn it off),
uses at most 2 CPU threads, and skips seals over 32 MiB; when it cannot finish, `scry` says
`damaged — run sigil mend … to find out whether it can be repaired` and exits **6** instead
of guessing. Measured worst case on a crafted 32 MiB seal: about 3.2 s and 290 MiB.

```
$ sigil scry rot.sg1
damaged  v2  live=0/16 need=12 merkle=open keystone=intact orig=2270725 entropy=7988 name=photo.jpg
attestation: none (no .sig beside this file)
damaged — run sigil mend rot.sg1 (0 of 16 shards intact, 12 needed; the deeper repair restores it)

What you can try:
  - See what is damaged and how long a repair takes: sigil mend --scan rot.sg1
  - Repair it into a new file (the original is kept): sigil mend rot.sg1
  - Or open it with a one-off repair in memory: sigil unseal --repair -o <out-file> rot.sg1
  - If you have another copy (backup, cloud, USB stick), combine them: sigil mend rot.sg1 <other-copy.sg1>
$ sigil mend rot.sg1
mended rot.sg1 → rot.mended.sg1 (live 16/16, need 12, merkle ok, soft salvage)
The quick repair was not enough, so Sigil used the deeper repair for bit rot. The result passed the full check (Merkle root and true name).
Your repaired copy is rot.mended.sg1 (no -o given, so Sigil picked a new name next to the original). The damaged file was left as it is.
To double-check the repaired copy: sigil verify rot.mended.sg1
```

#### What is this file?

When you run `scry` or `verify` yourself (in a terminal), the first lines say plainly what
the file is. No key is needed and no passphrase is asked for:

```
$ sigil scry photo.jpg.sg1
What it is:          Sigil Archive (Reflection) of photo.jpg, 2.9 MiB
Locked:              no, anyone with the file can open it
Opens without a key: yes
Repair data:         Reflection: any 12 of its 16 pieces rebuild it (4 spare, so it survives losing about 25%)
Signed:              no (no .sig file beside it)
Features:            compressed; spare label copies (Keystone); a label copy in every piece (Ember)
Status:              healthy

ok  v2  live=16/16 need=12 merkle=closed keystone=intact orig=3000000 entropy=8000 name=photo.jpg
attestation: none (no .sig beside this file)
```

A locked archive keeps its name and size inside the lock, so the summary says so instead
of showing them:

```
What it is:          Sigil Archive (Reflection); name and size hidden inside the lock
Locked:              yes, Ward: the passphrase OR an identity key opens it (encrypt-to, 1 key)
Opens without a key: no, the key is needed
```

Other kinds are named the same way: `Sigil Archive (large file, 3 parts) of video.mp4`,
`Tome (folder archive), 2 files` with its layout and whether file details are kept,
`Codex: vault of a file "notes.txt", 4 versions`, `Codex: segment log "daily", 12 entries`,
`piece 3 of 16 of a Sigil Archive of photo.jpg; any 12 pieces rebuild it with sigil gather`,
and `one Channel mana packet of a Sigil Archive of 3.8 MiB`. A signed archive shows
`Signed: signature valid for an embedded key that is NOT trusted (public key …)`, with the
full 64-hex public key. The signature is checked; the signer is trusted only when
`--signer` names that key.

The summary goes to stderr and only when stderr is a terminal, so scripts see the same
output as before; `SIGIL_SUMMARY=1` always prints it and `SIGIL_SUMMARY=0` never does.
`--json` always includes the same facts as an `about` object (`what`, `style`, `name`,
`size`, `name_hidden`, `locked`, `lock`, `recipients`, `pieces`, `signed`, `signer`,
`features`, `status`).

`sigil --version` prints the version and the git commit it was built from, e.g.
`SIGIL 0.9.0 (commit 1a2b3c4)` (`-dirty` after the SHA if the checkout had
uncommitted changes, `unknown` when built without git, e.g. from a source tarball).

### Repair: mend

After overwriting 200 KB in the middle of `photo.sg1`:

```
$ sigil scry torn.sg1
ok  v2  live=14/16 need=12 merkle=open keystone=intact ...
$ sigil mend torn.sg1
mended torn.sg1 → torn.mended.sg1 (live 16/16, need 12, merkle ok)
Your repaired copy is torn.mended.sg1 (no -o given, so Sigil picked a new name next to the original). The damaged file was left as it is.
To double-check the repaired copy: sigil verify torn.mended.sg1
```

Without `-o`, the repaired copy goes next to the original as `<name>.mended.<ext>`
(`torn.mended.sg1`); if that name is taken, `torn.mended-2.sg1`, `-3`, and so on. It never
writes over the original or over a file that already exists. `-o fixed.sg1` still picks
the name yourself.

To look before repairing, `sigil mend --scan` says what kind of damage it found, which
repair it needs and a rough time, and writes nothing:

```
$ sigil mend --scan torn.sg1
Scan: one damaged stretch (a wiped or unreadable area). Shards: 14 good, 2 damaged, 0 missing.
Repair: the quick repair should be enough.
Estimated time: under 10 seconds on a computer like the one this was measured on (a rough guess, padded high).
Nothing was written. To repair it: sigil mend torn.sg1
```

The scan is a hint, not a verdict: `mend` still makes the final call and still keeps a
result only if it passes the full check. Scripts and scheduled jobs can add
`--max-secs SECS`: when the padded estimate is longer, `mend` writes nothing and exits 4
("repair skipped") so the job can report it instead of running for hours. Plain `mend`
prints the scan before it starts when the estimate is 10 seconds or more. The time model
and its measurements are in [docs/MEND-SCAN.md](docs/MEND-SCAN.md).

Disks that failed to read: when a damaged Sigil comes from a disk-rescue copy, `sigil mend
--bad-map MAPFILE torn.sg1` reads the rescue tool's map (the GNU ddrescue mapfile format) and
treats the bytes it could not read as known-missing, which a piece of the repair code can take
twice as many of. Plain `mend` runs first and its result is kept when it works; the map is only
a second chance, so a wrong map cannot cost a repair or give a wrong result. A malformed map,
or one that reaches past the end of the file, is refused and nothing is written. One single
Sigil file or large-file Sigil at a time. Details and measurements:
[docs/BAD-MAP.md](docs/BAD-MAP.md).

Long repairs (since 19 November 2026):

- On a terminal, after 5 seconds a one-line progress note shows on stderr (time so far,
  rough time left, chunks done for a large-file pack). Short repairs stay quiet.
- On a terminal, if the estimate is over about 2 minutes, `mend` asks first. Only `y`
  starts; Enter or anything else writes nothing and exits 4. `--yes` (`-y`) skips the
  question.
- With nobody to ask (no terminal, or `--json`) and no `--max-secs`, a repair estimated
  over 15 minutes is skipped (exit 4, nothing written); `--yes` runs it anyway.
- Ctrl-C stops a running repair safely: nothing is written, the original is unchanged,
  exit 130. Ctrl-C twice quits at once.

Captured on 23 November 2026 (that day's main build, 20-thread desktop). A 150 MB Sigil with
150 000 flipped bits: the scan, the progress line after 5 seconds, then the result (the
padded estimate said about 80 seconds; the repair took about 6):

```
$ sigil mend one.sg1
Scan: scattered small errors (bit rot). Shards: 0 good, 44 damaged, 0 missing.
Repair: needs the deeper repair, and the damage is heavy: it may take longer and may not succeed.
Estimated time: about 80 seconds on a computer like the one this was measured on (a rough guess, padded high).
Working on it now. Nothing is written until the result passes the full check, and Ctrl-C stops without touching the original.
Repairing… 5 seconds so far, about 70 seconds left. Ctrl-C stops safely.
mended one.sg1 → one.mended.sg1 (live 44/44, need 33, merkle ok, soft salvage)
```

The same file, stopped with one Ctrl-C after about 3 seconds (exit 130, no output file):

```
Stopping safely... nothing half-done will be written. (Ctrl-C again quits at once.)
repair stopped: you pressed Ctrl-C. Nothing was written; one.sg1 is unchanged. Run the same command again to start over.
```

The question, shown on a small file by lowering the ask point with
`SIGIL_MEND_ASK_SECS=0` and answering `n` (exit 4):

```
This repair may take under 10 seconds (a rough guess, padded high).
Your file is safe either way: nothing is written until the result passes the full check.
Keep going? [y/N] repair skipped: you chose not to start it now. Nothing was written; rot.sg1 is unchanged. To repair it later without this question:
  sigil mend --yes rot.sg1
```

The 2-minute and 15-minute points can be changed with `SIGIL_MEND_ASK_SECS` and
`SIGIL_MEND_UNATTENDED_SECS` (whole seconds). See [docs/MEND-SCAN.md](docs/MEND-SCAN.md).

Plain `mend` tries the quick repair first (rebuild from the pieces whose checksums still
pass). If that is not enough it moves on, by itself, to the deeper repair for bit rot below
and says so. Either way the result is kept only if the hash tree (and, when not encrypted,
the file hash) match; otherwise it writes nothing, exits 2 and prints the next command to
try. `--hard-only` skips the deeper repair; `--soft` still works as before.

Scattered bit flips (radiation, bit rot) spread over many pieces break every
piece's checksum, so plain `unseal` and the quick repair refuse. The deeper repair (plain
`sigil mend`, or `sigil mend --soft`) repairs
them byte column by byte column (up to 2 wrong bytes per column in Reflection, 4
in Seal, fewer when pieces are missing; a wiped piece counts as missing, and a piece's
own checksum can settle a few columns past that) and keeps the result only if the hash
tree and file hash match. It checks the whole file once, not once per guess, so a 10 MB
file that is too damaged is refused in about a second instead of after many minutes. Measured on a 1 MB file: 1 024 flipped bits repaired in
10 of 10 trials (Reflection). Details and limits: [docs/research/DEEP-SPACE.md](docs/research/DEEP-SPACE.md).

Two or more damaged copies of the same Sigil can be mended together: `mend`
pools the good pieces from every copy. Here each copy lost 45 KB (one at the front,
one at the end) and neither can be mended alone:

```
$ sigil mend copy1.sg1 -o fixed.sg1
could not repair copy1.sg1: too damaged to rebuild from this copy (soft mend could not reconstruct a true-name match). Nothing was written.
If you have another copy of this Sigil (a backup, a USB stick), give both and Sigil will combine their good parts:
  sigil mend copy1.sg1 other-copy.sg1
$ sigil mend copy1.sg1 copy2.sg1 -o fixed.sg1
mended 2 copies → fixed.sg1 (good shards per copy: copy1.sg1 (11/16), copy2.sg1 (11/16); pooled 16/16, need 12; now live 16/16, merkle ok)
```

This works for single-file Sigils (plain or encrypted; no passphrase needed). It
refuses, and writes nothing, when the copies are of different Sigils, when two
copies hold different contents for the same piece, or when the rebuilt file does
not match its hash tree. `--soft` works on one copy at a time. Large-file work
packs and Tomes are mended one copy at a time.

Tomes mend too: `sigil mend folder.sg1 -o fixed.sg1` heals each damaged file
inside (small files and large ones) and says which. If any file inside is beyond
repair, nothing is written. The folder's own index (file names and sizes) has no
spare copy — if that is hit, mend says so; restore from another copy.
`sigil verify folder.sg1` prints `needs mend: <files>` when files inside are damaged
but still repairable (exit 0, like `merkle=open` on one file), and `NOT recoverable`
(exit 2) when they are not.

Two opt-in shortcuts use the same repair (plain `unseal` stays strict by default):

- `sigil unseal --repair -o out.jpg flipped.sg1` repairs in memory and opens, without
  writing a mended copy. It prints a warning that the file on disk is still damaged,
  and writes nothing at all if the repair or the checks fail (wrong passphrase too).
- `sigil unseal --salvage -o out-folder damaged.sg1` saves what it can from a Tome that
  will not open: every file that still passes its own checks (repaired first when it can
  be), and nothing that fails. It finds each file's stored data directly when the folder
  list is damaged, never overwrites (a taken name gets `.salvaged-N`), and writes
  `out-folder.salvage-report.txt` listing what was restored, renamed and lost (stderr shows
  the same, at most 50 lines). Names come from the folder list when it is checked (a v3 or
  Warded Tome). In a plain v1 Tome a name is used only when the file's own header confirms
  all of it (it keeps the first 16 bytes); every other file goes under
  `out-folder/recovered-names/NNNN-<first 16 bytes of its name>` and the report shows the
  name the list gives it. Exit 0 when every file came back under its own name, 7 when
  something was saved but something was lost or renamed, 2 when nothing could be saved.
  `--max-secs N` stops after N seconds and reports what was not tried (no limit by
  default); Ctrl-C stops the same way (exit 130). `--json` prints the report as one JSON
  line on stdout (see below); the report file is still written.
- `sigil detect --scrub DIR` checks every `.sg1` in a folder, repairs flipped bits, and
  rewrites a Sigil only when the hash tree and file hash match. It also checks Frost Rune /
  scatter piece files (`.sgp`) with the same verification as `sigil scry` on a piece (header
  and shard checksum). A Sigil or piece it cannot fix is listed as UNCORRECTABLE and left
  byte-for-byte as it was (exit code 2). A piece that cannot be checked, a walk that hits a
  count, size or time limit, a wrong path, a file instead of a folder, or a folder with
  nothing to check exits 3, so a scheduled scrub never looks clean if it could not finish.
  Run it on a schedule so small damage is found before it piles up. To confirm a cold kit
  still rebuilds, use `sigil frost mend ./frost -o check.sg1 && sigil verify check.sg1`.
  `--scrub` cannot be combined with `--json` (refused with an error).

```
$ sigil detect --scrub frost
frost/usb-0/piece-000.sgp: ok
frost/usb-0/piece-004.sgp: ok
frost/usb-0/piece-008.sgp: ok
frost/usb-0/piece-012.sgp: ok
frost/usb-1/piece-001.sgp: ok
frost/usb-1/piece-005.sgp: ok
frost/usb-1/piece-009.sgp: ok
frost/usb-1/piece-013.sgp: ok
frost/usb-2/piece-002.sgp: ok
frost/usb-2/piece-006.sgp: ok
frost/usb-2/piece-010.sgp: ok
frost/usb-2/piece-014.sgp: ok
frost/usb-3/piece-003.sgp: ok
frost/usb-3/piece-007.sgp: ok
frost/usb-3/piece-011.sgp: ok
frost/usb-3/piece-015.sgp: ok
scrub: 0 Sigils, 16 pieces, 0 repaired, 0 uncorrectable, 16 clean
```

`unseal` also works directly on a damaged file while enough pieces are live.
When `live < need`, `unseal` and `open` tell repairable bit rot (exit 5, pointing to
`sigil mend` and `sigil unseal --repair`) from unrecoverable loss (exit 2), and list only the
next steps that exist for that archive (for a partly damaged Tome: `sigil unseal --only
<path>` and the names of the undamaged files). Other errors (a missing file, an output that
already exists, Ctrl-C) keep their own message and exit code:

```
$ sigil unseal -o out.jpg dead.sg1
Cannot open dead.sg1: NOT recoverable (live=4/16 need=12): too damaged to restore from this copy alone

What you can try:
  - If you have another copy (backup, cloud, USB stick), combine them: sigil mend dead.sg1 <other-copy.sg1>
  - If you kept .sgp pieces or Channel mana for it, rebuild from them: sigil gather <folder> -o <rebuilt.sg1>
  - If it is on Frost Rune drives, rebuild from them: sigil frost mend <frost-folder> -o <rebuilt.sg1>
  - If it is kept in a Vault, restore an earlier version: sigil vault versions <vault>, then sigil vault restore --version <N> <vault>
```

### Combined repair (default for files and folder bodies of 1 MiB or more)

`sigil seal FILE` protects a single file of 1 MiB (1,048,576 bytes) or more with combined
repair: a small code inside every 512-byte block fixes scattered bit rot in place, and repair
data spread across the whole file rebuilds lost sectors, bursts and a cut-off end. The stored
file is no larger than the standard layout's for the same file and options, and within 512
bytes of it (tests at 1 MiB, 3,000,000 bytes and two parts; Reflection and Seal; plain and
encrypted). The one exception is data that compresses to a few KB: the head copies add a fixed
32 KiB, so such a file is stored larger (about 25 KB larger in the measured case, a 3,000,000-byte repetitive text). `unseal`, `verify`, `scry` and `mend` use it on
their own; `mend` tries each layer in turn and keeps the file's repair when it writes the
repaired copy. **Format change for folders:** `sigil seal FOLDER` wraps the folder body in the same combined
repair by default when that body is 1 MiB or more, encrypted or not. Builds from before this
change refuse such folders with an error and write nothing; use `--standard-repair` to write a
folder for those builds. This build still reads and mends every earlier folder layout. Smaller
files and smaller folder bodies keep the standard layout, and so does any seal given
an option combined repair does not take (such as `--cross-chunk-repair` or `--mode glyph`).
Mending a healthy 4 GiB file took 169 s, against 27 s for the standard layout (one run on
random data), because the mended pack is wrapped again.

```
$ sigil seal -o film.sg1 film.mp4          # 1 MiB or more: combined repair
$ sigil seal --standard-repair -o film.sg1 film.mp4   # the standard layout instead
```

An existing large-file work pack (`SGWK`, from `--standard-repair` of a file larger than
one part) can be wrapped in combined repair later, without a key or passphrase:
`sigil upgrade pack.sg1 --repair combined` writes `pack.sg1.upgraded.sg1` and leaves
`pack.sg1` as it was (`cli_upgrade::plain_sgwk_upgrades_to_combined_with_matching_payload`,
`cli_upgrade::encrypted_sgwk_upgrades_without_a_key`). A classic single `SGIL` seal is
refused (`cli_upgrade::classic_single_sgil_seals_are_refused`).

Measured on a 16 MiB random file, 200 seeded trials per damage, against the standard layout
at the same stored size (failures out of 200): 10% / 15% / 20% of 512-byte sectors lost:
0 / 0 / 0 against 200 / 200 / 200; bit flips at 1 in 1,000: 0 against 200; a 10% burst: 0
against 186. No trial of any method gave wrong output. Where it stops (23% sector loss, a 25%
burst, 1.4 in 1,000 flipped bits) and the full tables: [docs/COMBINED-REPAIR.md](docs/COMBINED-REPAIR.md).
Builds from before this change (such as the v0.9.0 release) write nothing for these files.
They read the marker as a Tome whose version they do not know and say it was made by a newer
sigil (`unknown Tome version 87`), not `NOT recoverable`. Seal with `--standard-repair` for a
reader on such a build.

### Cross-chunk repair for large files (opt-in)

A file larger than one part (4 MiB by default) is stored as a row of parts, and by default
each part can only be repaired from its own spare bytes. `sigil seal --cross-chunk-repair FILE`
spends the same bytes on repair data that reaches across all parts instead, stored inside the
same `.sg1`. The stored file is never larger than the default seal (for example 50,547,712
against 50,702,692 bytes for a 38,000,000-byte file in Reflection mode). `unseal`, `mend`,
`scry` and `verify` use it automatically, and `mend` writes the file back exactly as sealed:

```
$ sigil seal --cross-chunk-repair -o film.sg1 film.mp4
$ sigil scry film.sg1
SIGIL · Reflection                           ✔ label checks out
───────────────────────────────────────────────────────────────
lock     none

file     film.mp4 · 10 parts                           38.2 MiB
repair   cross-chunk · 104 needed · 32 spare per group of slices
$ sigil mend torn.sg1        # 10% of the file overwritten
mended large-file Sigil torn.sg1 → torn.mended.sg1 (cross-chunk repair rebuilt 10398 damaged 512-byte blocks; 10 parts verified, part list ok)
```

Measured on a 38 MB random file, a 4.4 MB MP3 and a 39 MB MP4 in both modes, against RAR 7.12
recovery records and PAR2 0.8.1 using the same number of stored bytes (up to 4 seeds per
damage): exact repairs in 570 of 576 trials, against 406 for the default layout, 473 for PAR2
(best of three block counts) and 316 for RAR, with no wrong output from any tool. Heavier damage
(2–5% of bytes flipped, one 25–30% burst): 84 of 120, against 7, 36 and 25.
On a 1.5 GB random file (Reflection), a 5% and a 20% burst were repaired exactly and `mend` gave
back the sealed file byte for byte, with peak memory under 50 MiB (memory does not grow with
the file); after a burst, repair needs free space in the temporary folder about the size of the
file.
It is off by default (a file of 1 MiB or more gets combined repair, above). Builds without it (such as the v0.9.0 release)
refuse these files and write nothing. Limits: Reflection mode cannot rebuild one loss larger
than about a quarter of the file (Seal mode, at its larger size, can); folders and files of one
part are refused. Method, all tables and limits:
[docs/CROSS-CHUNK-REPAIR.md](docs/CROSS-CHUNK-REPAIR.md).

### Exit codes

Every command ends with one of these codes, so scripts and scheduled jobs can tell what
happened (source: `HintedError` / `classify_exit` in `crate/sigil/src/main.rs`; scrub and
detect reports in `scrub.rs` / `doctor.rs`):

| Code | Meaning | Examples |
|---:|---|---|
| 0 | Done; or checked and fine | `seal`, `unseal`, `mend` succeeded; `scry` / `verify` ok (also when `needs repair` is printed and `live >= need`); `mend --scan` ran (including "probably too damaged"; exit 2 only when the companion vow cannot be recovered) |
| 1 | Error, or a key problem | wrong or missing passphrase or identity (`Wrong passphrase or key — this Sigil Archive is Warded`); `--ward-file` wrong/missing; unreadable input; `detect` warnings |
| 2 | Not recoverable / too damaged (nothing written), or a usage error | `scry` / `verify` `NOT recoverable`; `mend` could not repair; `unseal` / `open` on an unrecoverable archive; `gather` / `frost mend` short on pieces or mana; a plain Tome whose folder list is damaged (`folder list damaged: …`) or whose first bytes are damaged (`Tome head damaged`); `detect --scrub` found an uncorrectable Sigil; a refused option such as `--pass VALUE` |
| 3 | Nothing could be checked | `detect --scrub` on Frost Rune pieces or a folder with no `.sg1`; `boot` found no Sigil |
| 4 | Repair skipped, nothing written | `mend --max-secs` estimate too long; "no" at the `Keep going?` question; unattended repair estimated over 15 minutes |
| 5 | Damaged, will not open as-is, and `sigil mend` repairs it (checked: the repair ran in memory and passed the full check) | `scry` / `verify` / `unseal` / `open` when `live < need` (e.g. scattered bit rot) |
| 6 | Damaged, will not open as-is; whether `sigil mend` can repair it was not found out (the repair check ran out of time, was turned off, or the seal is over 32 MiB) | same commands; run `sigil mend` to find out |
| 7 | Partly saved: some files were written, but at least one was lost, written under another name, or not tried because a limit stopped the run; or, with `--mine`, at least one file is locked to other keys | `unseal --salvage` (see its report file), `unseal --mine` (locked files listed on stderr) |
| 8 | Intact signature, signer not pinned | `verify`, `scry` or `boot mend` without `--signer` |
| 9 | Signed by a different key | `verify`, `scry` or `boot mend`: the signature does not match `--signer` |
| 10 | Required signature missing | `verify`, `scry` or `boot mend`: `--signer` was given but there is no `.sig` |
| 11 | Boot signature or signer key invalid | `boot mend`: the `.sig` is invalid or unreadable, or the `--signer` value cannot be read |
| 130 | Stopped with Ctrl-C, nothing written (`unseal --salvage`: files already saved stay, each one checked) | `mend` stopped safely |

A failed `mend` leaves the damaged file exactly as it was and writes no output file.
With `--json`, a failure line keeps its fields (`ok`, `cmd`, `exit`, `error`, …) and may add
an optional `hints` array holding the same "What you can try" lines.
Exit codes changed in this release; see [CHANGELOG.md](CHANGELOG.md#breaking-changes).

### Encryption with a passphrase

The passphrase never goes on the command line (`--pass VALUE` is refused): put it in
a file only you can read, or type it with `--pass -`.

```
$ printf '%s\n' 'correct horse' > pw.txt && chmod 600 pw.txt
$ sigil seal --pass-file pw.txt -o secret.sg1 photo.jpg
$ sigil unseal -o out.jpg secret.sg1 < /dev/null
passphrase or --identity required — this Sigil Archive is Warded
$ sigil unseal --pass-file wrong.txt -o out.jpg secret.sg1
Wrong passphrase or key — this Sigil Archive is Warded (the passphrase or --identity given did not unlock it)
$ sigil unseal --pass-file pw.txt -o out.jpg secret.sg1
de-scribed 3000000 bytes → out.jpg
```

Encryption is AES-256-GCM. To type the passphrase without it showing (and
without it landing in shell history), use `--pass -`; `seal` asks twice:

```
$ sigil seal --pass - -o secret.sg1 photo.jpg
Passphrase:
Same passphrase again:
inscribed 3000000 bytes → secret.sg1
$ sigil unseal -o out.jpg secret.sg1
Passphrase:
de-scribed 3000000 bytes → out.jpg
```

`unseal` of an encrypted file with no key asks on its own when run in a
terminal. An empty passphrase (`--pass ""`) is refused everywhere. The Rust
library does the same: passing `Some("")` to `seal`, `unseal`, folder or
large-file pack functions is an error, never "no passphrase" (pass `None` for an
unencrypted file). In plain words: an empty password is treated as a mistake, so
it can never quietly open or write a file without protection.

A password made only of spaces (or tabs) counts as empty too: refused when sealing
and when opening. Spaces *around* a real password are kept exactly as typed on new
files (` pw ` and `pw` are different passwords). Very old Ward-locked files always
ignored surrounding spaces, and still do, so they keep opening. If you ever sealed a
file with a spaces-only password on an older Sigil, open it with that older version
and seal it again with a real password.

For scripts, put the passphrase in a file only you can read and use
`--pass-file` (accepted everywhere `--pass` is; `log compact` also has
`--seal-pass-file`):

```
$ printf '%s\n' 'correct horse' > ~/.sigil-pass && chmod 600 ~/.sigil-pass
$ sigil seal --pass-file ~/.sigil-pass -o secret.sg1 photo.jpg
$ sigil unseal --pass-file ~/.sigil-pass -o out.jpg secret.sg1
```

Sigil uses the file's first line (a trailing newline or CRLF is dropped) and
refuses, writing nothing, if the file is missing, empty, or readable or writable
by other users (`chmod 600` fixes that). A pipe works too:
`--pass-file <(pass show sigil)` or `--pass-file /dev/stdin`.
`--pass VALUE` is refused (nothing is read or written; the error does not repeat
the value): while `sigil` runs, any program on the computer can see the command
line (`ps`), and your shell may save it in history. See "Passphrases in scripts" in [docs/START.md](docs/START.md). Other key options (`--to` a
public key, `--identity`, `--talisman` key file, passkeys) are described in
`sigil seal --help` and [docs/START.md](docs/START.md); they are not shown here.

Your identity key can be locked with a passphrase (Argon2id + AES-256-GCM; the plain secret
is never written to disk):

```
$ sigil keygen --pass - -o me.sgk
Passphrase:
Same passphrase again:
identity → me.sgk  (passphrase-protected)  x25519 …
public → me.sgk.pub  (encrypt-to: --to me.sgk.pub)
attest seed is inside .sgk; sign with --key me.sgk
keep the passphrase safe: without it this identity cannot be opened (there is no reset)
$ sigil unseal --identity me.sgk -o out.jpg secret.sg1        # asks for it (hidden)
$ sigil unseal --identity me.sgk --identity-pass-file ~/.id-pass -o out.jpg secret.sg1
```

`--identity-pass-file PATH` follows the `--pass-file` rules and works wherever an identity is
opened. `sigil identity protect --pass - me.sgk --in-place` locks an existing plain identity.
Details and file layout: [docs/PASSPHRASE-IDENTITY.md](docs/PASSPHRASE-IDENTITY.md).

### Split a key into shares (keysplit)

`sigil keysplit KEYFILE --need 3 --of 5` writes 5 share files; any 3 rebuild the key with
`sigil keyjoin SHARE SHARE SHARE -o KEYFILE`, and 2 or fewer reveal nothing about it. It works
on any key file up to 4096 bytes (an identity `.sgk`, a passphrase file, a raw key), up to 16
shares. Shares and the rebuilt key are written owner-only and never printed. Too few shares,
the same share twice, shares of different splits, a damaged share and a forged one are refused
and nothing is written. Shamir secret sharing over GF(256); see
[docs/KEY-SPLIT.md](docs/KEY-SPLIT.md) for how, the tests and the limits. The command names
are working names.

### Private labels

Encrypted single files are written with a private label (header v3): the file
name, size and entropy are stored inside the encryption, and the outer
"true-name" slot holds a keyed HMAC-SHA256 fingerprint instead of the
plaintext SHA-256:

```
$ sigil scry secret.sg1
ok  v3  live=16/16 need=12 merkle=closed keystone=intact label=private (name, size and fingerprint inside the lock)
```

Repair and checking still work without the key. Ciphertext length is still
visible. Details: [docs/PRIVATE-LABEL.md](docs/PRIVATE-LABEL.md).

### Tomes

```
$ sigil seal -o album.sg1 album
folder 2 files, 4 bytes → album.sg1
$ sigil scry album.sg1
folder  files=2 dirs=1
dir   sub/
file  a.txt  2 bytes
file  sub/b.txt  2 bytes
$ sigil unseal -o album-out album.sg1
de-scribed 2 files → album-out
$ sigil unseal --only sub/b.txt -o just-b album.sg1
de-scribed 1 file → just-b
```

A Tome keeps regular files, empty folders and file details. **File details** are each
file's permissions and modified time, and each empty folder's name, permissions and
modified time: a few bytes per file (under 0.1% of the Tome size on test folders), kept by
default. Add `--no-file-details` to leave them out.

These are left out, and every one is listed on stderr when the Tome is made (the summary
line counts them; `--json` adds `"not_packed": N`): names starting with `.` (files and
whole folders: a dot-folder is not entered), special files (named pipes, sockets,
devices) and links whose target is missing. Links to files and folders are followed. The
Tome is still written and the exit code is 0, as before. Add `--fail-on-skip` to refuse
instead: the paths are listed, nothing is written, and the exit code is 1.

Dotfiles are left out by default because folders often hold secrets nobody meant to
share (`.env`, `.ssh/`, `.git/` with its history), and a Tome that has been sent cannot be
taken back. A missing dotfile is listed and can be added later. Add `--dotfiles` to pack
them.

To leave other files and folders out of a Tome, pass `--exclude PATTERN` (repeatable) or
put one pattern per line in a `.sigilignore` file at the top of the folder. The pattern
language is the same as `sigil log add --exclude`: `*` `?` `[a-z]` stay inside one folder,
`**` crosses folders, a name without `/` matches at any depth, a `/` anchors at the folder
being packed, and a trailing `/` means folders only (`target/`, `node_modules/`). A leading
`./` is ignored (`--exclude ./notes.tmp` matches `notes.tmp`). A matching
folder is skipped with everything under it and is not entered
(`excluded_directory_is_not_entered`). `#` starts a comment; blank lines are ignored; CRLF
line endings are accepted (`sigilignore_comments_blanks_crlf_and_directory_rules`). A UTF-8
BOMs at the start of `.sigilignore` are ignored, so a file saved by Windows Notepad still
applies its first rule.
`.sigilignore` is read by default when the file is present; `--no-ignore-file` turns that
off (`no_ignore_file_keeps_sigilignore_patterns_from_applying`). A bad pattern, a leading
`!`, or a `.sigilignore` that is not a regular file refuses the run and writes nothing
(`bad_patterns_and_unreadable_ignore_file_write_nothing`). Intentional excludes are listed
on stderr and do not trip `--fail-on-skip`
(`flags_are_folder_only_and_fail_on_skip_ignores_intentional_excludes`). Without
`--dotfiles`, `.sigilignore` itself stays out of the Tome as a hidden file; with
`--dotfiles` it is packed unless a pattern matches it
(`dotfiles_packs_sigilignore_unless_a_pattern_matches_it`). Nested `.sigilignore` files
are not read. Re-include (`!pattern`) is not supported. A folder with neither `--exclude`
nor `.sigilignore` packs as before (`no_exclude_and_no_sigilignore_packs_as_before`).
Unseal restores every kept file byte-exact (`round_trip_unseal_is_byte_exact_for_kept_files`).
If every file is excluded, Inscribe reports the existing empty-folder error
(`all_files_excluded_is_the_existing_empty_folder_error`). Vault folder commits do not
read `.sigilignore`.

```
$ sigil seal -o album.sg1 album --exclude '*.tmp' --exclude target/
left out 2 paths matching --exclude / .sigilignore:
  excluded       notes.tmp  (*.tmp from --exclude)
  excluded       target/  (target/ from --exclude)
folder 2 files, 4 bytes → album.sg1
```

```
$ sigil seal -o album.sg1 album
WARNING: 1 path(s) in album are not packed into the Tome (1 hidden file):
  hidden file    .env
  (dotfiles are left out by default; add --dotfiles to pack them)
  (add --fail-on-skip to refuse instead of packing without them)
folder 3 files, 14 bytes → album.sg1 (1 not packed: listed on stderr)
$ sigil seal --dotfiles -o album.sg1 album
folder 4 files, 18 bytes → album.sg1
```

When a Tome with file details is opened, permissions and modified times are put back, and
empty folders are created. Restoring is careful by default:

- Set-user-ID, set-group-ID and sticky bits are never restored, and permissions are
  limited by your umask, as for any file you create. A file stored as private (`600`) is
  given that mode before it gets its final name, so it is never readable by others, even
  for a moment. `sigil unseal --exact-modes` restores the stored bits exactly (all of
  them, umask ignored); use it only for a Tome you trust.
- Names with `..`, absolute names and names starting with `/` or `\` are refused, and
  nothing is written through a link inside the output folder: a hostile Tome cannot place
  files outside it.
- A folder that already existed keeps its own permissions; only folders the restore
  created get the stored ones.
- On Windows only the modified time is restored (Windows has no Unix permission bits).
- `sigil mount --export-dir` gives exported files their stored permission bits (never
  set-ID, sticky or world-write) and times and creates the empty folders, so an export
  re-sealed unchanged with `vault commit --from-export` makes no new version.
- A Tome without file details (made by an older build or with `--no-file-details`)
  restores as before; a note says how many executable files will come back without
  their executable bit when it is made.

A member larger than `--chunk` is stored as a large-file pack inside the Tome; `scry`
and `path` list it as `file`, like any other. Only a member whose name ends in `.sg1` or
`.sgwk` is listed as `nest`.

The list of file names and sizes is kept inside the Tome's repair data (Tome v4 with file
details, the default for new Tomes, or v3 without them), so `mend` repairs damage to it and a list that cannot be repaired is
refused, never read as different names. Without a Ward this guards against accidental
damage only, not against someone editing the file on purpose. Tomes made by earlier
versions open as before. Older versions of sigil refuse a Tome layout they do not know
with an error and write nothing. `--no-file-details` makes a v3 Tome (v2 when
encrypted), which builds from before file details can read; `--old-tome-layout` makes
one the oldest builds can read (its list has no repair data and it has no file details).
Vault folder versions use the same layouts, and `SIGIL_OLD_TOME_LAYOUT=1` asks any writer
for the oldest one. Layout:
[docs/PRIVATE-LABEL.md](docs/PRIVATE-LABEL.md#protected-plain-tomes-sgdr-v3) and
[file details](docs/PRIVATE-LABEL.md#file-details-tome-v4-and-v5).

An **encrypted** Tome (`--pass` or `--to`) hides its file names, folder
layout and per-file sizes. There is no flag for this; it is always on. Without the
key, `scry` shows only how many files there are and whether the pack is healthy:

```
$ sigil seal --pass-file pw.txt -o secret-album.sg1 album
folder 2 files, 4 bytes → secret-album.sg1
$ sigil scry secret-album.sg1
folder  2 files (names hidden)
body  ok  v3  live=16/16 need=12 merkle=closed keystone=intact label=private (name, size and fingerprint inside the lock)
$ sigil scry --pass-file pw.txt secret-album.sg1
folder  files=2 dirs=1
dir   sub/
file  a.txt
file  sub/b.txt
$ sigil unseal --pass-file pw.txt --only sub/b.txt -o just-b secret-album.sg1
de-scribed 1 file → just-b
```

Per-file Ward passphrases (`--ward-file PATH=PWFILE`) lock single files inside the pack, on
top of the folder key. A ward needs `--pass` or `--to` as well, so the names stay
hidden; to open, give both:

```
$ printf '%s\n' room-key > room.txt && chmod 600 room.txt
$ sigil seal --pass-file pw.txt --ward-file sub/b.txt=room.txt -o secret-album.sg1 album
folder 2 files, 4 bytes → secret-album.sg1
$ sigil unseal --pass-file pw.txt --ward-file sub/b.txt=room.txt -o album-out secret-album.sg1
de-scribed 2 files → album-out
$ sigil seal --ward-file sub/b.txt=room.txt -o w.sg1 album
a Tome locked only with --ward would show every file name and size to anyone: add --pass (or --to) to hide them (the wards still lock their files), or add --ward-names-visible to accept visible names
```

`--ward-names-visible` is the opt-in for a ward-only pack (the old layout): it
warns, then writes a pack whose names, sizes and unwarded files anyone can read;
only the warded files' contents are locked. `vault track` refuses ward-only folder
vaults the same way. Ward-only packs made before this change still open.

A Ward passphrase typed as `--ward PATH=PASSWORD` would show in the process list and
your shell history, so Sigil **refuses** it (nothing is read or written, and the error
does not repeat it), like a literal `--pass VALUE`. Keep it off the command line with
`--ward-file PATH=PWFILE` (same rules as `--pass-file`: the first line of a file only
you can read) or `--ward PATH=-` (type it, hidden; asked twice when sealing). Both
work everywhere `--ward` does; `--ward PATH=-` needs a terminal and never reads piped
input. Giving one path two Ward passphrases is refused.

```
$ sigil seal --pass-file ~/.sigil-pass --ward-file sub/b.txt=$HOME/.room-pass -o secret-album.sg1 album
folder 2 files, 4 bytes → secret-album.sg1
```

`mend`, `scry`, `verify` and `detect` still work without the key. Encrypted
Tomes written before this change still open (and still show their names);
seal the folder again to hide them. Details: "Tomes" in
[docs/PRIVATE-LABEL.md](docs/PRIVATE-LABEL.md).

Different keys can read different files of one Tome. `--to` (or `--pass`) opens every
file; `--for PATH=KEY` gives a key the files under one path only. `unseal --mine` writes
the files your key opens and lists the rest as locked (exit 7). Without `--mine`, a key
that cannot open every file writes nothing. Read access cannot be taken back from copies
already opened. Roles, tests and limits: [docs/PER-FILE-READERS.md](docs/PER-FILE-READERS.md).

```
$ sigil seal album --to me.pub --for photos/=sam.pub
$ sigil unseal album.sg1 --identity sam.sgk --mine -o shared
```

Inside a folder vault with write rights, an admin gives a key a path with
`sigil vault access DIR --add-reader PATH=KEY`; versions committed after that open for it
with `sigil vault restore DIR --mine -o OUT --identity KEY.sgk`.

### Segment log (append-only backups)

A log is a Codex (`name.sigil/` folder) of sealed segments chained by a hash INDEX.
`log add` backs up a folder, sealing each new or changed file as a segment;
unchanged files are skipped and deleted files are reported, never removed.

```
$ sigil log init backup
log backup.sigil  created (unsigned: ...)
$ sigil log add backup proj --exclude build/
  + .sigilignore  13 bytes  new → segment 1
  + src/main.c  2 bytes  new → segment 2
  x build/  excluded by "build/" (--exclude)
  x notes.tmp  excluded by "*.tmp" (.sigilignore line 2)
log add backup.sigil from proj: added 2, changed 0, unchanged 0, missing 0, skipped-special 0, excluded 2 ...
$ sigil log add backup proj --exclude build/
log add backup.sigil from proj: added 0, ... unchanged 2, ... (nothing to do: log unchanged)
$ sigil log add backup proj --exclude build/ --cache   # opt-in: skip re-hashing files whose size+times are unchanged
$ sigil log verify backup
result: healthy
```

- `--exclude PATTERN` (repeatable): `*`, `?`, `[a-z]` stay in one folder, `**` crosses
  folders, a name without `/` matches at any depth, a leading `/` anchors at the
  folder root, a trailing `/` means folders only, a leading `./` is ignored.
- `DIR/.sigilignore`: same patterns, one per line, `#` comments. UTF-8 BOMs at the
  start of the file are ignored. Here it held `*.tmp`.
- `--no-ignore-file`: ignore `.sigilignore`; only `--exclude` applies
  (with it, `notes.tmp` showed up as new).
- `--dry-run`: show what would happen, write nothing.

`log ls`, `log read`, `log prove`, `log tombstone`, `log compact` and more:
`sigil log --help` and [docs/SEGMENT-LOG.md](docs/SEGMENT-LOG.md).

**See what a log holds at a glance** (`log ls --pretty`, also `sigil path LOG --pretty`):
identity, condition, extent, live files by folder (big folders on one line), current root.
The default condition is a fast check (INDEX chain, signed HEAD, every segment file present;
no segment bytes read) and the page says so; `--deep` runs the full `log verify`.

```
$ sigil log ls backup --pretty --exclude .tools-venv/
  /home/me/backup.sigil
  ──────────────────────────────────────────────────────────────────────────
  LOG       backup.sigil
  FORMAT    segment log, format 1
  SIGNED    yes, by key b9d4186edf156b96
  STATUS    healthy
            fast check: chain, HEAD, 6,765 segments present
            deep check NOT run (add --deep, or sigil log verify)
  FILES     4,240 live files · 0 tombstoned · 2,423 excluded-kept
  ...
  posts/                                              3,952 files  12.1 GiB
  ROOT      fed422e8ae762c028bc2c95fa6870bc907766799200a1908f7dae743a19c8d25
$ sigil log ls backup --pretty --expand posts --recent 5   # list one folder; newest 5 files
$ sigil log read backup --name posts/photo.jpg -o photo.jpg  # one file by its stored name
```

`--exclude` counts live files that `log add --exclude` would keep without updating
("excluded-kept"). `log read --name` takes the path inside the backed-up folder (or a bare
file name when only one folder has it) and reads its newest live version; an unknown,
ambiguous or deleted name is refused. Color only on a terminal; `NO_COLOR` turns it off,
`SIGIL_ASCII=1` gives plain ASCII rules.

`log verify` checks a big segment without copying it into memory (it is memory-mapped, and the
redundancy check runs a megabyte at a time): private memory stays a few MiB whatever the
segment size. Measured numbers: [docs/SEGMENT-LOG.md](docs/SEGMENT-LOG.md#verify-memory).
The log INDEX records each entry's path, size and SHA-256. A log created with
no key (as above) keeps them in the clear, and `log init` says so.

**Private INDEX (default with a key).** Create the log with `--pass` and/or
`--to` and those three are sealed (AES-256-GCM) under an index key wrapped to
them; no extra flag is needed. Every segment must then be encrypted. Without the
key, `log ls` shows `sealed`:

```
$ sigil log init photos --identity me.sgk --to me.pub
$ sigil log add photos Photos --to me.pub --identity me.sgk
  + 2024/beach.jpg  3 bytes  new → segment 1
$ sigil log ls photos
  1    2026-10-22T13:14:30Z  sealed      sealed             ok
$ sigil log ls photos --identity me.sgk
  1    2026-10-22T13:14:30Z  3           98ea6e4f216f2fb4…  ok  2024/beach.jpg
$ sigil log prove photos --seq 1 --identity me.sgk -o beach.proof
$ sigil log check-proof beach.proof --file Photos/2024/beach.jpg --signer me.pub
  file matches the entry's bytes (SHA-256 and size)
$ sigil log prove photos --path 2024/beach.jpg --identity me.sgk -o beach.proof   # or by path
$ sigil log check-proof beach.proof --path 2024/beach.jpg --signer me.pub
```

Get a file or a whole folder back by its path (checked, never overwrites):

```
$ sigil log restore photos 2024 -o Photos-2024 --identity me.sgk
  + beach.jpg  3 bytes  (segment 1)
log restore: 1 file(s), 3 byte(s) → Photos-2024
$ sigil log restore photos 2024 --at 2026-10-01 -o Photos-Oct1 --identity me.sgk   # as it was then
```

Change who can open a key-wrapped log (segment keys or private INDEX) without
re-sealing anything:

```
$ sigil log rewrap photos --identity me.sgk --add-to partner.pub
log rewrap photos.sigil: the index key
```

Roll daily logs up into a signed monthly card (and cards into a yearly card),
then check any level against its children:

```
$ sigil log card day-01 day-02 --name 2026-10 --identity me.sgk -o 2026-10.card
$ sigil log check-card 2026-10.card --child day-01 --child day-02 --all --signer me.pub
card OK: 2026-10 (2 children) root …, signed by …
$ sigil log card-prove 2026-10.card 2 -o day02.cardproof     # receipt for one child only
$ sigil log check-card-child day02.cardproof --signer me.pub --child day-02
$ sigil log check-card-consistency 2026-10.v1.card 2026-10.card --child day-01   # v2 extends v1
```

Later, prove that an anchor you pinned (`SEQ:ROOT` from `log ls`) is a prefix of
today's log, checkable without the INDEX:

```
$ sigil log prove-consistency photos 1:<ROOT> -o since1.proof
$ sigil log check-consistency since1.proof --old 1:<ROOT> --signer me.pub
consistency proof OK: 1:… is a prefix of 4:…
```

`sigil mount photos mnt --identity me.sgk` (or `--export-dir DIR`) shows one
file per live segment; without the key the mount is refused.

Keyless `log verify`, `mend` and `gc` still work. Entry count, times and
on-disk segment sizes stay visible. `--private-index` is still accepted.
`--public-index` opts out (names, sizes and hashes in the clear) and prints a
warning. Logs created before this change keep the INDEX they were made with; `sigil log privatize OLD NEW --pass-file pw.txt` copies one into a new private log (the old folder and its backups still show the names until you delete them). Details: "Private INDEX" in
[docs/SEGMENT-LOG.md](docs/SEGMENT-LOG.md).

A log that has grown large can be rolled over into a new epoch:
`sigil log epoch events events-2027 --identity me.sgk` closes `events` at its
HEAD, signs a card over it, and starts `events-2027` with a first line that
names the old log and copies the live data across. `sigil log check-epoch
events-2027 --archive events` checks the link. The old log is only read and
stays as the archive (sigil never deletes it); restoring a version from before
the cut needs it. Details: "Epoch rollover" in
[docs/SEGMENT-LOG.md](docs/SEGMENT-LOG.md).

### Other commands

**Channel** (`sigil deluge --channel`; old `--fountain` still accepted) pours a Sigil out as
**mana**: `.mana` files (`mana-<block>-<id>.mana`, RaptorQ codec) with random symbol IDs, so
several people can rain the same file into one folder without coordinating
(`--sequential` = the old 0, 1, 2, ... order). `--extra N` is a target, not an
increment: running deluge again into the same folder tops it up to N spare packets
beyond what the file needs (only valid packets of that file count; damaged, forged or
other files' packets are reported and left alone), and writes nothing if it is already
there. `--loss P` (for example `--loss 10%`) replaces `--extra`: Sigil works out
how many spare packets to send so the chance the far side cannot rebuild without a
resend is at most 1 in 10 000, assuming each packet is lost independently (no long
outages); the math and its limits are in `crate/sigil/src/fountain_loss.rs`. With neither
`--loss` nor `--extra`, Channel plans for 10% loss, and every run prints how much loss its
spare packets survive (`50 spare packets beyond the 245 needed (20.4% extra): survives
losing about 10.0% of the packets on the way`). `sigil gather` skips damaged or
stray packet files and, when short, says `have 4 of 10 needed, need 6 more`
([docs/FOUNTAIN-v2.md](docs/FOUNTAIN-v2.md)).

On a slow or one-way link the receiver can ask for just what is missing:
`sigil gather --report rx/` prints one short line (`SGNAK1 <id> <blocks> <have>/<need>
<list>`, under 1 KiB even for 100 blocks). Send that line back; the sender runs
`sigil deluge --channel --answer "<line>" -o out/ file.sg1`, which writes exactly the
missing number of fresh packets per block. A report for a different file is refused.
RaptorQ occasionally needs one or two packets beyond the exact count; report again if so.
The numbered-piece options `--from`, `--only-rain` and `--watch` do not apply to a channel and
are refused with `--channel` (they used to be silently ignored); use `--report` / `--answer` instead.
If the Sigil is not locked, `deluge` and `deluge --channel` still write the pieces or packets,
then warn on stderr (with `--json`, `"locked":false` and the same `"warning"` text): anyone holding
one piece, or some packets, can read parts of the file and see its name.

**`gather --partial` (for scripts).** If there are not enough packets yet, gather still
fails (exit 2) and still writes **no** Sigil — it never leaves a pretend-complete archive.
With `--partial` it also writes `OUT.partial.json` (or, with `--json`, one JSON line on
stdout) saying how far it got: `packets_accepted`, `packets_needed`, `packets_more`,
damaged and foreign packet files (never counted as progress), the `--report` line and
the reason. When there are enough packets, `--partial` changes nothing.

**Shared-file vaults.** `sigil vault track --shared FOLDER` starts a folder vault that
stores each distinct file once and shares it between versions, instead of a whole Tome
per version. On a measured 8-version history it was 83.5% smaller. Each stored file gets
one extra repair piece (for example 12 of 17), because one damaged copy would affect every version
that uses it. `sigil vault export -o FILE.sg1 FOLDER` writes any version, in either
layout, as a standalone Tome. It is opt-in and unlocked only for now; existing vaults are
unchanged. Details and limits: [docs/SHARED-VAULT.md](docs/SHARED-VAULT.md).

**Write rights.** `sigil vault access FOLDER --start --identity me.sgk` lets only named keys
add versions to a vault: `--add-writer KEY.pub` (signed by an admin), then
`sigil vault commit FOLDER --identity WRITER.sgk`. A key that is not a writer is refused
before anything is written, and every reader refuses a version not signed by a writer.
In a folder vault, `--limit-writer PATH=KEY` lets a writer change only the files under
`PATH`: its commit is refused if anything outside was added, deleted, renamed or changed.
It does not limit reading, and cutting versions off the end is caught only with
`--pin HEAD`. Opt-in. Details and limits:
[docs/ACCESS-RIGHTS.md](docs/ACCESS-RIGHTS.md).

`sigil --help` lists the rest (pieces/`deluge`/`gather`, `dispatch`, `boot` for
live USBs, `vault`, `mount`, `frost`, `sign`, `import-pgp`, ...). They are not
covered by the examples here; see [docs/START.md](docs/START.md) and
[crate/sigil/README.md](crate/sigil/README.md). Like `seal` and `unseal`, `sign`,
`scatter`, `deluge` and `seal --pieces` never replace a file that is already there with
other contents (another key's `.sig`, another Sigil's pieces or star files) unless you add
`--force`; writing the same bytes again is fine.

## Play a sealed film or song (`sigil show`)

`sigil show film.sg1 --plex ~/Media/Movies` serves ONE sealed file over plain HTTP at
`http://127.0.0.1:7845/play` and writes `Film.strm` (a one-line file with that URL) into
your library folder.

- **Works with anything that plays a URL and seeks with HTTP Range:** Plex and
  Jellyfin (and Kodi/Emby) through the `.strm`, VLC "Open Network Stream", mpv, a browser.
  There is no codec plugin — the player just sees an ordinary web video.
- **Want it in every app (Finder, Explorer, editors)?** Use `sigil mount` (FUSE) instead.
- **Large-file packs** unlock only the 4 MiB slices the player reads (seeking jumps
  straight there; at most 8 slices are kept in RAM). A plain small `.sg1` is unsealed
  once to a temp file, deleted after `--idle` seconds of no reads.
- Several connections at once are fine (players probe, play and seek in parallel).
  Seeking near the end (`Range: bytes=-N`) works.
- If part of a large pack is not copied yet, the player gets "416" with
  `X-Sigil: overture-incomplete` instead of wrong bytes.
- Tomes and constellations are refused: `show` plays one file.
- Local only by default (`--bind 127.0.0.1:7845`). If the player is on another PC, set
  `--bind 0.0.0.0:7845 --public http://THIS-PC:7845` — anyone on the network who can
  reach that port can then watch it (no password on the HTTP side).

## Scripts and pipes

**Seal straight from a pipe.** Use `-` as the input and Sigil reads stdin:

```sh
pg_dump mydb | sigil seal - --pass-file ~/.sigil-pass -o dump.sg1 --stdin-name mydb.sql
```

- The pipe is copied into a private temp folder next to `-o` (so big dumps take the
  normal large-file path) and that folder is removed when the seal ends.
- **Empty stdin is refused** (exit 1, no Sigil written): if `pg_dump` failed you get an
  error, not an empty backup. A terminal on stdin is refused too.
- Passphrase rules are the same as always: use `--pass-file` or `--to` in scripts
  (stdin is busy carrying the data). `--stdin-name` sets the name stored inside.

**Unseal to stdout.** `sigil unseal dump.sg1 --pass-file ~/.sigil-pass -o - | psql mydb`.
Works for one file (plain `.sg1` or a large-file pack, also with `--star` / `--from-mb` /
`--to-mb`). Not for Tomes or constellations. A large pack streams part by part;
if a later part fails, the exit code is not 0 — treat that output as incomplete.

**`--json`** on `seal`, `unseal`, `verify`, `scry`, `mend`, `scatter`, `gather`, `frost place`,
`frost mend`, `path`, `vault` (all subcommands), `constellation`, `gc`, `tidy`, `sign`, `deluge`,
`keygen`, `seal-folder-names` (and `detect`, which already had it) prints
exactly one JSON line on stdout; the friendly lines move to stderr.

```json
{"ok":true,"cmd":"seal","exit":0,"output":"dump.sg1","output_bytes":12345}
{"ok":false,"cmd":"unseal","exit":1,"error":"..."}
```

`verify --json` adds `"report"` (the normal text) and, with a deep read, `"read_data"`.
`scry --json` adds the same `"report"`. Both (and `constellation scry --json`) also add a structured
`"status"` object (`"schema":1`, additive — `report` stays) built from library data, not
the text: `kind` (`mark` = a single Sigil, `work-pack`, `folder-pack` = a Tome, `constellation`; JSON values are stable), `health`
(`healthy`, `needs-repair`, `not-recoverable`), `reason` (why not recoverable, else null),
`repair` (what needs `sigil mend`, else null). A Sigil adds `version`, `shards` (`live`,
`total`, `need`, `len`), `merkle_closed`, `header_recovered`, `encrypted`, `compressed`,
`private_label`, `orig_len` (null when private); a large-file pack adds `parts` (`total`,
`present`), `chunk_size`, `overture`, `orig_len`; a Tome adds `members` and
`encrypted`; a constellation adds `stars` (`members`, `packed`, `present`, `missing`,
`needs_repair`, `beyond_repair`). A not-recoverable copy is `ok:false`, exit 2, and still
carries `status`. New fields may be added within schema 1; a rename or removal bumps it. `mend --json` adds `"kind"` (`mark`, `folder-pack` = a Tome,
`sealed-folder-pack` = a sealed Tome, `work-pack`) and, for one Sigil (`kind` `mark`), `"live"`, `"n"`, `"need"`, `"merkle"`,
`"soft_salvage"` (counted on the mended copy); a work pack adds `"stars"`, `"facets_checked"`.
`scatter --json` adds `"pieces"`; `frost place --json` adds `"drives"`, `"pieces"`, `"per_drive"`,
`"star"`; both add `"locked"` (true when the archive has a passphrase or encrypt-to lock) and,
when it is `false`, a `"warning"` string (the same text as the stderr warning); `deluge --json`
(including `--channel`) adds the same `"locked"` / `"warning"` fields; `frost mend --json` has `"output"` / `"output_bytes"`. For script stability their
`"cmd"` field still reads `"kit place"` / `"kit mend"` (the deprecated alias names). A copy too damaged to mend is
`"ok":false` with the error, exit 1, and no output file.

More `--json` (same one-line shape): `path --json` adds `"view"` (`trail`, `kind`, `name`,
`nest_payload`, `entries` with `path` / `size` / `nest` / `sha256`; an encrypted pack lists names
only with its key, otherwise `ok:false`; `-o` adds `"output"`; not with `--pretty`; a log,
constellation or vault folder is refused with a pointer to `log ls --json` / `detect --json` /
`vault versions --json`). `vault status --json` adds `"status"` (`drift`, `tip`, live and tip
SHA-256, `tip_size`); `vault versions --json` adds `"chart"` (`versions` with `n`, `seal`,
`sha256`, `size`, `time`; `recipients` is a count). `gc --json` and `tidy --json` add
`"report"` (items / moved files, bytes, `apply` / `dry_run`); `sign --json` adds
`"attestation"` (the `.sig` path). `unseal --salvage --json` prints its report instead
of the plain `ok` line, with the same exit codes (0, 7, 2, 130; `"ok"` is true only for 0):
`"salvage":true`, `"input"`, `"output"` (the folder), `"restored"`, `"renamed"`, `"lost"`,
`"listed"` (the Tome's own count, or null), `"names_checked"`, `"stopped"` (why a limit or
Ctrl-C stopped it, else null), `"not_tried"` / `"not_found"` (listed files with no entry in
`"items"`), `"report"` (the report file), `"notes"`, and `"items"`: one per file with
`"status"` (`restored`, `renamed`, `lost`), `"name"` (the listed name, or null), `"path"`
(where it was written, or null) and, for renamed or lost, `"reason"`. A refusal before it
starts (`-o -`, no `-o`, a non-default `--mds`) is the usual `"ok":false` error line.

Also with `--json`: `constellation add` (`added`, `linked`, `skipped`, `replaced`,
`new_bytes`), `constellation scry` (`report`; not recoverable is `ok:false`, exit 2),
`constellation atlas` (`files`, `output`), `constellation remove` (`dry_run`, `removed` names,
`stars_freed`, `remaining`); `vault track` / `commit` / `restore` (`version`, `size`, `sha256`;
commit adds `skipped`, and `signed_by` / `head` with write rights; restore adds `mended`), `vault access` (`access`: `write_rights`, `writers`, `admins`, `versions`, `entries`, `head`, `pin`, `readers`, `write_limits`), `vault export` (`version`, `size`, `output`), `vault prune` (`kept`, `tip`, `removed`),
`vault remove` (`removed`, `tip`, `remaining`, `dry_run`), `vault recipients` / `retention`
(`ok` only; their text goes to stderr); `deluge` (`output`; not with `--watch`); `keygen`
(`output`, `output_bytes`; never key material); `seal-folder-names` (`output`, `files`,
`out_bytes`). Output of helper programs started with `--rsync` / `--rclone` / `--wormhole` is
not captured and may reach stdout.

`keygen --json` also adds `public` (the `.pub` path), `x25519` (public hex) and `passkey`
(and `passphrase:true` with `--pass` / `--pass-file`).
`identity info --json` adds `kind` plus public `x25519` / `ed25519` hex, or for a
passkey-protected key `kind:"passkey-protected"` and `report` (slots; no wrapped bytes), or for
a passphrase-protected key `kind:"passphrase-protected"`, `report` and the public hex;
`identity protect` / `add-passkey` / `remove-passkey` / `unprotect` and `boot prepare` /
`mend` / `install` print `ok` only. `import-pgp --json` adds `fingerprint`, `encrypt_subkey`,
`user_id`, `key_version`, `public`, `x25519` and `identity` (the written path, or null) — never
secret key bytes. `overture --json` adds `report`; `umount --json` adds `mountpoint`;
`dispatch --json` prints `ok` (helper output is not captured). `mount --json` works only with
`--export-dir` (the FUSE mount blocks until unmounted). No `--json` on `show`, `circle` or
`open`: they are interactive / long-running. `boot` and `dispatch` success paths are not covered
by tests (they need a boot medium and rsync/rclone/wormhole).

**Exit codes** (seal / unseal / verify):

| code | meaning |
|------|---------|
| 0 | it worked / the Sigil is healthy |
| 1 | error or refused (bad key, missing file, empty stdin, wrong option combo) |
| 2 | not recoverable / too damaged to restore, short on pieces/mana, or a deep read found a part that will not open. (Also clap's code for a mistyped command line — check `--json` `ok`.) |
| 3 | no boot Sigil found |
| 4 | `mend`: repair skipped — the estimate was over `--max-secs`, over the 15-minute unattended limit with nobody to ask, or you answered no; nothing written |
| 5 | damaged, repairable with `sigil mend` (cannot open as-is; the repair was checked in memory) |
| 6 | damaged, cannot open as-is; repair not checked (time limit, `SIGIL_SCRY_PROBE_SECS=0`, or over 32 MiB): run `sigil mend` |
| 7 | `unseal --salvage`: partly saved (something lost, renamed or not tried); see the report file |
| 130 | `mend`: stopped with Ctrl-C; nothing written. `unseal --salvage`: stopped; files already saved stay |

`detect` keeps its own documented codes.

**Deep read: `verify --read-data` / `--read-data-subset 10%`.** Plain `verify` is
cheap: it checks structure and repair checksums and needs no key. Add `--read-data` to
open every part all the way back to the original bytes (decrypt + true-name check), or
`--read-data-subset 10%` to open an evenly spaced tenth. The sample moves each day, so
a daily 10% check covers the whole file in about ten days (like restic). Encrypted Sigils
need `--pass-file` / `--identity`. Nothing is written to disk. Pin the sample with
`--subset-offset N`. Works on one `.sg1`, a large-file pack, a Tome or a
constellation (each member's star is a part; a locked card takes the same `--pass-file` /
`--identity`). An atlas bag (`.sga`) is unpacked to a scratch folder and read the same way
(`kind: atlas`). Plain `verify` / `scry` of a bag also unpacks it and checks every star. On a Tome each sampled member is a part; an encrypted pack
needs its key, a member locked with its own `--ward` opens with `--ward-file PATH=PWFILE`
(without it, it fails as a key problem), and a nested Tome is listed under `skipped`, never counted as opened. Each
failure carries a `cause`: `key-needed` or `wrong-key` (exit 1, a key problem, nothing shown
damaged) or `damaged` (exit 2, NOT recoverable). Unknown errors count as `damaged`.
The deep read runs before the summary is printed, so its `Status:` line (and `--json`
`about.status`) covers it: `healthy; deep read opened 1 of 1 part(s) to their original
bytes` only when every sampled part opened, and never `healthy` when one did not.

```sh
sigil verify dump.sg1 --pass-file ~/.sigil-pass --read-data-subset 10% --json
# ... "read_data":{"kind":"work","percent":10,"offset":20752,"total_parts":40,"checked":[...],"bytes_read":...,"failed":[],"skipped":[]}
```

## Web lab

The browser lab (a TypeScript implementation that seals and opens the same `.sg1`
bytes in the page) has its codec here in `src/lib/sigil/`. The tests open
fixtures written by the Rust CLI and, with `SIGIL_BIN` set, cross-check both
directions against the binary:

```
npm ci
npm run typecheck
cargo build --release
SIGIL_BIN="$PWD/target/release/sigil" npm run test:lab
npm run selftest
```

The lab's web UI (pages, components, hosting) is still in
dove-bloom-star-island (a private repository) and
was not moved here.

## Tests and CI

```
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo audit
cargo test
```

`.github/workflows/ci.yml` and `release.yml` are manual-only (`workflow_dispatch`):
they do not run on push, pull requests, tags, or a schedule (free plan billing), so
no CI results appear on commits or PRs. The merge gate is the local fmt / clippy /
audit / test checks above.

`cargo test` includes a privacy check (`crate/sigil/tests/privacy_check.rs`): it scans every
text file in the repository and fails on the generic rules in `scripts/privacy-denylist.txt`
(real home-folder and build-machine paths, machine ids), including the text of PDFs (needs
`pdftotext` from poppler-utils; without it the check fails unless `SIGIL_PRIVACY_SKIP_PDF=1`)
and image metadata. Rebuild `docs/WHITEPAPER.pdf` with `scripts/build-whitepaper-pdf.py` after
editing `docs/WHITEPAPER.md`. Public docs use neutral wording such as "Debian-based Linux" or
"maintainer decision". Project-specific terms go in an untracked
local file named by `SIGIL_PRIVACY_DENY_EXTRA`; `SIGIL_PRIVACY_SCAN_EXTRA` adds outside files
or folders (a PR body, a wiki checkout) to the scan.

## Verify a download

Each GitHub release includes a `SHA256SUMS` file listing the SHA-256 checksum of every artefact.
`sha256sum -c SHA256SUMS --ignore-missing` (macOS: `shasum -a 256 -c SHA256SUMS --ignore-missing`)
catches accidental damage. It does not catch a swapped file, because whoever can replace a binary
can also rewrite the checksum list.

Official releases are signed with [minisign](https://jedisct1.github.io/minisign/) (Ed25519).
The public key (id `6AA9D817CBAC87FA`) lives in [`keys/sigil-release.pub`](keys/sigil-release.pub):

```
untrusted comment: minisign public key 6AA9D817CBAC87FA
RWT6h6zLF9ipahFYaGkWD1OdEeGyIVK4SDRi+0XIJmirk/4cSsdOqUNi
```

Compare that key in more than one place before you trust a download: this README, the file
above, [docs/START.md](docs/START.md), the white paper, and a paper copy you already have. A
page that was swapped can also swap the key printed next to it.

Every release from v0.9.0 on includes `SHA256SUMS.minisig`. Check the signature first, then the
checksums:

```
minisign -Vm SHA256SUMS -P RWT6h6zLF9ipahFYaGkWD1OdEeGyIVK4SDRi+0XIJmirk/4cSsdOqUNi
sha256sum -c SHA256SUMS --ignore-missing
```

(`minisign -Vm SHA256SUMS -p keys/sigil-release.pub` is the same check with the key file.)
See [docs/RELEASE-SIGNING-DESIGN.md](docs/RELEASE-SIGNING-DESIGN.md).

After installing, `sigil selftest` checks that copy: known answers for SHA-256, AES-256-GCM,
Ed25519 and X25519 (published test vectors), Reed-Solomon parity and every set of 12 of 16 and
8 of 16 pieces, then a seal, check, open and repair round trip in every mode and three
refusals (damage beyond repair, a wrong key, a wrong passphrase). It writes nothing and
names any check that fails, with a non-zero exit. It does not replace the
signature check above: a swapped binary can also fake its own self-test.

## Known limitations

- In a large-file pack (SGWK, a big file sealed as a row of chunk stars), the length field in front of each chunk
  star and the facet list at the end are not Reed–Solomon coded. `mend` now rebuilds damaged length
  prefixes when every chunk star confirms against the facet list (decoder-only; the `.sg1` layout is
  unchanged). A 256 MiB Seal pack with 1–4% scattered bad sectors, previously refused at once with a
  message that blamed the facet list, is repaired when that list is intact. This is tested in
  `crate/sigil/tests/cli_pack_head.rs` (`new_pack_with_wiped_length_prefix_mends_and_prints_framing_rebuilt`)
  and the packhead unit test `framing_rebuild_heals_zeroed_flipped_and_sector_wiped_lengths_and_stays_fail_closed`
  (zeroed, flipped, and sector-wiped prefixes; a successful mend prints `length framing rebuilt`).
  A measured 12-of-12 sector-damage run on 256 MiB Seal packs is recorded in CHANGELOG (0.9.0, Repair).
  The facet list itself is still uncoded: if it is damaged too, `mend` refuses, and now
  names framing when the list is intact but the prefixes are not. Reflection packs can still be
  refused when a chunk star is past its 25% repair budget.
- A cut-off end can only be repaired from the last part of a large-file pack. With the default split
  that last part is often small (a 4,356,000-byte file is 4 MiB plus 161,696 bytes), so even a short
  cut removes it. `seal --even-chunks FILE` (single file only, off by default) splits the file into
  parts of equal size instead, with the same number of parts and the same stored size, and needs no
  change to the `.sg1` layout. Measured with Reflection, random data, 4 seeds each: a 4,356,000-byte
  file with 5% or 10% cut off the end came back 0 of 4 with the default split and 4 of 4 with
  `--even-chunks`; a 38,000,000-byte file with 1% or 2% cut off came back 0 of 4 and 4 of 4; with 5%
  cut off it came back 0 of 4 both ways. It does not help a burst in the middle or a lost front. It
  is refused for folders, `--cdc`, `--pieces` and Cauchy `--mds`, and Vault versions keep the
  default split (equal parts would stop unchanged data from being shared between versions).
  `--chunk` of at least the file size seals the file as one piece whose repair data covers the whole
  file: in one measurement on a 38,000,000-byte random file it recovered bursts up to 20%, a 5% lost
  front and a 5% end cut (4 of 4 each), and on a 400 MB random file a 10% burst (one run; 40 MiB
  peak memory). An encrypted single piece is refused, before anything is written, above
  2^36 − 32 bytes after compression (about 64 GiB, the AES-GCM limit for one key and nonce;
  [docs/research/GCM-LIMITS.md](docs/research/GCM-LIMITS.md)). Unverified: the cost for `mount`
  and range reads (the piece is decoded whole) and any other upper size limit. Details:
  [docs/CHUNK-LOCAL-REPAIR-DESIGN.md](docs/CHUNK-LOCAL-REPAIR-DESIGN.md).
- "is not a Sigil Archive" looks for Sigil markers only in the first and last 1 MiB of a
  file, and only after the normal read and header recovery failed; a heavily damaged
  archive renamed to a non-Sigil name, with its markers only in the middle, would get that
  message instead of the damage message. `mend` on such a file still exits 2 (as before),
  not 1.
- `sigil keygen -o me.sgk` on a terminal asks for a passphrase (twice, hidden) unless you
  add `--no-pass`; run from a script, or with `--json`, `--legacy` or `--passkey`, it is not
  asked, and with no `--pass` it still writes the secret identity unprotected (owner-only
  file, but plain bytes) so existing scripts keep working, with a warning. Use `--pass-file`
  in scripts. A passphrase-protected identity asks for its
  passphrase on a terminal; in scripts give `--identity-pass-file PATH` (there is no
  environment-variable option).

- Unencrypted Seal pieces on Frost Rune (cold) drives are readable by anyone holding one drive.
  Each `.sgp` piece carries the header, and data pieces are slices of the payload under the fold,
  which is not a cipher; with the default 4 drives, one drive holds 2 of the 8 data pieces of a
  Seal (8,16). The plain header and the on-disk `KIT` manifest also show the file name and true name.
  Use `--to` (encrypt-to) or a passphrase when sealing anything that goes on cold drives.
  `sigil frost place` and `sigil scatter` print a warning on stderr when the archive is not
  locked (with `--json`, `"locked":false` and the same `"warning"` text); they still write the
  pieces and exit 0, as before. `sigil deluge` and Channel mana (`deluge --channel`, including
  `--answer`) print the same warning for an unlocked archive (one piece, or some packets, can
  show parts of the file and its name). Tested in `crate/sigil/src/kit.rs`
  (`unencrypted_seal_piece_on_one_frost_drive_is_readable_without_key`,
  `passphrase_seal_piece_on_one_frost_drive_shows_no_plaintext`); the warning in
  `crate/sigil/tests/cli_frost_unlocked_warning.rs` and
  `crate/sigil/tests/cli_deluge_unlocked_warning.rs`.
- The health-check command is now `sigil detect`. The old name `doctor` still works as a hidden alias (same behaviour and exit codes), so existing scripts and scheduled jobs keep running. It is not listed in `sigil --help`.
- `sigil detect --scrub DIR` now checks Frost Rune / scatter pieces (`.sgp`) as well as
  `.sg1` files, using the same piece verification as `sigil scry`. A damaged piece is
  listed as UNCORRECTABLE and left as it was (exit 2). A piece that cannot be checked
  (for example a body larger than the peek cap) or a walk that hits the piece-count,
  total-bytes or time cap is reported and exits 3 (fails closed). That is a check of each
  piece, not a rebuild: to confirm a cold kit still comes back as a whole Sigil, run
  `sigil frost mend ./frost -o check.sg1 && sigil verify check.sg1`. `--scrub` cannot be
  combined with `--json` (refused). Tested in `crate/sigil/tests/cli_doctor_scrub_pieces.rs`
  and `crate/sigil/tests/cli_doctor_scrub_frost.rs`. See
  [docs/research/COLD-HOT-BOX.md](docs/research/COLD-HOT-BOX.md).
- `--pass -` needs a terminal: it never reads a piped stdin (use
  `--pass-file /dev/stdin` for that). Only `unseal` asks on its own when a key is
  missing. (`--pass VALUE`, `--seal-pass VALUE` and `--ward PATH=PASSWORD` on the command line are refused.)
- `sigil mend` scans first (since 18 November 2026) and, since 19 November 2026, shows a
  progress line on a terminal, asks before repairs estimated over about 2 minutes, skips
  (exit 4) unattended repairs estimated over 15 minutes, and stops cleanly on Ctrl-C (exit
  130, nothing written). Limits: the ask and the unattended skip work only on a single
  Sigil (a large-file pack is not scanned by plain `mend`, so it is never asked about or
  skipped unless `--max-secs` is given; Tomes, atlas bags and several copies are not
  scanned at all). The question comes before any repair starts (not after the quick part)
  and offers only yes/no (no "finish tonight" option yet). The progress line is time-based
  for a single Sigil (no percentage) and the estimate is not re-measured while it runs.
  Ctrl-C is checked between columns and chunks of the deeper repair; the quick repair and the
  final check are not interruptible (a stop waits for them, then writes nothing). On Windows,
  Ctrl-C ends the process the default way (still nothing written before the full check).
  A second Ctrl-C during the last instant of writing can leave a `*.mend-part` temp file
  (never the output name). A pack whose head or length framing will not parse cannot be scanned (plain `mend`
  still tries to rebuild both). Time estimates are a throughput model measured on one 8-core machine and are
  unverified elsewhere. The rest of
  the planned order is in [docs/SOFT-RS.md](docs/SOFT-RS.md): a CRC search for damaged regions with no spare symbol left (racing across CPU threads with a shared stop is done; it makes repair faster, not able to fix more). A GPU option was measured on 25 November 2026 and parked: the slowest CPU repair in that run took 4 seconds (64 MiB). Since 24 November 2026 the deeper repair also settles neighbouring damaged columns together, which repairs more files with many scattered bad sectors (test `mend_joint_windows_repair_scattered_sectors_main_loses`, fixed seeds: 23 → 41 of 54 cases; never a wrong file); it does not help heavy scattered bit rot. An explicit `-o` that names
  an existing file still replaces it (after the repair has passed its check), as before.
  When several copies are given, the deeper repair is not used (one copy at a time). Soft repair is bounded (a work cap plus at most
  2(n−k)+2 whole-file checks), so it finishes in seconds on files of tens of MB, but scattered
  damage past the per-column Reed–Solomon limit is still refused.
- Damage near the start of a file still costs more: the header region is used to
  find everything else. New seals also keep one spare header copy at the end
  (`SGKT` trailer) so a wiped front can still locate when Embers are gone too;
  if the front header, every Keystone copy and the trailer are all wiped, the
  header is still found from any surviving per-shard Ember copy, and the file
  opens and mends as long as enough shards are intact. Only when every header
  copy (front, Keystone, trailer and all Embers) is gone does it refuse; a second
  copy can then still heal it with `sigil mend A.sg1 B.sg1`.
- Encrypted files written before 17 November 2026 keep their key wrap (the ~100-byte `SGTO`
  block that unlocks the content key) in one copy: one damaged byte there makes the file
  unopenable even when all data is intact, and `sigil mend` refuses it. New encrypted files
  store it twice, far apart (SGTO v3 + `SGTS` spare, 109–121 bytes more per file), and open
  and mend when either copy survives or the two can be merged; re-seal older encrypted files
  to get this. Builds from before that date cannot open the new encrypted files (they refuse
  them; nothing wrong is written). The web lab still writes the one-copy layout. Numbers and
  tests: [docs/KEYWRAP-SPARE.md](docs/KEYWRAP-SPARE.md) (`crate/sigil/src/keywrap_spare_tests.rs`).
- Encrypted files still reveal their ciphertext length **unless** sealed with
  `--pad bucket` or `--pad max` (then only the bucket or power-of-two size
  shows). Default is `--pad off` (no silent size growth). `--pad` needs
  encryption and is single-file for now (folder / work packs not yet). Encrypted
  Tomes still reveal how many files they hold and their total encrypted
  size (not names or per-file sizes).
- Some Tomes still show member names: encrypted packs made before October
  2026, ward-only packs made before wards needed `--pass` / `--to`, and packs sealed
  with `--ward-names-visible`. Convert them with `sigil seal-folder-names OLD -o NEW
  --pass-file F` (or seal the folder again with `--pass` / `--to`); old copies keep the names.
- `sigil path` / `ls` / `walk` open an encrypted Tome only with its key
  (`--pass-file`, `--pass -`, `--identity`); without it they refuse and show no names.
- With the key, `scry` and `path` of an encrypted Tome show names and
  per-file sizes; this opens each member once (one decrypt per file), so a pack
  with very many files takes longer to list than a plain one. Without the key
  only the file count shows.

- There is no self-extracting archive: opening or repairing a `.sg1` needs the
  `sigil` CLI (or the web lab codec). Options are in
  [docs/SFX-DESIGN.md](docs/SFX-DESIGN.md) (stubs on hold, locked 2026-11-02). What ships instead is a
  recovery folder: `scripts/make-recovery-kit.sh ARCHIVE...` puts the program, checksums, the spec
  and a plain-English `RECOVER.txt` next to the archive (no passphrases or keys).

- For very large archives (over 32 MiB per seal), `scry` and `unseal` estimate whether
  scattered bit rot is repairable from the scan heuristic instead of running the full
  deeper-repair solve inline; run `sigil mend --scan FILE` or `sigil mend FILE` for the
  final answer.
- Release builds: [v0.9.0](https://github.com/Dastille/Sigil-protocol/releases/tag/v0.9.0) is published with `SHA256SUMS` signed by the release key
  (minisign id `6AA9D817CBAC87FA`, [`keys/sigil-release.pub`](keys/sigil-release.pub)); see
  [Verify a download](#verify-a-download). `SHA256SUMS` without its signature only catches
  accidental damage, not a swapped file. The Linux arm64 build is built but not run-tested,
  the Windows build is tested only under Wine on Linux, and there is no macOS build. Release
  tags are not signed yet. A recovery folder copies the public key as `SIGNING-KEY.pub` and
  copies `SHA256SUMS.minisig` when one is supplied; compare the key with this README and a
  paper copy, never only the copy in the folder.
- A segment-log batch is sealed and read in memory in one piece, so batches above RAM size do
  not work; split them or keep huge files as separate `sigil seal` packs. Options:
  [docs/STREAMING-DESIGN.md](docs/STREAMING-DESIGN.md) (deferred, locked 2026-11-02).
- In `scry --json` / `verify --json`, `health` combines Scry's recoverability check with
  `detect`'s repair check; `needs-repair` errs on the cautious side. When it is `needs-repair`,
  the `scry` / `verify` text (and the JSON `report`) ends with a `needs repair: …` line pointing to `sigil mend`.

## History

Code before October 2026, and the commit history before 24 November 2026, are kept in a
private archive repository; this repository starts from a single clean commit. The code
was originally imported from `crate/sigil` and related paths of dove-bloom-star-island
(a private repository; its main branch as of 21 October 2026).
