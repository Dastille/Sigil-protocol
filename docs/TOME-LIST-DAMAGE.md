# How fragile is a Tome's folder list?

A Tome (a Sigil Archive of a whole folder) keeps a folder list: the member count, and
for each file its name and the length of its stored data. This note measures how much
damage to that list loses which files, for each Tome layout. Each damaged copy is run
through the same steps a person would run, in this order:

1. `sigil unseal` (restores everything, or refuses and writes nothing);
2. `sigil mend`, then `sigil unseal` of the mended copy;
3. `sigil unseal --salvage` (saves every file that still checks out, exit 7 when some
   are lost).

Every file any step writes is compared with the source folder.

Measurement: `crate/sigil/src/tome_list_measure.rs`. The salts, nonces and keys are drawn
from a fixed seed, so the plain Tomes come out as the same bytes on every run. To
reproduce the table:

```
cargo test --release -p sigil --lib tome_list_damage_table -- --ignored --nocapture
```

`SIGIL_TL_TRIALS=N` changes the number of damaged copies per row (default 10). The test
`tome_list_damage_claims` runs with the normal `cargo test` and checks the main results
below on the same seeds (the v1 single-flip rows, 1024 flips and the 32 KiB and 128 KiB
runs for v4 and v5, and the 4 KiB run, 32 KiB run and 50% cut for the chunked body). The
full table takes about 22 seconds of test time in a release build on Linux x86_64.

## What was measured

**Folder.** 48 files of 200 B to 20 KB (about 430 KB in all; half text, half
incompressible), with names of about 70 bytes three folders deep. One extra row group
uses names of at most 16 bytes. All Tomes use the default Reflection mode (16 shards per
star, any 12 rebuild it).

**Layouts and where the list is on disk.**

| Layout | How it is made | Tome size | Damaged region |
|---|---|---|---|
| plain v1 | `seal --old-tome-layout` | 459,289 B | exactly the list: the 9-byte head and every member head (`name_len`, name, `star_len`), 4,041 B in all (1,065 B with short names) |
| plain v4 (default) | `seal` | 318,950 B | the first data shard of the body, 19,719 B |
| plain v4, chunked body | `seal --chunk 65536` | 338,542 B | the first data shard of the body's first chunk star, 2,008 B |
| Warded v5 | `seal --to KEY` | about 336,150 B | the first data shard of the body, 20,779 B |

In v4 and v5 the list is not a separate region on disk. It is part of the body's
payload, together with the file data. The payload is compressed when that makes it
smaller, then folded (plain) or encrypted (Warded), and then split into data shards
with Reed–Solomon parity. The list starts at the front of the payload, so the measurement
damages the first data shard. A chunked body (bigger than one `--chunk`) is a row of
chunk stars, and the list starts in the first one.

A Warded Tome's key wraps use fresh randomness from the operating system, so its size
changes by a few bytes from run to run. Its outcomes were the same in two full runs.

**Damage.** In each copy:

* *bit flips:* N random bits flipped, each in a random byte of the region;
* *zero run:* N bytes in a row set to zero, starting at a random byte of the region
  (like a bad sector, the run carries on past the region into whatever follows);
* *cut:* the file cut to a fraction of its length (one copy per row).

## Results

10 copies per row for flips and runs, 1 for cuts. "Opened" means `unseal` restored the
exact tree. "Mended" means `unseal` refused, and `mend` then gave a copy that restored the
exact tree. "Files saved" counts the files salvage wrote with their exact bytes, out of
all the files in the copies that reached salvage. The number in brackets is how many of
those kept their own names; the rest went under `recovered-names/`.

### Plain v1 (`--old-tome-layout`): the list has no repair data

| Damage | Opened | Mended | Files saved by salvage (own name) | Exit 0, damaged name |
|---|---|---|---|---|
| 1 bit flip | 0 | 0 | 432 of 432 (0) | 1 of 10 |
| 4 bit flips | 0 | 0 | 480 of 480 (0) | 0 |
| 16 bit flips | 0 | 0 | 464 of 480 (0) | 0 |
| 64 bit flips | 0 | 0 | 402 of 480 (0) | 0 |
| 256 bit flips | 0 | 0 | 183 of 480 (0) | 0 |
| 1024 bit flips | 0 | 0 | 0 of 480 | 0 |
| 16 B zero run | 1 | 0 | 432 of 432 (0) | 0 |
| 4 KiB zero run | 0 | 0 | 470 of 480 (0) | 0 |
| 32 KiB zero run | 0 | 0 | 427 of 480 (0) | 0 |
| 128 KiB zero run | 0 | 0 | 357 of 480 (0) | 0 |
| 256 KiB zero run | 0 | 0 | 301 of 480 (0) | 0 |
| cut to 99% / 90% / 75% / 50% / 25% | 0 | 0 | 47 / 45 / 39 / 22 / 15 of 48 (0) | 0 |

With names of at most 16 bytes, salvage keeps most names: 479 of 480 files saved, 470
under their own names, after 1 flip; 343 saved, 269 named, after 16 flips; 311 of 480
saved, all named, after a 256 KiB run. (The "opened" copy with a 16 B run is one where the
run hit only bytes that were already zero.)

### Plain v4 (default) and Warded v5: the list is inside the repair-protected body

| Damage | plain v4 | Warded v5 |
|---|---|---|
| 1 to 1024 bit flips (every row) | opened 10 of 10 | opened 10 of 10 |
| 16 B to 32 KiB zero run (every row) | opened 10 of 10 | opened 10 of 10 |
| 128 KiB or 256 KiB zero run | nothing saved, 10 of 10 | nothing saved, 10 of 10 |
| cut to 99% / 90% | mended | mended |
| cut to 75% | nothing saved | mended |
| cut to 50% / 25% | nothing saved | nothing saved |

A star in Reflection mode rebuilds from any 12 of its 16 shards. A 32 KiB run touches at
most 3 shards of about 20 KB, so it is repaired. A 128 KiB run touches 7 or more, which is
past the repair data, and then every file is lost. Salvage cannot find files in a body
that does not repair, because the body is folded (or encrypted) as one piece, so the
member data inside it cannot be found directly. In each of these copies, `unseal`, `mend` and salvage refused and wrote nothing.

### Plain v4 with a chunked body (`--chunk 65536`)

| Damage | Result |
|---|---|
| 1 to 1024 bit flips, 16 B to 4 KiB zero run (every row) | opened 10 of 10 |
| 32 KiB, 128 KiB, 256 KiB zero run | nothing saved, 10 of 10 |
| cut to 99% / 90% / 75% / 50% / 25% | salvage saved 42 / 42 / 36 / 17 / 12 of 48, all under their own names |

A 32 KiB run that starts in the first chunk star's first data shard covers far more than
4 of that star's 16 shards (2,008 B each), so the first chunk does not repair, and every
file is lost even though the later chunk stars are intact. Salvage opens a chunked body one chunk at a time from the start and
stops at the first chunk that does not open (`pack_prefix` in
`crate/sigil/src/salvage.rs`). That is why a cut keeps the files stored before it, but
losing the first chunk keeps none.

## What this means

* **Every result failed closed.** Across all 625 damaged copies, no step wrote a file
  with wrong bytes. Every refusal left no output, and salvage reported every file it wrote.
  The one exception is the next point.
* **Plain v1 Tomes (`--old-tome-layout` only) can give a wrong name with exit 0.** In 1 of
  10 single-bit flips, the damage changed a name past the 16 bytes a member's own header
  keeps (`notes` became `notas`), and the name still sorted between its neighbours, so
  `unseal` restored that file, with the right bytes, under the damaged name. This is the
  documented limit of the v1 list (CHANGELOG 0.9.0, Repair). v4 and v5 Tomes check the
  list with the body's SHA-256 or AEAD tag, and none of their copies did this. The
  measurement checks that this happens only in v1 with names longer than 16 bytes, and
  only as a renamed file with the right bytes.
* **v1: apart from that copy, list damage that changed any byte stopped `unseal` and `mend`.** Salvage then saves the files whose
  stored data is intact. It confirms a name only when the member's own header holds all
  of it (names of at most 16 bytes); every longer name goes under `recovered-names/`.
* **v4 and v5: list damage costs nothing up to the body's repair limit, and everything
  past it.** For a single-star body that limit is any 4 of 16 shards (Reflection mode).
  A chunked body has the same limit per chunk star. A chunk that does not repair loses
  the files stored in it and in every chunk after it, because salvage stops there (from
  the code; the cut rows show the same). So losing the first chunk loses every file.

## Possible follow-ups (not done)

* Salvage of a chunked body could carry on past a chunk that does not open. Each later
  chunk star opens on its own, and the member stars in it could be found by their own
  headers and saved under `recovered-names/`. This changes no format. It would turn
  "first chunk lost, nothing saved" into "the files in the intact chunks saved".
* A single-star body has no partial result once it is past repair. A layout that keeps
  the list in its own small star in front of the body would change the format, and this
  note does not propose one.
