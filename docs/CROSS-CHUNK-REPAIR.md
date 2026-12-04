# Cross-chunk repair (`sigil seal --cross-chunk-repair`)

**Status: built, opt-in, off by default.** A large-file pack sealed with
`--cross-chunk-repair` is pack head version 3 (layout in `docs/sigil-v1.txt`, section
"WORK PACK VERSION 3"). Seals made without the flag are unchanged (version 2, byte for byte).
Every number below was measured on the build that adds the flag, on one Linux machine, with the
scripts and raw results kept beside the measurement run; anything not measured is marked
**unverified**.

## What it changes

A file larger than one part (`--chunk`, 4 MiB by default) is stored as a row of parts. In the
default layout every part carries its own Reed–Solomon repair pieces, so a part can only be
repaired from its own spare bytes: a burst, a cut or dense damage larger than one part's spare
share is lost even when the file as a whole has plenty of spare bytes.

With `--cross-chunk-repair` the parts keep their own headers and checks but carry no repair
pieces. The same bytes are spent on parity across groups of parts, stored at the end of the
same `.sg1`:

* the parts, their guards and the part list are cut into slices of up to 256 KiB;
  Reflection codes 104 data slices with up to 32 parity slices in each code word (2 code
  words per group), Seal 50 with up to 48 (4 code words per group); the slices of a group are
  interleaved across the whole file, so one code word covers slices from every part;
* every 512-byte block of data and parity has a CRC-32 bound to the pack id, the group, the
  slice and the block, so the decoder knows which blocks are bad (erasures) and treats the rest
  with an errors-and-erasures decoder;
* the section head is stored three times (each as four copies of a 128-byte record with its own
  SHA-256), and its fields are checked against the geometry they imply;
* the parity count is the largest that fits in the bytes the default layout would spend, so the
  stored file is never larger than the default seal of the same file.

Nothing the repair section says is trusted on its own: rebuilt bytes are only offered to the
normal readers, which still check every part against its header and the part list before
`unseal` writes or `mend` keeps anything (see `docs/FAIL-CLOSED.md`).

## Stored size

Bytes on disk, default seal against `--cross-chunk-repair` of the same file:

| File | Mode | Default | Cross-chunk |
|---|---|---|---|
| 38,000,000 B random | Reflection | 50,702,692 | 50,547,712 |
| 38,000,000 B random | Seal | 76,035,924 | 75,773,952 |
| 4,480,940 B MP3 | Reflection | 5,677,870 | 5,609,472 |
| 4,480,940 B MP3 | Seal | 8,513,198 | 8,435,712 |
| 40,042,595 B MP4 | Reflection | 53,403,134 | 53,237,760 |
| 40,042,595 B MP4 | Seal | 80,086,590 | 79,827,968 |
| 1,500,000,000 B random | Reflection | 2,001,287,279 | 1,994,415,104 |
| 1,500,000,000 B random | Seal | 3,001,283,471 | 2,989,827,072 |
## Repair against the default layout, RAR and PAR2 at equal bytes

Method: each file was sealed both ways; RAR 7.12 (`-ma5 -m3`, largest `-rr` that fits) and
PAR2 0.8.1 (`par2 create -n1`, three block counts, largest `-r` that fits) were tuned so that
their total stored bytes are at most the default seal's. Each damage was applied with a fixed
seed to the stored files; a trial counts only when the repaired output has the original SHA-256
(`unseal`, else `mend` then `unseal`; for RAR `rar x`, else `rar r`; for PAR2 `par2 repair`).
PAR2 is shown as the best of its three block counts for each seed, which favours it. Damage that
is a single event (cuts, front loss) has one trial; the rest have four seeds.

Totals over the main grid (3 files × 2 modes × 48 damage cases):

| | default layout | cross-chunk | RAR 7.12 | PAR2 0.8.1 (best of 3) |
|---|---|---|---|---|
| exact repairs | 406 / 576 | **570 / 576** | 316 / 576 | 473 / 576 |

Heavier sweep (bit rot of 2%, 3%, 5% of bytes; one burst of 25% or 30%; same files and modes,
4 seeds): default 7 / 120, **cross-chunk 84 / 120**, RAR 25 / 120, PAR2 36 / 120.

No tool produced a wrong output in any trial: every failure was a refusal.

By damage class (both grids together; trials repaired exactly):

| Damage | Mode | default | cross-chunk | RAR | PAR2 |
|---|---|---|---|---|---|
| bit rot 1e-5 to 5e-2 per byte | Reflection | 35/84 | 72/84 | 4/84 | 12/84 |
| bit rot 1e-5 to 5e-2 per byte | Seal | 38/84 | 84/84 | 5/84 | 43/84 |
| one burst 0.5% to 30% | Reflection | 46/96 | 72/96 | 73/96 | 68/96 |
| one burst 0.5% to 30% | Seal | 59/96 | 96/96 | 96/96 | 96/96 |
| 512-byte sectors wiped, 2/5/10% | Reflection | 1/36 | 36/36 | 0/36 | 4/36 |
| 512-byte sectors wiped, 2/5/10% | Seal | 27/36 | 36/36 | 0/36 | 28/36 |
| end cut or zeroed, 1–25% | Reflection | 4/24 | 18/24 | 0/24 | 18/24 |
| end cut or zeroed, 1–25% | Seal | 4/24 | 24/24 | 0/24 | 24/24 |
| front dropped or zeroed, 0.1–10% | Reflection | 16/24 | 24/24 | 24/24 | 24/24 |
| front dropped or zeroed, 0.1–10% | Seal | 20/24 | 24/24 | 24/24 | 24/24 |
| bytes inserted or deleted | Reflection | 80/84 | 84/84 | 64/84 | 84/84 |
| bytes inserted or deleted | Seal | 83/84 | 84/84 | 51/84 | 84/84 |

Points worth naming:

* **20% burst on the two-part MP3** (Reflection): default 2/4, cross-chunk 4/4, RAR 4/4,
  PAR2 0/4.
* **Bit rot**: at 1e-2 per byte the default layout repaired 4 of 24 trials and cross-chunk 24 of
  24. In Seal mode cross-chunk repaired all 36 trials up to 5e-2 per byte; in Reflection mode
  it repaired 2e-2 and 3e-2 (24/24) and none at 5e-2.
* **Dense sector loss**: with 10% of the 512-byte sectors wiped at random, cross-chunk repaired
  all 24 trials in both modes; the default layout 3, PAR2 0, RAR 0.
* **Where it does not help:** a Reflection pack cannot rebuild a loss larger than its spare
  share (32 of 136 slices, about 23.5%, the same bytes the default layout spends): a 25% end
  cut or zeroed end (0 of 6; PAR2 and RAR 0 of 6 too) and bursts of 25% or 30% (0 of 24; RAR
  repaired 1 of 4 at 25% on the MP3, the only row where another tool did better). At equal
  bytes this is an information limit, not a decoder limit. Seal mode (about 1.5 times the
  size) repaired all of these. Reflection also fails at 5e-2 bit rot (0 of 12; every other tool
  0 too).
* The full per-row tables are in the measurement receipts (`tables-final.md`); the damage
  script and harness are listed there too.

## Time and memory

Peak memory is the peak resident set of the `sigil` process (from `wait4`). Times are wall
clock on an 8-core Linux box (one thread per command); rows marked *loaded* ran while a
four-worker head-to-head job used the same machine, so they are slower than an idle box.

38,000,000-byte random file:

| Step | Reflection | Seal |
|---|---|---|
| seal, default layout | 2.85 s, 32.1 MiB | 2.07 s, 43.6 MiB |
| seal `--cross-chunk-repair` | 2.42 s, 35.4 MiB | 2.29 s, 35.4 MiB |
| unseal, undamaged | 0.93 s, 36.3 MiB | 0.83 s, 36.2 MiB |
| unseal with 1% of bytes bit-flipped (1e-2 per byte), exact | 4.44 s, 36.6 MiB | 18.9 s, 36.5 MiB |

(all 38 MB rows *loaded*.)

1,500,000,000-byte random file (one run each; a burst overwrites a contiguous stretch of the
stored file):

| Step | Reflection | Seal |
|---|---|---|
| seal, default layout | 110.0 s, 32.0 MiB | 82.2 s, 43.8 MiB |
| seal `--cross-chunk-repair` | 85.2 s, 35.7 MiB | 83.2 s, 37.0 MiB |
| unseal undamaged, default layout | 38.0 s, 40.2 MiB | 42.9 s, 43.9 MiB |
| unseal undamaged, cross-chunk | 32.8 s, 36.3 MiB | 30.5 s, 35.8 MiB *(loaded)* |
| unseal after a 5% burst (about 100 / 150 MB), exact | 61.6 s, 36.2 MiB | 224.9 s, 39.6 MiB *(loaded)* |
| `mend` after the 5% burst, then `verify` passes | 41.3 s, 31.7 MiB | 45.3 s, 39.7 MiB *(loaded)* |
| unseal after a 15% burst (about 300 / 450 MB), exact | 59.9 s, 36.5 MiB | 63.6 s, 39.8 MiB *(loaded)* |

Memory does not grow with the file: the writer and the repair hold one code word of one group
at a time (at most 68 or 98 slices of at most 256 KiB), and the peak was 32–44 MiB at both
38 MB and 1.5 GB. **Extrapolated, not measured:** a 16 GiB file (4,096 parts of 4 MiB) should
seal and repair in about the same memory (the only state that grows is a few bytes per group,
about 320 groups), and take roughly 11 times the 1.5 GB times (about 15 minutes to seal and
11 to 12 minutes to unseal after a burst on this machine). Repair writes rebuilt groups to a
private scratch file in the temporary folder, unlinked as soon as it is opened; after a burst,
groups are interleaved so every group is rebuilt, and that file can grow to the size of the
stored data without its repair section (about 1.5 GB for the 1.5 GB file, about 16 GiB for a
16 GiB file): **the temporary folder needs that much free space** (counted from the layout, not
measured).

Two layout changes were made during measurement, before release, and everything was measured
again on the final layout: Reflection code words went from 52 + 16 to 104 + 32 symbols (same
bytes; longer words even out where random damage lands, which took 10% sector loss from 4 of 12
to 12 of 12 and 3e-2 bit rot from 0 of 12 to 12 of 12, with no row getting worse), and groups
were interleaved. Before groups were interleaved, a 5% burst on the 1.5 GB Reflection pack was refused, because
one group (about 52 MiB) was wiped whole; the 38–40 MB files of the head-to-head have one or two
groups and did not show it. The layout was changed before release and re-measured (the 38–40 MB
results were identical).

## Old builds

A build that knows only pack versions 1 and 2 (for example v0.9.0) refuses a version-3 file
and writes nothing: `unseal` exits 2 ("NOT recoverable (unknown work version 3)"), `mend` and
`scry` exit 1 ("unknown work version 3").

## Limits and refusals

* The section is ignored when its size is over 4 × the file plus 1 MiB, when its head does not
  match the geometry it implies, or when it follows a version-1/2 head.
* The backward search for a lost head reads at most the last three quarters of the file plus
  1 MiB and refuses after 4,096 look-alike matches.
* Repair loops honour the usual stop and time checks (Ctrl-C, `--max-secs`).
* `--cross-chunk-repair` is refused for folders, for files of one part or less, and for
  `--mode glyph`.
* **Unverified:** files larger than the 1.5 GB measured here, and `mount` / range reads
  of a damaged version-3 pack (they read through the same repair; `--star` and `-o -` are
  tested only on small packs).
