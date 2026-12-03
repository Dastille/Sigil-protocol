# Repairing a damaged pack head

A file over 4 MiB is stored as a *work pack*: a small pack head (magic `SGWK`,
version, chunk size, total size, name, star count, overture), then one complete
seal ("star") per 4 MiB chunk, each behind an 8-byte length, then the facet list
(`SGFC`, the SHA-256 of every chunk in order). Each star is Reed–Solomon
protected on its own. The pack head is not. See `FAIL-CLOSED.md` for why a
damaged head used to mean a clean refusal.

There are two layers:

1. **Every pack, old or new:** the head is rebuilt from the facet list and the
   stars' own headers (below). Nothing new is written for this.
2. **New packs:** each star also carries a *guard*, a checked copy of the whole
   head plus the star's index. Any one intact guard restores the head byte for
   byte, and the guards prove the star order even when the facet list is gone too.

## Rebuilding the head from what every pack already holds

Nothing new is written for this; it works on every pack ever made, including
files written before this change (`crate/sigil/tests/fixtures/pack-v0`).

When the head does not parse, or does not fit the rest of the file, the reader
(`unseal`, range unseal, `mend`, Tome mend, `detect`, the pack index)
rebuilds it from:

- **the facet list** at the end of the file, which gives the star count and the
  SHA-256 of each chunk, in order;
- **the length framing**, which must tile the file exactly from one head length
  (22 to 281 bytes) up to the facet list;
- **each star's own header** (protected by its keystone copies and embers), which
  must carry the listed SHA-256, star by star, in order;
- **the stars' own lengths**, which add up to the total size.

The rebuild is accepted only if exactly one head length makes every star match
the list. Then each star is still opened and checked against its own length and
SHA-256 as always, and the total is checked at the end. Damage that cannot be
rebuilt keeps the old clean refusal and the old error message.

## Length framing (decoder-only)

The 8-byte length in front of each chunk star is not Reed–Solomon coded. When
those prefixes are damaged but the facet list is intact, `mend` and `unseal`
rebuild the lengths from each star's own protected header (and any intact
pack-head guard), and accept a rebuilt length only when that star's SHA-256
matches the listed facet, in order, and any intact guard names this index, this
head and this pack. The on-disk format is unchanged: no new field is written
for this; a successful mend writes the same length prefixes a clean pack
already had.

A rebuilt walk is refused when stars are swapped, a forged length points at a
different valid-looking star, the pack is truncated, or the facet list is
damaged too. Scans of untrusted input are capped (24 MiB per star, 64 MiB per rebuild,
3 seconds of CPU time excluding disk I/O wait, 64 magic hits, a reused 1 MiB
window), with Ctrl-C checks during long scans. Failures name
framing when the facet list is intact, and both parts when it is not, instead
of always blaming the facet list.

Tests: `packhead::tests::framing_rebuild_heals_zeroed_flipped_and_sector_wiped_lengths_and_stays_fail_closed`,
`framing_rebuild_wrong_key_on_encrypted_pack_stays_fail_closed`,
`framing_rebuild_crafted_worst_case_scan_is_bounded`,
`framing_rebuild_seeded_property_saved_bytes_equal_original_or_refused`,
and `crate/sigil/tests/cli_pack_head.rs`.

A head that parses but carries a wrong **total size** or **name** (both checkable
against the stars) is corrected the same way. The name is recovered when star 0's
header name (`name.0000`, kept to 16 bytes) holds all of it, which is true for
names up to 11 bytes; a longer name cannot be recovered from the stars, and a
rebuilt head then records no name (`unseal` suggests `payload.bin`).

`sigil mend` writes the repaired head into its output and says
`pack head rebuilt from the facet list`. For the old-format fixture, every single
byte of the head was damaged three ways (set to 0, all bits flipped, low bit
flipped): every case opens byte-exact, and `mend` restores the original head byte
for byte except for the two advisory fields below.

### What this cannot do

- **Chunk size and overture** (8 of the head's bytes) are advisory: nothing in the
  stars checks them, so damage there is carried along, not detected. They only
  affect `--from-mb` / `--to-mb` range arithmetic and the overture report; data is
  still verified chunk by chunk. A head rebuilt from scratch sets chunk size to the
  largest chunk and overture to the default.
- **Head and facet list both damaged:** there is no record of the star count or
  order left, so the pack is refused.
- **A damaged 8-byte length in front of a star, when the facet list is also gone or the star cannot be confirmed:** refused. If the facet list (and any intact guard) can confirm the star, the length is rebuilt (see [Length framing](#length-framing-decoder-only)).
- **Swapped or reordered stars:** never match the facet list, so they are refused
  with or without a damaged head.
- **A truncated pack:** the head and the facet list both say how many stars there
  should be, so a short pack is never returned short. When the head is intact at
  byte 0 and only one part is cut short (the end of the file, or bytes missing
  inside a part), readers step to the next part's frame, confirm it against the
  facet list, and pad the short part with zeros to its declared length. That part
  then opens only if its own repair and checks pass (length, SHA-256, facet, total
  length); otherwise the pack is refused and nothing is written. Fewer parts than
  declared, a whole part gone, a part that kept less than half its bytes, or a cut
  with the facet list also gone: refused. See [Cut parts](#cut-parts-reader-only).

## Cut parts (reader-only)

`unseal`, `mend` and the full `scry` check share one layout. After the ordinary
layout fails, and only when the pack head parses intact at byte 0, a bounded
resync walks the length frames: a frame is accepted only when its length is
plausible for the chunk size, it starts with a star magic, and the star header's
digest is the one the facet list expects at that position. The search for the
next frame inside a short part is capped (bytes scanned and magic hits), needs
the facet list, and never rebuilds a lost head. A planted false magic is stepped
over or makes the pack refuse; it never yields wrong bytes, because the padded
part must still pass its SHA-256 and facet checks. `mend` on such a pack writes a
clean full-length pack or refuses. The default `scry` stays a label peek: it
never calls a cut it cannot classify "NOT recoverable", and when it sees a part
cut short it says so and points to `sigil scry --details`. No format change.

## Inserted, deleted or dropped bytes (mend only)

Bytes that were inserted into or deleted from a large file's pack (a block repeated
or skipped by a copy tool, a transfer that dropped a few bytes) shift everything
after them, so the length frames no longer point at the next part. The same goes
for bytes dropped from the very front of the file, which take the head, the first
length and the front of part 0 with them. `sigil mend` handles both after the
ordinary layout has failed to produce a pack that mends:

- The part list at the end of the file (`SGFC`) must be intact. It gives the part
  count and the SHA-256 of each part, in order.
- Each part's length frame says where the next frame should start. When the next
  frame is not there, `mend` looks up to 1 MiB either side of that spot for a frame
  (a length, then a star magic) whose star header carries the SHA-256 the list names
  for that part. The nearest match wins. A part that lost more than half its bytes,
  or grew by more than 1 MiB, is refused.
- When the front is gone, part 0 is whatever comes before part 1's frame. The head
  is restored byte for byte from any one intact guard, or rebuilt from the list and
  the parts' own headers as for any other lost head.
- Each part is then mended on its own (the part's own repair re-aligns its shards on
  their own headers) and must pass its own checks and match the list, or nothing is
  written. Swapped parts, a missing part, a damaged list and an unconfirmable frame
  are all refused. A lost front is only accepted for a pack that still carries the name
  of the file it holds: a pack with a hidden name (Warded) or a scratch name could be the
  body of a folder that lost its head, and is refused rather than turned into one file.
  Scans are bounded: 64 MiB in total, 64 magic hits per search.

The `.sg1` format is unchanged and `mend` writes the same pack a clean write would.
How many shifted spots one part survives is set by that part's own repair data: each
inserted or deleted run spoils the shard it lands in, so a part opens while that
count is within its repair shards. Measured against PAR2 and RAR in [REPAIR-HEAD-TO-HEAD.md](REPAIR-HEAD-TO-HEAD.md).

## Guards in new packs

Every pack written from now on puts a guard right after each star's seal, inside
that star's 8-byte length:

| Field | Bytes |
|---|---|
| magic `SGHG` | 4 |
| version (1) | 1 |
| star index | 4 |
| star's file offset when written (informational) | 8 |
| seal length (bytes before the guard) | 8 |
| pack id (random, the same in every star of one pack) | 16 |
| head length + a copy of the whole pack head | 2 + head |
| SHA-256 of everything above | 32 |
| guard length, tail magic `GHGS` | 4 + 4 |

**Additive, same layout.** The pack head, the framing and the facet list are
exactly as before; only each star's framed length grows by the guard. A single
seal tolerates trailing bytes, so binaries from before guards open, verify,
range-read and mend new packs unchanged (checked with the main build of 16 October 2026 on a
64 MiB pack: unseal, `--from-mb`/`--to-mb`, scry, mend of a clean pack
(byte-identical) and of a pack with 3 torn stars). An old binary's mend drops
the guard of each star it heals; the new reader still opens that file (it checks
guard *indexes*, not offsets) and a new `mend` writes the missing guards back.
Undamaged old packs never get guards added by `mend`.

**What the guards add**
- Head damaged anywhere, including the advisory fields and long names: restored
  byte for byte from any intact guard (`mend` reports
  `pack head restored from a guard copy`).
- Head **and** facet list damaged, or the facet list cut off: the guards prove
  each star's place, so the list is rebuilt from the stars' own headers
  (`facet list rebuilt`).
- A star whose guard names another index (swapped or reordered stars) is refused.
  Stars whose guards carry a different pack id or head (spliced in from another
  pack, even one with the same name and size) are refused.
- Any one intact guard is enough; damaged guards are rewritten by `mend`. If
  every guard is damaged, the facet-list rebuild above still applies.
- Guard scans of untrusted input run in a single linear pass bounded by the
  file size, with a size-scaled `SGHG` hit cap (`max(size / 1024, 64)`),
  deduplication by `(head, placed)`, at most 8 distinct candidate heads,
  a shared 3-second CPU-only budget (excluding disk I/O wait) across guard
  inspection and framing rebuild, Ctrl-C checks, and a reused 1 MiB window.
  A legit pack with wiped front guards or slow disk reads is not cut off by
  a fixed byte or I/O wall-clock cap; exceeding the hit, candidate, or CPU
  budget fails closed on the streaming path without loading the whole file
  into memory (exit code 2 with recovery hints).

The SHA-256 only detects accidental damage; like the rest of an unsigned pack it
is not a MAC. A guard repeats only what the head already holds in the clear (name,
sizes, star count) plus a random pack id; it adds no chunk fingerprints. If the
pending metadata-leak change moves the pack name out of the head, the guard's
head copy must follow it.

### Space cost (measured)

Per star: 83 bytes + one copy of the head (26 bytes + the name). With the default
4 MiB chunks (`seal`, `--mode reflection` and `--mode seal`, random data), old
main build of 16 October 2026 vs this one:

| File | Mode | Before | After | Added | Overhead |
|---|---|---:|---:|---:|---:|
| 8 MiB (2 stars) | reflection | 11,191,480 | 11,191,710 | 230 | 0.0021% |
| 8 MiB | seal | 16,783,864 | 16,784,094 | 230 | 0.0014% |
| 64 MiB (16 stars) | reflection | 89,531,561 | 89,533,417 | 1,856 | 0.0021% |
| 64 MiB | seal | 134,270,633 | 134,272,489 | 1,856 | 0.0014% |
| 256 MiB (64 stars) | reflection | 358,126,122 | 358,133,610 | 7,488 | 0.0021% |
| 256 MiB | seal | 537,082,410 | 537,089,898 | 7,488 | 0.0014% |
| 64 MiB of zeros (compresses to ~140 KB) | reflection | 139,945 | 141,801 | 1,856 | 1.33% |

So about 116 bytes per 4 MiB star for a short name (0.002%), at most 364 bytes per
star with a 255-byte name. Only packs whose chunks compress to almost nothing see
a visible percentage, and there the absolute cost is still ~116 bytes per chunk.

## One more fail-closed rule

A file that is just one star still behind its 8-byte pack framing (the head is
damaged and every other star is missing) used to open as if that one 4 MiB chunk
were the whole file, because a single seal may have a few bytes of leading junk.
Now any seal whose header is preceded, within the first 289 bytes, by a length
that equals the seal's own size is refused with "this file holds one part of a
large-file pack". Tests: `packhead::tests::old_format_refuses_when_the_evidence_is_gone`.

## Tests

- `crate/sigil/src/packhead.rs` tests: old fixtures open exactly and `mend` leaves
  them byte-identical; a version 1 head still opens; every head byte damaged three
  ways; whole head wiped (plain and passphrase packs, in-memory mend, index, range
  unseal, suggested name); wrong or missing key after a rebuild; swapped stars with
  the head wiped; head plus facet list damaged, truncations at many points, damaged
  star framing; facet list alone damaged; a single seal is never taken for a pack.
- `crate/sigil/src/packhead.rs` guard tests: guard shape and space per star, what a
  pre-guard reader does with a guarded star, stripping guards gives the old layout;
  every head byte of a new pack (long name) damaged three ways is restored byte for
  byte; head and facet list both damaged (plain and passphrase, file and in-memory
  mend, list cut off); any one intact guard is enough, a pre-guard mend's shifted
  stars still open and are re-guarded; star bit flips and head damage heal together;
  swapped, spliced (including a same-name, same-size twin with the facet list
  damaged) and truncated packs refused; wrong key fails closed, keyless mend works;
  CDC packs are guarded too.
- `crate/sigil/tests/cli_pack_head.rs`: `sigil unseal` / `sigil mend` on an old pack
  with its magic wiped (mend output is byte-identical to the original), a wrong
  total mended in place, an unrebuildable head still refused with no output, and a
  new pack with head and facet list wiped coming back byte-exact.
- `packhead::tests::guard_scan_crafted_worst_case_is_bounded`,
  `guard_scan_2gib_sghg_src_fails_closed_subsecond`,
  `guard_scan_recovers_beyond_256mib_when_front_guards_wiped`,
  `guard_scan_restores_many_star_pack_beyond_64_corrupt_guards`,
  `guard_scan_and_framing_rebuild_succeed_on_throttled_30mbs_src`,
  `header::tests::locate_from_ember_32mib_dense_sgem_is_bounded`, and
  `cli_pack_head::crafted_guard_flood_mend_and_unseal_fail_closed_with_hints`.
- `doctor::tests::damaged_pack_head_is_reported_as_mendable`.
- `crate/sigil/tests/cli_pack_agree.rs`: `detect`, `scry`, `unseal` and `mend` give the
  same verdict on a pack with an inserted, deleted or front-dropped run, and all four
  refuse a shifted pack whose part list is wiped, that is truncated, or whose insert
  is longer than the search window; a wrong passphrase still fails closed; `detect`
  and `mend` agree on several inserts, a larger front drop and a damaged trailer; an
  inserted run is described as extra bytes, not as a short part.

Known gap: for a pack with several inserts in different parts, or a front drop that
only a guard copy can restore, `mend` repairs it while `unseal` and `scry` stop at the
first layout they find and point at `mend`.
