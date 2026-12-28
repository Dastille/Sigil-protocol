# Combined repair

**Status: the default for a single file of 1 MiB (1,048,576 bytes) or more, and for a folder (Tome) body of 1 MiB or more.**

**Format change:** folder bodies (Tome versions 2 to 5) of 1 MiB or more are now wrapped in combined repair by default. Older builds cannot read these folders. See "Folder bodies" below. `sigil seal`
writes a *combined-repair file* (marker `SGDRWRAP`, layout version 1, wrapping a large-file pack)
when the input is one file at least `COMBINED_DEFAULT_MIN_BYTES` long (`combined/mod.rs`) and
no option combined repair does not take was given (`--cross-chunk-repair`, `--mode glyph`,
`--cdc`, `--pieces`, `--even-chunks`, `--pad`, `--shards`, `--piece-mb`, a non-default `--mds`). Smaller files
and folder bodies keep the standard layout. `--standard-repair` keeps the standard layout for any
file or folder; `--combined-repair` asks for combined repair on a smaller file or folder too. Older builds do not
read a combined-repair file and write nothing (below, "Compatibility"); files made the old ways
read exactly as before. Byte layout: below and
`docs/sigil-v1.txt`, section "COMBINED REPAIR FILE". Code: `crate/sigil/src/combined/`.

## Abstract

Sigil's per-part repair and its opt-in cross-chunk repair each fail on one common kind of
damage: per-part repair cannot use spare bytes outside a damaged part, and cross-chunk repair
codes 136-symbol words over GF(2^8), whose share of lost sectors varies too much at 15–20%
random sector loss. Combined repair uses two codes in series (a concatenated code): a short
Reed–Solomon code inside every 512-byte block fixes scattered wrong bytes in place, and a long
Reed–Solomon code over GF(2^16), with up to 32,768 data blocks per code word, rebuilds the
blocks the inner code gives up on. The stored file is no larger than the standard seal of the
same file and within 512 bytes of it, except for data that compresses to a few KB (see "Limits"). Measured results are in "Measurements".

## Problem

One layout should survive random sector loss (512 B or 4 KiB sectors), scattered bit rot, the
two together, bursts and a cut-off end, at the stored size of the standard seal, and refuse
rather than write wrong bytes when it cannot.

## Layout

A combined-repair file is

    head slots (4 × 4096 B) | body (B blocks × 512 B) | head slots (4 × 4096 B)

**Payload.** A large-file pack (head version 2) of the input file whose parts carry no repair
pieces of their own (Glyph parts). The pack keeps its own part headers, digests, AEAD tags
(when encrypted), guards and SGFC part list.

**Head record** (128 bytes, little endian):

| bytes | field |
|---|---|
| 0..8 | marker `SGDRWRAP`. Bytes 0..4 are the Tome magic `SGDR`. Byte 4 is 87 (0x57), a Tome version reserved for this marker (Tomes use 1..=5; see `docs/sigil-v1.txt`). A reader checks that pair before it parses a Tome. If damage changes byte 4 to a value no Tome uses, the head copies still name the file and it opens as a combined-repair file (`a_damaged_marker_at_the_start_of_the_file_still_restores`). One flipped bit of byte 4 never gives a Tome version (1..=5); several flipped bits that happen to do so would read as a Tome and fail closed |
| 8 | layout version (1). Any other version, when the record digest matches: "made by a newer sigil", nothing written |
| 9 | inner strength `t` (this build writes 4; readers accept 1..=16) |
| 10 | seal mode the repair share was sized for: 0 not recorded, 1 Reflection, 2 Seal, 3 Glyph. Any other value, when the record digest matches: "made by a newer sigil", nothing written. Shown as the file's type when it is one of 0..=3 |
| 11 | zero |
| 12..16 | block size, 512 |
| 16..20 | slot size, 4096 |
| 20..24 | slots per end, 4 |
| 24..32 | payload length `L` |
| 32..48 | file id (16 random bytes) |
| 48..80 | SHA-256 of the payload |
| 80..84 | outer words `G` |
| 84..88 | data blocks per word `K` |
| 88..92 | parity blocks per word `R` |
| 92..96 | zero |
| 96..128 | SHA-256 of bytes 0..96 |

Every 4 KiB slot holds 32 copies of the record (256 copies in all). A reader accepts a record
only when its SHA-256 matches, its fixed fields hold the values above, and `G` and `K` equal the
values derived from `L` and `t` (below). Copies that pass but disagree make the reader refuse.
When no copy passes, the bitwise majority of all copies read is tried, and used only if it
passes the same checks. A record with a valid checksum and a layout version other than 1, or
a seal mode other than 0..=3, is refused with "made by a newer sigil … update Sigil". A bad
checksum is damage, not that refusal. Copies that pass but disagree still refuse.

**Geometry.** Shard size `S = 2·(255 − 2t) − 4` (490 bytes at `t = 4`). The payload is cut into
`N = max(1, ceil(L / S))` shards (the last zero-padded), `G = ceil(N / 32768)` words,
`K = ceil(N / G)` data shards per word, `D = G·K` data blocks. Body block `b < D` holds shard `b`
(the payload is stored in order) and belongs to word `b mod G`, index `b div G`. Parity shard `j`
of word `w` is body block `D + j·G + w`. Every word is spread evenly across the whole body, so a
contiguous burst of `m` blocks costs each word at most `ceil(m / G)` blocks.

**Outer code.** Each word's `K` data shards and `R` parity shards are a Reed–Solomon erasure
code over GF(2^16) as implemented by `reed-solomon-simd` 3.1 (Leopard-RS). The writer picks the
largest `R` whose total stored size `2·16384 + G·(K + R)·512` is at most the exact stored size of
the standard file for the same input and options, and at least 1. That size is measured, not
estimated: each part is sealed once more in the standard mode and its length is kept (parts whose
repair-free seal has the same length share one measurement). A file of one chunk or less is a
single classic seal in the standard layout, so it has no pack framing to add; a larger file adds
the pack head, an 8-byte length and a guard per part, and the facet list.

**Inner code.** Each 512-byte block is two code words of the crate's systematic Reed–Solomon
code over GF(2^8), RS(255, 255 − 2t) with `x_i = i + 1`, then two zero bytes. The two words'
message bytes are `shard ‖ CRC-32(file id ‖ b as u64 ‖ shard)`, so a block holds its shard and a
check bound to this file and to its own block number.

### Folder bodies (format change)

**Format change.** A default Tome keeps its 17-byte head and wraps its body in the same
combined-repair layout used for a single file:

    Tome head (17 B): "SGDR" | ver (2..=5) | file count u32 | body_len u64 | combined-repair file

`body_len` is the length of the stored combined-repair wrapper (head slots, blocks and end head
slots). The wrapped payload is an `SGWK` work pack holding the folder list, as for a standard
large Tome. The threshold applies to the inner folder list before it is sealed: at least
1,048,576 bytes gets combined repair. Sealing the names of an existing
plain folder uses the same default. New large Tome bodies store the fixed name
`folder.sgdr` in the pack head; earlier builds stored the writer's scratch-file name there.
Readers still accept both names.

`--standard-repair` writes the previous standard layout. `--combined-repair` wraps a smaller
folder body too. `--mode glyph`, the older Tome layout (`--old-tome-layout`) and the other
options that keep a single file on the standard layout keep a folder on the standard layout.
Plain v1 Tomes have no single body and are unchanged.

The 17-byte Tome head is outside the repair data, as before. Reading refuses a changed body
length and bytes appended after the body. A cut-off combined Tome can still be read when its
repair data rebuilds it. `mend` rebuilds the body length and, for an unencrypted Tome, the
member count, and keeps the combined-repair layout.

Tail limit: everything after the last block that holds payload bytes can be removed (padding
blocks, all parity blocks and the 16 KiB of end head copies). Removing one more whole block, the
last block holding payload, leaves a lost payload block with no parity, and `unseal`, `verify`
and `mend` refuse the file
(`cli_combined_repair::folder_combined::tail_truncation_at_the_limit_and_one_block_past_it`).
A smaller cut into that last block may still be repaired by the block's inner code or may
remove only padding.

## Repair

`unseal`, `mend`, `verify` and the other pack readers read the payload through a repairing view
(`combined/view.rs`). Repair runs per outer word and only where a read needs it, cheapest first:

1. **Inner fix.** Each block read is decoded by its inner code (up to `t` wrong bytes per word
   are corrected, errors-and-erasures Berlekamp–Massey in `grs.rs`). A clean or corrected block
   whose CRC passes is used at once.
2. **Outer rebuild.** When a block is lost (inner decode fails or the CRC fails), its whole word
   is read and inner-decoded, and lost data blocks are rebuilt by erasure decoding. At most one
   word is held in memory; rebuilt words go to an unnamed scratch file.
3. **Deep retry.** When a word has lost at most 64 blocks more than it has parity, up to 128 of
   its lost blocks are retried by guess-and-check decoding: for a block whose other inner word
   decodes, every pair of positions of the failing word is erased in turn (a word with `t + 1`
   wrong bytes decodes when the guess hits two of them) and a guess is kept only when the
   block's CRC passes; two different passing guesses make it refuse. Wiped or filled sectors
   are skipped. Then the outer rebuild runs again.
4. **Head vote** (when the view opens), as above.

A word that still cannot be rebuilt hands its readers the raw bytes of the lost blocks, which
the pack's own checks refuse. `sigil mend` then reports what was tried, how many blocks could
not be rebuilt, and (when the pack layout can be read) which parts were lost. A successful mend
writes the pack again and wraps it again at the same strength (same share of parity per word).
A file made the old ways is repaired exactly as before; it carries no combined-repair data.

`SIGIL_COMBINED_NO_DEEP_RETRY=1` turns step 3 off. It exists to measure the deep retry against
single-pass repair and is not meant for normal use.

## Compatibility

* **Folder format change.** This build still opens, verifies, lists, mounts and mends every
  earlier folder layout: v1 plain, v2 encrypted, v3 and v4 protected plain, v5 encrypted, with
  either a classic seal or an SGWK per-part pack as the body. Mending such a folder keeps its
  earlier layout. The test
  `cli_combined_repair::folder_combined::base_fixtures_of_every_folder_layout_still_open_verify_and_mend`
  uses fixtures written by the build before this change.
* **Older builds and new folders.** A build from before this change refuses a folder with a
  combined-repair body and writes nothing. On the previous build, plain and encrypted folders
  give `read past the end of the pack` for `unseal`, and errors for `verify`, `scry` and
  `mend`, with no crash. Use `--standard-repair` for readers on an older build.

* Files sealed before this change, and files sealed with `--standard-repair`, are read and
  mended exactly as before.
* A build without combined repair writes nothing for a combined-repair file. The v0.9.0
  release reads the marker as a Tome it does not know. On a 1 MiB + 1 byte file and a 2 MB
  file, plain and with a passphrase, `unseal -o`, `scry`, `verify` and `mend -o -y` each
  exit nonzero, write no output file, and print `unknown Tome version 87: made by a newer
  sigil, or damaged (update sigil and try again` (`mend` adds the file name and says nothing
  was written). The same commands on the previous marker (`SGCBWRAP`) exit with
  `NOT recoverable` and also write nothing. This build opens the new files. Seal with
  `--standard-repair` for a reader on an older build.
* A head whose records carry a layout version other than 1, or a seal mode other than 0..=3,
  is refused by `unseal`, `scry`, `verify` and `mend` with "made by a newer sigil" and
  "update Sigil", never called damaged and never written from
  (`unknown_mode_and_higher_version_say_newer_sigil`,
  `a_newer_head_version_says_update_sigil_everywhere`,
  `unknown_seal_mode_says_newer_sigil_everywhere`).
  Disagreeing head copies still refuse with "head copies disagree"
  (`head_copies_that_disagree_are_refused_not_called_damage`). A record whose checksum fails
  is damage: one bad copy is ignored when another copy checks, and a marker bit flipped in
  every copy (checksum left stale) fails closed with nothing written
  (`marker_bitflip_truncation_and_wrong_key_fail_closed`).
* A file sealed by this build without `--standard-repair` needs this build or a later one to
  open. To make a file for an older build, seal it with `--standard-repair`.
* An existing `SGWK` work pack can be wrapped in this layout afterwards with
  `sigil upgrade INPUT --repair combined`, with no key or passphrase
  (`cli_upgrade::plain_sgwk_upgrades_to_combined_with_matching_payload`,
  `cli_upgrade::encrypted_sgwk_upgrades_without_a_key`). The inner payload is the verified
  pack bytes (SHA-256 matches). A classic single `SGIL` seal is refused: wrapping it would
  need a reader change (`cli_upgrade::classic_single_sgil_seals_are_refused`). Default
  output is `INPUT.upgraded.sg1`. The combined file is written beside the output, checked,
  synced, and placed by hard link, which fails if that name is already taken, so an
  existing output is never overwritten (`cli_upgrade::existing_output_is_refused`,
  `cli_upgrade::new_output_placement_refuses_existing_target_without_overwrite`). The
  parent directory is synced after placement. `--in-place` with keep-old (the default)
  moves `INPUT` to `INPUT.prev-<short-id>` and then places the new file at `INPUT`; a
  crash between those two steps leaves the previous copy at the backup path
  (`cli_upgrade::in_place_keeps_or_drops_the_previous_copy`,
  `cli_upgrade::in_place_backup_refuses_existing_name_without_overwrite`).
  `--in-place --no-keep-old` replaces `INPUT` with one rename. `--in-place` on a symbolic
  link replaces the link itself and leaves the target untouched. An already-combined file
  is a no-op; `--json` then reports `"output":null` and does not name an unwritten default
  path (`cli_upgrade::already_combined_is_a_noop`,
  `cli_upgrade::already_combined_json_does_not_claim_unwritten_output`).
  On filesystems that refuse hard links, placement falls back to a check then
  `rename`, which can overwrite a name created in that gap; `staging.rs` and
  `out_guard.rs` share the same fallback.

## Threat model

* **Covered: accidental damage.** Sector loss, bit rot, bursts, a cut-off end, blocks read from
  the wrong place (the CRC binds the block number), damaged head copies.
* **Not covered by this layer: an attacker.** CRC-32, Reed–Solomon and the head SHA-256 are not
  authenticators; anyone who can write the file can write a self-consistent combined-repair file.
  Integrity and authenticity belong to the pack: every part is checked against its own header,
  digest (and AEAD tag when encrypted) and the SGFC part list before `unseal` writes or `mend`
  keeps a byte. Forged or damaged repair data can therefore make a repair fail, but cannot make
  `unseal` write wrong plaintext or `mend` keep a wrong pack unless it also defeats those checks
  (`docs/FAIL-CLOSED.md`). Tests: `combined::tests::wrong_place_and_forged_repair_data_*`,
  `cli_combined_repair::wrong_key_forged_repair_data_and_too_much_damage_fail_closed`.
* **Confidentiality.** The layer adds the payload SHA-256 and length in clear. For an encrypted
  pack the payload is ciphertext, so the hash reveals nothing about the plaintext beyond what the
  ciphertext length already does; the hash does let anyone confirm that two combined-repair
  files wrap the same pack bytes.
* **Resource use on hostile input.** Every count comes from a checked head and is bounded by the
  file size (a head describing a file more than four times larger is ignored); the deep retry is
  bounded per word; repair loops honour the `mend` stop and time limits.

## Limits

* Folder bodies: the 17-byte outer Tome head is not covered by the body's repair data.
  `unseal` can restore the folder when that head is destroyed in place and the combined marker
  right behind it remains. If the whole head is removed, the remaining bytes are a combined-repair
  file holding the internal folder list.
* Reading a folder with combined repair checks the SHA-256 of the whole decoded body, which
  reads the body an additional time.

* The head slots add 32 KiB, so a file whose standard seal is small can be larger with combined
  repair. For input of 1 MiB or more this only happens when the data compresses to a few KB
  (3,000,000 bytes of repeated text sealed with a passphrase in Seal mode: 18,407 B standard,
  43,520 B combined; pinned by `highly_compressible_data_pays_the_fixed_head_floor`). For
  incompressible data the combined file is never larger than the standard one and within 512
  bytes of it: `combined_is_never_larger_than_standard` checks 1 MiB, 3,000,000 bytes and a
  two-part file, Reflection and Seal, plain and encrypted; `default_seal_switches_to_combined_at_one_mib`
  checks the cutoff (1 MiB − 1 byte stays standard, 1 MiB is combined) and
  `round_trips_at_many_sizes_within_the_standard_size` checks 1 MiB and 9,000,001 bytes.
* Speed (release build, one run each, random data): sealing 4 GiB took 253 s against 203 s for
  the standard layout, and mending a healthy 4 GiB file took 169 s against 27 s, because the
  mended pack is wrapped again. Mending a damaged combined file and encrypted seals were not
  timed.
* Two of every 512 bytes are padding.
* Repair needs inserted or deleted bytes to be absent: a shift moves every later block to a
  different block number, which the inner CRC then rejects. Cross-chunk repair handles small
  shifts; combined repair does not.
* The deep retry only helps words a few blocks short of their parity (at most 64) and costs up
  to about a second per retried block. No end-to-end test or measurement here has made it change
  an outcome; it is covered at the single-block level only (`deep_retry_recovers_*`).
* `scry` names the combined repair in its summary; the `--json` card has no combined-repair
  field yet (cross-chunk repair has none either).

## Measurements

How: `seal` with each method through the real binary, seeded damage applied to the stored file
(same damage for every method), then `unseal`, else `mend` then `unseal`. A trial counts as
recovered only when the output equals the input byte for byte. No method is given a map of the
damage; stored size includes each method's detection data. Sector loss zeroes whole sectors at
random; flips are independent bit flips; bursts zero one contiguous run. 16 MiB random: 200
trials per cell; 16 MiB text, 256 MiB and 1 GiB: fewer (see the trial counts). Upper bounds are
one-sided 95% Clopper–Pearson. Wrong output (a recovered-looking file that differs): 0 in every
trial of every run. Stored size, 16 MiB random: combined 22,383,616 B, standard seal 22,384,040 B,
cross-chunk 22,315,008 B.

16 MiB random, failures per 200 trials (95% upper bound):

| damage | combined | cross-chunk | standard |
|---|---|---|---|
| 512 B sectors lost 10% / 15% / 20% | 0 / 0 / 0 (≤1.5%) | 3 / 191 / 200 | 200 / 200 / 200 |
| 4 KiB sectors lost 10% / 15% / 20% | 0 / 0 / 0 (≤1.5%) | 21 / 132 / 200 | 200 / 200 / 200 |
| bit flips 1e-4 / 1e-3 | 0 / 0 (≤1.5%) | 1 / 0 | 4 / 200 |
| 10% sectors + flips 1e-4 | 0 (≤1.5%) | 200 | 200 |
| burst 1% / 5% / 10% / 20% | 0 / 0 / 0 / 0 (≤1.5%) | 0 / 0 / 0 / 0 | 0 / 38 / 186 / 200 |

Where it stops (combined, 16 MiB random, 200 trials each): 23% and 26% sector loss, a 25% and
a 30% burst, 1.4e-3 / 1.6e-3 / 1.8e-3 / 2e-3 / 3e-3 bit flips, and 15% sectors + 1e-3 flips all
fail 200/200; 1.2e-3 flips pass 200/200. The repair data is about 21.5% of the stored blocks at
this size, so the limit is the repair budget, not the decoder. Other sizes and data: 256 MiB
(20 trials per cell) and 1 GiB (5) show the same pattern with wider bounds; 16 MiB text
(50 trials) passes everywhere except 20% loss, where combined failed 11/50 at 4 KiB sectors
and 1/50 at 512 B (a ~4 MB file, so the lost share varies more from trial to trial; I have not
tested that explanation). The deep retry never changed an outcome (single-pass and deep-retry runs were compared on
16 MiB random at 20% sector loss, 1.2e-3 to 3e-3 flips, mixed damage and a 20% burst, and
are identical); it runs only on a word a few blocks
short of its repair data, and every failing cell above is short by thousands of blocks.
Raw per-trial CSVs and the harness are kept with the build record.

## Prior work

G. D. Forney, *Concatenated Codes*, MIT Press, 1966. Cross-interleaved Reed–Solomon coding on
CD (IEC 60908) and DVD storage uses the same inner/outer idea. Outer code: S.-J. Lin,
T. Y. Al-Naffouri, Y. S. Han, W.-H. Chung, "Novel Polynomial Basis and Its Application to
Reed–Solomon Erasure Codes", IEEE Trans. Inf. Theory 62(11), 2016. Guess-and-check decoding:
D. Chase, "A class of algorithms for decoding block codes with channel measurement
information", IEEE Trans. Inf. Theory 18(1), 1972 (here without channel reliabilities).
