# Repair data that crosses chunks: design options

> **Status (December 2026): built as the opt-in `sigil seal --cross-chunk-repair` (pack head
> version 3, same stored size as the default seal). The format, limits and measurements are in
> [CROSS-CHUNK-REPAIR.md](CROSS-CHUNK-REPAIR.md) and `docs/sigil-v1.txt`. The text below is the
> design note as written before the code; where the two differ, the code and CROSS-CHUNK-REPAIR.md
> are right.**

**Status: design only. No code and no format change is part of this note. Everything it
proposes is additive and opt-in, and the first two steps need no format change at all.
Statements about the code were read in the source at the commit this note was written against.
Numbers come from [REPAIR-HEAD-TO-HEAD.md](REPAIR-HEAD-TO-HEAD.md) or from the bounded runs in
section 3 (results in `docs/research/chunk-local-repair-results.jsonl`). Anything that was not
measured or read is marked "unverified"; byte counts and tolerances for designs that do not
exist yet are a counting model (section 4), not measurements.**

## Abstract

For a file over 4 MiB, Sigil stores one complete Reed-Solomon seal per 4 MiB chunk, and a chunk
can only be repaired from its own repair data. Damage that is small compared with the whole file
but large compared with one chunk is therefore lost, while RAR and PAR2, whose recovery data
covers the whole file, recover it. In the head-to-head this happened on the 39 MB MP4 for a burst
of 5% or more, for a front loss of 5% or more, and for tail cuts; and on the 4.4 MB MP3 for tail
cuts of 5% and 10%. This note explains the cause from the code, confirms it with a bounded re-run,
shows that two changes with no format change already close part of the gap, and compares three
ways of putting repair data across chunks, with the bytes each costs, what each recovers, the
format impact and the risks.

Sections 1 to 3 are the cause and the evidence. Sections 4 to 6 are the options and a
recommendation. Sections 7 to 11 are format impact, threat model, bounds, tests and limits.
Section 12 lists the decisions that are open.

## 1. What the code does today

Read in `crate/sigil/src/work.rs`, `lib.rs`, `packhead.rs`:

* **One star per chunk.** A file larger than `--chunk` (default `DEFAULT_CHUNK`, 4 MiB) becomes
  a large-file pack: a pack head, then one complete seal (a "star") per chunk behind an 8-byte
  length, then the facet list (`SGFC`, the SHA-256 of every chunk in order). `inscribe_ranges`
  seals each chunk on its own with `seal_kn_to`. A file of one chunk or less is a single seal.
* **Repair data is inside each star.** Reflection mode is 12 data shards of 16 (any 12 rebuild
  the star, 4 spare); Seal mode is 8 of 16 (`Mode::kn`). With 4 MiB chunks `choose_kn` keeps
  16 shards, so a shard is about 350 KiB in Reflection mode and 512 KiB in Seal mode.
* **Mend works one star at a time.** `mend_chunk_star` calls the ordinary RS mend on that star
  alone; fewer than `k` intact shards ends in "part N of M is too damaged to mend" and nothing is
  written. Nothing in one star helps another.
* **A missing or mostly missing star is refused.** `resync` accepts a cut part only when at least
  half its bytes remain; a part that is gone is refused (see the comments on `resync` and
  `resync_shifted`). The facet list names every star, so a missing star is detected, not guessed.
* **The last star is whatever is left.** Chunks are fixed at 4 MiB, so the last star holds
  `size mod 4 MiB` bytes, from almost nothing to almost a full chunk. Its repair data is
  proportional to its own size.

## 2. Why this makes the gap

Per star the tolerance is 4 of 16 shards, 25% of that star's stored bytes. A star of a 4 MiB chunk
stores about 5.6 MB (16 shards of about 350 KB); four shards are about 1.4 MB. In a 50.7 MB pack
(the size the 38 MB test file reaches in Reflection mode) that is 2.8% of the file.

* **A burst** is one contiguous run. Anything over about 2.8% of the stored bytes can put more
  than 4 shards of one star out of use, unless it happens to straddle a star boundary. The pack
  as a whole holds 33% repair data, but only the 4 spare shards of the star that was hit count.
* **A front loss** removes the start of star 1 (and the pack head). Same limit.
* **A tail cut** removes the end of the last star. Because the last star is only
  `size mod 4 MiB`, its tolerance is 25% of a possibly tiny star: a cut of a few percent of the
  file removes the whole star, which is refused.

PAR2 and RAR spent the same stored bytes (equal-bytes method of the head-to-head) as one
code over the whole file, so any 25% or so of the file may be lost anywhere. The gap is not
a lack of repair bytes. It is where they are.

## 3. Evidence

### 3.1 From the head-to-head (REPAIR-HEAD-TO-HEAD.md, raw results kept with it)

`●` every seed recovered, `○` at least one not. Levels as in that note. MP4: one seed per level,
Reflection only. MP3: burst 4 seeds, the others 1 seed.

| File, mode | Damage (levels) | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| MP4, Reflection | burst 0.5%, 2%, 5%, 10%, 20% | ● ● ○ ○ ○ | ● ● ● ● ● | ● ● ● ● ● |
| MP4, Reflection | front removed 0.1%, 1%, 5%, 10% | ● ● ○ ○ | ● ● ● ● | ● ● ● ● |
| MP4, Reflection | truncate 1%, 5%, 10%, 25% | ○ ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ○ |
| MP3, Reflection | truncate 1%, 5%, 10%, 25% | ● ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ○ |
| MP3, Seal | truncate 1%, 5%, 10%, 25% | ● ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ● |
| MP3, Reflection | burst 0.5%, 2%, 5%, 10%, 20% | ● ● ● ● ○ | ● ● ● ● ● | ● ● ● ● ● |

On tail cuts RAR recovered none of the files, so only PAR2 is ahead of Sigil there; on bursts and
front loss both RAR and PAR2 are ahead.
The MP3 burst of 20% was lost in 1 of 4 seeds; the MP3 burst of 5% was recovered in all 4.

### 3.2 Bounded re-run on a file with known size

The MP3 and MP4 of the head-to-head are not kept, so the cause was re-checked on a 38,000,000-byte
file of random bytes from a fixed-seed generator (an MP4 has no redundancy a compressor could use,
so this is a fair stand-in for its size, not for its bytes). `sigil seal` (Reflection, default
chunk) gives a 50,702,659-byte pack of 10 stars (9 full, the last 251,264 bytes of file). The
pack was damaged (a burst starts 5%, 33%, 50% or 80% of the way in; front and tail damage has one
position), then `sigil mend`,
then `sigil unseal`, and the result compared with the original by SHA-256. Tool and script:
`docs/research/chunk-local-repair-measure.py`.

| Damage (share of stored bytes) | Recovered, 4 runs |
|---|---|
| burst 1%, 2% | 4 of 4, 4 of 4 |
| burst 2.5%, 3%, 4% | 3 of 4, 1 of 4, 1 of 4 |
| burst 5% | 0 of 4 |
| front removed 1%, 2% | 4 of 4, 4 of 4 |
| front removed 3%, 5% | 0 of 4, 0 of 4 |
| tail cut 1%, 5%, 10% | 0 of 4 each |

The burst turns from always recovered to never recovered between 2% and 5%, which matches the
2.8% computed in section 2; the 2.5% to 4% rows depend on where the burst falls relative to star
boundaries. A tail cut of 1% (507 KB) is already more than the whole last star (about 335 KB stored).
On a 4,356,000-byte file (2 stars, last star about 160 KB of file) a tail cut of 0.1% was recovered
in 3 of 3 positions, and cuts of 1%, 2%, 5% and 10% were not (0 of 3 each).
The real MP3 recovered a 1% tail cut (1 seed); its last star is larger than this stand-in's. That
difference is not explained further here.

### 3.3 Two changes that need no format change

Both use only `--chunk`, which exists today.

**Balanced chunks (no tiny last star).** Choose the chunk size as the file size divided by the number
of stars (rounded up) instead of 4 MiB, so every star is about the same size.

| File | Chunk | Tail cut | Recovered |
|---|---|---|---|
| 4,356,000 bytes | 4 MiB (default; last star tiny) | 5%, 10% | 0 of 3, 0 of 3 |
| 4,356,000 bytes | 2,178,000 (2 equal stars) | 5%, 10% | 3 of 3, 3 of 3 |
| 38,000,000 bytes | 4 MiB | 1% | 0 of 4 |
| 38,000,000 bytes | 3,800,000 (10 equal stars) | 1% | 4 of 4 |
| 38,000,000 bytes | 3,800,000 | 5%, and front removed 3% | 0 of 4, 0 of 4 |

Stored size changed by less than 20 bytes (5,815,227 against 5,815,211 for the 4.36 MB file).
Balanced chunks fix the MP3 tail cuts and the small tail cuts of the MP4. They do not help a burst
or a front loss: a star is still 25%-tolerant of its own bytes only.

**A larger chunk.** The same 38,000,000-byte file, same four positions:

| `--chunk` | burst 5% | burst 10% | burst 20% | front removed 5% | tail cut 1% | tail cut 5% |
|---|---|---|---|---|---|---|
| 4 MiB (default) | 0 of 4 | not run | not run | 0 of 4 | 0 of 4 | 0 of 4 |
| 8 MiB | 1 of 4 | 0 of 4 | 0 of 4 | 4 of 4 | 4 of 4 | 0 of 4 |
| 16 MiB | 4 of 4 | 2 of 4 | 0 of 4 | 4 of 4 | 4 of 4 | 0 of 4 |
| 64 MiB (one star) | 4 of 4 | 4 of 4 | 4 of 4 | 4 of 4 | 4 of 4 | 4 of 4 |

(Bursts of 10% and 20% were not run at the default chunk; the head-to-head lost them on the MP4,
one seed each.) For front removed and tail cut the four runs are the same damage. One star holding
the whole file recovered every damage tried, up to a 20% burst; a (12,16) code allows 25%. On a 400 MB random file a 10% burst was lost at the default chunk
and recovered with `--chunk 1073741824` (one star): peak memory 40 MiB for seal and for mend, 22 MiB
for unseal, `mend` 9.1 s, SHA-256 equal to the original (one run).
These need no new format, but a single star is decoded whole by `mount` (VAULT-MOUNT-NEST.md), and
range reads then cost a whole-star decode; neither cost was measured here. Whether a single seal
has a size limit (an AES-GCM message limit, for one) was not checked: unverified.

## 4. Options

All rows use the same counting model (`docs/research/chunk-local-repair-model.py`): a shard is lost
if damage touches any of its bytes; a star survives with at least `k` shards. The model's
"current" column agrees with the 52 real runs of section 3.2 in 52 of 52 cases. It does not
reproduce the real MP3's 1% tail cut (it says lost, the real file recovered it), so for tail cuts of
a few percent on small files treat it as pessimistic. Columns for designs that do not exist are model
output, not measurements. File: 38 MB, 10 stars, Reflection. "Parity star" and "block parity" are
defined below. Success is the share of 400 random damage positions.

| Damage | Today (12/16 per star) | A: 1 parity star per 10 stars | B: block parity 10% | C: interleaved shards | D: in-star 14/16 + block parity (same stored bytes as today) |
|---|---|---|---|---|---|
| burst 3% | 19% | 100% | 100% | 100% | 100% |
| burst 5% | 4% | 100% | 100% | 100% | 100% |
| burst 10% | 0% | 99% | 0% | 100% | 100% |
| burst 20% | 0% | 0% | 0% | 100% | 0% |
| front removed 5% | 0% | 100% | 100% | 100% | 100% |
| front removed 10% | 0% | 100% | 0% | 100% | 100% |
| tail cut 1% | 0% | 100% | 100% | 100% | 100% |
| tail cut 5% | 0% | 0% | 100% | 100% | 100% |
| extra bytes stored | 0 | about 11% | 10% | 0 | 0 |

(Block parity at 10% stops at a 10% burst because a loss of 10% plus block alignment exceeds the 10%
spare. Column D is the conservative model: it counts a damage as recovered when the in-star code alone
or the global code alone copes, and does not combine them.)

* **0. Balanced chunks, and `--chunk` guidance (no format change).** Section 3.3. Shipped as
  the opt-in `seal --even-chunks` (single file only; Vault versions keep the default). A writer
  option picking `chunk = ceil(size / ceil(size / 4 MiB))`. Cost: no
  extra bytes. Effect on a burst or front loss: none. Effect on chunk sharing between versions
  (CHUNK-SHARING.md): a file that grows changes the size of every star instead of only the last,
  so unchanged data would no longer sit in identical stars; not measured, so it should stay opt-in.
* **1. One star for files up to a size cap (no format change).** Section 3.3: the `--chunk` option
  already makes this; the open question is the cap and the mount cost, not new code.
* **A. Parity stars.** After every group of G stars (G about 10), R extra stars made by an RS code
  across the group: parity star `r` holds, for each shard position `j`, the combination of shard
  `j` of the G stars. A star that is unreadable, even entirely, is rebuilt shard by shard from the
  others and the parity star. Cost: R/G of the stored bytes (11% for R=1, G=10, counting that a
  parity star is as large as the largest star). Weakness shown in the table: a parity star at the
  very end of the file is itself cut by a tail cut, so it should not be last, and the last group
  may be smaller than G (a small last group costs a whole parity star).
* **B. Block parity (a global tier).** Split the stored bytes of the data stars into equal blocks
  (at most 255 per code word, the limit of the GF(256) code the crate already uses for scatter
  pieces and Deluge) and add `R` parity blocks, `R` about 5% to 20% of the blocks. Any `R` blocks may
  be lost anywhere. To keep the tolerance global for a file with many blocks, block `i` belongs
  to code word `i mod W` (striping), so a burst of `m` blocks puts at most `ceil(m / W)` blocks in
  one code word. A per-block SHA-256 list says which blocks are bad (as PAR2 does), so positions of
  erasures are known without trusting the star structure. Cost: `R/B` of the stored bytes plus a
  small list (32 bytes per block, about 8 KB per 255 blocks).
* **C. Interleaved shards.** Write shard `j` of all G stars of a group before shard `j+1`, so a
  contiguous burst of `m` shard widths hits `m/G` shards in each of G stars. No extra bytes. A star
  is then no longer one contiguous record, which changes the invariant that each record in the
  pack is a complete star (`work.rs`), the length framing, range reads, mount and the shift and
  framing repair of PACK-HEAD-REPAIR.md; a writer needs G stars in memory (about 54 MB for
  G=10 at 4 MiB chunks). This is the largest change of the three and was not prototyped.
* **D. Rebalance at equal bytes.** Keep today's 33% overhead but spend it as in-star 14/16 (14%)
  plus a global tier (about 17%). Model shows a burst up to 10% and a tail cut of 5% recovered. It
  shows nothing about bit rot, which the head-to-head found Sigil's current layout handles better
  than PAR2 and RAR (up to 1 flipped bit per 1,000 bytes on every file). In-star 14/16 tolerates
  2 bad shards per star instead of 4, so it may lose that. This needs measurement before it is
  proposed as a default, and it changes what existing documentation says about "any 12 of 16".

PAR2 and RAR in the head-to-head reached 20% bursts because they spent all of the 33% globally. Option D
reaches 10% to 17% for the same bytes and keeps fast local repair; options A and B are additions.

## 5. Placement: where the new repair data would live

Two ways to keep `.sg1` itself unchanged are possible, and one that changes it:

* **P1. Sidecar file (no `.sg1` change).** A separate file next to the pack (for example
  `photo.sg1` with `photo.sgq`, a placeholder name). It holds the parity blocks, a header with the
  pack's identity, and the per-block SHA-256 list. `sigil mend` uses it when present. Existing packs can
  be given one later. Cost: a second file that can be lost or separated, as with PAR2 files.
  Unverified: how `sigil frost place`, `scatter` and a Vault would carry the extra file.
* **P2. Inside the pack, after the facet list (format change, opt-in).** A new pack head version
  and a flag, a parity region and its own list. Old 0.9.0 readers must refuse such a pack, not read
  it wrongly. Unverified until tested (section 9); what is known is that the length framing must tile the
  file exactly (PACK-HEAD-REPAIR.md), so a trailing region is likely to be refused by an old reader.
* **P3. Interleaving (option C).** Changes the layout of the stars themselves.

P1 can carry options A and B and needs no `.sg1` change, so it is where a first measurement can be made
cheaply. P2 is the same code, with the bytes placed inside the file.

## 6. Recommendation

1. **Now, no format change:** add the balanced-chunk writer option (option 0), and document in the
   README that `--chunk` of at least the file size gives one star with whole-file tolerance, with
   the mount and range-read cost stated. Measured: closes the MP3 tail cuts, the MP4 tail cut of 1%,
   and bursts and front loss up to 20% on a single star.
2. **Next, still no `.sg1` change:** prototype block parity as a sidecar (option B in placement P1),
   opt-in, and run the head-to-head again on the MP3 and MP4 with the same damage. Only if it recovers
   the 5% to 10% bursts, the 5% front loss and the 5% to 10% tail cuts at the stated byte cost, and
   all the tamper tests of section 9 pass, bring a proposal to place it inside the pack (P2).
3. **Do not** start with interleaving or with the equal-bytes rebalance. The first has the largest
   format and invariant impact for a gain the sidecar can show first; the second changes the default
   bit-rot behaviour and needs its own measurement.

Option B is preferred over A because its byte cost is a free choice (5%, 10%), its parity
is not tied to a 4 MiB star (a small last group costs nothing extra), and one list identifies the
bad blocks. Option A is simpler to explain ("one spare star") but costs 11% at 10 stars, about 50% at 3 stars and about 100% at 2 stars (a parity star is as large
as the largest star), and was weaker on tail cuts in the model.

## 7. Format impact and how it stays additive

* **Default output stays byte-identical.** Without the new option `seal` writes exactly the bytes it
  writes today (a test, planned in section 9, compares the SHA-256 of a pack made before and after the change).
* **Sidecar (P1):** no `.sg1` byte changes. A sidecar that is missing, damaged or wrong for the pack is
  ignored and `mend` behaves as today.
* **In-pack (P2), if ever:** a new head version and flag. Packs without it are read as they are now,
  forever. A pack with it that an older reader cannot understand must be refused with a plain message,
  never mis-read. A tool to remove the extra region and return an ordinary pack is part of the proposal.
* **A single seal (a file of one chunk or less) is untouched.** It has no gap: the whole file is one star.
* **No change to key handling.** Parity is computed over stored bytes, which are ciphertext for a Warded
  pack, so `mend` with parity needs no key, as `mend` needs none now. Unverified: that a parity file adds
  no information about a Warded pack beyond its length and layout, which is the case for a linear
  function of ciphertext but needs a review by someone other than the author.

## 8. Threat model

* **Damage** to data, to the parity, or to both. The aim is that every outcome is either the original
  bytes or a refusal that writes nothing.
* **Tampering** with the sidecar or the parity region. The parity is untrusted input. A reconstructed
  star is accepted only if it passes what is checked today: the star's own header and checksums, its
  SHA-256 against the facet list, the pack head and total, then the AEAD for a Warded pack. A forged
  parity can therefore make a repair fail; it cannot make a wrong file open. A tampered facet list is
  the same problem it is today (it is not RS-coded; a damaged list is refused).
* **Binding.** The parity header names the pack (the pack id that guards already carry, for guarded packs;
  otherwise the facet list's digest) so parity of another pack is refused.
* **Not in scope:** an attacker who can rewrite the whole pack and its facet list consistently. That is
  the same as today; authenticity comes from the lock (Ward) or a signature, not from repair data.

## 9. Test plan

Fail closed:

* parity from another pack, a parity header with bad lengths, a truncated parity, and a parity whose
  blocks were flipped: `mend` refuses or ignores it and the result is the original or nothing; no
  output file on refusal;
* tamper that keeps every checksum in a star valid but changes bytes (the swap and splice cases already
  in `packhead` tests), with parity present;
* wrong key on a Warded pack: `mend` with parity works without it, `unseal` refuses and writes nothing;
* truncation inside the parity, and a parity larger than its declared bounds.

Measured edge (same method as the head-to-head, equal conditions, several seeds):

* the MP3 and MP4 with 5% to 10% bursts, 5% front loss, 5% to 10% tail cuts, with parity at 5% and 10%
  overhead, against PAR2 and RAR at the same total stored bytes;
* bit rot and 1% bursts must not get worse, and the extra time and peak memory of `seal` and `mend`
  are reported next to the head-to-head table.

Compatibility:

* default `seal` output byte-identical before and after;
* an old pack with a sidecar from a newer binary still opens with a 0.9.0 binary;
* (P2 only) a pack with the new region given to a 0.9.0 binary: refusal, never wrong bytes.

Bounds (section 10) each get a test that a crafted file hits the limit and ends in a refusal.

## 10. Resource bounds

Proposed, all unverified until implemented:

* at most 255 blocks per code word and a fixed number of code words, so the decode matrix is small and
  fixed; block size is the group span divided by the block count, at most 64 MiB;
* memory for encode and decode: `R` parity accumulators of one block each, plus one block, never the
  whole file (the same one-star-at-a-time rule `mend` has now);
* a cap on the total bytes read while looking for blocks, on candidate matches and on CPU time, using
  the same `repair_ctl` checks and limits as the shift and framing repair (64 MiB of scanning, 64 hits,
  3 s of CPU time excluding I/O wait);
* a cap on the size of the sidecar read (header plus list), and a refusal for a header that claims more.

Encoding costs `R` multiply-adds per stored byte per parity block set; for 10% parity on 50 MB that is on the
order of the PAR2 creation time measured in the head-to-head (1.4 s on the 39 MB MP4). Sigil's own
cost has not been measured.

## 11. Limitations

* The comparison of options is a counting model checked against real runs of today's layout only
  (52 of 52). It was not checked against any new layout, since none exists.
* The re-run used a random-byte file of the MP4's size, with 4 positions per level, not the MP4.
  The head-to-head's MP4 numbers are one seed per level.
* The model is pessimistic for tail cuts on the real MP3 (section 4).
* Not measured: Warded packs, content-defined chunks (`--cdc`), Tomes, Vault versions, `mount` with a
  large chunk, files over 400 MB, other chunk sizes between 16 MiB and 1 GiB, time and memory of any
  new code.
* Balanced chunks change how versions of a growing file share chunks; not measured.
* RAR recovery volumes and PAR2 above 100% redundancy were not compared (as in the head-to-head).
* The head-to-head used the same machine for all tools; no other machine was used.

## 12. Decisions needed

1. Is a **second file next to the pack** (sidecar) acceptable as the first form, or should repair data
   only ever live inside the `.sg1`? (Recommendation: sidecar first, in-pack only if the measurement
   earns it.)
2. What **extra byte budget** is acceptable for the protected form: 5%, 10% or more? PAR2 and RAR in the
   head-to-head got 20% bursts only because they put all their spare bytes in one global code.
3. May **balanced chunks** be a new opt-in option now, and later the default? It changes how versions of a
   growing file share chunks.
4. How should the README describe **`--chunk` equal to the file size**: as a supported way to get
   whole-file tolerance for files up to a stated size, given the mount and range-read cost?
5. A **name** for the command or option in the fantasy set (for example a cleric buff such as `bless`
   or `aid`; placeholder only, nothing has been named).
6. Whether to keep in-star repair at 12 of 16 (the recommendation) or later study 14 of 16 plus a global
   tier at the same total bytes.

## 13. What is not proposed

No change to a single seal, to the Tome list, to key handling or to the version number. No new
cryptographic primitive: the codes are the Reed-Solomon code the crate already has and SHA-256.
