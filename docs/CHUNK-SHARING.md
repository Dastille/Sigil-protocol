# Chunk sharing between versions: fixed-size against content-defined chunks

When a file changes a little, a new version could reuse the stored chunks of earlier
versions instead of storing everything again. This note measures how much would be
shared with fixed-size chunks and with content-defined chunks (FastCDC, the opt-in
`--cdc` profiles in `crate/sigil/src/cdc.rs`), and how much extra repair data a shared
chunk needs, because losing it harms every version that uses it. It is a measurement
only: it changes neither the format nor how Sigil stores versions.

Measurement: `crate/sigil/src/chunk_share_measure.rs`. The data and edits come from
fixed seeds, so every run gives the same numbers. To reproduce the table:

```
cargo test --release -p sigil --lib chunk_share_table -- --ignored --nocapture
```

`SIGIL_CS_MIB` (first version size, default 64) and `SIGIL_CS_VERSIONS` (default 8)
change the series. The test `chunk_share_claims` runs with the normal `cargo test` and
checks the main results below on the same series. The full table takes about 20 seconds
of test time in a release build on Linux x86_64.

## What was measured

**Series.** Each series starts with 64 MiB of incompressible data, and each of the next 7
versions applies one kind of edit to the version before it:

| Edit | What changes in each new version |
|---|---|
| append | 1 MiB of new data added at the end |
| insert at the start | 4 KiB inserted at offset 0, so every later byte moves |
| insert | 4 KiB inserted at each of 4 random places |
| overwrite | 4 KiB overwritten in place at each of 16 random places (nothing moves) |
| remove | 4 KiB removed at each of 4 random places |
| mixed | 2 inserts, 8 overwrites and 2 removals of 4 KiB |

**Methods.** Fixed-size chunks of 64 KiB, 256 KiB, 1 MiB and 4 MiB (4 MiB is the default
work-pack chunk). Content-defined chunks (min / average / max): `256K` (64 KiB / 256 KiB
/ 1 MiB, the smallest the 64 KiB floor allows with the same 1 : 4 : 16 shape), `dedup`
(256 KiB / 1 MiB / 4 MiB) and `media` (1 MiB / 4 MiB / 8 MiB).

**Counting.** A chunk is stored once per distinct SHA-256 of its bytes. "Shared bytes"
is 1 − (bytes of distinct chunks) / (bytes of all versions together). With 8 versions,
at most 7/8 = 87.5% can be shared. "New per version" is the share of each later version's
bytes that no earlier version had: the bytes a new version must seal.

**Repair model for shared chunks.** Every chunk is a Reflection star: 12 data pieces
and 4 repair pieces, any 12 rebuild it. Each piece is lost on its own with chance `p`
(1% or 5%). This independent-loss model is an assumption; real damage is often clustered.
An unshared chunk is then lost with chance 3.98 × 10⁻⁷ at `p` = 1% (8.57 × 10⁻⁴ at 5%).
A chunk used by `c` versions gets enough extra repair pieces (each 1/12 of the chunk) to
meet one of two targets:

* *equal harm*: a loss chance `c` times smaller, so the expected number of versions it
  harms equals that of an unshared chunk. This costs 1 extra piece for 2 to 8 uses at
  1% (2 extra pieces for 8 uses at 5%);
* *as safe as copies*: a loss chance equal to that of `c` separate copies all being lost
  (base chance to the power `c`). This costs 4, 12 and 26 extra pieces for 2, 4 and 8
  uses at 1%.

"Stored" compares (16/12 × distinct chunk bytes + extra repair) with full copies (16/12 ×
all versions' bytes). It leaves out per-star headers and the version lists, which are
covered below.

## Results

Shared bytes (higher is better) and what is stored compared with full copies (lower is
better), first version 64 MiB, 8 versions:

| Edit | Method | Chunks | Shared | New per version (mean / max) | Stored, plain | + equal harm, p = 1% | + as safe as copies, p = 1% |
|---|---|---|---|---|---|---|---|
| append | fixed 64 KiB | 1136 | 86.9% | 1.5% / 1.5% | 13.1% | 14.0% | 33.3% |
| append | fixed 4 MiB | 23 | 85.2% | 3.4% / 5.9% | 14.8% | 15.6% | 34.6% |
| append | CDC 256K | 260 | 86.7% | 1.6% / 1.7% | 13.3% | 14.1% | 33.4% |
| append | CDC media | 23 | 82.4% | 6.6% / 11.4% | 17.6% | 18.4% | 36.8% |
| insert at the start | fixed (every size) | 135 to 8199 | 0.0% | 100% / 100% | 100% | 100% | 100% |
| insert at the start | CDC 256K | 225 | 87.0% | 0.6% / 0.6% | 13.0% | 13.8% | 33.2% |
| insert at the start | CDC media | 20 | 81.5% | 6.8% / 6.8% | 18.5% | 19.2% | 37.4% |
| insert | fixed 64 KiB | 6467 | 21.1% | 75.8% / 94.5% | 78.9% | 80.0% | 84.1% |
| insert | fixed 4 MiB | 125 | 7.8% | 91.1% / 100% | 92.2% | 92.7% | 94.1% |
| insert | CDC 256K | 240 | 85.7% | 2.1% / 2.8% | 14.3% | 15.2% | 34.3% |
| insert | CDC dedup | 81 | 79.6% | 9.1% / 13.7% | 20.4% | 21.6% | 39.2% |
| insert | CDC media | 36 | 63.3% | 27.6% / 33.3% | 36.7% | 38.0% | 51.7% |
| overwrite | fixed 64 KiB | 1141 | 86.1% | 1.6% / 1.8% | 13.9% | 14.8% | 34.0% |
| overwrite | fixed 1 MiB | 161 | 68.6% | 21.7% / 23.4% | 31.4% | 32.9% | 47.9% |
| overwrite | fixed 4 MiB | 83 | 35.2% | 59.8% / 68.8% | 64.8% | 66.4% | 73.6% |
| overwrite | CDC 256K | 319 | 79.7% | 8.9% / 10.1% | 20.3% | 21.4% | 39.1% |
| overwrite | CDC media | 75 | 28.3% | 67.6% / 77.8% | 71.7% | 72.9% | 78.8% |
| remove | fixed 64 KiB | 6589 | 19.5% | 77.7% / 96.7% | 80.5% | 81.2% | 85.3% |
| remove | CDC 256K | 244 | 85.4% | 2.4% / 2.7% | 14.6% | 15.5% | 34.5% |
| mixed | fixed 64 KiB | 3255 | 60.3% | 31.1% / 66.8% | 39.7% | 41.3% | 54.3% |
| mixed | fixed 4 MiB | 96 | 25.0% | 71.4% / 81.2% | 75.0% | 76.1% | 81.2% |
| mixed | CDC 256K | 293 | 81.8% | 6.5% / 7.6% | 18.2% | 19.2% | 37.4% |
| mixed | CDC dedup | 120 | 63.0% | 28.0% / 34.8% | 37.0% | 38.3% | 52.1% |
| mixed | CDC media | 73 | 31.3% | 64.3% / 73.7% | 68.7% | 69.8% | 76.5% |

The test prints every method for every edit, including the 256 KiB and 1 MiB fixed sizes
and the 5% column.

**Per-star cost (measured).** A Reflection star of incompressible data is 3,440 bytes
larger than 16/12 of its data at every size measured: 5.2% of a 64 KiB chunk, 1.3% of
256 KiB, 0.3% of 1 MiB and 0.1% of 4 MiB. Chunks of 64 KiB stored one per star would pay
5.2% on every distinct chunk. Packing several small chunks into one star would spread
that cost. Version lists (one fingerprint and length per chunk per version)
are not counted.

## What this means

* **Content-defined chunks keep sharing when bytes move.** After inserts or removals,
  fixed-size chunks share little (0% after an insert at the start at every size; 21.1%
  and 19.5% with 64 KiB chunks after inserts and removals in the middle). CDC 256K shares
  85 to 87%, close to the 87.5% limit.
* **Fixed-size chunks do better when nothing moves.** With in-place overwrites, fixed
  64 KiB chunks share 86.1% against CDC 256K's 79.7%. CDC chunks are on average 4 times
  larger, so each edit dirties more bytes.
* **Chunk size matters as much as the method.** Large chunks (4 MiB fixed, `media`)
  share little under scattered edits (35.2% and 28.3% for overwrites), because each 4 KiB
  edit makes a whole multi-megabyte chunk new.
* **Equal-harm repair is cheap; copy-equivalent repair is not.** Keeping a shared chunk's
  expected harm equal to an unshared one costs one extra repair piece, which adds at most
  1.6 percentage points of the full-copy size in the rows above. Making it as safe as
  separate copies costs up to 26 extra pieces for 8 uses. That raises what is stored from
  about 13% to about 33% of full copies in the rows that share most. Even then, CDC 256K
  stores 33 to 39% of full copies in every series.

## Not decided here

Whether Sigil should share chunks between versions, which chunking it would use, and which
repair target it would keep are design decisions. This note gives the measured trade-offs
and proposes no format change.
