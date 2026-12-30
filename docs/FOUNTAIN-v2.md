# Channel (RaptorQ fountain) & regeneration — current crate state

This note tracks what the tree **already does**. It does not claim this branch invented fountain codes (RaptorQ).

## What is already here

| Mechanism | Command / API | Notes |
|-----------|---------------|--------|
| Classic RS Seal/Reflection | `seal` / `unseal` | Fixed `k` of `n`; systematic v2 |
| Scatter / Gather | `sigil scatter` / `sigil gather` | `.sgp` pieces; any `k` rebuilds `.sg1` |
| Deluge (indexed RS rain) | `sigil deluge` / `rain` | Extra indices up to 254; `--from` lanes |
| RaptorQ Channel | `sigil deluge --channel` | `.mana` packets, random 24-bit ESIs (`--sequential` = old order); `gather_fountain` |
| Mend | `sigil mend` / `repair` | Torn or bit-rotten `.sg1` → a new healthy copy (`<name>.mended.sg1` by default; the input is never changed) |

Ward passphrase is **not** required for scatter, deluge, Channel gather, or mend. Work stays on the folded (possibly ciphertext) payload.

## Mend (new on this branch)

```text
sigil mend torn.sg1 -o healed.sg1
```

1. `locate_header` on the file (Keystone / Ember / hunt).
2. `gather_live_shards` for live classic slots.
3. **Glyph**: error if any shard missing.
4. Need ≥`k` live → `decode_indexed` → `encode_shard_index` for `0..n-1` → assemble Sigil the same way seal/gather finish (keystone, ember, vow, CRCs).

`pieces::mend_bytes` is the shared rebuild primitive; `gather` for Seal/Reflection also finishes through the same assemble path.

## Deluge vs RaptorQ

- **Deluge** extends the **same** Vandermonde RS: evaluate at new points. Hard ceiling index 254.
- **RaptorQ** (`raptorq` crate, pinned `=2.0.0` for rustc 1.85) encodes the whole `.sg1` as rateless packets — no RS index ceiling.

Classic `.sg1` layout stays interoperable; rain lives in piece folders or `.mana` sidecars.

## RaptorQ packet numbering and checks

RFC 6330 section 3.2 (FEC Payload ID) gives each encoding symbol an 8-bit source block number
and a **24-bit Encoding Symbol ID (ESI)**: 0 to 2^24 - 1 = 16 777 215 (`fountain::MAX_ESI`).
ESIs 0..K-1 of a block are its source symbols, K and up are repair symbols (section 4.4.2).

- **Default:** `deluge --channel` gives each packet a random ESI from the whole 24-bit space
  (K + `--extra` distinct ones per block, files `mana-<block>-<esi>.mana`). People raining the same
  file without coordinating almost never send the same packet, so partial shares pooled in one
  folder add up.
- **`--extra N` is a target, not an increment** (both modes): each source block ends up with
  K + N valid packets of this file. Running deluge again into the same folder counts the packets
  already there (v1 or v2, any file name) that are byte-for-byte this file's packet for their ESI,
  and writes only the missing number with fresh random ESIs that collide with none already there;
  at or above the target it writes nothing and says so. Damaged packets, packets that claim this
  file but do not match it (forged), and other files' packets are reported (`not counted ...` on
  stderr), never counted, and never overwritten. A smaller `--extra` never deletes packets.
- **`--loss P` instead of `--extra`:** P is the expected fraction of packets lost (`0.1` or `10%`;
  a bare `10` is refused with a hint). Sigil picks the smallest extra count per block so the chance
  that the far side cannot rebuild without a resend is at most 1e-4, from the exact binomial tail and
  the RFC 6330 section 5.8 decoder bound (1e-2 / 1e-4 / 1e-6 at K', K'+1, K'+2), with a union bound
  across source blocks. Example: one 82-symbol block at 10% loss gets 23 extra (105 packets).
  Assumes independent losses; bursts, outages, or more loss than stated are not covered, and then
  gather refuses rather than writing wrong bytes. With `--sequential` the ESIs are not random, so
  the bound is only measured, not claimed. Model and tests: `crate/sigil/src/fountain_loss.rs`.
- **Default spare:** with neither `--loss` nor `--extra`, `deluge --channel` plans as for
  `--loss 10%` (before, it sent 16 spare packets per block, which for a 3 MB file is about 6.5% and
  needed a resend even at 10% loss). Every run ends with a plain line saying how many spare packets
  it holds and the loss they survive under the same 1e-4 rule. Plain `deluge` (pieces, not mana)
  still adds 16.
- **`--sequential`:** the old order, ESIs 0..K+extra-1 (`mana-00000.mana` ...). Two senders using it
  send identical packets.
- **Packet file v2:** `"SGFT" | 2 | OTI (12) | object SHA-256 (32) | payload id (4) | symbol |
  SHA-256 of all preceding bytes (32)`. Old v1 packets (`"SGFT" | 1 | OTI | payload id | symbol`)
  still gather, alone or mixed with v2 packets of the same file.
- **Gather** skips (and names on stderr) packet files that are damaged, cut off, from another file,
  or have impossible headers. When two packets claim the same `(source block, ESI)`, gather keeps
  up to 16 distinct copies. Copies past the 16th are ignored. If the first set fails the object
  SHA-256 check, gather retries other copies: the same copy index across every duplicated symbol,
  then mixed copy positions. Mixed retry interleaves three streams and skips a vector already
  produced: one symbol walking its copy indexes, each pair of duplicated symbols walking copy
  indexes upward, and one copy index walking every duplicated symbol. A pool also retries each
  source's copies at each alternate index, and falls back to the pooled copy at that same index.
  When two or more sources are pooled and the listed order does not rebuild, gather retries the
  reversed source order and then each rotation of which source comes first, still inside the same
  128-attempt cap: the listed order uses at most 64 attempts first, and the remaining attempts are
  split across those alternate orders. The whole retry uses at most 128 decode
  attempts and checks for stop on every attempt, so a folder with hundreds of forged copies fails
  closed instead of searching without bound. The 128-attempt cap means gather does not try every
  combination inside 16 copies per symbol. Single-folder gather uses the same bounded mixed retry.
  Gather then checks the rebuilt bytes against the object SHA-256 (a forged packet with a
  recomputed checksum fails closed, nothing is written); and when short prints
  `have 4 of 10 needed, need 6 more`. RaptorQ sometimes needs 1-2 symbols beyond K;
  gather says so when that is the case.
- The per-packet SHA-256 is not keyed: it catches damage, not an attacker. The object SHA-256
  inside each packet is what makes a forgery fail, and it also reveals the channelled file's
  SHA-256 to anyone holding a packet (the file is a `.sg1`; seal it encrypted if that matters).
- **Multiple untrusted sources.** `sigil gather` can pool Channel packets from several folders
  or files (`INPUT [EXTRA…]`, `--sources FILE`). Every source is untrusted. Each packet still
  has to pass its own checks, and the rebuilt `.sg1` still has to match the object SHA-256, so
  pooling cannot make gather write bytes that fail that check. An attacker who controls one
  source can withhold packets, send junk, or send forged packets. Failover can skip a bad
  source, and when two packets claim the same symbol gather can retry other copies, including
  source-priority copies, mixed copy positions, and reversed or rotated source orders, within 16
  copies per symbol and 128 decode attempts. That attempt cap is finite, so not every combination
  inside those 16 copies is tried.
  Pooled gather counts, across all sources, how many distinct files have at least as many
  distinct packets as they need. When that count is two or more, pooled gather and pooled
  `gather --report` refuse with exit 2 and write nothing, the same rule a single folder uses.
  The count does not depend on decoding, because exactly k symbols can fail to decode; before,
  pooled gather could then write the other file with exit 0. When only one file reaches its
  needed count, that file is rebuilt if it decodes. A stray packet of another file, below that
  file's needed count, is skipped and does not block the rebuild.
  The pooled refusal names the files found in each source (up to 10 sources), so the
  unwanted sources can be dropped.

## Not claimed here

- Inventing fountain codes.
- Changing `docs/sigil-v1.txt`.
- Replacing Seal’s in-file 50% budget (extras are outside the classic `n` slots).

## Next leaps after mend

1. Streaming / chunked Inscribe (whole-file RAM).
2. zstd + codec flag (v2).
3. Constellation / Geas productization (Frost Rune, atlases).
4. Optional cross-star heal and Argon2id Ward.

## Success checks (regression)

- [x] Seal → smash half shards → `mend` → verify merkle closed → unseal equals original.
- [x] Glyph → missing shard → `mend` errors.
- [x] Seal → deluge rain-only ≥`k` → gather → unseal.
- [x] Seal → RaptorQ Channel → drop some `.mana` → gather_fountain → unseal.
- [x] Scatter → drop within budget → gather → unseal.
