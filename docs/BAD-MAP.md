# Repair with a bad-sector map (`sigil mend --bad-map`)

Status: first version, opt-in. No `.sg1` change; plain `mend` is unchanged when no map is
given.

## What it does

A disk-rescue tool such as GNU ddrescue copies what it can from a failing disk into an image
and writes a *mapfile* that lists which byte ranges it could not read (those bytes are left as
zeros in the image). `sigil mend --bad-map MAPFILE torn.sg1` reads that map and treats the
unread bytes as known-missing.

```
$ sigil mend --bad-map rescue.map torn.sg1
bad-sector map: 4.0 KiB not read in torn.sg1
mended torn.sg1 → torn.mended.sg1 (live 16/16, need 12, merkle ok)
```

In each byte column of the repair code a known-missing byte costs one spare symbol and an
unknown wrong byte costs two (for Reed-Solomon, `2 × errors + erasures ≤ n − k`), so where the
map is right a column can take up to twice as many unreadable sectors.

## The map is a hint, never trusted

- A column is changed only when the remaining bytes decode it and every piece whose checksum
  is good agrees with the result. Pieces with a good checksum are never changed.
- The repaired file must pass the same full check as any repair.
- Plain `mend` runs first, and its result is kept whenever it repairs the file, so a map
  never changes or slows a repair plain `mend` can do. Only when plain `mend` fails does the
  map-guided repair run; if that does not pass the full check either, plain `mend`'s error is
  reported. A wrong map (one that marks good bytes as bad, misses bad bytes, or points at the
  wrong places) therefore cannot cost a repair or produce a wrong result; it can only cost
  time on a file plain `mend` cannot repair.
- A piece the map-guided pass does not make whole (its stored checksum still fails) is put
  back exactly as read, and the guided run goes on only when at least `k` pieces are whole
  after the pass (then it is a plain decode and check). A wrong map cannot leave guessed bytes
  behind, and the guided run never starts a long search.
- When some marked stretch leaves fewer than `k` unmarked pieces, the map cannot rebuild it,
  and the guided pass is skipped instead of spending time on a repair it cannot finish.

## Map format

The format is the one in the GNU ddrescue manual, chapter "Mapfile structure": comment lines
(`#` at the start of a line or after whitespace), one status line
(`current_pos current_status [current_pass]`), then one line per block, `pos size status`.
Numbers are decimal, `0x` hexadecimal or leading-`0` octal ("the same syntax as integer
constants in C++"). Status `+` (finished) is read; every other status (`?` non-tried,
`*` non-trimmed, `/` non-scraped, `-` bad sector) is treated as not read.

Refused before anything is written ("nothing was written"): a missing or malformed status line,
a block line that is not `pos size status`, a bad number, an unknown status, blocks out of
order or overlapping (the manual says blocks are contiguous and non-overlapping), a not-read
block past the end of the file (a map for another file), a cut-off last line, a map over
64 MiB or over 1,000,000 block lines, and a map for a Tome or atlas bag (one single Sigil file
or large-file Sigil at a time for now).

## Tests

- `badmap::tests::parses_ddrescue_map`: the manual's own example map, hex, decimal, octal and
  trailing comments.
- `badmap::tests::hostile_maps_are_refused`: every refusal above, by name.
- `badmap::tests::map_repairs_what_plain_mend_cannot`: four unknown wrong bytes per column are
  past Reflection's budget; the same bytes marked in the map are repaired byte for byte.
- `badmap::tests::wrong_maps_never_beat_plain_mend_wrongly`: maps that mark the wrong bytes,
  everything or nothing give exactly plain mend's result; damage past every repair stays
  refused with a map.
- `tests/cli_bad_map.rs`: a good map mends a single seal and a large-file pack through the CLI;
  bad maps, a missing map, a Tome and the options it cannot be combined with write nothing.

## Measurements

MEASUREMENTS_PLACEHOLDER

## Limits

- One single Sigil file or large-file Sigil at a time; not a Tome or an atlas bag yet.
- The map must describe the file being mended, at the same offsets (the image or the file
  copied out of it unchanged).
- Damage the map does not list is repaired as plain `mend` would.
