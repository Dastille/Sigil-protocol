# "Any k of n" proof for the repair code (roadmap step 16)

Status: test only, December 2026. No code or format change.

## Claim

Every possible set of `k` shards rebuilds the payload byte for byte, and no set of `k - 1`
does. A Reed-Solomon code is supposed to have this property (it is "MDS"), but an
implementation can still get it wrong: the original PAR2 matrix had sets of recovery blocks
that could not be solved (see the PAR3 specification). The tests below check it directly.

## What is checked

| Shape | Sets tried | How | Result |
|---|---|---|---|
| Reflection, 12 of 16 | all 1,820 sets of 12, all 4,368 sets of 11 | both coding backends (Vandermonde, Cauchy) and the older v1 evaluation code | 1,820 of 1,820 rebuild; 0 sets of 11 decode |
| Seal, 8 of 16 | all 12,870 sets of 8, all 11,440 sets of 7 | same | 12,870 of 12,870 rebuild; 0 sets of 7 decode |
| Glyph, 16 of 16 (no repair data) | all 16 sets of 15 | striping | needs all 16; each set of 15 is refused |
| 48 of 64, 64 of 128, 127 of 254, 189 of 252 (shapes picked for larger files) | 2,003 sets each: first k, last k, every other, 2,000 random | systematic decoder | all rebuild |
| Whole sealed file, Reflection and Seal | every 7th of the 1,820 and every 41st of the 12,870 sets (260 and 313 files) | seal, damage every shard outside the set, open | every file opens to the original bytes |

## Tests

- `any_k_tests::every_k_subset_rebuilds_default_shapes`
- `any_k_tests::glyph_needs_all_sixteen`
- `any_k_tests::sampled_k_subsets_rebuild_large_shapes`
- `any_k_tests::whole_seal_opens_from_any_sampled_k_shards`

The same exhaustive check for 12 of 16 and 8 of 16 also runs inside `sigil selftest`.

## Not covered

The larger shapes are sampled, not exhaustive (127 of 254 has about 10^75 sets). Their
decoder is the same code as for 12 of 16, and a Vandermonde matrix with distinct points is
invertible for every set, so a failure there would be a code bug the samples are likely to hit.
