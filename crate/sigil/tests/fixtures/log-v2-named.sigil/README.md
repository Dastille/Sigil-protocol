# log-v2-named.sigil

Test fixture: an unsigned, public-INDEX segment log with two named members whose
segment stars are header version 2 (written before the private label).

- Both segments are sealed with the passphrase `fixture-pass` (a test-only value).
- Segment 1 is `d/a.txt` (`alpha content one\n`); segment 2 is `d/b.txt`
  (`bravo content two, longer\n`).
- The stars were sealed by a build from before header v3 and adopted byte for byte
  into an unsigned log. The `path=` names were then added to the INDEX and the
  chain hashes, HEAD `chain=` and HEAD `root=` recomputed, because no current
  writer produces named v2 segments.

Used by `substituted_v2_segment_is_refused_by_names_export_and_fuse_read`.
