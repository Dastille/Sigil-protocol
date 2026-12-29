# Failure memory

This file lists past failures in this repository so a check or a review can
match a new diff against them before the change is made.

Read it before starting. If a file you touch is listed, do not bring that
pattern back. Add a row for every new failure found by review, an audit, or a
test, in the same pull request as the fix.

A future risk score counts rows whose Files match the touched files toward
failure density.

Do not delete a row. Mark it superseded and point at the row that replaces it.

The row count is an aim, not a cap.

A row's guarding test must fail if any part of its pattern comes back, and when a pattern spans commands, use one row per test.

`failure_memory_rows_match_the_tree` reads this table and fails when a row is
the wrong shape, names a missing file or a missing test, or the table is empty.

| Date | Files | Failure pattern | Guarding test | Fix |
| --- | --- | --- | --- | --- |
| 2026-12-09 | `crate/sigil/src/combined/mod.rs`, `crate/sigil/src/folder.rs`, `crate/sigil/src/identify.rs`, `crate/sigil/src/tome_guard.rs` | Classifying a file by the Tome version byte alone turned one flipped bit of that byte into an unknown Tome version on unseal, scry, verify, and mend. | `a_damaged_marker_at_the_start_of_the_file_still_restores` | #110 |
| 2026-12-09 | process | Files outside the task were edited only to quiet a linter warning that the merge checks did not report. | Scope | #110 |
| 2026-12-08 | `crate/sigil/src/recovery.rs`, `crate/sigil/src/repair_scan.rs`, `crate/sigil/src/classic.rs` | A rule that called a shard blank because its body was one repeated byte treated a zero padding shard as wiped, so the copy was called not recoverable while mend could restore it. | `padding_shard_with_rotten_crc_is_not_unrecoverable` | #111 faae7b8 |
| 2026-12-08 | `crate/sigil/src/input_check.rs`, `crate/sigil/src/main.rs`, `crate/sigil/src/packhead.rs` | A folder was classified from its length before its file type, so a directory whose length reads as 0 was treated as an empty file. | `a_folder_is_a_folder_at_every_reported_length` | #111 a074cdd |
| 2026-12-07 | `crate/sigil/src/pieces.rs`, `crate/sigil/src/classic.rs`, `crate/sigil/src/header.rs`, `crate/sigil/src/work.rs` | Mend accepted a repaired result that failed its own check of the original bytes. | `glyph_mend_refuses_a_crc_valid_shard_edit` | #107 |
| 2026-12-07 | `crate/sigil/src/pieces.rs` | Gather accepted a rebuilt archive that failed its own check of the original bytes. | `gather_refuses_a_crc_valid_wrong_data_shard` | #107 |
| 2026-12-03 | `crate/sigil/src/packhead.rs`, `crate/sigil/src/work.rs`, `crate/sigil/src/doctor.rs`, `crate/sigil/src/recovery.rs` | Inserted, deleted, or dropped bytes in a large-file pack made mend fail, and detect, scry, and unseal did not all agree with mend on that copy. | `shifted_pack_gets_the_same_verdict_from_detect_scry_unseal_and_mend` | #89 #92 |
| 2026-12-03 | `crate/sigil/src/scrub.rs` | The scrub command reported a folder of pieces without checking the piece bytes, so a damaged piece looked fine. | `bit_flipped_piece_is_uncorrectable_exit_2_and_left_as_is` | #88 |
| 2026-12-03 | `crate/sigil/src/main.rs` | Deluge copied an unlocked archive without warning that those pieces are still readable. | `plain_deluge_warns_and_still_round_trips` | #87 |
| 2026-12-03 | `crate/sigil/src/main.rs` | Channel copied an unlocked archive without warning that those packets are still readable. | `plain_channel_warns_and_refused_deluge_does_not` | #87 |
| 2026-12-03 | `crate/sigil/src/main.rs` | Frost place copied an unlocked archive without warning that a drive still holds readable bytes. | `plain_seal_frost_place_warns_and_still_round_trips` | #85 |
| 2026-12-03 | `crate/sigil/src/main.rs` | Scatter copied an unlocked archive without warning that those pieces are still readable. | `plain_scatter_warns_and_refused_place_does_not` | #85 |
| 2026-12-03 | `crate/sigil/src/show.rs`, `crate/sigil/src/showing_tmp.rs` | sigil show left the decrypted temporary file on disk after SIGINT. | `show_sigint_leaves_nothing` | #81 7046334 |
| 2026-12-03 | `crate/sigil/src/show.rs`, `crate/sigil/src/showing_tmp.rs` | sigil show left the decrypted temporary file on disk after SIGTERM. | `show_temp_is_0600_and_sigterm_leaves_nothing` | #81 7046334 |
| 2026-12-03 | `crate/sigil/src/vault.rs` | Vault restore refused a bit-rotted seal that had fewer live shards than it needs, even though mend restored the same bytes. | `restore_uses_deeper_mend_when_live_below_need` | #78 4f481c7 |
| 2026-12-03 | `crate/sigil/src/recovery.rs` | Scry said a copy with swapped blocks opens as it is, but the file does not open and only mend repairs it. | `mid_block_swap_short_of_need_is_exit_5` | #77 |
| 2026-12-03 | `crate/sigil/src/folder.rs`, `crate/sigil/src/main.rs`, `crate/sigil/src/tome_guard.rs` | A Warded or encrypt-to Tome with a lost or shifted folder header did not get the lost-head restore that mend already had. | `warded_tome_with_head_dropped_or_embedded_restores_the_folder` | #75 e318a7a |
| 2026-12-03 | `crate/sigil/src/header.rs`, `crate/sigil/src/work.rs` | Scry treated a seal with bytes inserted in the middle as a second archive, while unseal and mend can restore that same seal. | `mid_file_junk_is_unsealed_and_mended` | #73 |
| 2026-11-27 | `crate/sigil/src/constellation.rs`, `crate/sigil/src/folder.rs`, `crate/sigil/src/mount.rs`, `crate/sigil/src/tome_guard.rs` | A file name containing ".." was handled differently by different commands, so a stored name could not be restored on every path out. | `dotdot_inside_names_round_trips_every_layout_and_way_out` | #27 |
| 2026-11-27 | `crate/sigil/src/constellation.rs` | constellation add stored a name containing ".." and mount --export-dir did not restore that name. | `dotdot_inside_names_in_a_constellation` | #27 |
| 2026-11-26 | `crate/sigil/tests/cli_private_label.rs` | A leak check treated a 4-byte value found in one output as proof, so a chance match made the test fail now and then. | `checker_ignores_a_chance_match_in_one_output` | #20 |
| 2026-11-26 | `crate/sigil/src/rng.rs` | A failed read from the operating system random source still produced a file seal. | `failing_source_refuses_file_seals_and_writes_nothing` | #22 |
| 2026-11-26 | `crate/sigil/src/rng.rs` | A failed read from the operating system random source still produced a key or a folder Tome. | `failing_source_refuses_keygen_and_tomes_and_writes_nothing` | #22 |
| 2026-11-25 | `crate/sigil/src/packhead.rs` | A large-file pack with its length prefixes wiped was not rebuilt from its part list, so the pack could not be repaired. | `new_pack_with_wiped_length_prefix_mends_and_prints_framing_rebuilt` | #10 |
