# Repair head-to-head: Sigil, PAR2 and RAR

Roadmap step 7. The same damage is applied to a Sigil Archive, to a PAR2 set and to a
RAR archive with a recovery record, all holding the same stored bytes, and the result
is checked byte for byte against the original.

## Method

- **Files.** Project Gutenberg #1080 (39,645 bytes, SHA-256
  `331340f2ada84a7f79d756a344f6ce7d78026cd1d2359d33f79ca4a13d9f1519`); an 11-file
  public-domain folder (five Gutenberg texts, one IRS form, four small images; tree digest
  `ca409110181ac16e909b01be85cb381f217d28a88b081d52f1a34eea2308579b`); a 4.4 MB MP3 and a
  39 MB MP4 (public-domain film, Internet Archive).
- **Tools.** `sigil` 0.9.0 (`seal` in Reflection and in Seal mode, then `unseal`, then
  `mend`); par2cmdline 0.8.1; RAR 7.12 (the vendor's trial build; `rar a -m3 -rr N%`, `rar r`).
- **Equal overhead.** For each file and Sigil mode, the PAR2 set (data and recovery files
  together) and the RAR archive are tuned to at most the same number of stored bytes as
  the Sigil Archive (within 4% under; the folder in Seal mode ends up to 12% under for PAR2 because it cannot exceed 100% redundancy). Sigil compresses text, so for text and the folder the
  PAR2 data file is the same input compressed with xz, which makes the total comparable.
  Sigil's Reflection mode stores about a third more than the compressed payload, Seal
  mode about double. PAR2 was given five block sizes (16, 64, 128, 512, 2048 blocks) and
  the best one per trial is the one shown, which favours PAR2.
- **Damage**, in fractions of the stored bytes so every tool loses the same number of
  bytes: scattered bit flips; one contiguous burst of random bytes; 512-byte sectors of
  random bytes at random places; truncation; the tail overwritten with zeros; the front removed;
  the front overwritten with zeros; one inserted or deleted run (1, 100 or 4096 bytes); ten
  single-byte insertions. Random placements use four seeds, the rest one. For PAR2 the
  damage lands on the data file (the recovery files are separate and intact); a second run
  that spreads bit rot, bursts and sectors over data and recovery files together is in
  the raw results.
- **Success** means the original comes back byte for byte (compared by SHA-256, or by
  tree digest for the folder). No tool returned wrong bytes as if they were right in any trial
  (0 of 4,744 trials in the main run).

In the tables, ● means every seed was recovered and ○ means at least one was not. Levels are in the
order listed. Percentages are of the stored size.

## Where Sigil wins

- **Scattered bit rot.** Sigil recovered every file in both modes up to 1 flipped bit per
  1,000 bytes, and up to 1 per 100 for the 39 KB text and (in Seal mode) the folder. At the
  Reflection overhead, RAR and PAR2 failed from 1 per 10,000 bytes on the MP3 and MP4, and
  from 1 per 1,000 on the folder.
- **Cut or zeroed tails on small files and folders in Seal mode** (up to 25%), where RAR recovered none; PAR2 matched Sigil.
- **Inserted or deleted bytes.** RAR missed many placements (for example 1 byte in the 39 KB
  text or in the folder). Sigil recovered every placement tried, in both
  modes, up to the MP4, once the fix below was in.

## Where Sigil loses

- **Repair data is kept per 4 MiB chunk for files over 4 MiB.** Damage concentrated in
  one chunk is measured against that chunk's repair data (a quarter of its size in
  Reflection mode), not against the whole file's. On the 39 MB MP4 a burst of 5% of the
  stored bytes (about 2.6 MB), and a front loss of 5%, were lost for Sigil and recovered by
  RAR and PAR2, whose recovery data covers the whole file. The same shows in the MP3's last,
  small chunk: tail cuts of 5% to 10% were lost for Sigil and recovered by PAR2. Fixing this
  needs repair data across chunks, which changes the `.sg1` format; not done.
- **Dense scattered sector loss.** Losing 5 to 10% of the folder in 512-byte sectors was lost
  for Sigil in some or all seeds while PAR2 recovered it in Seal mode (and 5% in Reflection mode):
  PAR2 knows which small blocks are bad, while Sigil's checksums cover whole shards. Finer
  checksums would also change the format; not done.
- **Many separate insertions in one part.** Ten single-byte insertions spoil ten shards. A part
  opens only while the spoiled shards stay within its repair shards, so Reflection mode
  lost this case on every file (RAR and PAR2 recovered it on all but the 39 KB text), and Seal
  mode lost it on the MP3.
- **Tail or front loss that removes a whole part** is refused, as for any tool.
- **Time and memory.** Creating costs about the CPU of PAR2 and far less than RAR. A burst
  repair is slower than PAR2 and RAR on the MP3 and faster than both on the MP4; a repair of a
  removed front on a large pack costs a scan (1.6 s on the MP4). Peak memory stays under 60
  MiB for Sigil.

| file | op | tool | wall s | cpu s | peak RSS MiB |
|---|---|---|---|---|---|
| pg1080 | create | sigil | 0.01 | 0.01 | 11 |
| pg1080 | repair 1% burst | sigil | 0.01 | 0.00 | 11 |
| pg1080 | repair 1% head drop | sigil | 0.00 | 0.00 | 11 |
| pg1080 | create | par2-b128 | 0.00 | 0.00 | 11 |
| pg1080 | repair 1% burst | par2-b128 | 0.00 | 0.00 | 11 |
| pg1080 | create | rar | 0.01 | 0.01 | 14 |
| pg1080 | repair 1% burst | rar | 0.00 | 0.00 | 11 |
| tome | create | sigil | 0.12 | 0.11 | 13 |
| tome | repair 1% burst | sigil | 0.04 | 0.04 | 13 |
| tome | repair 1% head drop | sigil(refused) | 0.04 | 0.04 | 12 |
| tome | create | par2-b512 | 0.05 | 0.05 | 11 |
| tome | repair 1% burst | par2-b512 | 0.01 | 0.01 | 11 |
| tome | create | rar | 0.05 | 0.12 | 28 |
| tome | repair 1% burst | rar | 0.01 | 0.01 | 11 |
| mp3 | create | sigil | 0.24 | 0.24 | 33 |
| mp3 | repair 1% burst | sigil | 0.14 | 0.13 | 43 |
| mp3 | repair 1% head drop | sigil | 0.33 | 0.33 | 43 |
| mp3 | create | par2-b512 | 0.20 | 0.20 | 11 |
| mp3 | repair 1% burst | par2-b512 | 0.07 | 0.07 | 11 |
| mp3 | create | rar | 0.21 | 0.55 | 129 |
| mp3 | repair 1% burst | rar | 0.05 | 0.05 | 12 |
| mp4 | create | sigil | 2.17 | 2.16 | 32 |
| mp4 | repair 1% burst | sigil | 0.28 | 0.24 | 43 |
| mp4 | repair 1% head drop | sigil | 1.59 | 1.57 | 59 |
| mp4 | create | par2-b512 | 1.43 | 1.43 | 14 |
| mp4 | repair 1% burst | par2-b512 | 0.54 | 0.54 | 11 |
| mp4 | create | rar | 2.47 | 9.34 | 297 |
| mp4 | repair 1% burst | rar | 0.76 | 0.76 | 26 |

Wall and CPU seconds, single run each, measured with other jobs running on the machine;
peak memory is of the tool's own process. A `mend` of a damaged *folder* front is refused
by design; `unseal` restores it directly.

## Results


**pg1080, reflection**

| Damage | Levels | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| bitrot | 1e-05/B, 0.0001/B, 0.001/B, 0.01/B | ● ● ● ● | ● ● ○ ○ | ● ● ○ ○ |
| burst | 0.5%, 2%, 5%, 10%, 20% | ● ● ● ● ● | ● ● ● ● ● | ● ● ● ● ○ |
| sector512 | 2%, 5%, 10% | ● ● ● | ● ● ● | ● ● ○ |
| truncate | 1%, 5%, 10%, 25% | ● ● ● ○ | ○ ○ ○ ○ | ● ● ● ○ |
| tailzero | 1%, 5%, 10%, 25% | ● ● ● ○ | ○ ○ ○ ○ | ● ● ● ○ |
| headdrop | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| headzero | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| insert | 1B, 100B, 4096B | ● ● ● | ○ ○ ● | ● ● ● |
| delete | 1B, 100B, 4096B | ● ● ● | ● ● ○ | ● ● ● |
| insert10x1B | 10x1B | ○ | ○ | ○ |

**pg1080, seal**

| Damage | Levels | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| bitrot | 1e-05/B, 0.0001/B, 0.001/B, 0.01/B | ● ● ● ● | ● ● ○ ○ | ● ● ● ● |
| burst | 0.5%, 2%, 5%, 10%, 20% | ● ● ● ● ● | ● ● ● ● ● | ● ● ● ● ● |
| sector512 | 2%, 5%, 10% | ● ● ● | ● ● ● | ● ● ● |
| truncate | 1%, 5%, 10%, 25% | ● ● ● ● | ○ ○ ○ ○ | ● ● ● ● |
| tailzero | 1%, 5%, 10%, 25% | ● ● ● ● | ○ ○ ○ ○ | ● ● ● ● |
| headdrop | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| headzero | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| insert | 1B, 100B, 4096B | ● ● ● | ○ ○ ○ | ● ● ● |
| delete | 1B, 100B, 4096B | ● ● ● | ○ ○ ○ | ● ● ● |
| insert10x1B | 10x1B | ● | ● | ● |

**tome, reflection**

| Damage | Levels | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| bitrot | 1e-05/B, 0.0001/B, 0.001/B, 0.01/B | ● ● ● ○ | ● ○ ○ ○ | ● ● ○ ○ |
| burst | 0.5%, 2%, 5%, 10%, 20% | ● ● ● ● ● | ● ● ● ● ○ | ● ● ● ● ● |
| sector512 | 2%, 5%, 10% | ● ○ ○ | ● ○ ○ | ● ● ○ |
| truncate | 1%, 5%, 10%, 25% | ● ● ● ○ | ○ ○ ○ ○ | ● ● ● ● |
| tailzero | 1%, 5%, 10%, 25% | ● ● ● ○ | ○ ○ ○ ○ | ● ● ● ● |
| headdrop | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| headzero | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| insert | 1B, 100B, 4096B | ● ● ● | ○ ● ○ | ● ● ● |
| delete | 1B, 100B, 4096B | ● ● ● | ○ ● ○ | ● ● ● |
| insert10x1B | 10x1B | ○ | ● | ● |

**tome, seal**

| Damage | Levels | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| bitrot | 1e-05/B, 0.0001/B, 0.001/B, 0.01/B | ● ● ● ● | ● ● ○ ○ | ● ● ● ● |
| burst | 0.5%, 2%, 5%, 10%, 20% | ● ● ● ● ● | ● ● ● ● ● | ● ● ● ● ● |
| sector512 | 2%, 5%, 10% | ● ● ○ | ● ● ○ | ● ● ● |
| truncate | 1%, 5%, 10%, 25% | ● ● ● ● | ○ ○ ○ ○ | ● ● ● ● |
| tailzero | 1%, 5%, 10%, 25% | ● ● ● ● | ○ ○ ○ ○ | ● ● ● ● |
| headdrop | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| headzero | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| insert | 1B, 100B, 4096B | ● ● ● | ○ ○ ○ | ● ● ● |
| delete | 1B, 100B, 4096B | ● ● ● | ○ ○ ○ | ● ● ● |
| insert10x1B | 10x1B | ● | ● | ● |

**mp3, reflection**

| Damage | Levels | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| bitrot | 1e-05/B, 0.0001/B, 0.001/B, 0.01/B | ● ● ● ○ | ● ○ ○ ○ | ● ○ ○ ○ |
| burst | 0.5%, 2%, 5%, 10%, 20% | ● ● ● ● ○ | ● ● ● ● ● | ● ● ● ● ● |
| sector512 | 2%, 5%, 10% | ● ○ ○ | ○ ○ ○ | ● ○ ○ |
| truncate | 1%, 5%, 10%, 25% | ● ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ○ |
| tailzero | 1%, 5%, 10%, 25% | ● ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ○ |
| headdrop | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| headzero | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| insert | 1B, 100B, 4096B | ● ● ● | ● ○ ● | ● ● ● |
| delete | 1B, 100B, 4096B | ● ● ● | ○ ● ○ | ● ● ● |
| insert10x1B | 10x1B | ○ | ● | ● |

**mp3, seal**

| Damage | Levels | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| bitrot | 1e-05/B, 0.0001/B, 0.001/B, 0.01/B | ● ● ● ○ | ● ○ ○ ○ | ● ● ○ ○ |
| burst | 0.5%, 2%, 5%, 10%, 20% | ● ● ● ● ● | ● ● ● ● ● | ● ● ● ● ● |
| sector512 | 2%, 5%, 10% | ● ● ○ | ○ ○ ○ | ● ● ● |
| truncate | 1%, 5%, 10%, 25% | ● ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ● |
| tailzero | 1%, 5%, 10%, 25% | ● ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ● |
| headdrop | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| headzero | 0.1%, 1%, 5%, 10% | ● ● ● ● | ● ● ● ● | ● ● ● ● |
| insert | 1B, 100B, 4096B | ● ● ● | ○ ● ○ | ● ● ● |
| delete | 1B, 100B, 4096B | ● ● ● | ○ ○ ○ | ● ● ● |
| insert10x1B | 10x1B | ○ | ● | ● |

**mp4, reflection**

| Damage | Levels | Sigil | RAR | PAR2 |
|---|---|---|---|---|
| bitrot | 1e-05/B, 0.0001/B, 0.001/B, 0.01/B | ● ● ● ○ | ○ ○ ○ ○ | ● ○ ○ ○ |
| burst | 0.5%, 2%, 5%, 10%, 20% | ● ● ○ ○ ○ | ● ● ● ● ● | ● ● ● ● ● |
| sector512 | 2%, 5%, 10% | ○ ○ ○ | ○ ○ ○ | ○ ○ ○ |
| truncate | 1%, 5%, 10%, 25% | ○ ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ○ |
| tailzero | 1%, 5%, 10%, 25% | ○ ○ ○ ○ | ○ ○ ○ ○ | ● ● ● ○ |
| headdrop | 0.1%, 1%, 5%, 10% | ● ● ○ ○ | ● ● ● ● | ● ● ● ● |
| headzero | 0.1%, 1%, 5%, 10% | ● ● ○ ○ | ● ● ● ● | ● ● ● ● |
| insert | 1B, 100B, 4096B | ● ● ● | ● ● ● | ● ● ● |
| delete | 1B, 100B, 4096B | ● ● ● | ● ● ● | ● ● ● |
| insert10x1B | 10x1B | ○ | ● | ● |


## What was fixed because of this

`mend` refused a large-file pack with a few bytes inserted, deleted or dropped from the
front, although every part was recoverable; it now finds each part again by its own
header and the part list ([PACK-HEAD-REPAIR.md](PACK-HEAD-REPAIR.md)). On the MP3
this moved insertions and deletions of 1 and 100 bytes from 0 of 4 placements to all 4,
and front removals from none to all of the 0.1% to 10% sizes; it does not move the cases listed under "Where Sigil loses".

## Not measured

Other file types and sizes, RAR recovery volumes (`-rv`), PAR2 above 100% redundancy, damage
to the recovery data of RAR, other RAR or PAR2 versions, Warded archives in the full matrix
(a handful of Warded cases were checked by hand), and any machine other than the one used.
