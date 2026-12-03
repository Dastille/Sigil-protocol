# Frost Rune: cold storage

*Output captured from Sigil built from the main branch on 23 November 2026.*

**Frost Rune** spreads one Sigil across several USB drives (or disks) that you store
unplugged ("cold"). With the default four drives, any two are enough to get your file
back. Losing or breaking two drives is fine.

## Lock first

Anyone holding one drive of an **unlocked** Sigil can read part of the file from it. Always
lock a Sigil before spreading it (see [Encryption and keys](Encryption-and-keys.md)), and
use **Seal** mode, which survives losing half the pieces:

```
$ sigil seal --mode seal --pass-file my-pass.txt -o cold.sg1 photo.jpg
inscribed 2270725 bytes → cold.sg1
```

## Spread it over four drives

```
$ sigil frost place cold.sg1 --drives 4 -o frost
Frost Rune → frost  drives=4 pieces=16 (4/4/4/4 each) star=74cd2d14
copy each usb-* folder to its own stick. Lose one stick → sigil frost mend

$ ls frost frost/usb-0
frost:
KIT
usb-0
usb-1
usb-2
usb-3

frost/usb-0:
piece-000.sgp
piece-004.sgp
piece-008.sgp
piece-012.sgp
```

If the Sigil is not locked, `frost place` still spreads it, and then warns:

```
warning: this archive is not locked. Anyone holding just one of these drives can read parts of it and see its name. To keep it private, seal it again with a passphrase (--pass -) or with --to KEY, and spread that copy instead.
```

`sigil scatter` gives the same warning for its piece files. `sigil deluge` and Channel
mana (`deluge --channel`) do the same for an unlocked archive (one piece, or some packets).
With `--json`, the result line adds `"locked":false` and the same text as `"warning"`; a
locked Sigil gets `"locked":true` and no warning.

Copy each `usb-` folder to its own drive. The small on-disk `KIT` file lists which piece is on
which drive; a copy on each drive is handy, but `frost mend` needs only the `usb-` folders. Each `.sgp` file is one **shard**: one piece of
the Sigil. The first line above was captured with the build that includes this page (the main
build of 23 November 2026 plus that day's documentation update); earlier builds print
`cold-USB kit Option A` instead of `Frost Rune` (same result; the people-facing name is Frost Rune, and the hidden aliases `kit` / `cold-usb` still run `sigil frost`).

## Get the file back after losing drives

Here drives 1 and 3 are gone. Put the surviving folders together and rebuild:

```
$ sigil frost mend frost -o back.sg1
frost mend 4527319 bytes → back.sg1

$ sigil verify back.sg1
ok  v3  live=16/16 need=8 piece_list=complete headers=intact label=private (name, size and fingerprint inside the lock)
attestation: none (no .sig beside this file)

$ sigil unseal --pass-file my-pass.txt -o cold-back.jpg back.sg1
de-scribed 2270725 bytes → cold-back.jpg

$ cmp photo.jpg cold-back.jpg && echo same bytes
same bytes
```

With three of four drives gone, only 4 of the 8 needed pieces are left, and Sigil says so
(result code 1, nothing written):

```
$ sigil frost mend frost -o back2.sg1
need 8 pieces, have 4
```

## Checking cold drives

The folder check `sigil detect --scrub` now checks each `.sgp` piece (the same check as
`sigil scry` on a piece). A healthy kit looks like this (result code 0):

```
$ sigil detect --scrub frost
frost/usb-0/piece-000.sgp: ok
frost/usb-0/piece-004.sgp: ok
frost/usb-0/piece-008.sgp: ok
frost/usb-0/piece-012.sgp: ok
frost/usb-1/piece-001.sgp: ok
frost/usb-1/piece-005.sgp: ok
frost/usb-1/piece-009.sgp: ok
frost/usb-1/piece-013.sgp: ok
frost/usb-2/piece-002.sgp: ok
frost/usb-2/piece-006.sgp: ok
frost/usb-2/piece-010.sgp: ok
frost/usb-2/piece-014.sgp: ok
frost/usb-3/piece-003.sgp: ok
frost/usb-3/piece-007.sgp: ok
frost/usb-3/piece-011.sgp: ok
frost/usb-3/piece-015.sgp: ok
scrub: 0 Sigils, 16 pieces, 0 repaired, 0 uncorrectable, 16 clean
```

A damaged piece is listed as `UNCORRECTABLE, left as is` (result code 2) and is not
rewritten. That check is per piece, not a rebuild: about once a year, also plug the drives
in, run `frost mend` into a scratch file and `verify` it.

**Fire Rune** (hot, always-online storage) is a reserved name for a later feature. It does
nothing yet.
