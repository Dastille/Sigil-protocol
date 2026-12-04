# Key split (`sigil keysplit` / `sigil keyjoin`)

Status: first version. The command names are working names and may change before a release.

## What it does

`sigil keysplit KEYFILE --need K --of N` turns any key file into `N` share files. Any `K` of
them rebuild the file exactly with `sigil keyjoin`; `K - 1` or fewer reveal nothing about it.
It works on any key file up to 4096 bytes: an identity (`.sgk`), a passphrase file, a raw
32-byte key. It does not look at what the bytes are, so a key made by any other part of Sigil
(or by anything else) splits the same way. `2 <= K <= N <= 16`.

```
$ sigil keysplit me.sgk --need 3 --of 5
SIGIL · Key split
5 shares written: any 3 rebuild the key, 2 or fewer reveal nothing.
  me.sgk.share-1-of-5
  ...
$ sigil keyjoin me.sgk.share-5-of-5 me.sgk.share-2-of-5 me.sgk.share-4-of-5 -o me.sgk
SIGIL · Key join
Rebuilt the key from 3 shares → me.sgk
```

Share files and the rebuilt key are written owner-only (mode 0600 on Unix), never over an
existing file, and their contents are never printed.

## How

Shamir secret sharing (A. Shamir, "How to share a secret", Communications of the ACM 22(11),
1979), one polynomial per byte over GF(256) (the same field as Sigil's repair code,
polynomial 0x11d). Share `x` (1..N) holds `f(x)`; the polynomial's other coefficients are
fresh random bytes from the operating system. No cipher is involved and no new primitive is
introduced.

What is split is the key followed by an 8-byte check value, `SHA-256("sigil-keysplit-v1" |
set id | K | N | length | key)`, first 8 bytes. Because the check is split too, fewer than `K`
shares give no way to test guesses of a weak key (such as a short passphrase) offline. After
`K` shares are joined the check tells a correct rebuild from one made with a forged or foreign
share (SLIP-0039 uses the same idea). Extra shares beyond `K` must agree with the rebuilt key.

Each share is a short text file: a title line, one plain sentence, the fields (format, set id,
K, N, share number, key length, data in hex) and a checksum over those fields, so a damaged or
mistyped share is refused by name before any arithmetic.

## Refusals (nothing is written)

- fewer than `K` different shares ("need 3 different shares ... have 2")
- the same share given twice
- shares of different splits
- a share whose checksum does not match (damaged or edited)
- shares that do not agree, or that do not rebuild the key (forged)
- a file that is not a share, or a share from a newer format
- `--need 1`, `--need` above `--of`, `--of` above 16, an empty key or one over 4096 bytes
- an output file that already exists

## Tests

- `keysplit::tests::every_k_subset_rebuilds_small_shapes`: every `K`-subset and larger, for
  every shape with `N <= 8` (1,291 joins); every `(K - 1)`-subset is refused.
- `keysplit::tests::every_k_subset_rebuilds_larger_shapes`: all subsets for 3 of 5, 5 of 10
  (252) and 8 of 16 (12,870).
- `keysplit::tests::k_minus_one_shares_fit_every_secret_exactly_once`: with `K - 1` shares
  fixed, each of the 256 possible secret bytes gives a different completion, so the shares
  are equally consistent with every secret.
- `keysplit::tests::k_minus_one_shares_look_the_same_for_any_secret`: chi-square, 1,250
  3-of-5 splits of a 4096-byte all-0x00 and an all-0xFF key (5.1 million bytes each):
  shares 1 and 2, alone and as a pair, are indistinguishable from uniform and from the other
  key's (p = 1e-9 critical values, so the test does not flake).
- `keysplit::tests`: key lengths 1 to 4096, refused shapes, damaged, edited, mixed, repeated
  and forged shares, `Debug` never shows share data.
- `tests/cli_keysplit.rs`: an identity split 3 of 5 and joined from shares 5, 2 and 4 opens a
  file sealed to it; a passphrase file split 2 of 3 opens a passphrase-sealed file; owner-only
  files; share data not printed; every refusal above writes nothing.

## Limits

- One share alone reveals nothing, but any `K` of them give the key: keep each one private and
  in a different place.
- Shares are not encrypted; anyone holding `K` of them has the key.
- Sharing does not protect a key that is still on disk: delete the original if the point of
  the split is that no single place holds it.
