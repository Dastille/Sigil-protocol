# Getting started

*Output captured from Sigil built from the main branch on 23 November 2026.*

> **Files of 1 MiB or more are now sealed with combined repair by default.** The outputs on
> this page were captured before that change, so they show the standard layout, which
> `sigil seal --standard-repair` still makes. With the default, the seal line reads
> `work pack 1 star with combined repair, … bytes → photo.sg1` and repair works as described
> in [docs/COMBINED-REPAIR.md](https://github.com/Dastille/Sigil-protocol/blob/main/docs/COMBINED-REPAIR.md).

## 1. Install

Ready-made programs for Linux and Windows are on the
[v0.9.0 release page](https://github.com/Dastille/Sigil-protocol/releases/tag/v0.9.0). Check a download with its signed
checksum list first (see "Verify a download" in the README). There is no macOS build, so on a
Mac (or to build it yourself) Sigil is built from its source code. You need the Rust tools from
[rustup.rs](https://rustup.rs) (one command on Linux and macOS). Then, in a terminal:

```
git clone https://github.com/Dastille/Sigil-protocol.git
cd Sigil-protocol
cargo install --path crate/sigil
```

This puts the `sigil` program in your personal program folder (`~/.cargo/bin`). Check it:

```
$ sigil --version
SIGIL 0.9.0 (commit 1a2b3c4)
```

The part in brackets says exactly which version of the code you have.

## 2. Wrap a file (seal)

Here a 2.2 MB photo, `photo.jpg`, is wrapped into `photo.sg1`:

```
$ sigil seal -o photo.sg1 photo.jpg
inscribed 2270725 bytes → photo.sg1
```

"Inscribed" is Sigil's word for "wrapped". The Sigil is about a third bigger than the photo
(3 019 109 bytes against 2 270 725; sizes are listed below). That extra third is the repair data. This default
setting is called **Reflection**: the file is split into 16 pieces and any 12 of them are
enough to rebuild it, so about a quarter of the file can be lost.

For files that may take heavier damage, use **Seal** mode. It doubles the size and survives
losing about half:

```
$ sigil seal --mode seal -o photo-strong.sg1 photo.jpg
inscribed 2270725 bytes → photo-strong.sg1

$ stat -c '%s bytes  %n' photo.jpg photo.sg1 photo-strong.sg1
2270725 bytes  photo.jpg
3019109 bytes  photo.sg1
4526933 bytes  photo-strong.sg1
```

## 3. Check it (scry)

```
$ sigil scry photo.sg1
ok  v2  live=16/16 need=12 piece_list=complete headers=intact orig=2270725 entropy=7988 name=photo.jpg
attestation: none (no .sig beside this file)
```

How to read it:

- `ok` — the file is healthy.
- `live=16/16 need=12` — all 16 pieces are intact, and 12 are needed.
- `piece_list=complete` — every piece is present and the piece list matches the label.
- `headers=intact` — the spare copies of the file's header (its label) are fine.
- `attestation: none` — nobody has signed this Sigil (signing is optional).
- A signed Sigil carries the signer's public key inside its `.sig` file, so a signature that checks out only shows that the file matches the key stored beside it. Anyone can replace both. Without `--signer`, `verify` and `scry` say `NOT trusted` and exit with code 8. Give the signer you trust as `--signer <64-hex public key, .pub or .sgk>`: the check then passes (exit 0) only if that key signed it, and fails if another key did (exit 9), if the file or the `.sig` was changed (exit 1), or if the `.sig` is missing (exit 10). The summary says the same thing, and every signer is shown as its full 64-hex public key. With `--json`, the result has `signer` (the key in the `.sig`) and `signer_trusted` (`true` only when `--signer` named that key).
- `sigil boot mend` refuses a signed Sigil whose signer is not trusted, the same way it refuses a FAILED signature, unless `--signer` names the key that signed it. With `--signer`, it also refuses a file whose `.sig` is missing. The boot hooks pass `--signer /etc/sigil/boot-signer.pub` when that file exists in the initrd; copy the trusted public `.pub` file there and rebuild the initrd. The initrd build fails without that file unless `SIGIL_BOOT_ALLOW_UNPINNED=1` is set; see `docs/START.md`.
- `sigil log verify` on a signed log says the signer is `pinned by the log's own manifest (not externally trusted)` unless you give `--signer`. Its JSON has `signer_source`: `manifest`, or `external` when `--signer` was given.

`sigil verify photo.sg1` does the same check. Neither needs a passphrase, and neither
changes anything.

## 4. Get the original back (unseal)

```
$ sigil unseal -o photo-back.jpg photo.sg1
de-scribed 2270725 bytes → photo-back.jpg

$ cmp photo.jpg photo-back.jpg && echo same bytes
same bytes
```

"De-scribed" means "unwrapped". The `cmp` line shows the copy is identical to the original,
byte for byte.

Folders work the same way: `sigil seal -o tree.sg1 myfolder` and
`sigil unseal -o restored tree.sg1`. That folder Sigil is a **Tome**: one `.sg1`
file, not a Codex (`name.sigil/` folder).

Next: [Repairing a damaged file](Repairing-a-damaged-file.md).
