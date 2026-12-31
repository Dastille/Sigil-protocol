# Glossary

*Sigil's own names first, then the general terms they rest on.*

| Word | Meaning |
|---|---|
| **Sigil** | One `.sg1` file: your file or folder plus its repair data and fingerprints. Also called a Sigil Archive. |
| **Tome** | A Sigil Archive of a whole folder: one `.sg1` file that holds every file in that folder. A new Tome keeps its list of file names inside the repair data (a protected Tome); `--old-tome-layout` writes the older layout, which older versions can read. |
| **Codex** | A `name.sigil/` folder that keeps one thing together (a Vault, a Constellation, or a signed log), including its manifest and related files. Not a `.sg1` file, and not a Tome. The on-disk manifest is still named `CONTAINER`. |
| **Inscribe / seal** | Make a Sigil from a file or folder (`sigil seal`). |
| **De-scribe / unseal** | Get the original back from a Sigil (`sigil unseal`). |
| **Scry / verify** | Check a Sigil's health without changing it. |
| **Mend** | Repair a damaged Sigil into a new copy. |
| **Quick repair** | Rebuilds the file from the pieces that are still entirely intact. |
| **Deeper repair** | Fixes small errors inside each piece, byte by byte; used automatically when the quick repair is not enough. Also called soft repair. |
| **Scan** | A look before repairing: kind of damage, which repair, rough time (`mend --scan`). |
| **Reflection** | The default mode: about 1.3 times the size; any 12 of 16 pieces rebuild it. |
| **Combined repair** | How a single file of 1 MiB or more is protected by default: a small code inside every 512-byte block fixes scattered bit rot, and repair data spread across the whole file rebuilds lost or wiped areas. Never larger than the standard layout for the same file and options (except data that compresses to a few KB); `--standard-repair` asks for the standard layout. |
| **Seal (mode)** | The stronger mode: about 2 times the size; any 8 of 16 pieces rebuild it. |
| **Glyph** | A mode with no repair data (any damage is fatal). |
| **Shard / piece** | One of the (usually 16) parts a Sigil is split into. A shard saved as its own file has the extension `.sgp`. |
| **Keystone / Ember** | Spare copies of a Sigil's header (its label), so damage at the front of the file does not lose it. |
| **Ward** | The lock on a Sigil (a passphrase or key). |
| **Encrypt-to** | Locking a Sigil so that only the holder of a certain key file can open it (`--to`). |
| **Identity (`.sgk`)** | Your secret key file; its public half ends in `.pub`. |
| **Key wrap** | The small block inside a locked Sigil that unlocks it with your passphrase or key. Stored twice since 17 November 2026. |
| **Private label** | For locked Sigils, the file name and size are kept inside the lock. |
| **Frost Rune** | Cold storage: one Sigil spread over several unplugged drives. |
| **Fire Rune** | Reserved name for future hot (always-online) storage; does nothing yet. |
| **Channel / mana** | A way to send a Sigil as many small packets (`.mana` files) over an unreliable link; any large enough set rebuilds it. |
| **Scatter / gather** | Split a Sigil into piece files, and rebuild it from enough of them. |
| **Segment log** | An append-only archive: each backed-up file is a Sigil ("segment") listed in the INDEX. |
| **INDEX / root** | The log's list of entries, and the single fingerprint of the whole list at one moment. |
| **Signed** | A key you hold vouches for each change to a log, so tampering is detectable. |
| **Vault / constellation** | Versions of one live file; a named list of Sigils. |
| **Shared-file vault** | A folder vault (`vault track --shared`) that stores each distinct file once and shares it between versions. Codex layout 2. See `docs/SHARED-VAULT.md`. |
| **Checksum (CRC-32)** | A small check number per piece that shows whether that piece changed. |
| **Hash / fingerprint (SHA-256)** | A 32-byte value computed from data; any change to the data changes it. |
| **True name** | The SHA-256 fingerprint of the original file. |
| **Merkle tree / hash tree** | Fingerprints of all the pieces combined into one value, so one check covers every piece. |
| **Reed–Solomon** | The well-established mathematics (1960) that lets missing or wrong pieces be rebuilt from spare ones. |
| **AES-256-GCM** | The standard encryption method used for locked Sigils; it also detects any change to the locked data. |
| **Argon2id** | A method that turns a passphrase into a key slowly, so guessing passphrases is expensive. |
| **Bit rot** | Slow, scattered damage to stored data, often single flipped bits. |
| **Hexadecimal (hex)** | Writing numbers with 0–9 and a–f; Sigil shows keys and fingerprints this way. You never need to type them. |
| **Result code (exit code)** | The number a command leaves for scripts: 0 done, 1 error (including "the output file is already there, nothing written", or a .sig that does not match its file), 2 too damaged (also a mistyped command or option), 3 nothing checked, 4 skipped, 5 damaged but `sigil mend` repairs it, 6 damaged, repair not checked (time limit, check off, or over 32 MiB), 7 `unseal --salvage` saved only part, 8 `verify` or `scry`: the signature in the .sig checks out, but you did not say which signer to trust with `--signer`, 9 `verify` or `scry`: signed by a different key than the one given with `--signer`, 10 `verify` or `scry`: `--signer` was given but the .sig is missing, 11 `boot mend`: the .sig is invalid or unreadable, or the --signer value cannot be read (`boot mend` also uses 8, 9 and 10), 130 stopped. |
