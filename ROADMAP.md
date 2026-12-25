# Roadmap

The order of planned work on Sigil. Each step is finished, with tests and measurements,
before the next one starts. The `.sg1` format changes only for a large measured gain;
new behaviour is opt-in, and every Sigil Archive made so far keeps opening.

| Step | Work | Status |
|---|---|---|
| 1 | Classic single seals stream: Inscribe, open, Mend and Scry read a window at a time instead of the whole file. | Done |
| 2 | Quick fixes: a Tome lists every path it leaves out (`--fail-on-skip` to refuse instead); `mount` reads large members one chunk star at a time; large Tome members are listed as files, not nests; a test that failed by chance now checks leaks soundly. | Done |
| 3 | Measure how fragile a Tome's folder list is: how much damage to the list loses which files ([docs/TOME-LIST-DAMAGE.md](docs/TOME-LIST-DAMAGE.md)). | Done |
| 4 | Opt-in restore of whatever can be saved from a damaged Tome, with a full report of what was lost and a non-zero exit code (`sigil unseal --salvage`, exit 7). | Done |
| 5 | Keep file permissions, modified times and empty folders in Tomes (on by default; restored without set-ID bits and within the umask unless asked), and dotfiles as an opt-in (`--dotfiles`). Vault records permission-only changes. | Done |
| 6 | Measure chunk sharing between versions: fixed-size chunks against content-defined chunks, and the extra repair data that shared chunks need ([docs/CHUNK-SHARING.md](docs/CHUNK-SHARING.md)). | Done |
| 7 | Repair head-to-head against RAR recovery records and PAR2 on the same damage ([docs/REPAIR-HEAD-TO-HEAD.md](docs/REPAIR-HEAD-TO-HEAD.md)). | Done |
| 8 | v0.9.0 release with signed checksums. | Done |
| 9 | Signed builds for Windows and macOS. | Planned |
| 10 | Self-extracting Sigil Archive (opens without Sigil installed). | Planned |
| 11 | Per-key access rights: several keys on one vault with different rights. Write by signature (no `.sg1` change), then optional read separation per folder ([docs/ACCESS-AND-MOUNT-DESIGN.md](docs/ACCESS-AND-MOUNT-DESIGN.md)). | In progress. Done: write rights for a whole vault (`sigil vault access`, [docs/ACCESS-RIGHTS.md](docs/ACCESS-RIGHTS.md)); read keys per file inside a Tome and inside a folder vault, with roles as named groups (`seal --for`, `unseal --mine`, `vault access --add-reader`, `vault restore --mine`, [docs/PER-FILE-READERS.md](docs/PER-FILE-READERS.md)); write rights per path (`vault access --limit-writer`); read scopes in a single-file vault; `mount --mine` for a key that opens only some files; write rights and write limits in the shared-file layout. Remaining: read scopes in the shared-file layout (it has no locks yet, so they need a Codex layout change and a decision first), outside review (prune/remove stay refused with write rights, by design) |
| 12 | Read-only mount of a vault or Tome on Windows, as Linux has ([docs/ACCESS-AND-MOUNT-DESIGN.md](docs/ACCESS-AND-MOUNT-DESIGN.md)). | Planned; design written, no code until its open questions are answered |
| 13 | Repair data that reaches across chunks, for files over 4 MiB: bursts, a lost front and cut tails that RAR or PAR2 recover and Sigil does not ([docs/CHUNK-LOCAL-REPAIR-DESIGN.md](docs/CHUNK-LOCAL-REPAIR-DESIGN.md)). First steps need no `.sg1` change (balanced chunks). | Done as opt-ins: balanced chunks (`seal --even-chunks`, no `.sg1` change) and cross-chunk repair (`seal --cross-chunk-repair`, pack version 3, same stored size; [docs/CROSS-CHUNK-REPAIR.md](docs/CROSS-CHUNK-REPAIR.md)). The default layout is unchanged |
| 14 | Split a key among several people ("any 3 of 5 must agree"): Shamir secret sharing over GF(256), each share with its own checksum so a damaged, mixed or forged share is refused. Works on any key file or secret, including the per-key access keys of step 11. No `.sg1` change. | Done: `sigil keysplit` / `sigil keyjoin` (working names; [docs/KEY-SPLIT.md](docs/KEY-SPLIT.md)) |
| 15 | Optional piece-swap layer: offline-first, no token, carried over plain files, BitTorrent or IPFS. People keep each other's encrypted `.sgp` pieces in return, with a hash-challenge proof that a piece is still held. The threat model will note that public networks show which addresses hold which piece IDs. | Idea; design open, not scheduled |
| 16 | Prove "any k of n" for the repair code: rebuild from every possible set of k pieces (all 1,820 sets for 12 of 16 and all 12,870 for 8 of 16). Test only. | Done: test only ([docs/research/ANY-K-PROOF.md](docs/research/ANY-K-PROOF.md)) |
| 17 | Encryption limits: check that no path encrypts more than the AES-GCM limit (about 64 GiB) under one key and nonce, refuse clearly where it could, and audit that no key and nonce pair is ever reused. No `.sg1` change. | Done: one path could pass the limit and is now refused before writing; no key and nonce pair is reused ([docs/research/GCM-LIMITS.md](docs/research/GCM-LIMITS.md)) |
| 18 | Built-in self-test command: fixed known answers for every cipher and the repair code, plus a seal, check, open and repair round trip. | Done: `sigil selftest` (working name) |
| 19 | Repair with a bad-sector map: `mend` reads the map a disk-rescue tool writes (ddrescue mapfile) and treats those bytes as known-missing, which costs half the repair budget of unknown damage. Measured against plain `mend` first. No `.sg1` change. | Done: `sigil mend --bad-map` ([docs/BAD-MAP.md](docs/BAD-MAP.md)) |
| 20 | Find Sigil Archives on a raw disk image or a wiped drive (`carve`), using the header copies every piece already carries. Read-only. | Planned |
| 21 | Printable paper copy of a key, with its own error-correcting checksum. | Planned |
| 22 | Post-quantum recipient lock: a hybrid ML-KEM-768 + X25519 recipient record, so breaking either one alone does not open an archive. The threat model will state that X25519 alone does not resist a future quantum computer. | Planned |
| 23 | Proof of date for logs and vaults (OpenTimestamps or RFC 3161 timestamps), kept inside the log or vault. | Planned |
| 24 | Study: one wide repair code over a whole large file (a field larger than GF(256), fast-transform Reed-Solomon) against cross-chunk repair, at the same stored size. Study first; a format step only for a large measured gain. | Planned |
| 25 | A lighter repair share to choose for files that need less protection. Needs a check of whether the header has room. | Planned |
| 26 | Split a finished archive into fixed-size parts (for email or a USB stick), rejoined before opening. No `.sg1` change. | Planned |
| 27 | Leave-out patterns when sealing a folder into a Tome (`--exclude`, `.sigilignore`), as the log already has. No `.sg1` change. | Done (`repeatable_exclude_leaves_matching_files_and_folders_out`, `sigilignore_comments_blanks_crlf_and_directory_rules`) |
| 28 | Keep symbolic links as links in a Tome, opt-in, never writing outside the destination. May need a small Tome layout addition. | Planned |
| 29 | Windows Explorer integration: right-click to seal or open. Needs step 9 first. | Planned |
| 30 | A packaged desktop app (today the desktop lab is an optional build feature). | Planned |
| 31 | Local MCP server (`sigil mcp`) and optional company-network API service (off by default): expose no-secret operations (health checks, recovery drills, multi-source gather and repair, status reports) and public-key encrypt-to sealing for AI assistants and internal company tools, while keeping passphrases, private keys and decryption strictly out of the interface (scoped by step 11 per-key access rights). No `.sg1` change. | Planned |

### Later, lower priority

| Work | Status |
|---|---|
| Seekable compression (independent frames with a jump table) | Planned; may need a new codec value |
| Export to archival standards (BagIt) | Planned |
| Stronger compression methods and levels, measured and opt-in | Planned |
| Longer archive comments | Planned |
| Add one file to a Tome by writing a new Tome | Planned |
| A list file of paths to seal (`@listfile`) | Planned |
| User caps on threads and memory for large repairs | Planned |
| Hard links, ACLs, extended attributes and NTFS streams in Tomes, opt-in | Planned |
| A test of long paths on Windows | Planned |
| A benchmark command | Planned |

### Parked (with what would reopen them)

| Idea | Reopens when |
|---|---|
| Key-committing encryption | A shared flow lets an outsider supply the ciphertext, or the format changes for another reason |
| Chunked (STREAM) encryption for single files over the AES-GCM limit | Step 17 shows a path that needs it |
| Hidden (deniable) volumes | Resistance to coercion is wanted more than findable headers |
| Supply-chain attestations (in-toto, Sigstore) | Step 9 starts |
| Verified streaming with a tree hash | Range reads on very large files need proofs |
| Locally repairable or regenerating codes | Cold-storage sets of 8 or more drives |
| LDPC, Tornado or fountain codes for very large files | Step 24 shows Reed-Solomon is too slow at 100 GB and above |
| Multi-host erasure-coded storage | Sigil grows a multi-host mode (not planned) |
| Long-term media (film, M-DISC, DNA) | A printed, human-readable layer is wanted |
| Adaptive reading of failing media | Mending straight from optical or failing disks, where read time matters (pairs with step 19) |
| Fault-tolerant compression across files | Never alone; only with a measured gain |
| Access rules beyond roles: signed attributes, delegation, deny rules, emergency or heir access | Roles as named groups (step 11) prove too narrow in real use |

Not planned, by design: solid compression as a default (it lowers damage resistance), editing a sealed archive in place, cloud sharing, opening other archive formats, a built-in password manager, a virus scanner, and an archive "lock" flag (sealed archives are already refused for in-place edits).

## Names

| Name | Meaning |
|---|---|
| Sigil Archive | A `.sg1` file |
| Tome | A `.sg1` of a whole folder |
| Codex | A `name.sigil/` folder (a Vault, a Constellation or a signed log) |
| Ward | A lock (passphrase or key) |
| Channel, mana | Sending with spare pieces |
| Inscribe | Make a Sigil Archive |
| Scry | Check |
| Mend | Repair |
| Frost Rune | Cold storage |

Details of finished work are in [CHANGELOG.md](CHANGELOG.md).
