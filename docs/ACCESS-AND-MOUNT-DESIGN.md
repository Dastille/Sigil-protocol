# Per-key access rights and a read-only Windows mount: design options

**Status: the open questions were decided on 2026-12-04 (section 14). Tier A is built as
`sigil vault access` ([ACCESS-RIGHTS.md](ACCESS-RIGHTS.md)). Tier B is built for a Tome as
`seal --for` / `unseal --mine` ([PER-FILE-READERS.md](PER-FILE-READERS.md)): a key that cannot
open every file is refused as a whole by default, and `--mine` writes the rest and lists the
locked files. Read scopes also work in folder and single-file vaults, and `mount --mine`
shows a key only its files (section 16). Write rights work in the shared-file layout too
(section 16.5). Read scopes there are built for a sealed vault, container 3, opted in with
`track --shared --to` (section 16.4). That command turns write rights on unless
`--no-write-rights` is given, and the name key rotates when a reader is removed or an
admin runs `--rotate-key`. Container 2 is unchanged. The Windows part is still design only. The original status line follows.**

**Status (as first written): design only. No code, no format change and no new command is part of this note.
Everything it proposes is additive and opt-in. Statements about the current code were read in
the source at the commit this note was written against; anything that was not checked is marked
"unverified".**

## Abstract

Two things were asked for on 2 November 2026: (1) several keys with different rights over the
same vault, in the style of Windows access lists (read, write, execute), and (2) a read-only
mount of a vault or Tome on Windows, as Linux already has. Both have a cryptographic catch.
Today every key that can open a Sigil Archive sees the same bytes, and encryption by itself
gives nobody a "write" right. This note says what can be enforced by cryptography, what can only
be detected, and what cannot be done, then compares ways to mount on Windows.

Part 1 is about access rights (sections 1 to 7). Part 2 is the Windows mount (sections 8 to 11).
Sections 12 to 15 cover tests, order, open questions and limits.

## 1. What the code does today

Checked in `crate/sigil/src/keys.rs`, `vault.rs`, `folder.rs`, `mount.rs` and `seglog.rs`:

* **One content key per seal.** An encrypt-to seal has one random 32-byte content key (CEK).
  `build_sgto` wraps that same CEK to every recipient; `unwrap_cek` returns it to whichever
  recipient record opens. Every recipient therefore decrypts exactly the same bytes.
* **The wrap is ECIES-style from vetted parts**, no custom primitive: an ephemeral X25519
  Diffie-Hellman, HKDF-SHA256 (salt = ephemeral public key then recipient public key, info
  `sigil-sgto-cek-v1`) and AES-256-GCM (NIST SP 800-38D, random 96-bit nonce, no associated
  data) over the CEK. A recipient record is 101 bytes: kind, an 8-byte key hint in the clear,
  ephemeral key, nonce, tag, wrapped key. The block ends in a CRC-32, which detects accidents
  and authenticates nothing. SGTO v3 blocks are stored twice in a seal (front and `SGTS` spare);
  see [sigil-v1.txt](sigil-v1.txt).
* **Anyone can make a wrap.** Encrypting to a public key needs only the public key. So being a
  recipient says who may *read*; it gives no information about who may *write*.
* **One identity file holds two keys.** An `.sgk` identity derives an X25519 key (decrypt) and an
  Ed25519 key (sign) from one master seed with HKDF (`split_master`). `CHART` `to=` lines
  already store both public halves per recipient (`<x25519 hex>.<ed25519 hex>`), with an
  all-zero Ed25519 half for a recipient given as a bare X25519 key.
* **A folder vault has no signatures.** `vault.rs` signs nothing. The `CHART` is plain text with
  no authentication; the version seals are only as trustworthy as write access to the folder.
  Whoever can write the Codex folder can add a version sealed to the public recipients.
* **A segment log already has two roles.** A log made with `init --identity` pins one Ed25519
  signer; every write needs that key (`signer_gate`), handed on only by a signed handover
  (`log rotate-signer`). A reader is any key the data is wrapped to; it cannot write. The role
  is "not the signer", checked per log; see
  [SEGMENT-LOG.md](SEGMENT-LOG.md#reader-and-writer-roles-signed-logs). There is exactly one
  signer at a time, not a set.
* **A Tome already separates files by passphrase.** Each member of a Tome is its own sealed
  star (`folder.rs`, `seal_kn_to`). A member can be sealed under its own `--ward` passphrase;
  its contents then open only with that passphrase (or with the Tome's recipient keys, if the
  member was also sealed to them). Recipients are one list for the whole Tome today.
* **Linux mount is read-only.** `mount_fuse` passes `MountOption::RO`, `DefaultPermissions` and
  `SessionACL::Owner` (only the mounting user); opening a file for writing returns `EACCES`.
  The tree is `VaultFs`, which has a platform-neutral read interface (`list_dir`, `file_size`,
  `read_range`). On a non-Unix build `mount_fuse` returns "FUSE mount is Unix-only. Use
  --export-dir on this platform." `--export-dir` writes a cleartext copy to disk.

## 2. Threat model for access rights

Who the rights protect against, in scope:

1. **A key holder who should only read** trying to commit, change the key set, or pass a forged
   version off as genuine.
2. **A key holder who should read only part of a vault** trying to read the rest.
3. **A thief of a read key** (a leaked `.sgk` or passphrase) gaining the ability to write.
4. **Damage and tampering of the key-set records** (the `CHART`, the wrap blocks), which must
   fail closed.

Out of scope, stated so nobody assumes otherwise:

* A key holder who already decrypted something. **Software flags cannot stop a reader who holds
  the content key from reading**: the key is the capability. Only separate encryption per scope
  gives real read separation (Tier B).
* Anyone with write access to the storage can delete, truncate or roll back files. Signatures can
  make a replaced or forged version detectable; they cannot make deletion or rollback
  impossible, and rollback to an older valid state is detected only against an anchor kept
  elsewhere (the same limit the segment log documents).
* A compromised machine that holds an unlocked key, or a user who copies decrypted files out.
* Hiding names, sizes or counts from a reader of the folder list (section 5).

## 3. What a right can mean

Windows access lists have read, write and execute, deny entries and inheritance. Mapped onto what
Sigil can actually enforce:

| Right | Enforced by | Meaning here |
|---|---|---|
| **Read** | encryption: the key opens the wrap of the scope | open, restore, mount, scry content |
| **List** (the honest form of "execute" on a folder) | encryption: the key opens the folder list but not the members | see names and sizes in a scope, not contents (Tier B only) |
| **Write** | a signature: the key is in the pinned writer set | commit a new version |
| **Admin** | a signature: the key is in the pinned admin set | change who holds which right |

* **"Execute" is dropped as a program-run right, and kept only as List.** A vault never runs
  anything, and a key that can read bytes can copy them and run them elsewhere; no mount option
  stops that. Unix permission bits (including execute) are already kept as file metadata in
  Tomes (roadmap step 5) and stay metadata. The part of "execute" that has a real meaning for a
  folder, being allowed to traverse and see names without reading contents, is the List right.
  Mounting with the operating system's `noexec` option is a local policy and is a separate,
  small change (the `fuser` crate offers `MountOption::NoExec`).
* **No deny entries.** A key either can decrypt a scope or it cannot; "allow everyone except X"
  cannot be expressed cryptographically for data already readable by X. Rights are allow-only.
* **Inheritance is by path prefix only**: a scope is a folder; a file takes its folder's scope
  unless it has its own.
* A Windows-style "properties" view of who holds what is a *display* of the key records, not a
  second source of truth.
* A person with several roles uses several identities, or one identity listed in several sets.
  One `.sgk` cannot be "read-only" by itself: it holds a signing key whether or not that key is
  in the writer set. The role is the *set membership*, not the file.

## 4. Tier A: write rights by signature (no `.sg1` format change)

**Goal:** a key without write rights cannot create a version that other Sigil tools accept, and
the attempt fails closed. Reading is unchanged: every reader still sees every byte.

**Mechanism, folder and single-file vaults:**

* Additive `CHART` lines (older builds ignore unknown lines: `load_chart` has no error branch
  for them; the same property `to=` relies on):
  * `vault-id=<32 random bytes, hex>` written at track time, so a signature cannot be moved to
    another vault.
  * `writer=<Ed25519 public key hex>`, one per writer, and `admin=<...>` per admin. The keys are
    the Ed25519 halves already stored in `to=` lines, so no new key type exists.
  * On each version line, `by=<Ed25519 key hex>` and `sig=<64-byte signature, hex>`.
* **What is signed** (Ed25519 with `ed25519-dalek`, as in `seglog.rs`; domain-separated like
  the log's `sigil-log-signer-v1` message): `sigil-vault-commit-v1`, the vault id, the version
  number, the digest, size and time already on the line, and the SHA-256 of the previous signed
  line. The chain makes reordering and splicing a version out detectable.
* **Key-set changes** (`op=` entries, mirroring the log's signer handover) are signed by an
  admin key and are part of the same chain, so a reader replays the chain from the first entry
  to learn who was a writer at each step.
* **Commit.** `vault commit` in a signed vault needs `--identity`. If the key is not a current
  writer the command stops **before writing anything** and says why (the same early gate the log
  uses). A key without the Ed25519 half (a bare X25519 recipient) can never be a writer.
* **Read, restore, verify, mount.** In a signed vault each version must carry a valid signature
  by a key that was a writer when it was made; otherwise the command refuses (fail closed) and
  names the version. `--allow-unsigned` is not offered.
* **Where the signature is checked.** By every reader, not only by committers. A reader key that
  writes a forged version to disk produces a version that every honest reader rejects.

**Format impact:** none to `.sg1`, SGDR, SGTO or the log format. `CHART` gains lines. Bytes:
about 205 per version line (a 64-byte signature and a 32-byte key, hex, plus labels), about 75
per writer or admin line, 32 bytes of vault id. Signing is one Ed25519 operation per commit and
one verification per version per read.

**Costs and caveats:**

* **Detection, not prevention.** Someone who can rewrite the `CHART` can also rewrite the
  `writer=` lines. They cannot forge a signature for a key they do not hold, but they can
  replace the whole writer set and chain with their own key and re-sign every version. To resist that, a reader pins the **anchor** (the hash of the first
  signed entry, or of the chain head) somewhere the attacker cannot write, as the log's
  `--signer` and anchor checks do. Without a pinned anchor Tier A catches a key that is only a
  reader, not an attacker who owns the storage.
* **Rollback and truncation** to an older valid prefix are caught only by a pinned head
  (`SEQ:ROOT` style anchor), not by the chain alone.
* **Older builds.** An older `sigil` that rewrites the `CHART` (commit, prune, retention) drops
  the new lines, as `VAULT-RECIPIENTS.md` notes for `to=`. A current build then sees an unsigned
  version in a signed vault and refuses it. A signed `CHART` stripped that way fails closed
  rather than silently turning unsigned.
* **The shared-file layout** refuses locked vaults today. Write rights came later (section
  16.5), with the same `ACCESS` file beside `SHARED` instead of lines on the chart.
* **Segment logs** keep their single-signer rule. A set of writers for a log would extend
  `op=signer` and is a separate decision.
* **Not protected:** reading (any recipient still sees everything), names and sizes, and the
  existence of the vault. Tier A is "who may add versions", nothing more.

## 5. Tier B: read separation by scope (per-folder or per-file keys)

**Goal:** a key that should read only `photos/` cannot read `taxes/`, even holding every byte of
the vault.

**Mechanism.** Reuse what exists: every Tome member is already its own sealed star, and a
star's key wrap (SGTO) can list any set of recipients. Today the Tome gives all members the
same recipient list. Tier B seals each scope's members to **that scope's** recipient list, and
lists the union of readers on the folder list (the sealed-directory body) so that a reader can
open the tree. The scope policy (path prefix to recipient keys) is stored as additive `CHART`
lines (`scope=<prefix> to=<...>`) and is applied by the tool at commit; it is signed under Tier
A so only writers can change it.

This keeps the strict rule of one content key per scope: separation is real because different
members use different CEKs wrapped to different keys. No new primitive and no new wrap record.
Whether a Tome's member stars can be sealed to per-member recipient lists without any byte
change is the main thing to confirm with a prototype: `seal_kn_to` takes the list per call, so
this looks like a change in the sealer's inputs, not the layout (unverified until built).

**Format impact:** none expected for `.sg1` or SGDR (unverified, see above); additive `CHART`
lines. A plain Tome and every existing seal read as before. If a prototype shows it needs a new
SGTO record kind, that kind must be written last in the block: `unwrap_cek` stops at a kind it
does not know (`_ => break`), so an older build fails closed with "wrong key" instead of
misreading, but only for records that come after it.

**Cost in bytes.** One recipient record is 101 bytes, stored twice in v3 seals: about 202 bytes
per recipient per member plus about 24 per block. A member readable by 2 keys costs about 430
bytes of key wrap; today a Tome sealed `--to` for the same 2 keys already pays that per member.
So Tier B changes who is listed, not how much; it can *lower* the total when most members have
fewer readers than the whole set. A cheaper layout (one key per folder, members sealed under it,
one wrap per reader per folder) would need members that take a key from outside instead of
carrying a wrap; that is a format change and is only worth it if a measurement shows the wraps
matter (10,000 files with 3 readers is about 6 MB of wraps, a small share of a typical Tome).

**What a reader of the folder list learns.** Everyone who can open the folder list sees all names,
sizes, the member count and the tree, plus the 8-byte key hint on each wrap (which says which
public keys are recipients of which member: a hint is the first 8 bytes of the SHA-256 of the
public key, so anyone who knows a public key can test whether it is a recipient). Hiding
names per scope would need a separate folder list per scope: not proposed.

**What a partial reader sees.** A key that opens the list but not a member must get a clear,
non-zero "locked: no key for this path" result on `unseal`, `restore` and `mount` for that
path, and must never get wrong bytes. Whether `unseal` today skips or aborts on a member it cannot
open is **unverified**; either way Tier B needs an explicit, reported "skipped locked members"
behaviour (like `--salvage`'s report).

**Revocation limits (applies to both tiers):**

* Removing a key from the list stops it reading **new** versions. A version already sealed to it
  stays readable by it for as long as it keeps the file; a copy of a file cannot be un-read.
* Adding a reader to old versions means rewriting the key-wrap block inside each old seal
  (`sgto_rewrap` exists in `keys.rs`). That changes the seal's bytes, so it must be an explicit
  opt-in command, never automatic; the default is that a new reader sees only versions made
  after it was added.
* A removed writer's old signatures stay valid for the versions it made; a stolen writer key is
  stopped from future commits by the admin chain, but not from what it already wrote.
* The honest way to cut off an old reader is to re-seal the data under new keys and treat the
  old data as already read, as the segment log documents.

**Not protected under Tier B:** names, sizes, structure and recipient hints (above); metadata a
key holder can see in the unlocked folder list (permissions, times); traffic and timing; and
anything a reader copied out.

## 6. What is not proposed

* Rights that depend on a server or on the operating system's file permissions (a networked
  permission service is a different product).
* Live, in-place write access to a vault through a mount. Seals stay immutable `.sg1` files and
  the OS mount stays a thin read view (the project's standing decision: no live
  filesystem replacement). Editing remains `mount --export-dir --writable` then `vault commit
  --from-export`, which Tier A gates by signature.
* New cryptography. Only AES-256-GCM, X25519, HKDF-SHA256, SHA-256 and Ed25519 as already used.
  The *composition* of the signed chain is new and needs outside review before release.
* Any change to the `.sg1` byte layout.

## 7. Options compared

| | Tier A (writers by signature) | Tier B (per-scope read keys) |
|---|---|---|
| Stops a read-only key committing | Yes, detected by every reader; commit refuses first | Same (needs A) |
| Stops a reader reading other scopes | No | Yes, by separate keys |
| `.sg1` format change | None | None expected (unverified) |
| `CHART` change | Additive lines | Additive lines |
| Resists storage owner | Only with a pinned anchor | Reading: yes; writing: only with A and an anchor |
| Rough size | Smaller | Larger; needs partial-open behaviour |
| Needs the other | No | Yes (policy changes must be signed) |

**Recommended default (proposal, pending maintainer decision): Tier A first, then Tier B behind
its own prototype.** Tier A is fully testable on a Linux box and needs no format change. Tier B
adds the read separation, which is what the Windows-style "different rights for different keys"
mostly means, but it depends on A and on the partial-open behaviour.

## 8. Windows mount: the problem

A read-only drive on Windows needs a file-system driver, because Windows has no user-space way
to present files as a drive without one. Linux uses FUSE (`fuser`, Unix-only in `Cargo.toml`).
Sigil's tree model (`VaultFs`) is already platform-neutral; only the adapter is missing. Cleartext
must stay in RAM (as in the FUSE mount) or the mount is little better than `--export-dir`, which
writes plaintext files to disk.

## 9. Options

### A. WinFsp (recommended direction)

* A kernel driver plus user-mode DLL, with a Rust wrapper crate `winfsp` (0.13.2, crates.io,
  GPL-3.0, published October 2026).
* **Licence.** WinFsp is GPLv3 with a FLOSS exception: permission to link the WinFsp DLL and to
  distribute the unmodified installer, provided the software is under an OSI-approved or
  FSF-free licence, shows the notice "WinFsp - Windows File System Proxy, Copyright (C) Bill
  Zissimopoulos" with a link to the WinFsp repository in its UI and user-facing documentation,
  and is not linked or distributed with proprietary software (text read from the project's
  `License.txt`). The sigil CLI is AGPL-3.0, which is OSI-approved and copyleft; GPLv3 and
  AGPLv3 each permit combining with the other (section 13 of each). Under that reading the
  combination is allowed. This is a technical reading, not legal advice, and counsel has not
  reviewed it.
* **Obligations that follow:** the notice and link in `--help`/docs for the mount command; the
  Windows binary and any package that includes it stays copyleft, with a source offer (as
  already required for AGPL, see RELEASE-SIGNING-DESIGN.md); Sigil must not be bundled with a
  proprietary product.
* **Distribution.** Sigil would not ship the driver. Users install WinFsp from its project; the
  `sigil` binary should load the DLL only when `mount` is used so every other command runs
  without it (delay-load; unverified whether the Rust crate supports that on the pinned
  version). Installing a driver normally needs administrator rights once (unverified here).
* **Signing burden.** The driver is the WinFsp project's, not ours. Our own `sigil.exe` is
  unsigned until roadmap step 9 (Windows code signing) is done, and an unsigned binary will meet
  SmartScreen warnings regardless of the mount.
* **Behaviour.** A true drive letter or folder mount, streaming reads, normal Explorer feel.

### B. Dokany

* An older, similar driver. Licences, read from its README: the library, driver and installer are
  LGPL, the control program and samples are MIT; signed releases are provided. Rust crate `dokan`
  0.3.1 is MIT, **last published December 2022**, for Dokan 2.0.6.
* LGPL linking into an AGPL program is permitted. The worry is upkeep: a four-year-old wrapper
  would have to be vendored or replaced. Dokany's wider driver-signing and Windows-version
  history is unverified here.
* Reasonable fallback if WinFsp's exception terms ever stop fitting.

### C. No driver: read-only WebDAV on loopback

* A small HTTP server in the `sigil` binary on `127.0.0.1` only, answering `OPTIONS`, `PROPFIND`
  (depth 0/1 only) and `GET` with `Range`; every other method returns 405. Windows maps it with
  "Map network drive" or `net use` using the built-in WebClient service. No driver, no
  administrator install of third-party software, no new licence.
* Costs: Windows' WebDAV client has known quirks (a service that may be off, file-size and
  authentication limits, slow directory listings; the exact defaults are unverified here); the
  server is new network-facing code that needs a hard resource budget and a per-session
  unguessable path token; a local program that can reach the port can read the share while it
  is up, as with any local mount.
* It is a mount in the sense of "open it in Explorer", with weaker fidelity than A.

### D. No driver: export a cleartext copy (exists)

`sigil mount ... --export-dir DIR` already works on every platform. Plaintext lands on disk and
must be removed by the user. Fine as a fallback, not a mount.

### E. Windows Projected File System, SMB loopback (not recommended)

* ProjFS hydrates placeholder files into real files on disk: plaintext persists on disk, and it
  is not read-only by nature (from general knowledge; unverified here).
* A user-space SMB server competes with Windows' own server for port 445 and implements a large
  protocol; the attack surface is far above the benefit (unverified on alternate-port mapping).

### Comparison

| | WinFsp | Dokany | WebDAV loopback | `--export-dir` |
|---|---|---|---|---|
| Drive feel | Full | Full | Network-drive style | Folder copy |
| Cleartext stays in RAM | Yes | Yes | Yes (served from RAM) | No, on disk |
| User installs something | Yes (driver) | Yes (driver) | No | No |
| Licence fit with AGPL-3.0 | Yes, FLOSS exception, with notice | Yes (LGPL) | n/a | n/a |
| Rust wrapper upkeep | Active (2026) | Stale (2022) | Own code | n/a |
| Testable on the Linux box | Core only | Core only | Server logic yes, Windows client no | Yes |
| Estimate (labelled) | 6 to 10 days | 8 to 12 days | 5 to 8 days | done |

Estimates are guesses for focused work including tests, not commitments; treat them as plus or
minus 50 percent.

## 10. Design points common to every Windows option

Written as requirements for whichever option is chosen.

* **One shared core, one thin adapter.** All decisions about names, limits and reads live in
  platform-neutral code on top of `VaultFs`; the Windows adapter only translates calls. The core
  is tested on Linux.
* **Read-only everywhere.** Mount flag read-only; every create, write, rename, delete,
  set-attributes, set-security and set-size call returns access-denied or not-supported. No
  write path exists to forget to guard.
* **Name mapping fails closed.** Windows is case-insensitive and rejects `< > : " | ? *`,
  reserved device names (`CON`, `NUL`, ...), and trailing dots or spaces; a Tome made on Linux can
  hold names that differ only by case, or that Windows cannot represent. Policy: never rewrite a
  name silently. A name the adapter cannot represent, or that collides after case folding, is
  listed under a deterministic escaped form and reported; if the escape would itself collide,
  the mount refuses to start and says which paths. (Choice of escape is an open question.)
* **Bounded resources.** Reuse the Linux limits: whole-held members decode into at most 256 MiB
  of cache, at most three decoded stars for large members (`WHOLE_CACHE_BYTES`, `STAR_CACHE`).
  Add: a read-size clamp per call, a cap on open handles, a cap on driver worker threads, a
  maximum path length, and a maximum directory entry count per listing. Hostile Codex input is
  bounded by the readers already (see SHARED-VAULT.md).
* **Checks on every read.** Content passes through the same checked readers as `unseal`; damage
  returns an I/O error, never wrong bytes.
* **Unmount and exit.** The mount ends on unmount, Ctrl-C, or process exit; no decrypted file is
  written; temporary data (if any) lives in a created-new private directory and is removed.
* **Key handling.** Keys and passphrases come from `--identity` and `--pass-file` as today;
  nothing is placed on a command line or in a log.
* **Rights.** The mount shows only what the key can read (section 5) and a fixed read-only
  security descriptor owned by the mounting user. Windows ACL editing is not offered.
* **Execute.** Files show no special execute meaning on Windows; the mount does not run
  anything.

## 11. What can and cannot be tested on the Linux box

* **Can:** the shared core (name mapping, collisions, reserved names, path-length and listing
  caps, read-range clamping, read-only refusals, truncation and tamper results, wrong-key
  results); a WebDAV server's protocol logic against a Linux HTTP client; the Tier A and Tier B
  logic completely.
* **Cannot:** loading a Windows driver, drive letters, Explorer behaviour, the Windows WebDAV
  client, SmartScreen, installer behaviour. The box has no Windows system and no Wine at the time
  of writing. The README already states the Windows build is checked only under Wine on Linux,
  which cannot load a kernel driver.
* **So** any Windows mount ships labelled "not run-tested on Windows" until someone runs the
  Windows test list in section 12 on a real Windows machine. Whether a hosted Windows runner may
  be used for that smoke test (the project's rule is that checks run locally, not in hosted
  CI) is an open question.

## 12. Test plan

Each item is a named test written before the feature is called done. All must fail closed:
exit non-zero, name the path or version, and write nothing to the destination.

**Tier A**

* Round trip: track with two writers and one reader; each writer commits; reader restores both;
  versions verify.
* Read-only key commits: refused before any file is written; the `CHART` and Codex are
  byte-identical afterwards.
* Wrong key, a bare X25519 recipient (no Ed25519 half), and a key listed as reader only: refused.
* Forged version: a version file sealed to the public recipients by a non-writer; every reader
  rejects it by name.
* Tamper: flip a bit in `sig=`, `by=`, the digest, the version number, the previous-line hash,
  `vault-id=`; each is refused.
* Splice: remove a middle version, swap two versions, copy a signed version from another vault.
* Truncation: drop the last versions; detected against a pinned head, and reported as "not
  checkable" (not "ok") without one.
* Privilege escalation: a reader adds itself to `writer=` or `admin=` by editing the `CHART`
  (refused unless the chain's admin signature verifies); a writer signs a key-set change
  (refused: not an admin); an old writer after removal commits (refused).
* Older-build interop: a vault made without the feature is unchanged byte for byte; an older
  build that rewrites a signed `CHART` makes the next current build refuse, not accept.

**Tier B (after a prototype)**

* Round trip: three scopes, three readers with overlapping rights; each reads exactly its scopes.
* A key outside a scope cannot open a member of that scope (wrong-key error, no bytes).
* Truncated or damaged member, damaged wrap block, damaged spare: refused or repaired as today.
* Partial reader: `unseal` reports skipped locked members with a non-zero exit and writes none of
  them; `mount` shows them locked.
* Revocation: a removed key cannot read a version sealed after removal and still reads one sealed
  before (documented, tested).
* Escalation: editing `scope=` lines without a valid admin or writer signature changes nothing.

**Windows mount (core on Linux; adapter on Windows)**

* Core: names that differ only by case, reserved names, trailing dot, over-length paths, a
  listing past the cap, a read past end of file, a zero-length read, a huge requested read.
* Read-only: each mutating call returns denied; the Tome is byte-identical afterwards.
* Windows machine, by hand: map, list, open a text file and a large file, copy a large file out
  and compare its hash, damage a Tome and see an I/O error rather than wrong bytes, unmount,
  kill the process, confirm the drive disappears and no plaintext remains on disk.

## 13. Recommended order (proposal, pending maintainer decision)

1. Answer the open questions below. No code before that.
2. Tier A (about 5 to 8 days, estimate), with the full test list. Fully testable on the box.
3. The Windows shared core and read-only rules (about 2 to 3 days, estimate), tested on Linux.
4. The WinFsp adapter (about 4 to 7 days, estimate) when a Windows machine is available for the
   by-hand list.
5. A Tier B prototype (about 4 to 6 days, estimate) that answers the partial-open and per-member
   recipient questions before any commitment; then the feature if it holds.
6. Outside review of the signed-chain composition before any release that includes Tier A.

## 14. Open questions

**Decided 2026-12-04** (revisit only if the code proves one wrong):

1. Rights: Read, Write and Admin now; List (names without contents) only with Tier B.
   "Execute" is not a program-run right, because Sigil never runs anything; the user
   documents say so.
2. Tier A first, then a Tier B prototype as a later slice, per file. Revocation cannot
   un-read what a key already read; documented.
3. Windows: a later slice. The shared core first (testable on Linux), then the WinFsp
   adapter when a Windows machine is available.
4. A Windows test machine is not needed for Tier A; not asked for now.
5. Anchor: a pinned head (hash of the newest entry) supplied by the reader. The default is
   detection only; without a pin, cutting short is reported "not checkable", never "ok".
6. Signing without encryption (an unlocked vault with writers) is allowed.
7. and 8. The Windows name escape and collisions belong to the Windows slice.
9. Review: a hostile self-review first, then outside checks of the items listed in
   [ACCESS-RIGHTS.md](ACCESS-RIGHTS.md#review-still-needed).

Built differently from section 4: the signed list is its own file (`ACCESS`) beside the
`CHART`, not added `CHART` lines, because an older build rewrites the `CHART` and would drop
them silently; a version entry also signs the seal file's SHA-256 and the recipient list.

The questions as first asked:


1. Which rights are wanted: Read, Write, Admin, plus List (names without contents) from Tier B?
   Is it acceptable that "execute" is not a program-run right (section 3)?
2. Tier A alone first, or Tier A then B? Is it acceptable that revocation cannot un-read what a key
   already read?
3. For Windows: WinFsp (install a driver once, copyleft notice shown) or the no-driver WebDAV
   option first?
4. Is a Windows test machine available, or may a hosted Windows runner run a smoke test?
5. Where is the anchor (pinned head or first-entry hash) kept so Tier A resists someone who owns
   the storage: a paper copy, a second location, or accepted as detection only?
6. Should signing without encryption (an unlocked vault with only writers pinned) be allowed?
7. What name escape should the Windows mount use for names it cannot represent (section 10)?
8. Should the mount refuse to start on a collision or list both with escapes?
9. Who reviews the signed-chain composition?

## 15. Limitations of this note

* Design only. Nothing here is implemented, benchmarked or released; byte and day figures are
  computed or estimated, not measured.
* Tier B's "no format change" claim is unverified until a prototype opens per-member recipient
  lists end to end and shows what `unseal` does with a member it cannot open.
* WinFsp, Dokany and Windows behaviour is taken from their published licence and README texts
  and from general knowledge; nothing was run on Windows. Items marked unverified were not
  checked.
* The licence reading is technical, not legal advice.
* No design here protects against a reader who keeps what it has decrypted, against a storage
  owner without a pinned anchor, or against a compromised machine.

## 16. The last access pieces (December 2026)

Built after the decisions in section 14, with no `.sg1` change, no Tome layout change and no
new primitive. Each part names the threat-model lines of section 2 it touches.

### 16.1 `mount --mine`

A key that opens only some files of a Tome (or of a folder vault's version) mounts a view
of exactly those files. For each member, the member's first sealed part is read and its
key wrap (SGTO) is tried with the identities given (`keys::unwrap_cek`: X25519, HKDF-SHA256,
AES-256-GCM, as everywhere else). A member counts as **locked** only when the wrap reads
and none of the keys opens it. Locked members, and folders left holding nothing, are left
out of the tree and listed once on stderr; reading one by name returns
`locked: PATH (no key for this file)`.

Threat model:

* Line 2 (a key holder reading other scopes): not changed. Separation still comes only from
  each member's own content key; the view hides what the key could not decrypt anyway.
  Showing a member as unlocked when it is locked is impossible by construction: it is
  shown only when its content key unwraps.
* Line 4 (damage fails closed): a wrap that cannot be read (damage, junk, cut off) is
  **not** reported as locked; the member stays in the view and reading it gives the usual
  repair or refusal. So damage is never hidden, and no case yields wrong bytes (test
  `mount_mine_on_damaged_or_cut_tomes_fails_closed`: bit flips spread across the whole
  file, each either refused with nothing written or repaired to the exact files).
* Members a passphrase or `--ward` applies to are shown without trying the passphrase (a
  key derivation per member would be slow); reading them checks the passphrase as before.
* No new disclosure: the locked names printed are names the key already reads in the
  folder list. Sizes of locked members stay hidden.
* `--mine` with `--writable` is refused: an export without the locked files, committed
  back, would drop them from the next version.
* Without `--mine`, a FUSE view now fills in the sizes of members the keys open (they were
  shown as 0 bytes before, so they read as empty), and a member listed as 0 bytes that no
  key opens refuses `open` with "permission denied" instead of reading as empty.

### 16.2 Read scopes in a single-file vault

`vault access FILE --add-reader NAME=KEY` signs the same `op=add-reader` entry as in a
folder vault; the one accepted path is the live file's own name. `vault commit` seals new
versions to the remembered recipients plus every reader whose path is that name. The
signed `to=` digest still covers only the remembered recipients, as in a folder vault;
the scopes are covered by their own signed entries.

Threat model: lines 1 and 2 as for folder scopes (an edited, copied or unsigned scope
entry is refused by every reader; only an admin adds one; a reader cannot commit). The
revocation limit of section 5 applies unchanged. A writer can still seal a version to any
key it likes (it holds the plaintext), as documented for folder vaults. If the live file
is renamed, the scope stops matching and the key is not added to new versions; this fails
towards fewer readers, never more. Older builds refuse a vault whose list holds a scope.

### 16.3 The shortened-`CHART` refusal check

The review note for the fourth access piece said it had not re-checked whether a shorter
`CHART` is refused. `access::check_chart` requires the `CHART` to list exactly the signed
versions with the signed details and its tip to be the newest signed version, and it runs
on every vault load. Tests now shorten the `CHART` four ways (newest line removed with the
tip lowered; newest line removed; tip lowered only; an older line removed) in a folder and
a single-file vault, and check that `vault access`, `status`, `versions`, `export`,
`restore`, `mount --vault` and `commit` all refuse, name the version, and write nothing.
Cutting `ACCESS` and `CHART` back together remains the "cut short" case that only a pinned
head detects (section 14, item 5).

### 16.4 Read scopes in the shared-file layout: built for container 3

The container-2 shared-file layout ([SHARED-VAULT.md](SHARED-VAULT.md)) has no locks:
items are unencrypted seals named by the SHA-256 of their contents. That layout is
unchanged. `track --shared` without `--to` still writes it, byte for byte (test
`container2_is_unchanged_and_version4_is_refused`). `--add-reader` on it is still refused.

`track --shared --to OWNER.pub --identity ADMIN.sgk` writes container 3, the sealed layout
described in [SHARED-VAULT.md](SHARED-VAULT.md#readers-track---shared---to), and turns write
rights on before the Codex is renamed into place (test
`track_with_identity_signs_v1_before_the_codex_is_in_place`). Without `--identity` it
refuses and writes nothing, unless `--no-write-rights` is given (test
`track_without_identity_refuses_and_writes_nothing`). It is the three pieces this
section asked for: each item is an encrypt-to seal of its readers, the item name is an
HMAC under a key held in the version list, and the `CONTAINER` value is 3 so a build that
does not know it refuses and writes nothing. A recorded run of the build at public
commit 5ea9035 (`scripts/check-older-build-refuses.sh`) refuses every vault command and
writes nothing. On a vault with write rights, `vault track` and `tidy` say "upgrade
sigil", `vault track --shared` says "already tracked", `vault status` says "is not kept
in a vault", most other vault commands say "not tracked", and `vault prune` and
`vault remove` say write rights are on so versions cannot be dropped. This build refuses
container 4 (test
`shared::tests::unknown_container_version_is_refused`).

Threat model (section 2), for this layout:

* Line 1 (a key holder who should only read, trying to commit or pass off a forged
  version): write rights are on by default, so a reader who is not a writer is refused,
  an unsigned edit of an `ACCESS` reader line is refused on load, a hand-edited `SHARED`
  `to=` line, a replaced list and an unsigned version are refused by status, versions,
  access, restore and commit, each with nothing written (tests
  `unsigned_scope_edit_is_refused` and
  `track_with_identity_signs_v1_before_the_codex_is_in_place`). `--no-write-rights`
  leaves this line unchecked.
* Line 2 (a key holder who should read only part of the vault, trying to read the rest):
  `vault restore` refuses when any file is locked, with
  `locked: PATH (no key for this file) and N more; nothing was written` (no `and N more`
  when N is 0), and writes nothing; `vault restore --mine` writes only the files that
  key opens and lists the others
  (`overlapping_scopes_restore_exactly_their_files`,
  `scope_miss_locks_and_default_restore_writes_nothing`,
  `shared::tests::default_restore_locked_message_omits_zero_more`). A key in no reader
  set writes nothing (`wrong_key_writes_nothing`). A file larger than 64 MiB takes the
  streaming path: exact bytes for a reader, locked for a non-reader, and a bit flip in
  the middle of the item is repaired or refused with nothing written
  (`sealed_item_over_in_memory_max_streams`).
* Line 3 (a thief of a read key gaining a write): the read key is an X25519 wrap. Signing
  a version needs the writer's `.sgk`. A scoped key that is not a writer cannot commit
  (same test as line 1).
* Line 4 (damage and tampering fail closed): a bit flip, a cut, two items swapped, or an
  item re-sealed to another key is repaired to the original bytes or refused, and a
  refusal writes nothing (`item_and_list_damage_fails_closed`,
  `swapped_items_and_wrong_recipient_fail_closed`).

Limits, stated so they are not assumed away:

* Every reader of a version list sees every name, size and content fingerprint, and holds
  that version's name key. The key rotates on the first commit after a signed
  `remove-reader`, and when an admin signs `vault access DIR --rotate-key` and a commit
  follows. It does not rotate on an ordinary save
  (`shared::tests::name_key_rotates_on_signed_remove`,
  `shared::tests::plain_commits_keep_the_name_key`,
  `rotate_key_needs_a_signature_and_plain_commits_do_not_rotate`). A removed reader still
  opens versions saved before the removal (`removed_reader_keeps_the_old_copy_only`) and
  cannot recompute a later item name with the old key. A forged epoch is refused
  (`shared::tests::forged_epoch_list_and_chart_are_refused`).
* Old versions stay readable by keeping each key where it already is: the version list
  that was sealed at the time. No code path reads an older key out of the newest list, so
  earlier keys are not copied into it. Key regression (Fu, Kamara and Kohno, NDSS 2006;
  IACR ePrint 2005/303) would add a new construction, its parameters and a key-state
  format so the newest state derives every earlier key. It would save nothing here,
  because opening an old version already opens that version's list. It is not
implemented. Measured with a test build on two 256 KiB files: item bytes 11,666 before
the rotating commit and 23,332 after (exactly double), both old item files still
present, each list seal 4,239 bytes, the commit 14 ms. The new list carries one key and
one `epoch=` line, the same size as the list it replaces; carrying the old keys as well
was not tried, because those keys already sit in the old lists and a copy would only
add bytes. The tiny folder in `name_key_rotates_on_signed_remove` grew from 23,369 Codex
bytes to 36,731 in 5.5 ms. Old item files stay until a gc exists for this layout, so
unchanged files roughly double in space.
* The full readers (`--to`) are fixed at track. Path scopes are what `vault access` adds
  and removes.
* `export` and `mount` are not built for this layout, nor are `prune` and `gc`
  (`sealed_export_mount_and_pass_are_refused`).
* Write rights are on by default for this layout. `--no-write-rights` is the opt-out,
  recorded as `write-rights=off` and printed by status and versions
  (`no_write_rights_is_visible_and_container2_is_unchanged`). With write rights off, line
  1 does not hold.

### 16.5 Write rights in the shared-file layout

`sigil vault access` works on a shared-file vault with the same commands, the same signed
`ACCESS` file (`sigil-access=1`, unchanged) and the same rules as in the default layout:
`--start`, `--add-writer`, `--add-admin`, `--remove`, `--limit-writer`, `--unlimit-writer`,
`--rotate-key` and `--pin`. `ACCESS` sits in the Codex beside `SHARED`. The file is still
`sigil-access=1`. `rotate-key` is one more admin-signed entry; it raises the name-key
epoch and does not by itself draw a key (the next commit does). A build that does not
know that entry refuses the list. `CONTAINER`, the item seals and every `.sg1` byte
layout are unchanged. A vault without `ACCESS` reads and writes as before. On a sealed
vault, track writes `ACCESS` unless `--no-write-rights` was given.

What a version entry signs. For version `N` the entry names `seal=vN.sg1` (the list
`lists/vN.sg1`), the tree true-name as the contents digest, the size, the time and the
permissions digest from the `SHARED` line, the SHA-256 of `lists/vN.sg1` as written, and the
digest of the empty recipient set. The list names every file by the SHA-256 of its contents
and gives its size, mode and modified time; each item is checked against that fingerprint
before use. So one signature covers the whole version.

Checks, on every load of the vault (`vault status`, `versions`, `access`, `export`,
`restore`, `commit`):

* `SHARED` must list exactly the signed versions with the signed details, and its tip must
  be the newest signed version (`access::check_chart`, shared with the default layout).
* Before a list is used (restore, export, the write-limit checks), `lists/vN.sg1` must hash
  to its signed value. A damaged list is rebuilt by repair and accepted only when the
  rebuilt file hashes to the signed value; it is then stored. Anything else is refused.
* The number of files on the `SHARED` line (not signed) must match the list.
* `vault commit` needs `--identity` with a writer's key. A writer limited to paths may
  change only files under them; readers re-check every version by a limited writer
  against the version before it. Here both sides come from the lists, so this check needs
  no key and opens no file content.
* `vault restore` saves unsaved edits as a new version first (as before) only with a
  writer's key among `--identity`; without one, or with `--force`, nothing is saved, and
  without one and without `--force` nothing is restored.

Threat model (section 2):

* Line 1 (a key holder who should only read, here anyone who can read the folder, trying to
  commit or pass off a forged version): a version not signed by a writer, a changed
  `SHARED` line, a replaced or edited list, or a version by a limited writer that changes
  files outside its paths is refused by every reader with nothing written (tests in
  `crate/sigil/tests/cli_shared_access.rs` and
  `shared::tests::forged_version_by_a_limited_writer_is_refused_on_read`).
* Line 3 (a thief of a read key): unchanged; there are no read keys in this layout, and
  signing needs the writer's `.sgk`.
* Line 4 (damage and tampering of the records fail closed): a damaged, cut, edited,
  re-numbered or foreign `ACCESS` is refused, never read as "no write rights"; a bit flip in
  a list is repaired to the signed bytes, and a list damaged past repair is refused.
* Line 2 does not apply to container 2: that layout has no read separation. Anyone who can
  read the Codex reads every version. It does apply to a sealed vault (container 3, 16.4).
* Out of scope, as in the default layout: removing `ACCESS`, cutting `ACCESS` and `SHARED`
  back together, or replacing `ACCESS` with a list of one's own are caught only against a
  head pinned earlier (`--pin`); tests cover each. An older `sigil` ignores `ACCESS` and
  adds unsigned versions, which current builds then refuse.

### 16.6 Limits of this section

Self-reviewed only. The FUSE behaviour (hidden locked files, "permission denied" on a
locked 0-byte file, filled sizes) was checked by hand on Linux, not by an automated test;
the library view (`VaultFs::open_mine`, `read_file`, `list_dir`, `export_dir`) has unit
tests. No cost was measured for the extra per-member read of `--mine`.

## Prior work in this repo

* [VAULT-RECIPIENTS.md](VAULT-RECIPIENTS.md): `to=` lines and older-build behaviour.
* [SHARED-VAULT.md](SHARED-VAULT.md): the shared-file layout and its limits.
* [VAULT-MOUNT-NEST.md](VAULT-MOUNT-NEST.md): mount, export-dir and the writable-export flow.
* [SEGMENT-LOG.md](SEGMENT-LOG.md): signed logs, reader and writer roles, anchors.
* [SFX-DESIGN.md](SFX-DESIGN.md), [RELEASE-SIGNING-DESIGN.md](RELEASE-SIGNING-DESIGN.md): signing
  and distribution of Windows builds.
* [sigil-v1.txt](sigil-v1.txt): the format specification (SGTO, AES-256-GCM).
