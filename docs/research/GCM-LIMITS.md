# AES-GCM limits and nonce reuse: audit (roadmap steps 16 and 17)

Status: audit of `main` at ffa9119 plus this change, December 2026 (line numbers are as of
this change). Tests named below run in the normal `cargo test` suite.

## The limits (NIST SP 800-38D)

- **Length.** One (key, nonce) pair may encrypt at most 2^39 − 256 bits, that is
  2^36 − 32 bytes (`GCM_MAX_PLAINTEXT`, about 64 GiB), because the 32-bit block counter
  starts at 2 and must not wrap.
- **Nonces.** A (key, nonce) pair must never encrypt two different messages. With random
  96-bit nonces, one key should not be used for more than 2^32 messages.

## Findings

1. **Every Sigil Archive is encrypted under its own fresh random 256-bit content key**, with
   its own random 96-bit nonce. Two seals of the same bytes with the same passphrase or the
   same recipient share neither key nor nonce. This covers single seals, Tome members, vault
   versions, large-file parts (each part is its own seal), cross-chunk packs (the group
   repair data is not encrypted again) and segment-log segments: all of them call the same
   two sealing functions.
2. **The length limit could be passed by one path, and is now refused up front.** A single
   classic seal made with `--chunk` equal to a file over about 64 GiB is encrypted as one
   message. The streaming encryptor's counter (`ctr` crate, 32-bit) allows one 16-byte block
   past the NIST limit, whose counter word wraps to 0; then it refuses. That block is not the
   tag-mask block (counter word 1), so no keystream is reused, but it is outside the limit.
   Sealing now checks the encrypted length before anything is written and refuses with a
   clear message (`gcm_len_ok`). The default large-file layout is unaffected: it encrypts
   each part (4 MiB by default) under its own key. The in-memory sealer gets the same check;
   its library refuses at 2^36 bytes and would panic in the last 32 bytes before that.
3. **No path reuses a (key, nonce) pair.** `mend` rebuilds damaged pieces of the ciphertext
   and never encrypts: the mended file keeps the original nonce and tag.

## Every AES-GCM encryption

| Path | Where | Key | Nonce | Messages per key |
|---|---|---|---|---|
| Seal in memory (single file, Tome member, vault version, large-file part, log segment) | `crate/sigil/src/lib.rs` `seal_kn_mds_to_opts`: nonce drawn at line 746, content key at 750, length check at 806, encrypt at 809 | fresh random per seal | random | 1 |
| Seal streamed (classic single seal) | `crate/sigil/src/classic.rs` `seal`: nonce 1502, content key 1504, length check 1525; keystream `Gcm::ctr` 547 | fresh random per seal | random | 1 |
| Key wrap for a passphrase (Argon2id) | `crate/sigil/src/keys.rs` `aes_wrap` 441–443 | Argon2id of the passphrase with a fresh random salt per wrap | random | 1 |
| Key wrap for a recipient (X25519) | `crate/sigil/src/keys.rs` `aes_wrap`, key from `wrap_key_from_shared` | HKDF of a fresh ephemeral X25519 exchange per wrap | random | 1 |
| Rewrap of a log's keys | `crate/sigil/src/seglog/rewrap.rs` (uses the same wraps) | as the two rows above | random | 1 |
| Segment key ring | `crate/sigil/src/seglog/keyring.rs` `new_key` 285 | fresh random segment key; segments sealed as in row 1 | random | 1 |
| Private log boxes | `crate/sigil/src/seglog/private.rs`: key `entry_key` 110 (HKDF per log and entry number), nonce 162 | one key per entry | random | 1 per entry; a rewritten entry draws a new random nonce |
| Passphrase-protected identity | `crate/sigil/src/passid.rs` 211–228 | Argon2id with a fresh random salt | random | 1 |
| Passkey-protected identity | `crate/sigil/src/passkey.rs` body 361, slot 345 | fresh random body key; slot key from the authenticator with a fresh random input | random | 1 |
| PGP import | `crate/sigil/src/pgp.rs` | decrypts only | — | — |

## Tests

- `nonce_audit_tests::gcm_limit_is_nist_and_guard_refuses_past_it`: the limit is
  (2^32 − 2) × 16 bytes; the check passes at the limit and refuses one byte over.
- `classic::tests::streamed_gcm_counter_near_the_limit`: keystream at the last allowed block
  uses counter word 0xFFFFFFFF; the one extra block the library allows uses word 0, never
  word 1; after it the library refuses.
- `nonce_audit_tests::many_seals_never_repeat_a_nonce_salt_or_tag`: 1,000 seals of the same
  bytes to the same recipient give 1,000 different nonces, salts and tags.
- `nonce_audit_tests::mend_never_encrypts_again`: a mended encrypted seal keeps its nonce,
  tag and salt and still opens.

A test that really encrypts 64 GiB was not run; the limit is shown with the counter seeked
to its end.
