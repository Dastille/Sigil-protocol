//! Roadmap step 17: AES-GCM limits and (key, nonce) reuse. The written audit of every path is
//! in docs/research/GCM-LIMITS.md; these tests pin what it relies on.

use crate::{keys, Mode, GCM_MAX_PLAINTEXT};
use std::collections::HashSet;

#[test]
fn gcm_limit_is_nist_and_guard_refuses_past_it() {
    // 2^39 - 256 bits = 2^36 - 32 bytes = (2^32 - 2) blocks of 16 bytes.
    assert_eq!(GCM_MAX_PLAINTEXT, ((1u64 << 32) - 2) * 16);
    assert!(crate::gcm_len_ok(0).is_ok());
    assert!(crate::gcm_len_ok(GCM_MAX_PLAINTEXT - 1).is_ok());
    assert!(crate::gcm_len_ok(GCM_MAX_PLAINTEXT).is_ok());
    let e = crate::gcm_len_ok(GCM_MAX_PLAINTEXT + 1)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("Nothing was written") && e.contains("large-file layout"),
        "{e}"
    );
    assert!(crate::gcm_len_ok(u64::MAX).is_err());
}

#[test]
fn many_seals_never_repeat_a_nonce_salt_or_tag() {
    // Same bytes, same recipient, 1,000 times: every seal draws its own content key, salt and
    // nonce, so no (key, nonce) pair can repeat. Tags differ too (they would collide only if
    // key and nonce both did).
    let id = keys::Identity::generate().unwrap();
    let to = [id.public()];
    let mut nonces = HashSet::new();
    let mut salts = HashSet::new();
    let mut tags = HashSet::new();
    for _ in 0..1_000 {
        let f = crate::seal_kn_to(
            b"same bytes every time",
            Mode::Reflection,
            None,
            "s",
            false,
            "",
            &[],
            None,
            crate::DEFAULT_PIECE,
            &to,
        )
        .unwrap();
        let (h, _, _) = crate::locate_header(&f).unwrap();
        assert!(h.encrypted());
        nonces.insert(h.nonce);
        salts.insert(h.salt);
        tags.insert(h.tag);
    }
    assert_eq!(
        (nonces.len(), salts.len(), tags.len()),
        (1_000, 1_000, 1_000)
    );
}

#[test]
fn mend_never_encrypts_again() {
    // mend rebuilds damaged shards of the ciphertext; it has no key and must keep the
    // original nonce and tag, so it can never create a second message under the same pair.
    let id = keys::Identity::generate().unwrap();
    let data: Vec<u8> = (0..20_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let f = crate::seal_kn_to(
        &data,
        Mode::Seal,
        None,
        "m",
        false,
        "",
        &[],
        None,
        crate::DEFAULT_PIECE,
        &[id.public()],
    )
    .unwrap();
    let (h0, prefix, _) = crate::locate_header(&f).unwrap();
    let mut torn = f.clone();
    let refs = crate::header::gather_live_shard_refs(&f, &h0, prefix);
    for s in refs.iter().take(5).flatten() {
        let o = s.as_ptr() as usize - f.as_ptr() as usize;
        torn[o + 3] ^= 0x55;
    }
    let healed = crate::pieces::mend_bytes(&torn).unwrap();
    let (h1, _, _) = crate::locate_header(&healed).unwrap();
    assert_eq!((h1.nonce, h1.tag, h1.salt), (h0.nonce, h0.tag, h0.salt));
    assert_eq!(
        crate::unseal_ex_keys(&healed, None, &[], &[id]).unwrap(),
        data
    );
}
