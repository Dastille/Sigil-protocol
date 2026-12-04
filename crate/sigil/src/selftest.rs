//! `sigil selftest`: a short check anyone can run after installing Sigil.
//!
//! Known answers from the published standards (NIST GCM test case 16, RFC 8032 test 1,
//! RFC 7748 section 5.2, FIPS 180-4 "abc") and a Reed-Solomon parity vector computed by an
//! independent implementation; then a seal, check, open and repair round trip in every
//! mode, and three refusals (damaged beyond repair, wrong key, wrong passphrase). Everything
//! runs in memory on small fixed inputs; nothing is written to disk.

use crate::{keys, mds::MdsBackend, rs, Mode};
use std::time::Instant;

/// One check's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Group shown on the summary line: "ciphers", "repair code", "round trip", "refusals".
    pub group: &'static str,
    /// What was checked.
    pub name: &'static str,
    /// Why it failed (`None` when it passed).
    pub failure: Option<String>,
}

/// Every check and how long the run took.
#[derive(Clone, Debug)]
pub struct Report {
    /// Results in run order.
    pub checks: Vec<Check>,
    /// Wall time in seconds.
    pub secs: f64,
}

impl Report {
    /// True when every check passed.
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|c| c.failure.is_none())
    }
}

#[cfg(test)]
thread_local! {
    /// Name of one check to break on purpose (tests prove each check can fail).
    static FAULT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn fault(name: &str) -> bool {
    FAULT.with(|f| f.get() == Some(name))
}

#[cfg(not(test))]
fn fault(_: &str) -> bool {
    false
}

/// Compare `got` with the known answer; a test fault changes the known answer.
fn same(name: &str, got: &[u8], want_hex: &str) -> Result<(), String> {
    let mut want = hex::decode(want_hex).map_err(|_| "internal: bad known answer".to_string())?;
    if fault(name) {
        if let Some(b) = want.first_mut() {
            *b ^= 1;
        }
    }
    if got == want.as_slice() {
        Ok(())
    } else {
        Err("wrong result for a known input".into())
    }
}

fn fixed_data(len: usize) -> Vec<u8> {
    let mut s = 0x5349_4749_4c00_0001u64;
    (0..len)
        .map(|_| {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) as u8
        })
        .collect()
}

fn sha256_kat() -> Result<(), String> {
    same(
        "SHA-256",
        &crate::sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
}

fn gcm_kat() -> Result<(), String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    let key = hex::decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
        .map_err(|e| e.to_string())?;
    let iv = hex::decode("cafebabefacedbaddecaf888").map_err(|e| e.to_string())?;
    let pt = hex::decode("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39").map_err(|e| e.to_string())?;
    let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").map_err(|e| e.to_string())?;
    let c = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let ct = c
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .map_err(|_| "encrypt failed".to_string())?;
    same("AES-256-GCM", &ct, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b")?;
    // A changed tag must not open.
    let mut bad = ct.clone();
    if let Some(b) = bad.last_mut() {
        *b ^= 1;
    }
    let opened = c.decrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: &bad,
            aad: &aad,
        },
    );
    if opened.is_ok() {
        return Err("a changed tag was accepted".into());
    }
    Ok(())
}

fn ed25519_kat() -> Result<(), String> {
    use ed25519_dalek::{Signer, SigningKey, Verifier};
    let mut seed = [0u8; 32];
    hex::decode_to_slice(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        &mut seed,
    )
    .map_err(|e| e.to_string())?;
    let sk = SigningKey::from_bytes(&seed);
    let sig = sk.sign(b"");
    same("Ed25519", &sig.to_bytes(), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")?;
    if sk.verifying_key().verify(b"x", &sig).is_ok() {
        return Err("a signature verified for the wrong message".into());
    }
    Ok(())
}

fn x25519_kat() -> Result<(), String> {
    let mut a = [0u8; 32];
    let mut u = [0u8; 32];
    hex::decode_to_slice(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        &mut a,
    )
    .map_err(|e| e.to_string())?;
    hex::decode_to_slice(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        &mut u,
    )
    .map_err(|e| e.to_string())?;
    let shared =
        x25519_dalek::StaticSecret::from(a).diffie_hellman(&x25519_dalek::PublicKey::from(u));
    same(
        "X25519",
        shared.as_bytes(),
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    )
}

fn rs_kat() -> Result<(), String> {
    let payload: Vec<u8> = (0u8..64).collect();
    let shards = rs::encode_shards(&payload, 8, 16).map_err(|e| e.to_string())?;
    let parity: Vec<u8> = shards[8..].concat();
    same("Reed-Solomon", &parity, "c5c4c7c6c1c0c3c27170737275747776dddcdfded9d8dbdad9d8dbdadddcdfdeedecefeee9e8ebeaacadaeafa8a9aaab65646766616063625554575651505352")
}

/// Every k-subset of 16 shards (12 of 16 and 8 of 16) rebuilds a small payload.
fn any_k_of_16(name: &'static str, k: usize) -> Result<(), String> {
    let data = fixed_data(k * 4 + 3);
    let be = crate::mds::VandermondeRs;
    let mut shards = be.encode(&data, k, 16).map_err(|e| e.to_string())?;
    if fault(name) {
        if let Some(b) = shards[k].first_mut() {
            *b ^= 1;
        }
    }
    let mut tried = 0u32;
    for mask in 0u32..(1 << 16) {
        if mask.count_ones() as usize != k {
            continue;
        }
        let sel: Vec<Option<Vec<u8>>> = shards
            .iter()
            .enumerate()
            .map(|(i, s)| (mask & (1 << i) != 0).then(|| s.clone()))
            .collect();
        tried += 1;
        match be.decode(&sel, k, data.len()) {
            Ok(out) if out == data => {}
            _ => return Err(format!("pieces {mask:#06x} did not rebuild the data")),
        }
    }
    if tried == 0 {
        return Err("no piece sets were tried".into());
    }
    Ok(())
}

/// Damage one byte in each of the first `count` shards of a seal (by offset in `file`).
fn damage_shards(file: &mut [u8], count: usize) -> Result<(), String> {
    let (h, prefix, _) = crate::locate_header(file).map_err(|e| e.to_string())?;
    let base = file.as_ptr() as usize;
    let offs: Vec<usize> = crate::header::gather_live_shard_refs(file, &h, prefix)
        .iter()
        .flatten()
        .map(|s| s.as_ptr() as usize - base)
        .collect();
    if offs.len() < count {
        return Err("seal has fewer pieces than expected".into());
    }
    for &o in offs.iter().take(count) {
        if let Some(b) = file.get_mut(o + 1) {
            *b ^= 0xa5;
        }
    }
    Ok(())
}

fn round_trip(name: &'static str, mode: Mode) -> Result<(), String> {
    let data = fixed_data(3000);
    let file = crate::seal(&data, mode, None, "selftest.bin", false).map_err(|e| e.to_string())?;
    let (h, merkle_ok, live, k, _) = crate::verify(&file).map_err(|e| e.to_string())?;
    if !merkle_ok || live != h.n as usize {
        return Err("a new seal did not check healthy".into());
    }
    let mut back = crate::unseal(&file, None).map_err(|e| e.to_string())?;
    if fault(name) {
        if let Some(b) = back.first_mut() {
            *b ^= 1;
        }
    }
    if back != data {
        return Err("opened bytes differ from the original".into());
    }
    if mode == Mode::Glyph {
        return Ok(());
    }
    let mut torn = file.clone();
    damage_shards(&mut torn, h.n as usize - k)?;
    let (_, ok_torn, live_torn, _, _) = crate::verify(&torn).map_err(|e| e.to_string())?;
    if ok_torn && live_torn == h.n as usize {
        return Err("damage was not seen".into());
    }
    if crate::unseal(&torn, None).map_err(|e| e.to_string())? != data {
        return Err("a damaged seal opened to different bytes".into());
    }
    let healed = crate::pieces::mend_bytes(&torn).map_err(|e| e.to_string())?;
    let (_, ok2, live2, _, _) = crate::verify(&healed).map_err(|e| e.to_string())?;
    if !ok2 || live2 != h.n as usize {
        return Err("repair did not make the seal healthy".into());
    }
    if crate::unseal(&healed, None).map_err(|e| e.to_string())? != data {
        return Err("the repaired seal opened to different bytes".into());
    }
    Ok(())
}

fn refuse_tamper() -> Result<(), String> {
    let data = fixed_data(3000);
    let mut f = crate::seal(&data, Mode::Reflection, None, "selftest.bin", false)
        .map_err(|e| e.to_string())?;
    if !fault("damaged beyond repair") {
        let (h, _, _) = crate::locate_header(&f).map_err(|e| e.to_string())?;
        damage_shards(&mut f, h.n as usize)?;
    }
    match crate::unseal(&f, None) {
        Err(_) => Ok(()),
        Ok(_) => Err("a seal with every piece damaged was opened".into()),
    }
}

fn refuse_wrong_key() -> Result<(), String> {
    let data = fixed_data(500);
    let me = keys::Identity::generate().map_err(|e| e.to_string())?;
    let other = keys::Identity::generate().map_err(|e| e.to_string())?;
    let f = crate::seal_kn_to(
        &data,
        Mode::Reflection,
        None,
        "selftest.bin",
        false,
        "",
        &[],
        None,
        crate::DEFAULT_PIECE,
        &[me.public()],
    )
    .map_err(|e| e.to_string())?;
    if crate::unseal_ex_keys(&f, None, &[], std::slice::from_ref(&me)).map_err(|e| e.to_string())?
        != data
    {
        return Err("the right key did not open it".into());
    }
    let wrong = if fault("wrong key") { me } else { other };
    match crate::unseal_ex_keys(&f, None, &[], &[wrong]) {
        Err(_) => Ok(()),
        Ok(_) => Err("a wrong key opened it".into()),
    }
}

fn refuse_wrong_pass() -> Result<(), String> {
    let data = fixed_data(500);
    let pass = "selftest passphrase, not a secret";
    let f = crate::seal(&data, Mode::Reflection, Some(pass), "selftest.bin", false)
        .map_err(|e| e.to_string())?;
    let wrong = if fault("wrong passphrase") {
        pass
    } else {
        "selftest passphrase, wrong"
    };
    match crate::unseal(&f, Some(wrong)) {
        Err(_) => Ok(()),
        Ok(_) => Err("a wrong passphrase opened it".into()),
    }
}

/// Run every check (about a second on a normal machine).
pub fn run() -> Report {
    let t = Instant::now();
    type Job = (&'static str, &'static str, fn() -> Result<(), String>);
    let jobs: [Job; 13] = [
        ("ciphers", "SHA-256", sha256_kat),
        ("ciphers", "AES-256-GCM", gcm_kat),
        ("ciphers", "Ed25519", ed25519_kat),
        ("ciphers", "X25519", x25519_kat),
        ("repair code", "Reed-Solomon", rs_kat),
        ("repair code", "any 12 of 16", || {
            any_k_of_16("any 12 of 16", 12)
        }),
        ("repair code", "any 8 of 16", || {
            any_k_of_16("any 8 of 16", 8)
        }),
        ("round trip", "Glyph", || round_trip("Glyph", Mode::Glyph)),
        ("round trip", "Reflection", || {
            round_trip("Reflection", Mode::Reflection)
        }),
        ("round trip", "Seal", || round_trip("Seal", Mode::Seal)),
        ("refusals", "damaged beyond repair", refuse_tamper),
        ("refusals", "wrong key", refuse_wrong_key),
        ("refusals", "wrong passphrase", refuse_wrong_pass),
    ];
    let checks = jobs
        .iter()
        .map(|&(group, name, f)| Check {
            group,
            name,
            failure: f().err(),
        })
        .collect();
    Report {
        checks,
        secs: t.elapsed().as_secs_f64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_check_passes() {
        let r = run();
        let bad: Vec<_> = r.checks.iter().filter(|c| c.failure.is_some()).collect();
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(r.checks.len(), 13);
    }

    #[test]
    fn every_check_can_fail() {
        for name in [
            "SHA-256",
            "AES-256-GCM",
            "Ed25519",
            "X25519",
            "Reed-Solomon",
            "any 12 of 16",
            "any 8 of 16",
            "Glyph",
            "Reflection",
            "Seal",
            "damaged beyond repair",
            "wrong key",
            "wrong passphrase",
        ] {
            FAULT.with(|f| f.set(Some(name)));
            let r = run();
            FAULT.with(|f| f.set(None));
            let failed: Vec<&str> = r
                .checks
                .iter()
                .filter(|c| c.failure.is_some())
                .map(|c| c.name)
                .collect();
            assert_eq!(failed, vec![name], "fault {name}");
            assert!(!r.passed());
        }
    }
}
