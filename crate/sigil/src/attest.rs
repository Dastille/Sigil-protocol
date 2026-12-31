//! Attest: Ed25519 signature beside a mark (`.sg1.sig`). Not a Ward.

use crate::{sha256, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::path::Path;

pub const SIG_MAGIC: [u8; 4] = *b"SGAT";

pub fn keygen(path: &Path) -> Result<[u8; 32]> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut seed[..]).map_err(|e| crate::Error::Msg(e.to_string()))?;
    // The seed is a secret signing key: owner-only (0600 on Unix), never umask-dependent.
    crate::keys::write_secret_file(path, &seed[..])?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

fn load_seed(path: &Path, pass: Option<&[u8]>) -> Result<[u8; 32]> {
    let b = std::fs::read(path).map_err(|e| crate::Error::Msg(e.to_string()))?;
    // Modern .sgk identity: attest with the Ed25519 half.
    if b.len() >= 8
        && (b[0..4] == *b"SGIK"
            || b[0..4] == crate::passkey::SGKW_MAGIC
            || b[0..4] == crate::passid::SGKP_MAGIC)
    {
        let id = crate::keys::Identity::load_unlocking(path, pass)?;
        return Ok(id.ed25519_seed);
    }
    if b.len() < 32 {
        return Err(crate::Error::Msg(
            "key file too short (need 32 bytes)".into(),
        ));
    }
    let mut s = [0u8; 32];
    s.copy_from_slice(&b[..32]);
    Ok(s)
}

/// Sign `mark` with `key` (raw 32-byte seed or any `.sgk`); writes `<mark>.sig`.
pub fn attest(mark: &Path, key: &Path) -> Result<std::path::PathBuf> {
    attest_unlocking(mark, key, None)
}

/// [`attest`], unlocking a passphrase-protected `key` (`SGKP`) with `pass` when given.
pub fn attest_unlocking(
    mark: &Path,
    key: &Path,
    pass: Option<&[u8]>,
) -> Result<std::path::PathBuf> {
    attest_unlocking_force(mark, key, pass, true)
}

/// [`attest_unlocking`] that never replaces another signature unless `force`: an existing
/// `mark.sig` with other bytes (another key, or other contents) is refused and nothing is
/// written. Ed25519 signatures are deterministic, so signing the same file again with the
/// same key gives the same bytes and is allowed. The new `.sig` is written to a private
/// work path and moved into place in one step ([`crate::out_guard::Outputs`]).
pub fn attest_unlocking_force(
    mark: &Path,
    key: &Path,
    pass: Option<&[u8]>,
    force: bool,
) -> Result<std::path::PathBuf> {
    let seed = zeroize::Zeroizing::new(load_seed(key, pass)?);
    let sk = SigningKey::from_bytes(&seed);
    // Hashed a window at a time: an archive can be far larger than memory.
    let hash = crate::sha256_path(mark)?;
    let sig = sk.sign(&hash);
    let mut out = Vec::with_capacity(4 + 32 + 64);
    out.extend_from_slice(&SIG_MAGIC);
    out.extend_from_slice(&sk.verifying_key().to_bytes());
    out.extend_from_slice(&sig.to_bytes());
    let dest = {
        let mut p = mark.as_os_str().to_os_string();
        p.push(".sig");
        std::path::PathBuf::from(p)
    };
    let same = std::fs::metadata(&dest).is_ok_and(|m| m.is_file() && m.len() == out.len() as u64)
        && std::fs::read(&dest).is_ok_and(|b| b == out);
    if same {
        return Ok(dest);
    }
    let mut outs = crate::out_guard::Outputs::new(&[mark, key], force);
    let work = outs.add(&dest).map_err(|e| match e {
        crate::Error::Msg(m) if m.contains(crate::out_guard::EXISTS) => crate::Error::Msg(format!(
            "{} {} (a signature by another key, or for other contents). Add --force to replace it",
            crate::shown::name(&dest.to_string_lossy()),
            crate::out_guard::EXISTS
        )),
        other => other,
    })?;
    std::fs::write(&work, out).map_err(|e| crate::Error::Msg(e.to_string()))?;
    outs.place()?;
    Ok(dest)
}

pub fn verify_attestation(mark: &Path) -> Result<String> {
    Ok(check_attestation(mark, trusted_signer().as_ref())?.line())
}

/// Check the bytes of a `.sig` file against `mark`: the signer's public key when the
/// signature matches, otherwise why not. Hashes `mark` a window at a time.
pub(crate) fn check_sig_bytes(
    mark: &Path,
    b: &[u8],
) -> std::result::Result<[u8; 32], &'static str> {
    if b.len() != 4 + 32 + 64 || b[0..4] != SIG_MAGIC {
        return Err("not a Sigil signature file");
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&b[4..36]);
    let mut sg = [0u8; 64];
    sg.copy_from_slice(&b[36..100]);
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "bad public key in the .sig file")?;
    let hash = crate::sha256_path(mark).map_err(|_| "could not read the file to check it")?;
    vk.verify(&hash, &Signature::from_bytes(&sg))
        .map(|()| pk)
        .map_err(|_| "the file or its .sig was changed")
}

/// Any file as a Talisman: 32-byte secret used as the Ward passphrase (hex of sha256).
pub fn talisman_pass(path: &Path) -> Result<String> {
    let b = std::fs::read(path).map_err(|e| crate::Error::Msg(e.to_string()))?;
    if b.is_empty() {
        return Err(crate::Error::Msg("empty talisman".into()));
    }
    Ok(hex::encode(sha256(&b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh unique directory under the OS temp dir (created with mode 0700 on Unix,
    /// refusing to reuse an existing path).
    fn fresh_dir(tag: &str) -> crate::test_tmp::Scratch {
        crate::test_tmp::scratch(tag)
    }

    /// The raw attest seed is a secret signing key: it must never be group/world readable,
    /// whatever the umask, and re-running keygen over an old 0644 file must tighten it.
    #[cfg(unix)]
    #[test]
    fn legacy_seed_file_is_owner_only_even_over_old_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fresh_dir("perm");
        let fresh = dir.join("fresh.key");
        keygen(&fresh).unwrap();
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new seed file must be 0600");

        let old = dir.join("old.key");
        std::fs::write(&old, b"x").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        keygen(&old).unwrap();
        let mode = std::fs::metadata(&old).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "overwritten seed file must be tightened to 0600"
        );
        assert_eq!(std::fs::read(&old).unwrap().len(), 32);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sign then verify an arbitrary (non-.sg1) report file; any change to it fails.
    #[test]
    fn signed_report_roundtrip_and_tamper_fails() {
        let dir = fresh_dir("rep");
        let key = dir.join("box.key");
        let pk = keygen(&key).unwrap();
        let rep = dir.join("report.txt");
        std::fs::write(
            &rep,
            b"scrub: 1 Sigil, 0 repaired, 0 uncorrectable, 1 clean\n",
        )
        .unwrap();
        attest(&rep, &key).unwrap();
        let ok = verify_attestation(&rep).unwrap();
        assert_eq!(
            ok,
            format!(
                "attestation: signature valid for an embedded key that is NOT trusted (public key {}); anyone could have made it (pin the signer with --signer)",
                hex::encode(pk)
            )
        );
        let pinned = check_attestation(&rep, Some(&pk)).unwrap().line();
        assert_eq!(
            pinned,
            format!(
                "attestation: signature valid, signer {} trusted",
                hex::encode(pk)
            )
        );
        std::fs::write(
            &rep,
            b"scrub: 1 Sigil, 0 repaired, 0 uncorrectable, 9 clean\n",
        )
        .unwrap();
        let bad = verify_attestation(&rep).unwrap();
        assert!(bad.starts_with("attestation: FAILED"), "{bad}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Exit code of `verify` and `scry` when a detached `.sig` checks out but no trusted
/// key (`--signer`) was given, so the signer is not known to be the expected one.
pub const EXIT_SIGNER_UNTRUSTED: i32 = 8;

/// Exit code of `verify` and `scry` when the detached `.sig` checks out but was made by a
/// key other than the one given with `--signer`.
pub const EXIT_SIGNER_MISMATCH: i32 = 9;

/// Exit code of `verify` and `scry` when `--signer` was given but there is no `.sig`.
pub const EXIT_SIGNATURE_MISSING: i32 = 10;

/// Exit code of `boot mend` when the detached `.sig` is invalid or cannot be read, or when
/// the `--signer` value cannot be read.
pub const EXIT_BOOT_SIGNATURE_FAILED: i32 = 11;

/// What a detached `.sig` says about its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attestation {
    /// No `.sig` beside the file.
    None,
    /// The `.sig` is malformed, or the file or the `.sig` was changed.
    Failed(&'static str),
    /// `--signer` named the trusted key, but there is no `.sig` beside the file.
    Missing { expected: [u8; 32] },
    /// The signature checks out for `signer`, which is not the key given with `--signer`.
    Mismatch {
        signer: [u8; 32],
        expected: [u8; 32],
    },
    /// The signature checks out for `signer`. `trusted` is `Some(true)` when `--signer`
    /// named that key, `Some(false)` when it named another key, and `None` when no
    /// trusted key was given.
    Valid {
        signer: [u8; 32],
        trusted: Option<bool>,
    },
}

impl Attestation {
    /// The report line, the same text `verify_attestation` returns.
    pub fn line(&self) -> String {
        match self {
            Attestation::None => "attestation: none (no .sig beside this file)".into(),
            Attestation::Failed(why) => format!("attestation: FAILED — {why}"),
            Attestation::Missing { expected } => format!(
                "attestation: FAILED — the .sig is missing; --signer requires a signature by {}",
                hex::encode(expected)
            ),
            Attestation::Mismatch { signer, expected } => format!(
                "attestation: FAILED — signed by {}, not the trusted signer {} given with --signer",
                hex::encode(signer),
                hex::encode(expected)
            ),
            Attestation::Valid { signer, trusted } => {
                let fp = hex::encode(signer);
                match trusted {
                    Some(true) => format!("attestation: signature valid, signer {fp} trusted"),
                    Some(false) => format!(
                        "attestation: FAILED — signed by {fp}, not the trusted signer given with --signer"
                    ),
                    None => format!(
                        "attestation: signature valid for an embedded key that is NOT trusted (public key {fp}); anyone could have made it (pin the signer with --signer)"
                    ),
                }
            }
        }
    }

    /// The same wording without the `attestation: ` prefix, for summaries.
    pub fn summary(&self) -> String {
        let l = self.line();
        l.strip_prefix("attestation: ").unwrap_or(&l).to_string()
    }

    /// True when the signature checks out but no trusted key was given.
    pub fn untrusted(&self) -> bool {
        matches!(self, Attestation::Valid { trusted: None, .. })
    }

    /// True when the signature does not check out, or it was made by a key other than
    /// the trusted one.
    pub fn refused(&self) -> bool {
        matches!(
            self,
            Attestation::Failed(_) | Attestation::Missing { .. } | Attestation::Mismatch { .. }
        ) || matches!(
            self,
            Attestation::Valid {
                trusted: Some(false),
                ..
            }
        )
    }
}

/// Check `<mark>.sig` against `mark`, and against `trusted` when the caller names the
/// signer it trusts. The key inside the `.sig` is never treated as trusted by itself.
pub fn check_attestation(mark: &Path, trusted: Option<&[u8; 32]>) -> Result<Attestation> {
    let mut p = mark.as_os_str().to_os_string();
    p.push(".sig");
    let sigp = std::path::PathBuf::from(p);
    match std::fs::symlink_metadata(&sigp) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(match trusted {
                Some(expected) => Attestation::Missing {
                    expected: *expected,
                },
                None => Attestation::None,
            });
        }
        Err(e) => return Err(crate::Error::Msg(e.to_string())),
        Ok(_) => {}
    }
    let b = std::fs::read(&sigp).map_err(|e| crate::Error::Msg(e.to_string()))?;
    if b.len() < 4 + 32 + 64 || b[0..4] != SIG_MAGIC {
        return Ok(Attestation::Failed("not a Sigil .sig"));
    }
    let pk: [u8; 32] = b[4..36].try_into().map_err(crate::short_field)?;
    let sg: [u8; 64] = b[36..100].try_into().map_err(crate::short_field)?;
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return Ok(Attestation::Failed("bad public key in .sig"));
    };
    // Hashed a window at a time: an archive can be far larger than memory.
    let hash = crate::sha256_path(mark)?;
    if vk.verify(&hash, &Signature::from_bytes(&sg)).is_err() {
        return Ok(Attestation::Failed("file or .sig was changed"));
    }
    if let Some(expected) = trusted {
        if expected != &pk {
            return Ok(Attestation::Mismatch {
                signer: pk,
                expected: *expected,
            });
        }
    }
    Ok(Attestation::Valid {
        signer: pk,
        trusted: trusted.map(|_| true),
    })
}

/// Compare a signature's key with the trusted signer of this command.
pub fn checked_signer(signer: &[u8; 32]) -> Attestation {
    match trusted_signer() {
        Some(expected) if &expected != signer => Attestation::Mismatch {
            signer: *signer,
            expected,
        },
        trusted => Attestation::Valid {
            signer: *signer,
            trusted: trusted.map(|_| true),
        },
    }
}

thread_local! {
    static TRUSTED_SIGNER: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

/// Set the trusted signer (`--signer`) for attestation checks on this thread.
pub fn set_trusted_signer(pk: Option<[u8; 32]>) {
    TRUSTED_SIGNER.with(|c| c.set(pk));
}

/// The trusted signer set for this thread, if any.
pub fn trusted_signer() -> Option<[u8; 32]> {
    TRUSTED_SIGNER.with(|c| c.get())
}
