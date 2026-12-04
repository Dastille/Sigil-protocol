//! Split a secret (any key file: a `.sgk` identity, a passphrase file, a raw 32-byte key) into
//! `n` shares so that any `k` of them rebuild it and `k - 1` reveal nothing about it.
//!
//! Shamir secret sharing (A. Shamir, "How to share a secret", CACM 22(11), 1979) over Sigil's
//! own GF(256) ([`crate::gf`], polynomial 0x11d), one polynomial per secret byte:
//! `f(x) = s + a1 x + ... + a(k-1) x^(k-1)` with fresh random `a`, and share `x` holds `f(x)`
//! for `x = 1..=n`. No cipher is involved and nothing here is a new primitive.
//!
//! What is shared is the secret followed by an 8-byte check value
//! (`SHA-256(domain | set id | k | n | length | secret)`, first 8 bytes). The check is itself
//! split, so fewer than `k` shares say nothing about it either; once `k` shares are joined it
//! tells a correct rebuild from one made with a forged or foreign share (as SLIP-0039 does with
//! its shared digest). Each share also carries its own checksum over its fields, so a typo or a
//! damaged share is refused by name before any arithmetic.
//!
//! The split is independent of where the secret came from: it is bytes in, the same bytes out.
//! A share is a short text file, written owner-only and never printed; keep each one private.

use crate::{gf, Error, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Most shares in one split (and most share files `join` reads).
pub const MAX_SHARES: u8 = 16;
/// Largest secret that can be split, in bytes.
pub const MAX_SECRET: usize = 4096;
/// Largest share file `parse` accepts, in bytes.
pub const MAX_SHARE_TEXT: usize = 64 * 1024;
/// Bytes of the shared check value appended to the secret.
const CHECK_LEN: usize = 8;
/// First line of a share file and its format tag.
const TITLE: &str = "SIGIL KEY SHARE";
const FORMAT: &str = "sigil-share-1";
const INNER_DOMAIN: &[u8] = b"sigil-keysplit-v1";

fn err(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

/// One share of a split secret. `Debug` never shows the share data.
#[derive(Clone, PartialEq, Eq)]
pub struct Share {
    /// Random id shared by every share of one split.
    pub set_id: [u8; 8],
    /// Shares needed to rebuild (k).
    pub need: u8,
    /// Shares made (n).
    pub of: u8,
    /// This share's number, 1..=n (its x coordinate).
    pub number: u8,
    /// Length of the secret in bytes.
    pub secret_len: u16,
    /// `f(number)` for every byte of secret + check (`secret_len + 8` bytes).
    data: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Share(set {}, {} of {}, number {}, {} bytes, data <redacted>)",
            hex::encode(self.set_id),
            self.need,
            self.of,
            self.number,
            self.secret_len
        )
    }
}

fn inner_check(set_id: &[u8; 8], need: u8, of: u8, secret: &[u8]) -> [u8; CHECK_LEN] {
    let mut h = Sha256::new();
    h.update(INNER_DOMAIN);
    h.update(set_id);
    h.update([need, of]);
    h.update((secret.len() as u16).to_be_bytes());
    h.update(secret);
    let d = h.finalize();
    let mut c = [0u8; CHECK_LEN];
    c.copy_from_slice(&d[..CHECK_LEN]);
    c
}

fn check_shape(need: u8, of: u8) -> Result<()> {
    if need < 2 {
        return Err(err(
            "a split needs at least 2 shares to rebuild (with 1, every share is a plain copy of the key)",
        ));
    }
    if of < need {
        return Err(err(format!(
            "cannot make {of} shares that need {need}: make at least as many shares as are needed"
        )));
    }
    if of > MAX_SHARES {
        return Err(err(format!("at most {MAX_SHARES} shares per split")));
    }
    Ok(())
}

/// Split `secret` into `of` shares, any `need` of which rebuild it.
///
/// Refuses an empty secret, one over [`MAX_SECRET`] bytes, `need < 2`, `of < need` and
/// `of > 16`. Randomness comes from the operating system.
pub fn split(secret: &[u8], need: u8, of: u8) -> Result<Vec<Share>> {
    check_shape(need, of)?;
    if secret.is_empty() {
        return Err(err("the key file is empty; nothing to split"));
    }
    if secret.len() > MAX_SECRET {
        return Err(err(format!(
            "the key file is {} bytes; key split takes at most {MAX_SECRET} bytes",
            secret.len()
        )));
    }
    let mut set_id = [0u8; 8];
    getrandom::getrandom(&mut set_id).map_err(|e| err(e.to_string()))?;
    let mut value = Zeroizing::new(Vec::with_capacity(secret.len() + CHECK_LEN));
    value.extend_from_slice(secret);
    value.extend_from_slice(&inner_check(&set_id, need, of, secret));
    let k = usize::from(need);
    let len = value.len();
    // Coefficients a1..a(k-1) of every byte's polynomial, fresh and random.
    let mut coeffs = Zeroizing::new(vec![0u8; (k - 1) * len]);
    getrandom::getrandom(&mut coeffs[..]).map_err(|e| err(e.to_string()))?;
    let mut poly = Zeroizing::new(vec![0u8; k]);
    let mut out: Vec<Share> = (1..=of)
        .map(|x| Share {
            set_id,
            need,
            of,
            number: x,
            secret_len: secret.len() as u16,
            data: Zeroizing::new(vec![0u8; len]),
        })
        .collect();
    for i in 0..len {
        poly[0] = value[i];
        for c in 1..k {
            poly[c] = coeffs[(c - 1) * len + i];
        }
        for s in out.iter_mut() {
            s.data[i] = gf::eval_poly(&poly, s.number);
        }
    }
    Ok(out)
}

/// `a / b` in GF(256); `b` must not be 0 (refused, never a panic).
fn div(a: u8, b: u8) -> Result<u8> {
    if b == 0 {
        return Err(err("internal: division by zero in key join"));
    }
    Ok(gf::mul(a, gf::inv(b)))
}

/// Lagrange weights that evaluate the polynomial through `xs` at `at`.
fn weights(xs: &[u8], at: u8) -> Result<Vec<u8>> {
    let mut w = Vec::with_capacity(xs.len());
    for (j, &xj) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (m, &xm) in xs.iter().enumerate() {
            if m != j {
                num = gf::mul(num, at ^ xm);
                den = gf::mul(den, xj ^ xm);
            }
        }
        w.push(div(num, den)?);
    }
    Ok(w)
}

/// Rebuild the secret from shares made by [`split`].
///
/// Refused, by name, with nothing returned: no shares; shares of different splits or with
/// different headers; the same share number twice; fewer shares than needed; extra shares that
/// do not agree with the others; and a rebuild whose shared check value does not match (a
/// forged share, or one edited with its checksum recomputed).
pub fn join(shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
    let first = shares.first().ok_or_else(|| err("no shares given"))?;
    if shares.len() > usize::from(MAX_SHARES) {
        return Err(err(format!("at most {MAX_SHARES} shares can be joined")));
    }
    check_shape(first.need, first.of)?;
    let len = usize::from(first.secret_len) + CHECK_LEN;
    for s in shares {
        if s.set_id != first.set_id {
            return Err(err(format!(
                "share {} is from a different split (set {}, not {}); use shares of one split only",
                s.number,
                hex::encode(s.set_id),
                hex::encode(first.set_id)
            )));
        }
        if (s.need, s.of, s.secret_len) != (first.need, first.of, first.secret_len) {
            return Err(err(format!(
                "share {} does not match the others (its header differs); it is damaged or from another split",
                s.number
            )));
        }
        if s.number == 0 || s.number > s.of || s.data.len() != len {
            return Err(err(format!("share {} is malformed", s.number)));
        }
    }
    let mut seen = [false; 256];
    for s in shares {
        if seen[usize::from(s.number)] {
            return Err(err(format!(
                "share {} was given twice; give {} different shares",
                s.number, first.need
            )));
        }
        seen[usize::from(s.number)] = true;
    }
    let k = usize::from(first.need);
    if shares.len() < k {
        return Err(err(format!(
            "need {k} different shares to rebuild this key, have {}; nothing was written",
            shares.len()
        )));
    }
    let base = &shares[..k];
    let xs: Vec<u8> = base.iter().map(|s| s.number).collect();
    let w0 = weights(&xs, 0)?;
    let mut value = Zeroizing::new(vec![0u8; len]);
    for (s, &w) in base.iter().zip(&w0) {
        for (v, &y) in value.iter_mut().zip(s.data.iter()) {
            *v ^= gf::mul(w, y);
        }
    }
    // Shares beyond the first k must lie on the same polynomials.
    for extra in &shares[k..] {
        let we = weights(&xs, extra.number)?;
        for i in 0..len {
            let mut y = 0u8;
            for (s, &w) in base.iter().zip(&we) {
                y ^= gf::mul(w, s.data[i]);
            }
            if y != extra.data[i] {
                return Err(err(
                    "the shares do not agree: at least one is damaged or forged; nothing was written",
                ));
            }
        }
    }
    let secret_len = usize::from(first.secret_len);
    let want = inner_check(&first.set_id, first.need, first.of, &value[..secret_len]);
    let got = &value[secret_len..];
    let diff = want.iter().zip(got).fold(0u8, |a, (x, y)| a | (x ^ y));
    if diff != 0 {
        return Err(err(
            "the shares do not rebuild the key: one is forged or altered; nothing was written",
        ));
    }
    Ok(Zeroizing::new(value[..secret_len].to_vec()))
}

fn fields_text(s: &Share) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "format: {FORMAT}\nset: {}\nneed: {}\nof: {}\nshare: {}\nlength: {}\ndata: {}\n",
        hex::encode(s.set_id),
        s.need,
        s.of,
        s.number,
        s.secret_len,
        hex::encode(&s.data[..])
    ))
}

fn share_check(fields: &str) -> String {
    let d = Sha256::digest(fields.as_bytes());
    hex::encode(&d[..8])
}

impl Share {
    /// The share as a text file: a title, one plain line, the fields and a checksum.
    pub fn to_text(&self) -> Zeroizing<String> {
        let fields = fields_text(self);
        Zeroizing::new(format!(
            "{TITLE}\nKeep this private. Any {} of these {} shares rebuild the key; fewer reveal nothing.\n{}check: {}\n",
            self.need,
            self.of,
            fields.as_str(),
            share_check(&fields)
        ))
    }

    /// Read a share file written by [`Share::to_text`]. Refuses a damaged share (checksum
    /// mismatch), missing or repeated fields, and anything over [`MAX_SHARE_TEXT`] bytes.
    pub fn parse(text: &str) -> Result<Share> {
        if text.len() > MAX_SHARE_TEXT {
            return Err(err("this is not a key share (file too large)"));
        }
        let mut lines = text.lines();
        if lines.next().map(str::trim) != Some(TITLE) {
            return Err(err("this is not a Sigil key share"));
        }
        let mut f: [Option<&str>; 8] = [None; 8];
        const NAMES: [&str; 8] = [
            "format", "set", "need", "of", "share", "length", "data", "check",
        ];
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let Some(i) = NAMES.iter().position(|n| *n == name.trim()) else {
                continue;
            };
            if f[i].is_some() {
                return Err(err(format!("key share has '{}' twice", NAMES[i])));
            }
            f[i] = Some(value.trim());
        }
        let get =
            |i: usize| f[i].ok_or_else(|| err(format!("key share is missing '{}'", NAMES[i])));
        if get(0)? != FORMAT {
            return Err(err(
                "this key share was made by a newer sigil (unknown format); update sigil",
            ));
        }
        let num = |i: usize| -> Result<u64> {
            let v = get(i)?;
            if v.is_empty() || v.len() > 6 || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err(format!("key share field '{}' is damaged", NAMES[i])));
            }
            v.parse::<u64>()
                .map_err(|_| err(format!("key share field '{}' is damaged", NAMES[i])))
        };
        let set_hex = get(1)?;
        let mut set_id = [0u8; 8];
        hex::decode_to_slice(set_hex, &mut set_id)
            .map_err(|_| err("key share field 'set' is damaged"))?;
        let need = u8::try_from(num(2)?).map_err(|_| err("key share field 'need' is damaged"))?;
        let of = u8::try_from(num(3)?).map_err(|_| err("key share field 'of' is damaged"))?;
        let number =
            u8::try_from(num(4)?).map_err(|_| err("key share field 'share' is damaged"))?;
        let secret_len =
            u16::try_from(num(5)?).map_err(|_| err("key share field 'length' is damaged"))?;
        let data_hex = get(6)?;
        if data_hex.len() != (usize::from(secret_len) + CHECK_LEN) * 2 {
            return Err(err(format!(
                "key share {number} is damaged (its data is the wrong length)"
            )));
        }
        let data = Zeroizing::new(
            hex::decode(data_hex)
                .map_err(|_| err(format!("key share {number} is damaged (data is not hex)")))?,
        );
        let s = Share {
            set_id,
            need,
            of,
            number,
            secret_len,
            data,
        };
        let check = get(7)?;
        if share_check(&fields_text(&s)) != check.to_ascii_lowercase() {
            return Err(err(format!(
                "key share {number} is damaged (its checksum does not match); use another share"
            )));
        }
        check_shape(need, of)?;
        if number == 0 || number > of {
            return Err(err(format!(
                "key share {number} is damaged (number out of range)"
            )));
        }
        if usize::from(secret_len) == 0 || usize::from(secret_len) > MAX_SECRET {
            return Err(err("key share field 'length' is damaged"));
        }
        Ok(s)
    }
}

/// Read a key file to split, refusing one over [`MAX_SECRET`] bytes without reading it all.
pub fn read_key_file(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>> {
    read_capped(path, MAX_SECRET, "key file")
}

/// Read a share file, refusing one over [`MAX_SHARE_TEXT`] bytes without reading it all.
pub fn read_share_file(path: &std::path::Path) -> Result<Share> {
    let raw = read_capped(path, MAX_SHARE_TEXT, "key share")?;
    let text = std::str::from_utf8(&raw).map_err(|_| err("this is not a Sigil key share"))?;
    Share::parse(text)
}

fn read_capped(path: &std::path::Path, cap: usize, what: &str) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| err(format!("cannot read {what}: {e}")))?;
    let mut buf = Zeroizing::new(Vec::new());
    f.take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| err(format!("cannot read {what}: {e}")))?;
    if buf.len() > cap {
        return Err(err(format!("the {what} is over {cap} bytes")));
    }
    Ok(buf)
}

/// Create `path` and write `buf`, owner-only (0600) on unix. An existing file is never
/// replaced: that is refused.
pub fn write_new_private(path: &std::path::Path, buf: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            err(format!(
                "{} already exists; nothing was written",
                path.display()
            ))
        } else {
            err(format!("cannot write {}: {e}", path.display()))
        }
    })?;
    let done = f.write_all(buf).and_then(|_| f.sync_all());
    if let Err(e) = done {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(err(format!("cannot write {}: {e}", path.display())));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
