//! Reed–Solomon errors-and-erasures decoding of one code word over GF(2^8).
//!
//! This is the generalised Reed–Solomon view of the crate's systematic code: symbol `i` of a
//! code word is `f(x_i)` with `x_i = i + 1` and `deg f < k`, so a word built with
//! [`crate::rs::parity_matrix`] (data symbols first, then parity) is a code word here.
//! Decoding is syndrome computation, Berlekamp–Massey started from the erasure locator,
//! a root search over the `n` positions and Forney's formula; a result is accepted only
//! when the corrected word passes every parity check.
//!
//! Used by cross-chunk repair ([`crate::group_repair`]) for byte columns and by combined
//! repair ([`crate::combined`]) for the inner code of every stored block.

use crate::{gf, rs, Error, Result};

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

/// Per-length constants for column decoding.
pub(crate) struct Grs {
    n: usize,
    k: usize,
    xs: Vec<u8>,
    xinv: Vec<u8>,
    /// Column multipliers u_i = 1 / prod_{j != i} (x_i - x_j).
    u: Vec<u8>,
    uinv: Vec<u8>,
}

impl Grs {
    /// Constants for code words of `n` symbols carrying `k` data symbols (`0 < k < n <= 255`).
    pub(crate) fn new(k: usize, n: usize) -> Result<Self> {
        if k == 0 || k >= n || n > 255 {
            return Err(msg("Reed-Solomon: bad code shape"));
        }
        let xs: Vec<u8> = (0..n).map(rs::x_of).collect();
        let mut u = Vec::with_capacity(n);
        for i in 0..n {
            let mut p = 1u8;
            for j in 0..n {
                if i != j {
                    p = gf::mul(p, xs[i] ^ xs[j]);
                }
            }
            if p == 0 {
                return Err(msg("Reed-Solomon: singular code"));
            }
            u.push(gf::inv(p));
        }
        let xinv = xs.iter().map(|&x| gf::inv(x)).collect();
        let uinv = u.iter().map(|&v| gf::inv(v)).collect();
        Ok(Grs {
            n,
            k,
            xs,
            xinv,
            u,
            uinv,
        })
    }

    /// Correct `y` in place: `erased` positions are unknown (their bytes are ignored), any
    /// other position may be wrong. Succeeds only when `2·errors + erasures <= n - k` and the
    /// corrected word passes every parity check.
    pub(crate) fn decode(&self, y: &mut [u8], erased: &[usize]) -> bool {
        let r = self.n - self.k;
        if y.len() != self.n || erased.len() > r {
            return false;
        }
        for &e in erased {
            if e >= self.n {
                return false;
            }
            y[e] = 0;
        }
        let mut s = vec![0u8; r];
        let mut any = false;
        for (i, &yi) in y.iter().enumerate() {
            if yi == 0 {
                continue;
            }
            let mut t = gf::mul(self.u[i], yi);
            for sl in s.iter_mut() {
                *sl ^= t;
                t = gf::mul(t, self.xs[i]);
            }
            any = true;
        }
        if !any || s.iter().all(|&v| v == 0) {
            // The word (with erasures as zero) is already a code word.
            return true;
        }
        // Errata locator, Berlekamp–Massey started from the erasure locator.
        let mut lam = vec![1u8];
        for &e in erased {
            lam = poly_mul(&lam, &[1, self.xs[e]]);
        }
        let rho = erased.len();
        let mut b = lam.clone();
        let mut l = rho;
        for kk in rho..r {
            let mut delta = 0u8;
            for (i, &li) in lam.iter().enumerate() {
                if i <= kk {
                    delta ^= gf::mul(li, s[kk - i]);
                }
            }
            if delta == 0 {
                b.insert(0, 0);
                continue;
            }
            let mut zb = vec![0u8];
            zb.extend_from_slice(&b);
            let t = poly_add(&lam, &poly_scale(&zb, delta));
            if 2 * l <= kk + rho {
                b = poly_scale(&lam, gf::inv(delta));
                l = kk + 1 + rho - l;
            } else {
                b = zb;
            }
            lam = t;
        }
        while lam.len() > 1 && lam.last() == Some(&0) {
            lam.pop();
        }
        let deg = lam.len() - 1;
        if deg != l || 2 * (l - rho) + rho > r {
            return false;
        }
        // Roots among the n positions.
        let mut pos = Vec::with_capacity(deg);
        for (i, &x) in self.xinv.iter().enumerate().take(self.n) {
            if poly_eval(&lam, x) == 0 {
                pos.push(i);
            }
        }
        if pos.len() != deg {
            return false;
        }
        // Forney: Y = X · Ω(X⁻¹) / Λ'(X⁻¹), e_i = Y / u_i.
        let mut omega = poly_mul(&s, &lam);
        omega.truncate(r);
        let dlam: Vec<u8> = (1..lam.len())
            .map(|i| if i % 2 == 1 { lam[i] } else { 0 })
            .collect();
        for &i in &pos {
            let xi = self.xinv[i];
            let den = poly_eval(&dlam, xi);
            if den == 0 {
                return false;
            }
            let yv = gf::mul(gf::mul(self.xs[i], poly_eval(&omega, xi)), gf::inv(den));
            y[i] ^= gf::mul(yv, self.uinv[i]);
        }
        self.is_codeword(y)
    }

    /// True when every parity check of `y` is zero.
    pub(crate) fn is_codeword(&self, y: &[u8]) -> bool {
        let r = self.n - self.k;
        let mut s = vec![0u8; r];
        for (i, &yi) in y.iter().enumerate() {
            let mut t = gf::mul(self.u[i], yi);
            for sl in s.iter_mut() {
                *sl ^= t;
                t = gf::mul(t, self.xs[i]);
            }
        }
        s.iter().all(|&v| v == 0)
    }
}

fn poly_mul(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len() + b.len() - 1];
    for (i, &x) in a.iter().enumerate() {
        if x == 0 {
            continue;
        }
        for (j, &y) in b.iter().enumerate() {
            out[i + j] ^= gf::mul(x, y);
        }
    }
    out
}

fn poly_add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len().max(b.len())];
    for (i, &x) in a.iter().enumerate() {
        out[i] ^= x;
    }
    for (i, &x) in b.iter().enumerate() {
        out[i] ^= x;
    }
    out
}

fn poly_scale(a: &[u8], c: u8) -> Vec<u8> {
    a.iter().map(|&x| gf::mul(x, c)).collect()
}

/// Λ(x) with Λ[0] the constant term.
fn poly_eval(p: &[u8], x: u8) -> u8 {
    let mut y = 0u8;
    for &c in p.iter().rev() {
        y = gf::mul(y, x) ^ c;
    }
    y
}
