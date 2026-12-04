use super::*;

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::getrandom(&mut v).unwrap();
    v
}

/// Every subset of `0..n` with exactly `k` members, as index lists.
fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    for mask in 0u32..(1u32 << n) {
        if mask.count_ones() as usize == k {
            out.push((0..n).filter(|i| mask & (1 << i) != 0).collect());
        }
    }
    out
}

fn pick(shares: &[Share], idx: &[usize]) -> Vec<Share> {
    idx.iter().map(|&i| shares[i].clone()).collect()
}

#[test]
fn every_k_subset_rebuilds_small_shapes() {
    let mut joins = 0usize;
    for n in 2..=8u8 {
        for k in 2..=n {
            let secret = rand_bytes(33);
            let shares = split(&secret, k, n).unwrap();
            for size in k..=n {
                for idx in subsets(usize::from(n), usize::from(size)) {
                    let got = join(&pick(&shares, &idx)).unwrap();
                    assert_eq!(&got[..], &secret[..], "k={k} n={n} subset {idx:?}");
                    joins += 1;
                }
            }
            for idx in subsets(usize::from(n), usize::from(k) - 1) {
                let e = join(&pick(&shares, &idx)).unwrap_err().to_string();
                assert!(e.contains("need"), "{e}");
            }
        }
    }
    // sum over n = 2..=8, k = 2..=n, size = k..=n of C(n, size)
    assert_eq!(joins, 1291);
}

#[test]
fn every_k_subset_rebuilds_larger_shapes() {
    for (k, n, expect) in [(3u8, 5u8, 10usize), (5, 10, 252), (8, 16, 12_870)] {
        let secret = rand_bytes(32);
        let shares = split(&secret, k, n).unwrap();
        let all = subsets(usize::from(n), usize::from(k));
        assert_eq!(all.len(), expect);
        for idx in all {
            assert_eq!(&join(&pick(&shares, &idx)).unwrap()[..], &secret[..]);
        }
    }
}

#[test]
fn secret_lengths_round_trip() {
    for len in [1usize, 16, 32, 33, 64, MAX_SECRET] {
        let secret = rand_bytes(len);
        let shares = split(&secret, 3, 5).unwrap();
        let text: Vec<Share> = [4usize, 0, 2]
            .iter()
            .map(|&i| Share::parse(&shares[i].to_text()).unwrap())
            .collect();
        assert_eq!(&join(&text).unwrap()[..], &secret[..], "len {len}");
    }
    assert!(split(&[], 2, 3).is_err());
    assert!(split(&vec![1u8; MAX_SECRET + 1], 2, 3).is_err());
}

#[test]
fn shapes_refused() {
    let s = [7u8; 32];
    assert!(split(&s, 1, 3)
        .unwrap_err()
        .to_string()
        .contains("at least 2"));
    assert!(split(&s, 4, 3).is_err());
    assert!(split(&s, 2, 17).is_err());
    assert!(split(&s, 16, 16).is_ok());
}

#[test]
fn k_minus_one_shares_fit_every_secret_exactly_once() {
    // Structural: with k-1 shares fixed, each candidate secret byte gives exactly one
    // polynomial, so the k-1 shares are equally consistent with all 256 secrets (the map
    // from candidate secret to the implied next share is a bijection).
    for (k, n) in [(2u8, 3u8), (3, 5), (5, 8), (8, 16)] {
        let shares = split(&[0x5a], k, n).unwrap();
        let known = &shares[..usize::from(k) - 1];
        let mut xs: Vec<u8> = vec![0];
        xs.extend(known.iter().map(|s| s.number));
        let target = shares[usize::from(k) - 1].number;
        let w = weights(&xs, target).unwrap();
        let mut seen = [false; 256];
        for cand in 0u8..=255 {
            let mut y = gf::mul(w[0], cand);
            for (s, &wj) in known.iter().zip(&w[1..]) {
                y ^= gf::mul(wj, s.data[0]);
            }
            assert!(
                !seen[usize::from(y)],
                "k={k}: two secrets gave the same completion"
            );
            seen[usize::from(y)] = true;
        }
    }
}

/// Pearson chi-square of `counts` against a uniform distribution.
fn chi_uniform(counts: &[u64]) -> f64 {
    let total: u64 = counts.iter().sum();
    let e = total as f64 / counts.len() as f64;
    counts.iter().map(|&c| (c as f64 - e).powi(2) / e).sum()
}

/// Two-sample chi-square (equal totals) that `a` and `b` come from one distribution.
fn chi_two(a: &[u64], b: &[u64]) -> f64 {
    a.iter()
        .zip(b)
        .filter(|(x, y)| **x + **y > 0)
        .map(|(&x, &y)| (x as f64 - y as f64).powi(2) / (x + y) as f64)
        .sum()
}

#[test]
fn k_minus_one_shares_look_the_same_for_any_secret() {
    // k = 3: shares 1 and 2 of secret all-0x00 versus all-0xFF. Byte histograms of each share
    // (255 degrees of freedom) and of the pair (y1, y2) (65,535 dof), against uniform and
    // against each other. Critical values at p = 1e-9 (414.5 and 67,730) so the 8 checks
    // together flake about once in 10^8 runs; any real bias at 5.1 M samples is far above.
    let len = 4096usize;
    let rounds = 1250usize; // 5.1 M samples per secret
    let mut single = [[[0u64; 256]; 2]; 2];
    let mut pair = [vec![0u64; 65_536], vec![0u64; 65_536]];
    for (si, byte) in [0x00u8, 0xff].into_iter().enumerate() {
        let secret = vec![byte; len];
        for _ in 0..rounds {
            let sh = split(&secret, 3, 5).unwrap();
            for i in 0..len {
                let (a, b) = (sh[0].data[i], sh[1].data[i]);
                single[si][0][usize::from(a)] += 1;
                single[si][1][usize::from(b)] += 1;
                pair[si][usize::from(a) << 8 | usize::from(b)] += 1;
            }
        }
    }
    for (si, (one, two)) in single.iter().zip(&pair).enumerate() {
        for (sh, counts) in one.iter().enumerate() {
            let c = chi_uniform(counts);
            assert!(c < 414.5, "share {} secret {si}: chi2 {c}", sh + 1);
        }
        let c = chi_uniform(two);
        assert!(c < 67_730.0, "pair secret {si}: chi2 {c}");
    }
    for (sh, (a, b)) in single[0].iter().zip(&single[1]).enumerate() {
        let c = chi_two(a, b);
        assert!(c < 414.5, "two-sample share {}: {c}", sh + 1);
    }
    let c = chi_two(&pair[0], &pair[1]);
    assert!(c < 67_730.0, "two-sample pair: {c}");
}

#[test]
fn refusals_by_name() {
    let secret = rand_bytes(32);
    let a = split(&secret, 3, 5).unwrap();
    let b = split(&secret, 3, 5).unwrap();
    // too few
    let e = join(&a[..2]).unwrap_err().to_string();
    assert!(
        e.contains("need 3 different shares") && e.contains("have 2"),
        "{e}"
    );
    // duplicate
    let e = join(&[a[0].clone(), a[0].clone(), a[1].clone()])
        .unwrap_err()
        .to_string();
    assert!(e.contains("share 1 was given twice"), "{e}");
    // mixed splits
    let e = join(&[a[0].clone(), a[1].clone(), b[2].clone()])
        .unwrap_err()
        .to_string();
    assert!(e.contains("different split"), "{e}");
    // mixed header
    let mut h = a[2].clone();
    h.of = 6;
    let e = join(&[a[0].clone(), a[1].clone(), h])
        .unwrap_err()
        .to_string();
    assert!(e.contains("does not match the others"), "{e}");
    // forged data (as if the checksum had been recomputed): exactly k shares
    for byte in [0usize, 31, 39] {
        let mut f = a[2].clone();
        f.data[byte] ^= 0x01;
        let e = join(&[a[0].clone(), a[1].clone(), f])
            .unwrap_err()
            .to_string();
        assert!(e.contains("do not rebuild"), "{e}");
    }
    // forged extra share
    let mut f = a[4].clone();
    f.data[5] ^= 0x80;
    let e = join(&[a[0].clone(), a[1].clone(), a[2].clone(), f])
        .unwrap_err()
        .to_string();
    assert!(e.contains("do not agree"), "{e}");
    assert!(join(&[]).is_err());
}

#[test]
fn share_text_checksum_catches_edits() {
    let a = split(&rand_bytes(32), 2, 3).unwrap();
    let t = a[1].to_text();
    assert_eq!(Share::parse(&t).unwrap(), a[1]);
    // Flip every hex digit of the data line one at a time (sampled) and each header digit.
    let data_at = t.find("data: ").unwrap() + 6;
    for off in (0..80).step_by(7) {
        let mut s = t.to_string().into_bytes();
        let c = s[data_at + off];
        s[data_at + off] = if c == b'0' { b'1' } else { b'0' };
        let e = Share::parse(std::str::from_utf8(&s).unwrap())
            .unwrap_err()
            .to_string();
        assert!(e.contains("checksum") || e.contains("damaged"), "{e}");
    }
    for (from, to) in [
        ("share: 2", "share: 3"),
        ("need: 2", "need: 3"),
        ("of: 3", "of: 4"),
    ] {
        let e = Share::parse(&t.replace(from, to)).unwrap_err().to_string();
        assert!(e.contains("damaged"), "{from}: {e}");
    }
    let e = Share::parse(&t.replace(FORMAT, "sigil-share-9"))
        .unwrap_err()
        .to_string();
    assert!(e.contains("newer sigil"), "{e}");
    // truncated, garbage, oversized, repeated field
    assert!(Share::parse(&t[..t.len() / 2]).is_err());
    assert!(Share::parse("hello").is_err());
    assert!(Share::parse(&"x".repeat(MAX_SHARE_TEXT + 1)).is_err());
    let twice = format!("{}set: 00\n", t.as_str());
    assert!(Share::parse(&twice)
        .unwrap_err()
        .to_string()
        .contains("twice"));
}

#[test]
fn debug_never_shows_share_data() {
    let a = split(&[0xabu8; 32], 2, 2).unwrap();
    let d = format!("{:?}", a[0]);
    assert!(d.contains("redacted"));
    assert!(!d.contains(&hex::encode(&a[0].data[..8])), "{d}");
}
