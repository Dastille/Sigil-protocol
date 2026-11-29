//! Chunk sharing between versions (ROADMAP step 6): how much of a new version can reuse
//! the chunks of earlier versions with fixed-size chunks and with content-defined chunks
//! (FastCDC, `crate::cdc`), and how much extra repair data a shared chunk needs so that
//! sharing it does not make the versions that use it less safe. Measurement only: no
//! format or behaviour change.
//!
//! Reproduce the table (fixed seeds; the same numbers on every run):
//! `cargo test --release -p sigil --lib chunk_share_table -- --ignored --nocapture`.
//! `SIGIL_CS_MIB` sets the first version's size (default 64) and `SIGIL_CS_VERSIONS` the
//! number of versions (default 8). [`chunk_share_claims`] runs with the normal test suite
//! on the same series and checks the claims `docs/CHUNK-SHARING.md` makes.

use crate::cdc::{chunk_ranges, Profile, DEDUP, MEDIA};
use std::collections::HashMap;

fn xorshift(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

fn noise(len: usize, r: &mut impl FnMut() -> u64) -> Vec<u8> {
    (0..len).map(|_| r() as u8).collect()
}

/// How each version differs from the one before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit {
    /// 1 MiB of new data at the end.
    Append,
    /// 4 KiB of new data at the start (every later byte moves).
    Prepend,
    /// 4 KiB inserted at each of 4 random places.
    Insert,
    /// 4 KiB overwritten in place at each of 16 random places (nothing moves).
    Overwrite,
    /// 4 KiB removed at each of 4 random places.
    Delete,
    /// 2 inserts, 8 overwrites and 2 removals of 4 KiB each.
    Mixed,
}

impl Edit {
    fn label(self) -> &'static str {
        match self {
            Edit::Append => "append 1 MiB",
            Edit::Prepend => "insert 4 KiB at the start",
            Edit::Insert => "insert 4 x 4 KiB",
            Edit::Overwrite => "overwrite 16 x 4 KiB",
            Edit::Delete => "remove 4 x 4 KiB",
            Edit::Mixed => "mixed (2 inserts, 8 overwrites, 2 removals)",
        }
    }
}

const EDITS: [Edit; 6] = [
    Edit::Append,
    Edit::Prepend,
    Edit::Insert,
    Edit::Overwrite,
    Edit::Delete,
    Edit::Mixed,
];

fn edit(prev: &[u8], e: Edit, r: &mut impl FnMut() -> u64) -> Vec<u8> {
    const K4: usize = 4096;
    let mut v = prev.to_vec();
    let insert = |v: &mut Vec<u8>, r: &mut dyn FnMut() -> u64, at: Option<usize>| {
        let at = at.unwrap_or_else(|| r() as usize % (v.len() + 1));
        let new: Vec<u8> = (0..K4).map(|_| r() as u8).collect();
        v.splice(at..at, new);
    };
    let overwrite = |v: &mut Vec<u8>, r: &mut dyn FnMut() -> u64| {
        let at = r() as usize % (v.len() - K4);
        for b in &mut v[at..at + K4] {
            *b = r() as u8;
        }
    };
    let delete = |v: &mut Vec<u8>, r: &mut dyn FnMut() -> u64| {
        let at = r() as usize % (v.len() - K4);
        v.drain(at..at + K4);
    };
    match e {
        Edit::Append => v.extend(noise(1 << 20, r)),
        Edit::Prepend => insert(&mut v, r, Some(0)),
        Edit::Insert => (0..4).for_each(|_| insert(&mut v, r, None)),
        Edit::Overwrite => (0..16).for_each(|_| overwrite(&mut v, r)),
        Edit::Delete => (0..4).for_each(|_| delete(&mut v, r)),
        Edit::Mixed => {
            (0..2).for_each(|_| insert(&mut v, r, None));
            (0..8).for_each(|_| overwrite(&mut v, r));
            (0..2).for_each(|_| delete(&mut v, r));
        }
    }
    v
}

/// Measure one series (from a fixed seed) with every method in `methods`. Versions are
/// made one at a time, so at most two are in memory.
fn measure_series(e: Edit, first: usize, versions: usize, methods: &[Method]) -> Vec<Share> {
    let mut r = xorshift(0xc5_0000 + e as u64);
    let mut st: Vec<State> = methods.iter().map(|_| State::default()).collect();
    let mut v = noise(first, &mut r);
    for vi in 0..versions {
        if vi > 0 {
            v = edit(&v, e, &mut r);
        }
        for (m, s) in methods.iter().zip(st.iter_mut()) {
            s.add(&v, vi, *m);
        }
    }
    st.into_iter().map(State::finish).collect()
}

#[derive(Clone, Copy, Debug)]
enum Method {
    Fixed(usize),
    Cdc(Profile),
}

impl Method {
    fn label(self) -> String {
        match self {
            Method::Fixed(n) => format!("fixed {}", size(n)),
            Method::Cdc(p) => format!(
                "CDC {} ({} / {} / {})",
                p.name,
                size(p.min),
                size(p.avg),
                size(p.max)
            ),
        }
    }

    /// `(offset, length)` of every chunk.
    fn cut(self, data: &[u8]) -> Vec<(usize, usize)> {
        match self {
            Method::Fixed(n) => (0..data.len())
                .step_by(n)
                .map(|o| (o, n.min(data.len() - o)))
                .collect(),
            Method::Cdc(p) => chunk_ranges(data, p)
                .into_iter()
                .map(|c| (c.offset, c.length))
                .collect(),
        }
    }
}

fn size(n: usize) -> String {
    if n >= 1 << 20 && n.is_multiple_of(1 << 20) {
        format!("{} MiB", n >> 20)
    } else {
        format!("{} KiB", n >> 10)
    }
}

/// A smaller content-defined profile than `dedup` (the smallest the 64 KiB floor allows
/// with an average four times the minimum).
const CDC_256K: Profile = Profile {
    name: "256K",
    min: 64 * 1024,
    avg: 256 * 1024,
    max: 1024 * 1024,
};

const METHODS: [Method; 7] = [
    Method::Fixed(64 * 1024),
    Method::Fixed(256 * 1024),
    Method::Fixed(1024 * 1024),
    Method::Fixed(4 * 1024 * 1024),
    Method::Cdc(CDC_256K),
    Method::Cdc(DEDUP),
    Method::Cdc(MEDIA),
];

#[derive(Debug, Default, Clone)]
struct Share {
    /// Bytes of every version together (what full copies store).
    logical: u64,
    /// Bytes of the distinct chunks (what storing each chunk once stores).
    unique: u64,
    /// Chunk references over all versions.
    refs: u64,
    /// Distinct chunks.
    chunks: u64,
    /// New bytes (not in any earlier version) of each version after the first, as a
    /// fraction of that version's size.
    new_frac: Vec<f64>,
    /// Bytes of distinct chunks by how many versions use them: `uses -> bytes`.
    by_uses: std::collections::BTreeMap<u32, u64>,
}

/// Running count for one method: chunks seen so far by SHA-256 fingerprint.
#[derive(Default)]
struct State {
    /// fingerprint -> (length, versions using it, last version that counted it)
    seen: HashMap<[u8; 32], (u64, u32, usize)>,
    s: Share,
}

impl State {
    fn add(&mut self, v: &[u8], vi: usize, m: Method) {
        use sha2::{Digest, Sha256};
        self.s.logical += v.len() as u64;
        let mut new = 0u64;
        for (o, n) in m.cut(v) {
            self.s.refs += 1;
            let fp: [u8; 32] = Sha256::digest(&v[o..o + n]).into();
            let e = self.seen.entry(fp).or_insert_with(|| {
                new += n as u64;
                (n as u64, 0, usize::MAX)
            });
            if e.2 != vi {
                e.1 += 1;
                e.2 = vi;
            }
        }
        if vi > 0 {
            self.s.new_frac.push(new as f64 / v.len() as f64);
        }
    }

    fn finish(self) -> Share {
        let mut s = self.s;
        for (len, uses, _) in self.seen.values() {
            s.unique += len;
            s.chunks += 1;
            *s.by_uses.entry(*uses).or_default() += len;
        }
        s
    }
}

/// Reflection: any 12 of 16 pieces rebuild a star.
const K: u32 = 12;
const M0: u32 = 4;

/// Chance that more than `m` of `K + m` pieces are lost, each lost on its own with
/// chance `p` (the independent-loss model; real damage is often clustered).
fn ploss(m: u32, p: f64) -> f64 {
    let n = K + m;
    let mut c = 1f64; // C(n, 0)
    let mut tail = 0f64;
    for i in 0..=n {
        if i > m {
            tail += c * p.powi(i as i32) * (1.0 - p).powi((n - i) as i32);
        }
        c = c * (n - i) as f64 / (i + 1) as f64;
    }
    tail
}

/// Fewest repair pieces (at least the default 4) that bring the loss chance to `target`.
fn pieces_for(target: f64, p: f64) -> u32 {
    let mut m = M0;
    while m < 240 && ploss(m, p) > target {
        m += 1;
    }
    m
}

/// Extra repair bytes, beyond the default 4 pieces per 12, for the shared chunks.
/// `equal_harm`: a chunk used by `c` versions is made `c` times less likely to be lost, so
/// the expected number of versions it harms stays that of an unshared chunk. Otherwise
/// (`as safe as copies`): its loss chance is that of `c` separate copies all being lost.
fn extra_repair(s: &Share, p: f64, equal_harm: bool) -> f64 {
    let base = ploss(M0, p);
    s.by_uses
        .iter()
        .filter(|(c, _)| **c >= 2)
        .map(|(&c, &bytes)| {
            let target = if equal_harm {
                base / c as f64
            } else {
                base.powi(c as i32)
            };
            let m = pieces_for(target, p);
            (m - M0) as f64 / K as f64 * bytes as f64
        })
        .sum()
}

/// What each layout stores, before per-star headers (a few KB per star) and version
/// lists: full copies `logical * 16/12`; chunks stored once `unique * 16/12 + extra`.
fn stored(s: &Share, extra: f64) -> f64 {
    s.unique as f64 * (K + M0) as f64 / K as f64 + extra
}

fn pct(x: f64) -> String {
    format!("{:.1}%", 100.0 * x)
}

#[test]
#[ignore]
fn chunk_share_table() {
    let mib: usize = std::env::var("SIGIL_CS_MIB")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let nv: usize = std::env::var("SIGIL_CS_VERSIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    println!("first version {mib} MiB, {nv} versions; Reflection (12 + 4 pieces)");
    println!("edit|method|chunks|shared bytes|new per version (mean / max)|stored vs full copies, plain|+ equal-harm repair p=1%|p=5%|+ as-safe-as-copies p=1%");
    for e in EDITS {
        for (m, s) in METHODS
            .iter()
            .zip(measure_series(e, mib << 20, nv, &METHODS))
        {
            let full = s.logical as f64 * (K + M0) as f64 / K as f64;
            let mean = s.new_frac.iter().sum::<f64>() / s.new_frac.len().max(1) as f64;
            let max = s.new_frac.iter().cloned().fold(0.0, f64::max);
            println!(
                "{}|{}|{}|{}|{} / {}|{}|{}|{}|{}",
                e.label(),
                m.label(),
                s.chunks,
                pct(1.0 - s.unique as f64 / s.logical as f64),
                pct(mean),
                pct(max),
                pct(stored(&s, 0.0) / full),
                pct(stored(&s, extra_repair(&s, 0.01, true)) / full),
                pct(stored(&s, extra_repair(&s, 0.05, true)) / full),
                pct(stored(&s, extra_repair(&s, 0.01, false)) / full),
            );
        }
    }
    // Measured: what one Reflection star adds beyond its 16/12 data and repair pieces.
    let mut r = xorshift(0x57a2);
    for n in [64usize << 10, 256 << 10, 1 << 20, 4 << 20] {
        let data = noise(n, &mut r);
        let star = crate::seal_kn_to(
            &data,
            crate::Mode::Reflection,
            None,
            "chunk",
            false,
            "",
            &[],
            None,
            crate::DEFAULT_PIECE,
            &[],
        )
        .unwrap();
        let pieces = n as f64 * (K + M0) as f64 / K as f64;
        println!(
            "star for a {} chunk: {} B, {:.0} B over 16/12 of the data ({} of the chunk)",
            size(n),
            star.len(),
            star.len() as f64 - pieces,
            pct((star.len() as f64 - pieces) / n as f64)
        );
    }
    for c in [2u32, 4, 8] {
        for p in [0.01, 0.05] {
            let base = ploss(M0, p);
            println!(
                "uses {c}, p={p}: base loss {base:.3e}; equal-harm needs {} pieces, as-safe-as-copies {}",
                pieces_for(base / c as f64, p),
                pieces_for(base.powi(c as i32), p)
            );
        }
    }
}

fn shared(s: &Share) -> f64 {
    1.0 - s.unique as f64 / s.logical as f64
}

/// The claims of `docs/CHUNK-SHARING.md`, on the same series as the table (first version
/// 64 MiB, 8 versions) for the two methods it compares most: fixed 64 KiB and CDC 256K.
#[test]
fn chunk_share_claims() {
    let (first, nv) = (64 << 20, 8);
    let both = [Method::Fixed(64 * 1024), Method::Cdc(CDC_256K)];
    let pair = |e| {
        let s = measure_series(e, first, nv, &both);
        (shared(&s[0]), shared(&s[1]))
    };
    // Bytes that move: fixed-size chunks share nothing after an insert at the start and
    // about a fifth after inserts or removals in the middle; content-defined chunks share
    // about 85% (at most 7/8 can be shared with 8 versions).
    let (f, c) = pair(Edit::Prepend);
    assert!(f == 0.0 && (0.865..0.875).contains(&c), "{f} {c}");
    let (f, c) = pair(Edit::Insert);
    assert!(
        (0.20..0.22).contains(&f) && (0.85..0.86).contains(&c),
        "{f} {c}"
    );
    let (f, c) = pair(Edit::Delete);
    assert!(
        (0.19..0.20).contains(&f) && (0.85..0.86).contains(&c),
        "{f} {c}"
    );
    // Bytes that stay in place: small fixed chunks share more than CDC.
    let (f, c) = pair(Edit::Overwrite);
    assert!(
        (0.86..0.865).contains(&f) && (0.795..0.80).contains(&c),
        "{f} {c}"
    );
    // The repair model: an unshared chunk with 4 repair pieces is lost with chance
    // 3.98e-7 at 1% piece loss. Equal harm costs one more piece for 2 to 8 uses; as safe as
    // separate copies costs 8, 16 and 30 pieces for 2, 4 and 8 uses.
    let base = ploss(M0, 0.01);
    assert!((base - 3.984e-7).abs() < 1e-10, "{base}");
    for c in [2u32, 4, 8] {
        assert_eq!(pieces_for(base / c as f64, 0.01), 5);
    }
    let strict: Vec<u32> = [2, 4, 8]
        .iter()
        .map(|&c| pieces_for(base.powi(c), 0.01))
        .collect();
    assert_eq!(strict, [8, 16, 30]);
    // Bookkeeping: every distinct chunk is counted once, used by 1 to 4 of the 4 versions.
    let s = &measure_series(Edit::Mixed, 4 << 20, 4, &both)[1];
    assert_eq!(s.by_uses.values().sum::<u64>(), s.unique);
    assert!(s.by_uses.keys().all(|&c| (1..=4).contains(&c)));
}
