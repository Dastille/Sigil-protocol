//! Edge-input tests: the seal, repair, and classifier paths run over the shared corpus
//! in [`crate::edge_inputs`] and over generated inputs.
//!
//! Two rules tie the repair verdict to what `mend` really does (both on the same bytes):
//!
//! * if `mend` restores the original, the verdict is never "not recoverable";
//! * if the verdict is healthy, torn, or repairable, the original really comes back.
//!
//! A verdict that breaks either rule is a false alarm or a false promise. Tamper cases
//! must fail closed: an error, or the original bytes, never different bytes.

use crate::edge_inputs::{self as edge, Edge, Fill};
use crate::recovery::{assess_seal, Condition, MendMode, ProbeBudget};
use crate::{locate_header, Mode};
use proptest::prelude::*;

const PASS: &str = "edge-test-passphrase";

fn seal_of(e: &Edge, mode: Mode, pass: Option<&str>) -> Vec<u8> {
    crate::seal(&e.data, mode, pass, "edge.bin", false)
        .unwrap_or_else(|err| panic!("{}: {mode:?}: seal failed: {err}", e.label))
}

/// Seal with an explicit shard count (`None` = the default for the mode and size), the way
/// `--shards` does. Padding shards, parity shards and the shard length all change with it.
fn seal_shards(data: &[u8], mode: Mode, pass: Option<&str>, shards: Option<u8>) -> Vec<u8> {
    crate::seal_kn(
        data,
        mode,
        pass,
        "edge.bin",
        false,
        "",
        &[],
        shards,
        crate::DEFAULT_PIECE,
    )
    .unwrap_or_else(|err| {
        panic!(
            "{} bytes {mode:?} shards {shards:?}: seal failed: {err}",
            data.len()
        )
    })
}

/// The original comes back, as-is or after `mend` (the check the `sigil mend` command ends
/// with: the unsealed bytes equal the original).
fn recovers(hurt: &[u8], data: &[u8], pass: Option<&str>) -> bool {
    if crate::unseal(hurt, pass).is_ok_and(|p| p == data) {
        return true;
    }
    crate::mend_bytes_ex(hurt, true)
        .ok()
        .and_then(|(healed, _)| crate::unseal(&healed, pass).ok())
        .is_some_and(|p| p == data)
}

/// Check the two verdict rules on one damaged copy; `Err` carries the broken rule.
fn verdict_matches_repair(hurt: &[u8], data: &[u8], pass: Option<&str>) -> Result<(), String> {
    let c = assess_seal(hurt, MendMode::Deep, &mut ProbeBudget::with_secs(60));
    let ok = recovers(hurt, data, pass);
    match (&c, ok) {
        (Condition::Unrecoverable(why), true) => Err(format!(
            "mend restores the original but verdict is NOT recoverable ({why})"
        )),
        (Condition::Healthy | Condition::Torn(_) | Condition::Repairable(_), false) => {
            Err(format!("verdict {c:?} but the original does not come back"))
        }
        _ => Ok(()),
    }
}

/// Above this many shards only the cheap damage patterns run: deep repair of damage past the
/// capacity searches a lot at high shard counts and needs gigabytes of memory.
const MANY_SHARDS: u8 = 24;

/// The damage patterns used on a classic seal: name, damaged copy. Some stay within the
/// repair capacity (`n - k` shards), some go past it; the verdict rules hold for all. At more
/// than [`MANY_SHARDS`] shards only the first three patterns are returned.
fn damage_cases(sg: &[u8], seed: u64) -> Vec<(String, Vec<u8>)> {
    let Ok((h, _, _)) = locate_header(sg) else {
        return Vec::new();
    };
    let spare = (h.n - h.k) as usize;
    let first: Vec<usize> = (0..spare).collect();
    let past: Vec<usize> = (0..=spare).collect();
    let all: Vec<usize> = (0..h.n as usize).collect();
    // Exactly the spare shards wiped, and the last data shard (zero padding when the data
    // does not fill the last shard) with a bad checksum but an intact body: k-1 clean shards.
    let last_data = (h.k as usize).saturating_sub(1);
    let wiped = edge::wipe_shards(sg, &first);
    let mut cases = vec![
        ("crc-trailers-all".into(), edge::flip_crc_trailers(sg)),
        (
            "wipe-spare-bad-crc-on-last-data-shard".into(),
            edge::flip_crc_of(&wiped, &[last_data]),
        ),
        ("wipe-spare".into(), edge::wipe_shards(sg, &first)),
        ("wipe-past-capacity".into(), edge::wipe_shards(sg, &past)),
        (
            "bitflip-spare".into(),
            edge::flip_body_bits(sg, &first, seed),
        ),
        (
            "bitflip-past-capacity".into(),
            edge::flip_body_bits(sg, &past, seed),
        ),
        (
            "bitflip-every-shard".into(),
            edge::flip_body_bits(sg, &all, seed),
        ),
    ];
    if h.n > MANY_SHARDS {
        cases.truncate(3);
    }
    cases
}

#[test]
fn every_edge_input_round_trips_and_an_intact_seal_is_healthy() {
    for e in edge::corpus() {
        for mode in [Mode::Glyph, Mode::Reflection, Mode::Seal] {
            let sg = seal_of(&e, mode, None);
            let back = crate::unseal(&sg, None)
                .unwrap_or_else(|err| panic!("{} {mode:?}: unseal failed: {err}", e.label));
            assert_eq!(back, e.data, "{} {mode:?}: round trip", e.label);
            let c = assess_seal(&sg, MendMode::Deep, &mut ProbeBudget::with_secs(60));
            assert_eq!(c, Condition::Healthy, "{} {mode:?}: intact seal", e.label);
        }
    }
}

#[test]
fn encrypted_edge_inputs_round_trip_and_the_wrong_key_fails_closed() {
    for len in [0usize, 1, 15, 16, 17, 257] {
        for fill in [Fill::Zeros, Fill::Random] {
            let e = Edge {
                label: format!("{fill:?}-{len}"),
                data: edge::bytes(fill, len, 11),
            };
            let sg = seal_of(&e, Mode::Reflection, Some(PASS));
            assert_eq!(
                crate::unseal(&sg, Some(PASS)).unwrap(),
                e.data,
                "{}",
                e.label
            );
            assert!(
                crate::unseal(&sg, Some("wrong-passphrase")).is_err(),
                "{}",
                e.label
            );
            assert!(crate::unseal(&sg, None).is_err(), "{}", e.label);
        }
    }
}

/// Every damaged copy of every edge input keeps the verdict and the repair in step.
#[test]
fn repair_verdict_agrees_with_mend_on_every_edge_input() {
    let mut failures = Vec::new();
    for e in edge::corpus() {
        for mode in [Mode::Glyph, Mode::Reflection, Mode::Seal] {
            let sg = seal_of(&e, mode, None);
            for (name, hurt) in damage_cases(&sg, 0xD00D ^ e.data.len() as u64) {
                if let Err(why) = verdict_matches_repair(&hurt, &e.data, None) {
                    failures.push(format!("{} {mode:?} {name}: {why}", e.label));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} verdict(s) disagree with mend:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Damage inside the repair capacity is repaired, for every edge input.
#[test]
fn damage_within_capacity_is_repaired_for_every_edge_input() {
    let mut failures = Vec::new();
    for e in edge::corpus() {
        for mode in [Mode::Reflection, Mode::Seal] {
            let sg = seal_of(&e, mode, None);
            let (h, _, _) = locate_header(&sg).unwrap();
            let first: Vec<usize> = (0..(h.n - h.k) as usize).collect();
            for (name, hurt) in [
                ("crc-trailers-all", edge::flip_crc_trailers(&sg)),
                ("wipe-spare", edge::wipe_shards(&sg, &first)),
                ("bitflip-spare", edge::flip_body_bits(&sg, &first, 5)),
            ] {
                if !recovers(&hurt, &e.data, None) {
                    failures.push(format!("{} {mode:?} {name}", e.label));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "not repaired:\n{}",
        failures.join("\n")
    );
}

/// Tamper fails closed: a flipped bit, a cut-off tail, or the wrong key gives an error or
/// the original bytes, never different bytes. Plain and encrypted.
#[test]
fn tamper_and_truncation_fail_closed() {
    let cases: Vec<(Edge, Option<&str>)> = [0usize, 1, 16, 17, 100, 257]
        .into_iter()
        .flat_map(|len| {
            [None, Some(PASS)].into_iter().map(move |pass| {
                (
                    Edge {
                        label: format!("Random-{len}-{}", pass.map_or("plain", |_| "enc")),
                        data: edge::bytes(Fill::Random, len, 21),
                    },
                    pass,
                )
            })
        })
        .collect();
    for (e, pass) in cases {
        let sg = seal_of(&e, Mode::Reflection, pass);
        let step = (sg.len() / 48).max(1);
        let never_wrong = |what: &str, bytes: &[u8]| {
            if let Ok(p) = crate::unseal(bytes, pass) {
                assert_eq!(
                    p, e.data,
                    "{}: {what}: unseal returned different bytes",
                    e.label
                );
            }
            if let Ok((healed, _)) = crate::mend_bytes_ex(bytes, true) {
                if let Ok(p) = crate::unseal(&healed, pass) {
                    assert_eq!(
                        p, e.data,
                        "{}: {what}: mend produced different bytes",
                        e.label
                    );
                }
            }
        };
        for pos in (0..sg.len()).step_by(step) {
            for bit in [0u8, 7] {
                let mut t = sg.clone();
                t[pos] ^= 1 << bit;
                never_wrong(&format!("flip byte {pos} bit {bit}"), &t);
            }
        }
        for cut in (0..sg.len()).step_by(step).chain([sg.len() - 1]) {
            never_wrong(&format!("truncate to {cut}"), &sg[..cut]);
        }
        let mut grown = sg.clone();
        grown.extend_from_slice(&edge::bytes(Fill::Random, 33, 4));
        never_wrong("trailing junk", &grown);
    }
}

/// One input at one shard count: round trip, healthy when intact, and the verdict agrees
/// with `mend` for every damage pattern. Problems are appended to `failures`.
fn sweep_one(
    data: &[u8],
    tag: &str,
    mode: Mode,
    pass: Option<&str>,
    shards: Option<u8>,
    failures: &mut Vec<String>,
) {
    let sg = seal_shards(data, mode, pass, shards);
    if crate::unseal(&sg, pass).ok().as_deref() != Some(data) {
        failures.push(format!("{tag}: round trip failed"));
        return;
    }
    let c = assess_seal(&sg, MendMode::Deep, &mut ProbeBudget::with_secs(60));
    if c != Condition::Healthy {
        failures.push(format!("{tag}: intact seal reads as {c:?}"));
    }
    for (name, hurt) in damage_cases(&sg, data.len() as u64) {
        if let Err(why) = verdict_matches_repair(&hurt, data, pass) {
            failures.push(format!("{tag} {name}: {why}"));
        }
    }
}

/// Sizes on and around the points where padding shards appear: tiny, the block size, and a
/// few KiB (4159 and 4160 random bytes at Reflection `--shards 88` leave a shard of pure zero
/// padding; 4080 does too once encrypted).
const SWEEP_SIZES: [usize; 7] = [0, 1, 17, 89, 4082, 4160, 4161];

/// Shard counts that matter, as `(mode, --shards, sizes)`: low counts get every size and both
/// fills; high counts (`k` past the 64-byte shard length at a few KiB: Reflection 88 gives
/// `k = 66`) get only the sizes that leave zero padding, because deep repair at high shard
/// counts costs about 40 seconds per input and gigabytes of memory.
/// One sweep entry: mode, `--shards`, sizes, fills.
type SweepEntry = (Mode, Option<u8>, Vec<usize>, Vec<Fill>);

fn sweep_params() -> Vec<SweepEntry> {
    let all = SWEEP_SIZES.to_vec();
    let both = vec![Fill::Zeros, Fill::Random];
    vec![
        (Mode::Reflection, None, all.clone(), both.clone()),
        (Mode::Reflection, Some(16), all.clone(), both.clone()),
        (Mode::Seal, Some(24), all.clone(), both.clone()),
        (Mode::Glyph, Some(24), all, both),
        (
            Mode::Reflection,
            Some(44),
            vec![89, 4160],
            vec![Fill::Random],
        ),
        (
            Mode::Reflection,
            Some(88),
            vec![4159, 4160],
            vec![Fill::Random],
        ),
    ]
}

/// Parameter ranges, not only the defaults. Zero padding sits beside real data at some of
/// these sizes, so a "looks blank" rule is tried against it. The intact seal is healthy, it
/// round-trips, and the verdict agrees with `mend` for every damage pattern.
#[test]
fn verdict_agrees_with_mend_across_shard_counts_and_sizes() {
    let mut failures = Vec::new();
    for (mode, shards, sizes, fills) in sweep_params() {
        for fill in fills {
            for &len in &sizes {
                let data = edge::bytes(fill, len, 5);
                let tag = format!("{fill:?}-{len} {mode:?} shards={shards:?} plain");
                sweep_one(&data, &tag, mode, None, shards, &mut failures);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} problem(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The same with a passphrase (padding is added after encryption, so it stays zero beside
/// ciphertext). One combination: it pays the key-derivation cost many times.
#[test]
fn encrypted_verdict_agrees_with_mend_at_high_shard_counts() {
    let mut failures = Vec::new();
    let data = edge::bytes(Fill::Random, 4080, 5);
    let tag = "Random-4080 Reflection shards=Some(88) encrypted";
    sweep_one(
        &data,
        tag,
        Mode::Reflection,
        Some(PASS),
        Some(88),
        &mut failures,
    );
    assert!(
        failures.is_empty(),
        "{} problem(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Sizes at the piece floor, 1 MiB, and 4 MiB (one byte either side): round trip and an
/// intact seal reads as healthy or, when the probe is skipped for size, not as damaged.
#[test]
fn large_boundary_inputs_round_trip() {
    for e in edge::large_corpus() {
        let sg = seal_of(&e, Mode::Reflection, None);
        assert_eq!(crate::unseal(&sg, None).unwrap(), e.data, "{}", e.label);
        let c = assess_seal(&sg, MendMode::Deep, &mut ProbeBudget::with_secs(60));
        assert_eq!(c, Condition::Healthy, "{}: intact seal", e.label);
    }
}

/// The repair rules at the sizes around 1 MiB, with every CRC trailer damaged.
#[test]
fn crc_damage_at_one_mib_keeps_verdict_and_repair_in_step() {
    for len in [(1usize << 20) - 1, 1 << 20, (1 << 20) + 1] {
        for fill in [Fill::Zeros, Fill::Random] {
            let data = edge::bytes(fill, len, 77);
            let sg = crate::seal(&data, Mode::Reflection, None, "edge.bin", false).unwrap();
            let hurt = edge::flip_crc_trailers(&sg);
            if let Err(why) = verdict_matches_repair(&hurt, &data, None) {
                panic!("{fill:?}-{len}: {why}");
            }
        }
    }
}

fn fill_strategy() -> impl Strategy<Value = Fill> {
    prop::sample::select(Fill::ALL.to_vec())
}

fn mode_strategy() -> impl Strategy<Value = Mode> {
    prop::sample::select(vec![Mode::Glyph, Mode::Reflection, Mode::Seal])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Any input and any of the damage patterns: the verdict agrees with `mend`.
    #[test]
    fn verdict_agrees_with_mend_for_generated_inputs(
        len in prop_oneof![0usize..40, 40usize..600, 600usize..2500],
        fill in fill_strategy(),
        mode in mode_strategy(),
        shards in prop_oneof![Just(None), (16u8..=100).prop_map(Some)],
        encrypt in prop::bool::weighted(0.1),
        seed in any::<u64>(),
    ) {
        let data = edge::bytes(fill, len, seed);
        let pass = encrypt.then_some(PASS);
        let sg = seal_shards(&data, mode, pass, shards);
        prop_assert_eq!(crate::unseal(&sg, pass).unwrap(), data.clone());
        for (name, hurt) in damage_cases(&sg, seed) {
            if let Err(why) = verdict_matches_repair(&hurt, &data, pass) {
                prop_assert!(false, "{} {:?} shards {:?} enc {} {}: {}", len, mode, shards, encrypt, name, why);
            }
        }
    }

    /// Flipping any bits anywhere never makes `unseal` return different bytes.
    #[test]
    fn flipped_bits_never_give_different_bytes(
        len in 0usize..2000,
        fill in fill_strategy(),
        flips in prop::collection::vec((any::<prop::sample::Index>(), 0u8..8), 1..6),
        seed in any::<u64>(),
    ) {
        let data = edge::bytes(fill, len, seed);
        let sg = crate::seal(&data, Mode::Reflection, None, "edge.bin", false).unwrap();
        let mut t = sg.clone();
        for (idx, bit) in flips {
            t[idx.index(sg.len())] ^= 1 << bit;
        }
        if let Ok(p) = crate::unseal(&t, None) {
            prop_assert_eq!(p, data);
        }
    }
}

/// Recovery drills on the shared small corpus: a healthy seal passes and leaves
/// the archive bytes unchanged; a truncated or bit-flipped copy fails closed.
#[test]
fn drill_corpus_pass_and_damage_fail_closed() {
    let dir = crate::test_tmp::scratch("drill-edge");
    let sizes = [0usize, 1, 15, 16, 17, 64];
    for &len in &sizes {
        for fill in [Fill::Zeros, Fill::Random] {
            let data = edge::bytes(fill, len, 0xD211 ^ len as u64);
            let sg = crate::seal(&data, Mode::Reflection, None, "edge.bin", false).unwrap();
            let path = dir.join(format!("ok-{fill:?}-{len}.sg1"));
            std::fs::write(&path, &sg).unwrap();
            let before = sg.clone();
            let r = crate::drill::drill_path(&path, &crate::drill::DrillOpts::default());
            assert!(r.ok, "{fill:?} {len}: {:?}", r.error);
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert!(r.scratch_cleaned);

            if sg.len() > 8 {
                let mut cut = sg.clone();
                cut.truncate(sg.len() / 2);
                let cpath = dir.join(format!("cut-{fill:?}-{len}.sg1"));
                std::fs::write(&cpath, &cut).unwrap();
                let r = crate::drill::drill_path(&cpath, &crate::drill::DrillOpts::default());
                assert!(!r.ok, "truncated {fill:?} {len} drilled as pass");
                assert_eq!(std::fs::read(&cpath).unwrap(), cut);

                let mut flipped = sg.clone();
                let mid = flipped.len() / 2;
                flipped[mid] ^= 1;
                let fpath = dir.join(format!("flip-{fill:?}-{len}.sg1"));
                std::fs::write(&fpath, &flipped).unwrap();
                let r = crate::drill::drill_path(&fpath, &crate::drill::DrillOpts::default());
                // A flip that mend/unseal still opens as-is is allowed to pass; a
                // drill that reports PASS must leave the damaged bytes unchanged
                // and must not invent a different payload. A FAIL must also leave
                // the input unchanged.
                assert_eq!(std::fs::read(&fpath).unwrap(), flipped);
                if r.ok {
                    assert!(r.scratch_cleaned);
                }
            }
        }
    }
}
