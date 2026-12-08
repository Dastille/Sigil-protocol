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
fn verdict_matches_repair(hurt: &[u8], data: &[u8]) -> Result<(), String> {
    let c = assess_seal(hurt, MendMode::Deep, &mut ProbeBudget::with_secs(60));
    let ok = recovers(hurt, data, None);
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

/// The damage patterns used on a classic seal: name, damaged copy. Some stay within the
/// repair capacity (`n - k` shards), some go past it; the verdict rules hold for all.
fn damage_cases(sg: &[u8], seed: u64) -> Vec<(String, Vec<u8>)> {
    let Ok((h, _, _)) = locate_header(sg) else {
        return Vec::new();
    };
    let spare = (h.n - h.k) as usize;
    let first: Vec<usize> = (0..spare).collect();
    let past: Vec<usize> = (0..=spare).collect();
    let all: Vec<usize> = (0..h.n as usize).collect();
    vec![
        ("crc-trailers-all".into(), edge::flip_crc_trailers(sg)),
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
    ]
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
                if let Err(why) = verdict_matches_repair(&hurt, &e.data) {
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
            if let Err(why) = verdict_matches_repair(&hurt, &data) {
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
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Any input and any of the damage patterns: the verdict agrees with `mend`.
    #[test]
    fn verdict_agrees_with_mend_for_generated_inputs(
        len in prop_oneof![0usize..40, 40usize..600, 600usize..6000],
        fill in fill_strategy(),
        mode in mode_strategy(),
        seed in any::<u64>(),
    ) {
        let data = edge::bytes(fill, len, seed);
        let sg = crate::seal(&data, mode, None, "edge.bin", false).unwrap();
        prop_assert_eq!(crate::unseal(&sg, None).unwrap(), data.clone());
        for (name, hurt) in damage_cases(&sg, seed) {
            if let Err(why) = verdict_matches_repair(&hurt, &data) {
                prop_assert!(false, "{} {:?} {}: {}", len, mode, name, why);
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
