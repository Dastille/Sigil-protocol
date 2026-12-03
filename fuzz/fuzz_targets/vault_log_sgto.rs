#![no_main]
//! Segment-log INDEX parsing and SGTO key-wrap header probes.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() >= 32 {
        let mut genesis = [0u8; 32];
        genesis.copy_from_slice(&data[..32]);
        let text = String::from_utf8_lossy(&data[32..]);
        let _ = sigil::seglog::parse_index(&text, &genesis);
    }

    let _ = sigil::fuzz_api::read_sgto_at(data, 0);
    let _ = sigil::fuzz_api::sgto_lock_kinds(data);
    if data.len() >= 4 {
        let mut n = [0u8; 4];
        n.copy_from_slice(&data[..4]);
        let off = (u32::from_le_bytes(n) as usize) % data.len();
        if let Some(block) = sigil::fuzz_api::read_sgto_at(data, off) {
            let _ = sigil::fuzz_api::sgto_lock_kinds(block);
        }
    }
});
