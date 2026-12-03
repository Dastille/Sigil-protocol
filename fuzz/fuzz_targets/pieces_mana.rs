#![no_main]
//! In-memory piece / fountain parse and multi-copy mend. Directory gather
//! and scatter are skipped so the target never writes a tree of pieces.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mid = data.len() / 2;
    let (left, right) = data.split_at(mid);
    let _ = sigil::parse_report_for(left, &String::from_utf8_lossy(right));
    let _ = sigil::parse_report_for(data, "");
    if !left.is_empty() && !right.is_empty() {
        let _ = sigil::mend_copies(&[left, right]);
    }
    let _ = sigil::mend_bytes(data);
});
