#![no_main]
//! Classic seal / Reflection parse and hard-mend paths.
//! Soft mend is deliberately not called here: it is already time-capped, but
//! the same search is much slower under AddressSanitizer and is not needed
//! to exercise the header, shard, and hard-mend parsers.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sigil::read_header(data);
    if let Ok((h, prefix, _)) = sigil::locate_header(data) {
        let _ = sigil::fuzz_api::gather_live_shards(data, &h, prefix);
    }
    let _ = sigil::verify(data);
    let _ = sigil::unseal(data, None);
    let _ = sigil::mend_bytes(data);
});
