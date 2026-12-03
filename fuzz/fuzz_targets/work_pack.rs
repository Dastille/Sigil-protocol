#![no_main]
//! Large-file pack layout recovery (already-capped guard scan, then facets).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sigil::fuzz_api::recover_work_pack(data);
});
