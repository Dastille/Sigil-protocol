#![no_main]
//! Tome / folder-list parsers. Path-taking entry points run on a temp copy
//! of the input; nothing is unsealed or written back as a restored folder.

use libfuzzer_sys::fuzz_target;

fn with_temp(data: &[u8], f: impl FnOnce(&std::path::Path)) {
    let dir = std::env::temp_dir().join(format!("sigil-fuzz-tome-{}", std::process::id()));
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("input");
    if std::fs::write(&path, data).is_ok() {
        f(&path);
        let _ = std::fs::remove_file(&path);
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = sigil::fuzz_api::is_folder_list(data);
    let _ = sigil::fuzz_api::details_block_len(data);
    let count = if data.len() >= 4 {
        let mut n = [0u8; 4];
        n.copy_from_slice(&data[..4]);
        u32::from_le_bytes(n)
    } else {
        0
    };
    let _ = sigil::fuzz_api::parse_details_block(data, count);

    with_temp(data, |p| {
        let _ = sigil::is_dir_pack(p);
        let _ = sigil::is_plain_dir_pack(p);
        let _ = sigil::is_sealed_dir_pack(p);
        let _ = sigil::tome_version(p);
        let _ = sigil::damaged_tome_head(p);
        let _ = sigil::list_tome_contents(p);
        let _ = sigil::scry_dir(p);
    });
});
