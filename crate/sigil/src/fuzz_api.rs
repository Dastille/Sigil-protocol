//! Thin wrappers around `pub(crate)` parse and recover entry points for the
//! manual cargo-fuzz crate under `fuzz/`.
//!
//! This module is compiled only with `--features fuzzing`. That feature adds
//! no dependencies and is not turned on by CI, the 16-step gate, or a default
//! `cargo test` / `cargo build`.

use crate::details;
use crate::packhead;
use crate::Result;

/// Largest member count the details wrapper will pass through. The parser
/// already refuses an oversize block (`details::MAX_LEN`); this keeps a huge
/// `count` on a short buffer from becoming a long walk.
const MAX_DETAILS_COUNT: u32 = 1 << 20;

/// Rebuild a large-file pack layout from bytes, if the remaining structure is
/// enough. `Ok(true)` when a layout was recovered, `Ok(false)` when none was
/// found, `Err` when the already-capped guard scan hits its budget.
pub fn recover_work_pack(bytes: &[u8]) -> Result<bool> {
    Ok(packhead::recover_bytes_result(bytes)?.is_some())
}

/// Parse a leading file-details (SGMT) block, if present. The input is not
/// written back; this is a read-only probe.
pub fn parse_details_block(inner: &[u8], count: u32) -> Result<()> {
    let count = count.min(MAX_DETAILS_COUNT);
    let mut buf = inner.to_vec();
    details::split(&mut buf, count).map(|_| ())
}

/// Byte length of a leading details block, or `None` when `head` is too short
/// to say. `Some(0)` when there is no details magic.
pub fn details_block_len(head: &[u8]) -> Option<u64> {
    details::block_len(head)
}

/// True when `inner` looks like the plaintext of a recovered Tome body (a v1
/// folder list, optionally preceded by a file-details record).
pub fn is_folder_list(inner: &[u8]) -> bool {
    crate::tome_guard::is_folder_list(inner)
}

/// Length-prefixed SGTO block at `off`, if the magic and length check pass.
pub fn read_sgto_at(file: &[u8], off: usize) -> Option<&[u8]> {
    crate::keys::read_sgto_at(file, off)
}

/// Lock kinds recorded in an SGTO block, when the header parses.
pub fn sgto_lock_kinds(block: &[u8]) -> Option<(u32, bool)> {
    crate::keys::sgto_lock_kinds(block)
}

/// CRC-good shards at the offsets implied by `h` and `prefix`.
pub fn gather_live_shards(file: &[u8], h: &crate::Header, prefix: usize) -> Vec<Option<Vec<u8>>> {
    crate::header::gather_live_shards(file, h, prefix)
}
