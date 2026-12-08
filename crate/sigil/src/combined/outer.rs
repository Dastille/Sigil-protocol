//! The outer code: long Reed–Solomon erasure coding over GF(2^16) with `reed-solomon-simd`
//! (a Rust port of Leopard-RS: S.-J. Lin, T. Y. Al-Naffouri, Y. S. Han, W.-H. Chung,
//! "Novel Polynomial Basis and Its Application to Reed–Solomon Erasure Codes", IEEE Trans.
//! Inf. Theory 62(11), 2016). One word has up to 32,768 data shards, so the number of lost
//! blocks per word varies far less than in a 255-symbol code over GF(2^8).

use crate::{Error, Result};
use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};

fn rs_err(e: reed_solomon_simd::Error) -> Error {
    Error::Msg(format!("combined repair: outer code: {e}"))
}

/// Parity shards for `data` (each `shard` bytes); returns `rec · shard` bytes in order.
pub(crate) fn encode(data: &[&[u8]], rec: usize, shard: usize) -> Result<Vec<u8>> {
    let mut enc = ReedSolomonEncoder::new(data.len(), rec, shard).map_err(rs_err)?;
    for d in data {
        enc.add_original_shard(d).map_err(rs_err)?;
    }
    let res = enc.encode().map_err(rs_err)?;
    let mut out = Vec::with_capacity(rec * shard);
    for p in res.recovery_iter() {
        out.extend_from_slice(p);
    }
    if out.len() != rec * shard {
        return Err(Error::Msg(
            "combined repair: outer code returned the wrong parity size".into(),
        ));
    }
    Ok(out)
}

/// Fill the lost data shards of one word in place. `data[i]` / `parity[j]` are the shard
/// bytes; `lost_data[i]` / `lost_parity[j]` say which are erasures. Fails when more shards
/// are lost than the word has parity.
pub(crate) fn restore(
    data: &mut [Vec<u8>],
    lost_data: &[bool],
    parity: &[Vec<u8>],
    lost_parity: &[bool],
    shard: usize,
) -> Result<()> {
    let missing = lost_data.iter().filter(|l| **l).count();
    if missing == 0 {
        return Ok(());
    }
    let have_parity = lost_parity.iter().filter(|l| !**l).count();
    if have_parity < missing {
        return Err(Error::Msg(format!(
            "combined repair: {missing} blocks of one code word lost, only {have_parity} parity blocks left"
        )));
    }
    let mut dec = ReedSolomonDecoder::new(data.len(), parity.len(), shard).map_err(rs_err)?;
    for (i, d) in data.iter().enumerate() {
        if !lost_data[i] {
            dec.add_original_shard(i, d).map_err(rs_err)?;
        }
    }
    for (j, p) in parity.iter().enumerate() {
        if !lost_parity[j] {
            dec.add_recovery_shard(j, p).map_err(rs_err)?;
        }
    }
    let res = dec.decode().map_err(rs_err)?;
    let mut filled = 0usize;
    for (i, bytes) in res.restored_original_iter() {
        if let Some(d) = data.get_mut(i).filter(|_| lost_data[i]) {
            d.copy_from_slice(bytes);
            filled += 1;
        }
    }
    if filled != missing {
        return Err(Error::Msg(
            "combined repair: outer code did not restore every lost block".into(),
        ));
    }
    Ok(())
}
