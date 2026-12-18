//! Pure-Rust Cauchy GF(2^8) systematic Reed-Solomon erasure coding (`poly = 0x11d`)
//! in strict `#![no_std]` + `alloc` with zero `unsafe` code.

use alloc::vec;
use alloc::vec::Vec;
use thiserror::Error;

/// Standard AES/Reed-Solomon primitive polynomial: x^8 + x^4 + x^3 + x^2 + 1 (`0x11d`).
const GF_POLY: u16 = 0x11d;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ErasureError {
    #[error("invalid parameters k={k}, m={m} (require k>=1, m>=1, k+m<=255)")]
    InvalidParams { k: usize, m: usize },
    #[error("shard count mismatch: expected {expected}, got {actual}")]
    ShardCountMismatch { expected: usize, actual: usize },
    #[error("shard length mismatch")]
    ShardLengthMismatch,
    #[error("insufficient shards for reconstruction: need {needed}, have {have}")]
    InsufficientShards { needed: usize, have: usize },
}

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

const GF: GfTables = {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= GF_POLY;
        }
        i += 1;
    }
    GfTables { exp, log }
};

/// Branchless table-based GF(2^8) multiplication.
#[inline]
pub fn gf_mul_table(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let idx = GF.log[a as usize] as usize + GF.log[b as usize] as usize;
    GF.exp[idx]
}

/// Reference Russian-peasant scalar GF(2^8) multiplication (for differential verification).
#[inline]
pub fn gf_mul_scalar(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (GF_POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    res
}

#[inline]
pub fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "cannot invert zero in GF(2^8)");
    let l = GF.log[a as usize] as usize;
    GF.exp[255 - l]
}

/// Build the `(k + m) x k` systematic Cauchy matrix:
/// top `k` rows = identity `I_k`; parity row `r` (`0..m`) col `c` (`0..k`) = `inv((k + r) ^ c)`.
fn build_cauchy_matrix(k: usize, m: usize) -> Vec<Vec<u8>> {
    let mut rows = Vec::with_capacity(k + m);
    for r in 0..k {
        let mut row = vec![0u8; k];
        row[r] = 1;
        rows.push(row);
    }
    for r in 0..m {
        let y = (k + r) as u8;
        let mut row = Vec::with_capacity(k);
        for c in 0..k {
            let x = c as u8;
            row.push(gf_inv(y ^ x));
        }
        rows.push(row);
    }
    rows
}

/// Invert a `k x k` GF(2^8) matrix using Gauss-Jordan elimination.
fn invert_matrix(mut mat: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let n = mat.len();
    let mut inv = vec![vec![0u8; n]; n];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }

    for col in 0..n {
        let pivot_row = (col..n)
            .find(|&r| mat[r][col] != 0)
            .expect("Cauchy submatrix is always invertible in GF(2^8)");
        if pivot_row != col {
            mat.swap(pivot_row, col);
            inv.swap(pivot_row, col);
        }
        let inv_piv = gf_inv(mat[col][col]);
        if inv_piv != 1 {
            for j in 0..n {
                mat[col][j] = gf_mul_table(mat[col][j], inv_piv);
                inv[col][j] = gf_mul_table(inv[col][j], inv_piv);
            }
        }
        for r in 0..n {
            if r != col && mat[r][col] != 0 {
                let factor = mat[r][col];
                for j in 0..n {
                    let sub_m = gf_mul_table(mat[col][j], factor);
                    let sub_i = gf_mul_table(inv[col][j], factor);
                    mat[r][j] ^= sub_m;
                    inv[r][j] ^= sub_i;
                }
            }
        }
    }
    inv
}

fn validate_encode_inputs(data: &[&[u8]], m: usize) -> Result<usize, ErasureError> {
    let k = data.len();
    if k == 0 || m == 0 || k + m > 255 {
        return Err(ErasureError::InvalidParams { k, m });
    }
    let shard_len = data[0].len();
    for s in data {
        if s.len() != shard_len {
            return Err(ErasureError::ShardLengthMismatch);
        }
    }
    Ok(shard_len)
}

/// Pure scalar reference systematic Cauchy RS encoder (diff-test reference).
pub fn encode_scalar(data: &[&[u8]], m: usize) -> Result<Vec<Vec<u8>>, ErasureError> {
    let shard_len = validate_encode_inputs(data, m)?;
    let k = data.len();
    let matrix = build_cauchy_matrix(k, m);
    let mut shards: Vec<Vec<u8>> = data.iter().map(|s| s.to_vec()).collect();
    for parity_row in &matrix[k..] {
        let mut p = vec![0u8; shard_len];
        for (c, &coeff) in parity_row.iter().enumerate() {
            for (idx, dst) in p.iter_mut().enumerate() {
                *dst ^= gf_mul_scalar(coeff, data[c][idx]);
            }
        }
        shards.push(p);
    }
    Ok(shards)
}

/// Fast table-driven systematic Cauchy RS encoder (`out_shards = k + m`).
pub fn encode_table(data: &[&[u8]], m: usize) -> Result<Vec<Vec<u8>>, ErasureError> {
    let shard_len = validate_encode_inputs(data, m)?;
    let k = data.len();
    let matrix = build_cauchy_matrix(k, m);
    let mut shards: Vec<Vec<u8>> = data.iter().map(|s| s.to_vec()).collect();
    for parity_row in &matrix[k..] {
        let mut p = vec![0u8; shard_len];
        for (c, &coeff) in parity_row.iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            if coeff == 1 {
                for (dst, &src) in p.iter_mut().zip(data[c].iter()) {
                    *dst ^= src;
                }
                continue;
            }
            let log_coeff = GF.log[coeff as usize] as usize;
            let src = data[c];
            let mut i = 0;
            while i + 4 <= shard_len {
                for off in 0..4 {
                    let b = src[i + off];
                    if b != 0 {
                        p[i + off] ^= GF.exp[log_coeff + GF.log[b as usize] as usize];
                    }
                }
                i += 4;
            }
            while i < shard_len {
                let b = src[i];
                if b != 0 {
                    p[i] ^= GF.exp[log_coeff + GF.log[b as usize] as usize];
                }
                i += 1;
            }
        }
        shards.push(p);
    }
    Ok(shards)
}

/// Reconstruct all `k + m` shards from any subset containing at least `k` intact shards.
pub fn reconstruct(
    k: usize,
    m: usize,
    shards: &[Option<Vec<u8>>],
) -> Result<Vec<Vec<u8>>, ErasureError> {
    if k == 0 || m == 0 || k + m > 255 {
        return Err(ErasureError::InvalidParams { k, m });
    }
    if shards.len() != k + m {
        return Err(ErasureError::ShardCountMismatch {
            expected: k + m,
            actual: shards.len(),
        });
    }

    let mut present: Vec<(usize, &[u8])> = Vec::new();
    let mut shard_len: Option<usize> = None;
    for (idx, opt) in shards.iter().enumerate() {
        if let Some(buf) = opt {
            match shard_len {
                None => shard_len = Some(buf.len()),
                Some(len) if len != buf.len() => return Err(ErasureError::ShardLengthMismatch),
                _ => {}
            }
            if present.len() < k {
                present.push((idx, buf.as_slice()));
            }
        }
    }

    if present.len() < k {
        return Err(ErasureError::InsufficientShards {
            needed: k,
            have: present.len(),
        });
    }
    let shard_len = shard_len.unwrap_or(0);

    // Fast path: all k systematic data shards already intact.
    let all_data_present = present
        .iter()
        .take(k)
        .enumerate()
        .all(|(i, (idx, _))| *idx == i);
    if all_data_present {
        let refs: Vec<&[u8]> = present.iter().map(|(_, s)| *s).collect();
        return encode_table(&refs, m);
    }

    let matrix = build_cauchy_matrix(k, m);
    let sub: Vec<Vec<u8>> = present
        .iter()
        .map(|(idx, _)| matrix[*idx].clone())
        .collect();
    let inv = invert_matrix(sub);

    let mut data_shards = vec![vec![0u8; shard_len]; k];
    for r in 0..k {
        for c in 0..k {
            let coeff = inv[r][c];
            if coeff == 0 {
                continue;
            }
            let src = present[c].1;
            let dst = &mut data_shards[r];
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d ^= gf_mul_table(coeff, s);
            }
        }
    }

    let refs: Vec<&[u8]> = data_shards.iter().map(Vec::as_slice).collect();
    encode_table(&refs, m)
}
