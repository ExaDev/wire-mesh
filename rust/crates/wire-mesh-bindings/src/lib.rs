#![allow(unsafe_code)]
//! Minimal pure-Rust C ABI bridge for CI `cbindgen` header emission.
//! Zero `.h` or `.c` source files are committed in git; `xtask emit-c-header`
//! generates `target/bindings/wire_mesh.h` from this crate during build/CI.

use wire_mesh_kernel::erasure::gf_mul_table;
use wire_mesh_kernel::frame::{BinaryFrameHeader, FRAME_HEADER_LEN, Opcode, PROTOCOL_VERSION};

/// Fixed 6-byte wire frame header representation exposed across C ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireMeshFrameHeader {
    pub version: u8,
    pub opcode: u8,
    pub body_len: u32,
}

/// Returns the binary protocol ABI version (`1`).
#[no_mangle]
pub extern "C" fn wire_mesh_abi_version() -> u32 {
    PROTOCOL_VERSION as u32
}

/// Encodes a binary frame header (`opcode` 0x01..=0x0B, `body_len`) into a 6-byte caller buffer.
/// Returns `0` on success, `-1` on null/invalid pointer or opcode.
///
/// # Safety
/// `out_ptr` must be valid for writes of at least `out_len` (`>= 6`) bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wire_mesh_encode_frame_header(
    opcode: u8,
    body_len: u32,
    out_ptr: *mut u8,
    out_len: usize,
) -> i32 {
    if out_ptr.is_null() || out_len < FRAME_HEADER_LEN {
        return -1;
    }
    let Ok(op) = Opcode::from_u8(opcode) else {
        return -2;
    };
    let hdr = BinaryFrameHeader::new(op, body_len).to_bytes();
    // Safety: verified `out_ptr` is non-null and `out_len >= FRAME_HEADER_LEN`.
    let dst = unsafe { core::slice::from_raw_parts_mut(out_ptr, FRAME_HEADER_LEN) };
    dst.copy_from_slice(&hdr);
    0
}

/// Decodes a 6-byte frame header from `in_ptr` into `out_hdr`.
/// Returns `0` on success or negative error code on invalid header/pointer.
///
/// # Safety
/// `in_ptr` must be valid for reads of at least `in_len` (`>= 6`) bytes and `out_hdr` must be a valid non-null aligned pointer.
#[no_mangle]
pub unsafe extern "C" fn wire_mesh_decode_frame_header(
    in_ptr: *const u8,
    in_len: usize,
    out_hdr: *mut WireMeshFrameHeader,
) -> i32 {
    if in_ptr.is_null() || out_hdr.is_null() || in_len < FRAME_HEADER_LEN {
        return -1;
    }
    // Safety: verified `in_ptr` non-null and `in_len >= FRAME_HEADER_LEN`.
    let slice = unsafe { core::slice::from_raw_parts(in_ptr, in_len) };
    let Ok(parsed) = BinaryFrameHeader::from_bytes(slice) else {
        return -2;
    };
    // Safety: verified `out_hdr` is non-null and aligned for `WireMeshFrameHeader`.
    unsafe {
        *out_hdr = WireMeshFrameHeader {
            version: parsed.version(),
            opcode: parsed.opcode as u8,
            body_len: parsed.body_len,
        };
    }
    0
}

/// GF(2^8) multiplication (`poly = 0x11d`) exposed cleanly over the C ABI.
#[no_mangle]
pub extern "C" fn wire_mesh_gf256_mul(a: u8, b: u8) -> u8 {
    gf_mul_table(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_encode_decode_header_and_gf256_work() {
        assert_eq!(wire_mesh_abi_version(), 1);
        let mut buf = [0u8; 6];
        let rc = unsafe { wire_mesh_encode_frame_header(0x0A, 128, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(rc, 0);

        let mut hdr = WireMeshFrameHeader {
            version: 0,
            opcode: 0,
            body_len: 0,
        };
        let rc2 = unsafe { wire_mesh_decode_frame_header(buf.as_ptr(), buf.len(), &mut hdr) };
        assert_eq!(rc2, 0);
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.opcode, 0x0A);
        assert_eq!(hdr.body_len, 128);
        assert_eq!(wire_mesh_gf256_mul(0x02, 0x80), 0x1d);
        assert_eq!(
            wire_mesh_gf256_mul(0x53, wire_mesh_kernel::erasure::gf_inv(0x53)),
            1
        );
    }
}
