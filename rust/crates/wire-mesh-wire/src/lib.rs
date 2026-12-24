//! `wire-mesh-wire` — the CDDL model and canonical CBOR codec for the
//! wire-mesh protocol, the Rust analogue of the TypeScript core's
//! generated layer plus its cbor2 encode/decode.
//!
//! One hand-written struct or enum per CDDL rule family (there is no
//! CDDL-to-Rust generator; the frozen vectors in `conformance/` are
//! matched against both the grammar in `conformance/spec` and these types,
//! so neither can drift from the other). Every type implements `minicbor` `Encode`/`Decode` with:
//!
//! - **CDE by construction** — map keys are written in RFC 8949 4.2.1
//!   order (encoded length first, then bytewise), integer heads are
//!   minimal-length, lengths are always definite. Open maps go through
//!   [`value::CanonicalMap`], closed-key structs through encode statements
//!   whose order is pinned by tests, and mixed typed-plus-tail maps
//!   through [`value::CdeMapBuilder`].
//! - **Strict decode** — unknown keys, wrong arity, indefinite lengths,
//!   floats, tags, duplicate keys, unsorted keys, non-minimal heads,
//!   non-32-byte device-ids, bad enum literals, and trailing bytes are
//!   all rejected, so non-canonical
//!   input cannot decode only to re-encode differently.
//!
//! The crate is `alloc`-only with no async, crypto, or serde dependencies:
//! the codec layer stays portable to embedded and WASM targets, and any
//! crypto lives behind `wire-mesh-core`'s `Identity` port.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod bulk;
pub mod data;
pub mod discovery;
pub mod error;
pub mod exec;
pub mod frame;
pub mod handshake;
pub mod identity;
pub mod introspection;
mod items;
pub mod management;
pub(crate) mod open_tail;
pub mod room;
pub mod room_params;
pub mod secure_channel;
pub mod streaming;
pub mod strict;
pub mod threshold;
pub mod tokens;
pub mod transport;
pub mod value;
pub mod webrtc;

pub use error::{DecodeError, EncodeError};
pub use frame::{Frame, ValidationError};
pub use items::{check_item_count, ANY_ITEMS_MESSAGE_BYTES};
pub use open_tail::Extra;

use minicbor::Decoder;

/// Decode a frame from a complete byte string (strict, rejects trailing
/// bytes).
pub fn decode_frame(bytes: &[u8]) -> Result<Frame, DecodeError> {
    Frame::decode_bytes(bytes)
}

/// Why the bytes of one message are not a [`Frame`], told apart because a connection survives the second and not the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageFault {
    /// The bytes are not one canonical CBOR item, so nothing else from their sender can be trusted to be framed properly.
    Undecodable(DecodeError),
    /// The bytes are canonical CBOR that the schema does not describe, such as a frame a newer peer knows. A receiver drops it and carries on.
    NotInSchema(DecodeError),
}

/// Decodes the one frame a self-delimiting message carries, saying which kind of fault a refusal is.
///
/// # Errors
///
/// A [`MessageFault`] holding the first rule the bytes break.
pub fn decode_message(bytes: &[u8]) -> Result<Frame, MessageFault> {
    decode_frame(bytes).map_err(|error| {
        if items::is_one_canonical_item(bytes) {
            MessageFault::NotInSchema(error)
        } else {
            MessageFault::Undecodable(error)
        }
    })
}

/// Encode a frame to canonical CBOR bytes.
pub fn encode_frame(frame: &Frame) -> Vec<u8> {
    frame.encode_to_vec()
}

/// Encode a value with the crate's `()` encoding context, as the codec's
/// generic entry point for standalone structures (a COSE_Sign1, token
/// claims) rather than frames.
pub fn to_vec<T: minicbor::Encode<()>>(value: &T) -> Vec<u8> {
    minicbor::to_vec(value).unwrap_or_else(|_| unreachable!("Vec<u8> writes are infallible"))
}

/// Strictly decode a value of any wire type from a complete byte string.
pub fn decode_exact<'b, T: minicbor::Decode<'b, ()>>(bytes: &'b [u8]) -> Result<T, DecodeError> {
    check_item_count(bytes)?;
    let mut d = Decoder::new(bytes);
    let value = T::decode(&mut d, &mut ()).map_err(DecodeError::from_minicbor)?;
    if d.position() != bytes.len() {
        return Err(DecodeError::TrailingBytes {
            consumed: d.position(),
            total: bytes.len(),
        });
    }
    Ok(value)
}

/// Re-exported so downstream crates can implement `CdeKey` for their own
/// open-map key types without depending on minicbor directly.
pub use minicbor;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_points_round_trip() {
        let frame = Frame::Ping(crate::transport::PingFrame);
        let bytes = encode_frame(&frame);
        assert_eq!(decode_frame(&bytes).expect("decode"), frame);
        assert!(decode_frame(&{
            let mut with_trailer = bytes.clone();
            with_trailer.extend_from_slice(&[0x00]);
            with_trailer
        })
        .is_err());
    }

    #[test]
    fn decode_exact_rejects_trailing() {
        let bytes = to_vec(&crate::identity::DeviceId([1; 32]));
        let mut with_trailer = bytes.clone();
        with_trailer.push(0x01);
        assert!(decode_exact::<crate::identity::DeviceId>(&bytes).is_ok());
        assert!(decode_exact::<crate::identity::DeviceId>(&with_trailer).is_err());
    }

    #[test]
    fn indefinite_length_map_rejected() {
        // 0xbf 0x64 "type" 0x64 "ping" 0xff — an indefinite-length ping.
        let bytes: Vec<u8> = [
            0xbfu8, 0x64, b't', b'y', b'p', b'e', 0x64, b'p', b'i', b'n', b'g', 0xff,
        ]
        .to_vec();
        assert!(decode_frame(&bytes).is_err());
    }

    fn classed(bytes: &[u8]) -> &'static str {
        match decode_message(bytes) {
            Ok(_) => "frame",
            Err(MessageFault::NotInSchema(_)) => "not in schema",
            Err(MessageFault::Undecodable(_)) => "undecodable",
        }
    }

    #[test]
    fn a_whole_item_no_wire_type_uses_is_only_outside_the_schema() {
        for whole in [
            &[0xf9, 0x3c, 0x00][..],
            &[0xfa, 0x47, 0xc3, 0x50, 0x00],
            &[0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a],
            &[0xc0, 0x60],
            &[0xd8, 0x20, 0x60],
            &[0xe0],
            &[0xf7],
            &[0xf8, 0xff],
            &[0x82, 0xf9, 0x3c, 0x00, 0x01],
        ] {
            assert_eq!(classed(whole), "not in schema", "{whole:02x?}");
        }
    }

    #[test]
    fn an_item_that_is_cut_short_is_undecodable() {
        for cut in [
            &[0xf9][..],
            &[0xf9, 0x3c],
            &[0xfa, 0x47, 0xc3, 0x50],
            &[0xfb, 0x3f, 0xf1],
            &[0xc0],
            &[0xd8],
            &[0xd8, 0x20],
            &[0xf8],
            &[0x82, 0xf9, 0x3c, 0x00],
        ] {
            assert_eq!(classed(cut), "undecodable", "{cut:02x?}");
        }
    }

    /// The head of an array of `count` items, in its nine-byte form when `count` needs it.
    fn array_of(count: u32, item: u8) -> Vec<u8> {
        let mut bytes = vec![0x9a];
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes.resize(bytes.len() + count as usize, item);
        bytes
    }

    #[test]
    fn a_message_of_too_many_items_for_its_size_is_refused() {
        // Nulls, empty arrays and empty byte strings: one byte each, and each a whole value once decoded.
        for item in [0xf6, 0x80, 0x40] {
            assert!(
                decode_exact::<value::CborValue>(&array_of(1 << 20, item)).is_err(),
                "{item:02x}"
            );
        }
    }
}
