//! Single-pass fixed binary framing (`0x01`–`0x0B` across 7 logical primitives).
//!
//! Wire envelope: `[ver_flags: u8, kind: u8, len: u32 (big-endian), body: [u8; len]]`.
//! Eliminates two-pass CBOR scanning on outer transport frames while keeping
//! typed bodies strongly validated on decode.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cose::{CoseAlg, PublicKey};

/// Current fixed-binary protocol version packed into high nibble of `ver_flags`.
pub const PROTOCOL_VERSION: u8 = 1;
/// Size of fixed header prefix in bytes (`ver_flags + kind + len_u32_be`).
pub const FRAME_HEADER_LEN: usize = 6;
/// Safety cap on body size (`16 MiB`) preventing single-frame allocation amplification.
pub const MAX_FRAME_BODY_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FrameError {
    #[error("truncated frame header (need 6 bytes, got {0})")]
    TruncatedHeader(usize),
    #[error("truncated frame body (need {expected} bytes, got {actual})")]
    TruncatedBody { expected: usize, actual: usize },
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown wire opcode 0x{0:02x}")]
    UnknownOpcode(u8),
    #[error("frame length {0} exceeds maximum {MAX_FRAME_BODY_LEN}")]
    BodyTooLarge(usize),
    #[error("trailing bytes in binary frame body")]
    TrailingBytes,
    #[error("invalid UTF-8 string in binary field")]
    InvalidUtf8,
    #[error("invalid cipher suite id {0}")]
    UnknownCipherSuite(u8),
    #[error("invalid sub-frame discriminant {0}")]
    UnknownSubFrame(u8),
}

/// The 11 frozen binary wire opcodes (`0x01`–`0x0B`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Opcode {
    Hello = 0x01,
    Ping = 0x02,
    Pong = 0x03,
    Close = 0x04,
    Relay = 0x05,
    Gossip = 0x06,
    StreamOpen = 0x07,
    StreamData = 0x08,
    StreamCredit = 0x09,
    StreamResume = 0x0A,
    StreamClose = 0x0B,
}

impl Opcode {
    pub fn from_u8(val: u8) -> Result<Self, FrameError> {
        match val {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::Ping),
            0x03 => Ok(Self::Pong),
            0x04 => Ok(Self::Close),
            0x05 => Ok(Self::Relay),
            0x06 => Ok(Self::Gossip),
            0x07 => Ok(Self::StreamOpen),
            0x08 => Ok(Self::StreamData),
            0x09 => Ok(Self::StreamCredit),
            0x0A => Ok(Self::StreamResume),
            0x0B => Ok(Self::StreamClose),
            other => Err(FrameError::UnknownOpcode(other)),
        }
    }
}

/// The authenticated encryption a stream may run on, always under keys from the X25519 and ML-KEM-768 hybrid. The TLS handshake below the frames settles on one, and `HELLO` says which a peer accepts.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CipherSuite {
    X25519MlKem768ChaCha20Poly1305 = 1,
    X25519MlKem768Aes256Gcm = 2,
}

impl CipherSuite {
    pub fn from_u8(v: u8) -> Result<Self, FrameError> {
        match v {
            1 => Ok(Self::X25519MlKem768ChaCha20Poly1305),
            2 => Ok(Self::X25519MlKem768Aes256Gcm),
            other => Err(FrameError::UnknownCipherSuite(other)),
        }
    }
}

/// What a peer's `HELLO` settles for the connection it came on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    /// The newest protocol version both ends speak.
    pub version: u8,
    cipher_suites: Vec<CipherSuite>,
    capabilities_bits: u32,
}

impl Greeting {
    /// Takes the `version`, `cipher_suites` and `capabilities_bits` a peer sent. Fails for version `0`, which no release speaks.
    pub fn from_peer(
        version: u8,
        cipher_suites: Vec<CipherSuite>,
        capabilities_bits: u32,
    ) -> Result<Self, FrameError> {
        if version == 0 {
            return Err(FrameError::UnsupportedVersion(version));
        }
        Ok(Self {
            version: version.min(PROTOCOL_VERSION),
            cipher_suites,
            capabilities_bits,
        })
    }

    /// Whether the peer accepts a stream encrypted with `suite`. One that lists none accepts any.
    pub fn accepts(&self, suite: CipherSuite) -> bool {
        self.cipher_suites.is_empty() || self.cipher_suites.contains(&suite)
    }

    /// Whether the peer announced that it verifies `algorithm`. Bits that stand for no algorithm known here change nothing.
    pub fn verifies(&self, algorithm: CoseAlg) -> bool {
        self.capabilities_bits & algorithm.capability_bit() != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelaySubFrame {
    Offer {
        relay_id: [u8; 32],
        region: String,
        ttl_ms: u32,
    },
    Connect {
        target_peer: [u8; 32],
        region: String,
        cap_cose1_cbor: Vec<u8>,
    },
    Data {
        circuit_id: [u8; 16],
        ciphertext: Vec<u8>,
    },
    Inbound {
        from_peer: [u8; 32],
        circuit_id: [u8; 16],
        ciphertext: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GossipSubFrame {
    Advert {
        signed_advert_cbor: Vec<u8>,
    },
    Revoke {
        signed_revocation_cbor: Vec<u8>,
    },
    Election {
        term: u64,
        candidate_epoch: u64,
        candidate_id: [u8; 32],
    },
    PunchCandidate {
        addr_text: String,
        observed_addr: Option<String>,
        epoch: u64,
    },
}

/// Strongly-typed body associated with each of the `11` fixed binary opcodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FramePayload {
    Hello {
        version: u8,
        cipher_suites: Vec<CipherSuite>,
        capabilities_bits: u32,
        node_id: [u8; 32],
        region: String,
    },
    Ping {
        nonce: u64,
        sent_ms: u64,
    },
    Pong {
        nonce: u64,
        echoed_ms: u64,
    },
    Close {
        code: u16,
        reason: String,
    },
    Relay(RelaySubFrame),
    Gossip(GossipSubFrame),
    StreamOpen {
        stream_id: [u8; 16],
        qos_class: u8,
        domain_id: String,
        cap_cose1_cbor: Vec<u8>,
        traceparent: Option<String>,
    },
    StreamData {
        stream_id: [u8; 16],
        seq: u64,
        digest: Option<[u8; 32]>,
        payload: Vec<u8>,
    },
    StreamCredit {
        stream_id: [u8; 16],
        ack_seq: u64,
        credit_bytes: u32,
    },
    StreamResume {
        stream_id: [u8; 16],
        resume_mac: [u8; 32],
        ack_seq: u64,
    },
    StreamClose {
        stream_id: [u8; 16],
        code: u16,
    },
}

/// Outer wire header + slice view / owned frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryFrameHeader {
    pub ver_flags: u8,
    pub opcode: Opcode,
    pub body_len: u32,
}

impl BinaryFrameHeader {
    #[inline]
    pub const fn new(opcode: Opcode, body_len: u32) -> Self {
        Self {
            ver_flags: PROTOCOL_VERSION << 4,
            opcode,
            body_len,
        }
    }

    #[inline]
    pub const fn version(&self) -> u8 {
        self.ver_flags >> 4
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; FRAME_HEADER_LEN] {
        let len_be = self.body_len.to_be_bytes();
        [
            self.ver_flags,
            self.opcode as u8,
            len_be[0],
            len_be[1],
            len_be[2],
            len_be[3],
        ]
    }

    #[inline]
    pub fn from_bytes(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() < FRAME_HEADER_LEN {
            return Err(FrameError::TruncatedHeader(buf.len()));
        }
        let ver_flags = buf[0];
        let version = ver_flags >> 4;
        if version != PROTOCOL_VERSION {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let opcode = Opcode::from_u8(buf[1])?;
        let body_len = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        if body_len as usize > MAX_FRAME_BODY_LEN {
            return Err(FrameError::BodyTooLarge(body_len as usize));
        }
        Ok(Self {
            ver_flags,
            opcode,
            body_len,
        })
    }
}

impl FramePayload {
    /// The `HELLO` this release sends: the newest version it speaks and the signature algorithms it verifies.
    pub fn hello(node_id: [u8; 32], region: String, cipher_suites: Vec<CipherSuite>) -> Self {
        Self::Hello {
            version: PROTOCOL_VERSION,
            cipher_suites,
            capabilities_bits: PublicKey::capabilities_bits(),
            node_id,
            region,
        }
    }

    pub fn opcode(&self) -> Opcode {
        match self {
            Self::Hello { .. } => Opcode::Hello,
            Self::Ping { .. } => Opcode::Ping,
            Self::Pong { .. } => Opcode::Pong,
            Self::Close { .. } => Opcode::Close,
            Self::Relay(_) => Opcode::Relay,
            Self::Gossip(_) => Opcode::Gossip,
            Self::StreamOpen { .. } => Opcode::StreamOpen,
            Self::StreamData { .. } => Opcode::StreamData,
            Self::StreamCredit { .. } => Opcode::StreamCredit,
            Self::StreamResume { .. } => Opcode::StreamResume,
            Self::StreamClose { .. } => Opcode::StreamClose,
        }
    }

    /// The peer this frame says it comes from, if it says. A peer may only name itself, so a receiver compares this with the peer its connection authenticated. A signed advert names its peer inside its own encoding and is not covered here.
    pub fn named_sender(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Hello { node_id, .. } => Some(node_id),
            Self::Relay(RelaySubFrame::Offer { relay_id, .. }) => Some(relay_id),
            Self::Gossip(GossipSubFrame::Election { candidate_id, .. }) => Some(candidate_id),
            // These name a third party, not their sender.
            Self::Relay(
                RelaySubFrame::Connect { .. }
                | RelaySubFrame::Data { .. }
                | RelaySubFrame::Inbound { .. },
            ) => None,
            Self::Gossip(
                GossipSubFrame::Advert { .. }
                | GossipSubFrame::Revoke { .. }
                | GossipSubFrame::PunchCandidate { .. },
            )
            | Self::Ping { .. }
            | Self::Pong { .. }
            | Self::Close { .. }
            | Self::StreamOpen { .. }
            | Self::StreamData { .. }
            | Self::StreamCredit { .. }
            | Self::StreamResume { .. }
            | Self::StreamClose { .. } => None,
        }
    }

    /// The stream this frame acts on, if it acts on one.
    pub fn stream_id(&self) -> Option<&[u8; 16]> {
        match self {
            Self::StreamOpen { stream_id, .. }
            | Self::StreamData { stream_id, .. }
            | Self::StreamCredit { stream_id, .. }
            | Self::StreamResume { stream_id, .. }
            | Self::StreamClose { stream_id, .. } => Some(stream_id),
            Self::Hello { .. }
            | Self::Ping { .. }
            | Self::Pong { .. }
            | Self::Close { .. }
            | Self::Relay(_)
            | Self::Gossip(_) => None,
        }
    }

    /// Encode into complete wire frame `[ver_flags, kind, len_be32, body...]`.
    pub fn encode_frame(&self) -> Result<Vec<u8>, FrameError> {
        let mut body = Vec::new();
        match self {
            Self::Hello {
                version,
                cipher_suites,
                capabilities_bits,
                node_id,
                region,
            } => {
                body.push(*version);
                let cs_len = u8::try_from(cipher_suites.len())
                    .map_err(|_| FrameError::BodyTooLarge(cipher_suites.len()))?;
                body.push(cs_len);
                for cs in cipher_suites {
                    body.push(*cs as u8);
                }
                body.extend_from_slice(&capabilities_bits.to_be_bytes());
                body.extend_from_slice(node_id);
                put_str(&mut body, region)?;
            }
            Self::Ping { nonce, sent_ms } => {
                body.extend_from_slice(&nonce.to_be_bytes());
                body.extend_from_slice(&sent_ms.to_be_bytes());
            }
            Self::Pong { nonce, echoed_ms } => {
                body.extend_from_slice(&nonce.to_be_bytes());
                body.extend_from_slice(&echoed_ms.to_be_bytes());
            }
            Self::Close { code, reason } => {
                body.extend_from_slice(&code.to_be_bytes());
                put_str(&mut body, reason)?;
            }
            Self::Relay(sub) => match sub {
                RelaySubFrame::Offer {
                    relay_id,
                    region,
                    ttl_ms,
                } => {
                    body.push(1);
                    body.extend_from_slice(relay_id);
                    put_str(&mut body, region)?;
                    body.extend_from_slice(&ttl_ms.to_be_bytes());
                }
                RelaySubFrame::Connect {
                    target_peer,
                    region,
                    cap_cose1_cbor,
                } => {
                    body.push(2);
                    body.extend_from_slice(target_peer);
                    put_str(&mut body, region)?;
                    put_bytes(&mut body, cap_cose1_cbor)?;
                }
                RelaySubFrame::Data {
                    circuit_id,
                    ciphertext,
                } => {
                    body.push(3);
                    body.extend_from_slice(circuit_id);
                    put_bytes(&mut body, ciphertext)?;
                }
                RelaySubFrame::Inbound {
                    from_peer,
                    circuit_id,
                    ciphertext,
                } => {
                    body.push(4);
                    body.extend_from_slice(from_peer);
                    body.extend_from_slice(circuit_id);
                    put_bytes(&mut body, ciphertext)?;
                }
            },
            Self::Gossip(sub) => match sub {
                GossipSubFrame::Advert { signed_advert_cbor } => {
                    body.push(1);
                    put_bytes(&mut body, signed_advert_cbor)?;
                }
                GossipSubFrame::Revoke {
                    signed_revocation_cbor,
                } => {
                    body.push(2);
                    put_bytes(&mut body, signed_revocation_cbor)?;
                }
                GossipSubFrame::Election {
                    term,
                    candidate_epoch,
                    candidate_id,
                } => {
                    body.push(3);
                    body.extend_from_slice(&term.to_be_bytes());
                    body.extend_from_slice(&candidate_epoch.to_be_bytes());
                    body.extend_from_slice(candidate_id);
                }
                GossipSubFrame::PunchCandidate {
                    addr_text,
                    observed_addr,
                    epoch,
                } => {
                    body.push(4);
                    put_str(&mut body, addr_text)?;
                    match observed_addr {
                        Some(obs) => {
                            body.push(1);
                            put_str(&mut body, obs)?;
                        }
                        None => body.push(0),
                    }
                    body.extend_from_slice(&epoch.to_be_bytes());
                }
            },
            Self::StreamOpen {
                stream_id,
                qos_class,
                domain_id,
                cap_cose1_cbor,
                traceparent,
            } => {
                body.extend_from_slice(stream_id);
                body.push(*qos_class);
                put_str(&mut body, domain_id)?;
                put_bytes(&mut body, cap_cose1_cbor)?;
                match traceparent {
                    Some(tp) => {
                        body.push(1);
                        put_str(&mut body, tp)?;
                    }
                    None => body.push(0),
                }
            }
            Self::StreamData {
                stream_id,
                seq,
                digest,
                payload,
            } => {
                body.extend_from_slice(stream_id);
                body.extend_from_slice(&seq.to_be_bytes());
                match digest {
                    Some(d) => {
                        body.push(1);
                        body.extend_from_slice(d);
                    }
                    None => body.push(0),
                }
                put_bytes(&mut body, payload)?;
            }
            Self::StreamCredit {
                stream_id,
                ack_seq,
                credit_bytes,
            } => {
                body.extend_from_slice(stream_id);
                body.extend_from_slice(&ack_seq.to_be_bytes());
                body.extend_from_slice(&credit_bytes.to_be_bytes());
            }
            Self::StreamResume {
                stream_id,
                resume_mac,
                ack_seq,
            } => {
                body.extend_from_slice(stream_id);
                body.extend_from_slice(resume_mac);
                body.extend_from_slice(&ack_seq.to_be_bytes());
            }
            Self::StreamClose { stream_id, code } => {
                body.extend_from_slice(stream_id);
                body.extend_from_slice(&code.to_be_bytes());
            }
        }

        if body.len() > MAX_FRAME_BODY_LEN {
            return Err(FrameError::BodyTooLarge(body.len()));
        }
        let header = BinaryFrameHeader::new(self.opcode(), body.len() as u32);
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
        out.extend_from_slice(&header.to_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Single-pass decode returning `(payload, bytes_consumed)`.
    pub fn decode_frame(input: &[u8]) -> Result<(Self, usize), FrameError> {
        let header = BinaryFrameHeader::from_bytes(input)?;
        let total = FRAME_HEADER_LEN + header.body_len as usize;
        if input.len() < total {
            return Err(FrameError::TruncatedBody {
                expected: header.body_len as usize,
                actual: input.len() - FRAME_HEADER_LEN,
            });
        }
        let mut cur = Cursor::new(&input[FRAME_HEADER_LEN..total]);
        let payload = match header.opcode {
            Opcode::Hello => {
                let version = cur.read_u8()?;
                let cs_len = cur.read_u8()? as usize;
                let mut cipher_suites = Vec::with_capacity(cs_len);
                for _ in 0..cs_len {
                    cipher_suites.push(CipherSuite::from_u8(cur.read_u8()?)?);
                }
                let capabilities_bits = cur.read_u32()?;
                let node_id = cur.read_arr::<32>()?;
                let region = cur.read_str()?;
                Self::Hello {
                    version,
                    cipher_suites,
                    capabilities_bits,
                    node_id,
                    region,
                }
            }
            Opcode::Ping => Self::Ping {
                nonce: cur.read_u64()?,
                sent_ms: cur.read_u64()?,
            },
            Opcode::Pong => Self::Pong {
                nonce: cur.read_u64()?,
                echoed_ms: cur.read_u64()?,
            },
            Opcode::Close => Self::Close {
                code: cur.read_u16()?,
                reason: cur.read_str()?,
            },
            Opcode::Relay => {
                let tag = cur.read_u8()?;
                let sub = match tag {
                    1 => RelaySubFrame::Offer {
                        relay_id: cur.read_arr::<32>()?,
                        region: cur.read_str()?,
                        ttl_ms: cur.read_u32()?,
                    },
                    2 => RelaySubFrame::Connect {
                        target_peer: cur.read_arr::<32>()?,
                        region: cur.read_str()?,
                        cap_cose1_cbor: cur.read_bytes()?,
                    },
                    3 => RelaySubFrame::Data {
                        circuit_id: cur.read_arr::<16>()?,
                        ciphertext: cur.read_bytes()?,
                    },
                    4 => RelaySubFrame::Inbound {
                        from_peer: cur.read_arr::<32>()?,
                        circuit_id: cur.read_arr::<16>()?,
                        ciphertext: cur.read_bytes()?,
                    },
                    other => return Err(FrameError::UnknownSubFrame(other)),
                };
                Self::Relay(sub)
            }
            Opcode::Gossip => {
                let tag = cur.read_u8()?;
                let sub = match tag {
                    1 => GossipSubFrame::Advert {
                        signed_advert_cbor: cur.read_bytes()?,
                    },
                    2 => GossipSubFrame::Revoke {
                        signed_revocation_cbor: cur.read_bytes()?,
                    },
                    3 => GossipSubFrame::Election {
                        term: cur.read_u64()?,
                        candidate_epoch: cur.read_u64()?,
                        candidate_id: cur.read_arr::<32>()?,
                    },
                    4 => {
                        let addr_text = cur.read_str()?;
                        let has_obs = cur.read_u8()?;
                        let observed_addr = if has_obs != 0 {
                            Some(cur.read_str()?)
                        } else {
                            None
                        };
                        let epoch = cur.read_u64()?;
                        GossipSubFrame::PunchCandidate {
                            addr_text,
                            observed_addr,
                            epoch,
                        }
                    }
                    other => return Err(FrameError::UnknownSubFrame(other)),
                };
                Self::Gossip(sub)
            }
            Opcode::StreamOpen => {
                let stream_id = cur.read_arr::<16>()?;
                let qos_class = cur.read_u8()?;
                let domain_id = cur.read_str()?;
                let cap_cose1_cbor = cur.read_bytes()?;
                let has_tp = cur.read_u8()?;
                let traceparent = if has_tp != 0 {
                    Some(cur.read_str()?)
                } else {
                    None
                };
                Self::StreamOpen {
                    stream_id,
                    qos_class,
                    domain_id,
                    cap_cose1_cbor,
                    traceparent,
                }
            }
            Opcode::StreamData => {
                let stream_id = cur.read_arr::<16>()?;
                let seq = cur.read_u64()?;
                let has_dig = cur.read_u8()?;
                let digest = if has_dig != 0 {
                    Some(cur.read_arr::<32>()?)
                } else {
                    None
                };
                let payload = cur.read_bytes()?;
                Self::StreamData {
                    stream_id,
                    seq,
                    digest,
                    payload,
                }
            }
            Opcode::StreamCredit => Self::StreamCredit {
                stream_id: cur.read_arr::<16>()?,
                ack_seq: cur.read_u64()?,
                credit_bytes: cur.read_u32()?,
            },
            Opcode::StreamResume => Self::StreamResume {
                stream_id: cur.read_arr::<16>()?,
                resume_mac: cur.read_arr::<32>()?,
                ack_seq: cur.read_u64()?,
            },
            Opcode::StreamClose => Self::StreamClose {
                stream_id: cur.read_arr::<16>()?,
                code: cur.read_u16()?,
            },
        };
        if !cur.is_empty() {
            return Err(FrameError::TrailingBytes);
        }
        Ok((payload, total))
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), FrameError> {
    let len = u32::try_from(bytes.len()).map_err(|_| FrameError::BodyTooLarge(bytes.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), FrameError> {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len()).map_err(|_| FrameError::BodyTooLarge(bytes.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        let remaining = self.buf.len().saturating_sub(self.pos);
        if remaining < n {
            return Err(FrameError::TruncatedBody {
                expected: n,
                actual: remaining,
            });
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, FrameError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, FrameError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, FrameError> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_arr<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        let s = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, FrameError> {
        let len = self.read_u32()? as usize;
        if len > MAX_FRAME_BODY_LEN {
            return Err(FrameError::BodyTooLarge(len));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn read_str(&mut self) -> Result<String, FrameError> {
        let len = self.read_u16()? as usize;
        let bytes = self.take(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| FrameError::InvalidUtf8)?;
        Ok(String::from(s))
    }
}
