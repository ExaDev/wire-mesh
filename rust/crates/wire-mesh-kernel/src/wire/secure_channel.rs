//! `core/secure-channel` frames (`conformance/spec/secure-channel.md`): what two devices send each other through a relay to run TLS between them, and the frame a direct path carries.
//!
//! This module is the codec only. The channels themselves are in `wire_mesh_tokio::domain::relay_channels`.

use minicbor::{decode::Decoder, encode::Encoder, Decode, Encode};

use crate::wire::error::DecodeError;
use crate::wire::strict;

/// The version of the channel these frames set up. Version 1 agreed its keys with P-256 alone, in frames of the [`RETIRED_TYPES`].
pub const CHANNEL_VERSION: u64 = 2;

/// The `type` of every frame of version 1 of the channel.
pub const RETIRED_TYPES: [&str; 2] = ["secure-hello", "secure-data"];

/// Names one channel between two devices: random bytes the device that starts it chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelId(pub [u8; 16]);

fn channel_id(d: &mut Decoder<'_>) -> Result<ChannelId, DecodeError> {
    let bytes = strict::bytes_value(d)?;
    let found = bytes.len();
    bytes
        .try_into()
        .map(ChannelId)
        .map_err(|_| DecodeError::InvalidLength {
            field: "channel",
            expected: 16,
            found,
        })
}

/// `channel-invite-frame`: asks the peer, which is the one to start a channel, to start one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInviteFrame {
    pub version: u64,
}

/// `channel-refusal-frame`: says that the sender speaks no version of the channel but this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRefusalFrame {
    pub version: u64,
}

/// `channel-tls-frame`: TLS records of one channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelTlsFrame {
    pub version: u64,
    pub channel: ChannelId,
    pub records: Vec<u8>,
}

/// `path-data-frame`: a frame on a direct path, whose own TLS protects it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathDataFrame {
    /// The channel `counter` counts in.
    pub channel: ChannelId,
    pub counter: u64,
    /// The encoded frame.
    pub frame: Vec<u8>,
}

impl ChannelInviteFrame {
    pub const TYPE: &'static str = "channel-invite";
}

impl ChannelRefusalFrame {
    pub const TYPE: &'static str = "channel-refusal";
}

impl ChannelTlsFrame {
    pub const TYPE: &'static str = "channel-tls";
}

impl PathDataFrame {
    pub const TYPE: &'static str = "path-data";
}

fn encode_versioned<W: minicbor::encode::Write>(
    e: &mut Encoder<W>,
    kind: &str,
    version: u64,
) -> Result<(), minicbor::encode::Error<W::Error>> {
    e.map(2)?;
    e.str("type")?.str(kind)?;
    e.str("version")?.u64(version)?;
    e.ok()
}

fn versioned_from(d: &mut Decoder<'_>, kind: &'static str) -> Result<u64, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut version: Option<u64> = None;
    while let Some(key) = map.next_key(d)? {
        match key {
            "type" => strict::literal(d, kind)?,
            "version" => strict::set_once(&mut version, strict::uint_value(d)?)?,
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }
    version.ok_or(DecodeError::MissingField("version"))
}

impl Encode<()> for ChannelInviteFrame {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        encode_versioned(e, Self::TYPE, self.version)
    }
}

impl Encode<()> for ChannelRefusalFrame {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        encode_versioned(e, Self::TYPE, self.version)
    }
}

impl Encode<()> for ChannelTlsFrame {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        // CDE key order: by encoded length, then by bytes.
        e.map(4)?;
        e.str("type")?.str(Self::TYPE)?;
        e.str("channel")?.bytes(&self.channel.0)?;
        e.str("records")?.bytes(&self.records)?;
        e.str("version")?.u64(self.version)?;
        e.ok()
    }
}

impl Encode<()> for PathDataFrame {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        // CDE key order: by encoded length, then by bytes.
        e.map(4)?;
        e.str("type")?.str(Self::TYPE)?;
        e.str("frame")?.bytes(&self.frame)?;
        e.str("channel")?.bytes(&self.channel.0)?;
        e.str("counter")?.u64(self.counter)?;
        e.ok()
    }
}

impl Decode<'_, ()> for ChannelInviteFrame {
    fn decode(d: &mut Decoder<'_>, _ctx: &mut ()) -> Result<Self, minicbor::decode::Error> {
        channel_invite_from(d).map_err(minicbor::decode::Error::custom)
    }
}

impl Decode<'_, ()> for ChannelRefusalFrame {
    fn decode(d: &mut Decoder<'_>, _ctx: &mut ()) -> Result<Self, minicbor::decode::Error> {
        channel_refusal_from(d).map_err(minicbor::decode::Error::custom)
    }
}

impl Decode<'_, ()> for ChannelTlsFrame {
    fn decode(d: &mut Decoder<'_>, _ctx: &mut ()) -> Result<Self, minicbor::decode::Error> {
        channel_tls_from(d).map_err(minicbor::decode::Error::custom)
    }
}

impl Decode<'_, ()> for PathDataFrame {
    fn decode(d: &mut Decoder<'_>, _ctx: &mut ()) -> Result<Self, minicbor::decode::Error> {
        path_data_from(d).map_err(minicbor::decode::Error::custom)
    }
}

pub(crate) fn channel_invite_from(d: &mut Decoder<'_>) -> Result<ChannelInviteFrame, DecodeError> {
    let version = versioned_from(d, ChannelInviteFrame::TYPE)?;
    Ok(ChannelInviteFrame { version })
}

pub(crate) fn channel_refusal_from(
    d: &mut Decoder<'_>,
) -> Result<ChannelRefusalFrame, DecodeError> {
    let version = versioned_from(d, ChannelRefusalFrame::TYPE)?;
    Ok(ChannelRefusalFrame { version })
}

pub(crate) fn channel_tls_from(d: &mut Decoder<'_>) -> Result<ChannelTlsFrame, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut version: Option<u64> = None;
    let mut channel: Option<ChannelId> = None;
    let mut records: Option<Vec<u8>> = None;
    while let Some(key) = map.next_key(d)? {
        match key {
            "type" => strict::literal(d, ChannelTlsFrame::TYPE)?,
            "channel" => strict::set_once(&mut channel, channel_id(d)?)?,
            "records" => strict::set_once(&mut records, strict::bytes_value(d)?)?,
            "version" => strict::set_once(&mut version, strict::uint_value(d)?)?,
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }
    Ok(ChannelTlsFrame {
        version: version.ok_or(DecodeError::MissingField("version"))?,
        channel: channel.ok_or(DecodeError::MissingField("channel"))?,
        records: records.ok_or(DecodeError::MissingField("records"))?,
    })
}

pub(crate) fn path_data_from(d: &mut Decoder<'_>) -> Result<PathDataFrame, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut channel: Option<ChannelId> = None;
    let mut counter: Option<u64> = None;
    let mut frame: Option<Vec<u8>> = None;
    while let Some(key) = map.next_key(d)? {
        match key {
            "type" => strict::literal(d, PathDataFrame::TYPE)?,
            "frame" => strict::set_once(&mut frame, strict::bytes_value(d)?)?,
            "channel" => strict::set_once(&mut channel, channel_id(d)?)?,
            "counter" => strict::set_once(&mut counter, strict::uint_value(d)?)?,
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }
    Ok(PathDataFrame {
        channel: channel.ok_or(DecodeError::MissingField("channel"))?,
        counter: counter.ok_or(DecodeError::MissingField("counter"))?,
        frame: frame.ok_or(DecodeError::MissingField("frame"))?,
    })
}

/// The version of the channel that `payload` belongs to, whether or not this implementation can read the rest of it, or `None` when it is no frame of a channel. A version may change every field but `type` and `version`.
#[must_use]
pub fn channel_version(payload: &[u8]) -> Option<u64> {
    let mut d = Decoder::new(payload);
    let mut map = strict::MapDecoder::new(&mut d).ok()?;
    let mut kind: Option<String> = None;
    let mut version: Option<u64> = None;
    while let Some(key) = map.next_key(&mut d).ok()? {
        match key {
            "type" => kind = Some(strict::text_value(&mut d).ok()?),
            "version" => version = Some(strict::uint_value(&mut d).ok()?),
            _ => d.skip().ok()?,
        }
    }
    match kind?.as_str() {
        retired if RETIRED_TYPES.contains(&retired) => Some(1),
        ChannelInviteFrame::TYPE | ChannelTlsFrame::TYPE | ChannelRefusalFrame::TYPE => version,
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<T>(value: T) -> Vec<u8>
    where
        T: Encode<()> + for<'b> Decode<'b, ()> + PartialEq + core::fmt::Debug,
    {
        let bytes = minicbor::to_vec(&value).expect("encode");
        let decoded: T = minicbor::decode(&bytes).expect("decode");
        assert_eq!(decoded, value);
        bytes
    }

    fn tls() -> ChannelTlsFrame {
        ChannelTlsFrame {
            version: CHANNEL_VERSION,
            channel: ChannelId([0x0c; 16]),
            records: vec![0x16, 0x03, 0x03],
        }
    }

    #[test]
    fn every_frame_round_trips() {
        // Decoding refuses keys out of order, so this checks the order they are written in too.
        round_trip(ChannelInviteFrame { version: 2 });
        round_trip(ChannelRefusalFrame { version: u64::MAX });
        round_trip(tls());
        round_trip(PathDataFrame {
            channel: ChannelId([1; 16]),
            counter: u64::MAX,
            frame: vec![],
        });
    }

    #[test]
    fn a_channel_id_of_another_length_is_refused() {
        for length in [0u8, 15, 17] {
            let mut bytes = vec![0xa4, 0x64];
            bytes.extend_from_slice(b"type");
            bytes.push(0x6b);
            bytes.extend_from_slice(b"channel-tls");
            bytes.push(0x67);
            bytes.extend_from_slice(b"channel");
            bytes.push(0x40 | length);
            bytes.extend(std::iter::repeat_n(0, usize::from(length)));
            bytes.push(0x67);
            bytes.extend_from_slice(b"records");
            bytes.push(0x40);
            bytes.push(0x67);
            bytes.extend_from_slice(b"version");
            bytes.push(0x02);
            assert!(minicbor::decode::<ChannelTlsFrame>(&bytes).is_err());
        }
    }

    fn map(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut e = Encoder::new(Vec::new());
        e.map(entries.len() as u64).expect("head");
        for (key, value) in entries {
            e.str(key).expect("key");
            e.writer_mut().extend_from_slice(value);
        }
        e.into_writer()
    }

    #[test]
    fn the_version_is_read_from_a_frame_whose_other_fields_are_unknown() {
        let text = |value: &str| minicbor::to_vec(value).expect("encode");
        assert_eq!(channel_version(&round_trip(tls())), Some(2));
        assert_eq!(
            channel_version(&map(&[
                ("new", &[0x81, 0x01]),
                ("type", &text("channel-tls")),
                ("version", &[0x03]),
            ])),
            Some(3)
        );
        for retired in RETIRED_TYPES {
            assert_eq!(
                channel_version(&map(&[("type", &text(retired)), ("counter", &[0x00])])),
                Some(1)
            );
        }
        assert_eq!(channel_version(&map(&[("type", &text("ping"))])), None);
        assert_eq!(
            channel_version(&map(&[("type", &text("channel-tls"))])),
            None
        );
        assert_eq!(channel_version(&[0xff]), None);
    }
}
