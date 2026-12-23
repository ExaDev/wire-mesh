//! The relay state a socket carries for its connection, in the layout it has always been kept in.
//!
//! It is kept on the socket rather than in storage because the runtime discards it with its socket, which is exactly when the state stops meaning anything: nothing has to be swept, and a client that leaves while no object is running leaves nothing behind.
//!
//! A version of the Worker reads what another wrote. An object that has hibernated keeps its sockets through a deployment and wakes on the new version, and neither client is told, so a state that could not be read would leave a pairing broken with both ends still connected. The layout is therefore a contract with every version that has run, the TypeScript one included: an object with the connection's `device`, its `adverts` as they are on the wire, its `pairedDevices`, and the `mostRecentDevice` when there is one.

use wire_mesh_core::domain::RelayConnectionState;
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::minicbor::{Decode, Decoder, Encode};
use wire_mesh_wire::value::{CanonicalMap, CborValue};
use wire_mesh_wire::{decode_exact, to_vec};

const DEVICE: &str = "device";
const ADVERTS: &str = "adverts";
const PAIRED_DEVICES: &str = "pairedDevices";
const MOST_RECENT_DEVICE: &str = "mostRecentDevice";

/// `wire` as the value its canonical encoding spells.
fn value_of<T: Encode<()>>(wire: &T) -> CborValue {
    let bytes = to_vec(wire);
    CborValue::decode_strict(&mut Decoder::new(&bytes))
        .unwrap_or_else(|_| unreachable!("every wire type encodes to canonical CBOR"))
}

fn list_of<T: Encode<()>>(wire: &[T]) -> CborValue {
    CborValue::Array(wire.iter().map(value_of).collect())
}

/// `state` in the layout kept on a socket.
#[must_use]
pub fn state_to_value(state: &RelayConnectionState) -> CborValue {
    let mut fields = vec![
        (DEVICE, value_of(&state.device)),
        (ADVERTS, list_of(&state.adverts)),
        (PAIRED_DEVICES, list_of(&state.paired_devices)),
    ];
    if let Some(device) = &state.most_recent_device {
        fields.push((MOST_RECENT_DEVICE, value_of(device)));
    }
    let mut map = CanonicalMap::new();
    for (name, value) in fields {
        map.insert(CborValue::Text(name.to_owned()), value)
            .unwrap_or_else(|_| unreachable!("each field is named once"));
    }
    CborValue::Map(map)
}

fn wire_of<T: for<'b> Decode<'b, ()>>(value: &CborValue) -> Option<T> {
    decode_exact(&to_vec(value)).ok()
}

fn list_from<T: for<'b> Decode<'b, ()>>(value: &CborValue) -> Option<Vec<T>> {
    let CborValue::Array(items) = value else {
        return None;
    };
    items.iter().map(wire_of).collect()
}

/// The state `value` holds, or `None` when it is not in the layout [`state_to_value`] writes. A field this version does not know is ignored.
#[must_use]
pub fn state_from_value(value: &CborValue) -> Option<RelayConnectionState> {
    let CborValue::Map(map) = value else {
        return None;
    };
    let field = |name: &str| map.get(&CborValue::Text(name.to_owned()));
    Some(RelayConnectionState {
        device: wire_of(field(DEVICE)?)?,
        adverts: list_from(field(ADVERTS)?)?,
        paired_devices: list_from(field(PAIRED_DEVICES)?)?,
        most_recent_device: match field(MOST_RECENT_DEVICE) {
            Some(device) => Some(wire_of::<DeviceId>(device)?),
            None => None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_core::adapters::NodeIdentity;
    use wire_mesh_core::domain::sign_peer_advert;
    use wire_mesh_core::ports::Identity;
    use wire_mesh_wire::transport::PeerAdvert;

    fn text(value: &str) -> CborValue {
        CborValue::Text(value.to_owned())
    }

    fn map(entries: Vec<(&str, CborValue)>) -> CborValue {
        let mut map = CanonicalMap::new();
        for (key, value) in entries {
            map.insert(text(key), value).expect("unique keys");
        }
        CborValue::Map(map)
    }

    async fn advert() -> PeerAdvert {
        let identity = NodeIdentity::generate_es256();
        let mut advert = PeerAdvert {
            device: *identity.device_id(),
            addresses: vec!["203.0.113.5:4433".to_owned()],
            snapshot_seconds: 1_861_833_600,
            identity_key: identity.identity_key().clone(),
            signature: Vec::new(),
            extra: [("presence/status".to_owned(), text("idle"))]
                .into_iter()
                .collect(),
        };
        sign_peer_advert(&identity, &mut advert)
            .await
            .expect("sign");
        advert
    }

    #[tokio::test]
    async fn the_layout_is_the_one_every_version_reads() {
        let advert = advert().await;
        let peer = DeviceId([2; 32]);
        let mut state = RelayConnectionState {
            device: advert.device,
            adverts: vec![advert.clone()],
            paired_devices: vec![peer],
            most_recent_device: Some(peer),
        };
        let device = CborValue::Bytes(advert.device.0.to_vec());
        let peer = CborValue::Bytes(vec![2; 32]);
        let mut fields = vec![
            ("device", device.clone()),
            (
                "adverts",
                CborValue::Array(vec![map(vec![
                    ("device", device),
                    (
                        "addresses",
                        CborValue::Array(vec![text("203.0.113.5:4433")]),
                    ),
                    ("snapshot-seconds", CborValue::UInt(1_861_833_600)),
                    (
                        "identity-key",
                        map(vec![
                            ("alg", CborValue::Int(-7)),
                            (
                                "public-key",
                                CborValue::Bytes(advert.identity_key.public_key.clone()),
                            ),
                        ]),
                    ),
                    ("signature", CborValue::Bytes(advert.signature.clone())),
                    ("presence/status", text("idle")),
                ])]),
            ),
            ("pairedDevices", CborValue::Array(vec![peer.clone()])),
        ];
        state.most_recent_device = None;
        assert_eq!(state_to_value(&state), map(fields.clone()));
        assert_eq!(state_from_value(&map(fields.clone())), Some(state.clone()));

        state.most_recent_device = Some(DeviceId([2; 32]));
        fields.push(("mostRecentDevice", peer));
        assert_eq!(state_to_value(&state), map(fields.clone()));
        fields.push(("fromALaterVersion", CborValue::Bool(true)));
        assert_eq!(state_from_value(&map(fields)), Some(state));
    }

    #[test]
    fn anything_else_is_not_a_state() {
        let device = || CborValue::Bytes(vec![1; 32]);
        let none = || CborValue::Array(Vec::new());
        for other in [
            CborValue::Null,
            CborValue::Bytes(vec![1]),
            map(vec![]),
            map(vec![("device", device()), ("adverts", none())]),
            map(vec![
                ("device", CborValue::Bytes(vec![1; 31])),
                ("adverts", none()),
                ("pairedDevices", none()),
            ]),
            map(vec![
                ("device", device()),
                ("adverts", none()),
                ("pairedDevices", CborValue::Array(vec![text("a")])),
            ]),
            map(vec![
                ("device", device()),
                ("adverts", CborValue::Array(vec![map(vec![])])),
                ("pairedDevices", none()),
            ]),
            map(vec![
                ("device", device()),
                ("adverts", none()),
                ("pairedDevices", none()),
                ("mostRecentDevice", CborValue::Null),
            ]),
        ] {
            assert_eq!(state_from_value(&other), None, "{other:?}");
        }
    }
}
