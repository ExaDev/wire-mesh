//! What a socket carries for its connection: the relay state in the layout it has always been kept in or, when that is more than a socket holds, the number it is stored under.
//!
//! It is kept on the socket rather than in storage because the runtime discards it with its socket, which is exactly when the state stops meaning anything: nothing has to be swept, and a client that leaves while no object is running leaves nothing behind. The runtime keeps no more than 16 KiB on a socket, which a gateway with many devices needs more than. The state of such a connection goes to storage ([`crate::state_store`]), where each new hub sweeps what no socket refers to.
//!
//! A version of the Worker reads what another wrote. An object that has hibernated keeps its sockets through a deployment and wakes on the new version, and neither client is told, so a state that could not be read would leave a pairing broken with both ends still connected. The layout is therefore a contract with every version that has run, the TypeScript one included: an object with the connection's `device`, its `adverts` as they are on the wire, its `pairedDevices`, and the `mostRecentDevice` when there is one. The `challenge` it was sent and the `provenDevices` it has answered for are left out when there are none, and a version that does not know them passes over them. A connection that has announced no device has neither `device`, `adverts` nor `pairedDevices`, which a version that does not know a challenge cannot read, so it closes the socket. A version that does not know a stored state's number finds no state it can read and closes the socket, so its client connects again.

use wire_mesh_kernel::domain::RelayConnectionState;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::minicbor::{Decode, Decoder, Encode};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::{decode_exact, to_vec};

use crate::state_store::StateId;

const DEVICE: &str = "device";
const ADVERTS: &str = "adverts";
const PAIRED_DEVICES: &str = "pairedDevices";
const MOST_RECENT_DEVICE: &str = "mostRecentDevice";
const CHALLENGE: &str = "challenge";
const PROVEN_DEVICES: &str = "provenDevices";
const STORED_STATE: &str = "storedState";
const UNSAVED: &str = "unsaved";
const CLOSED: &str = "closed";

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
    let mut fields = Vec::new();
    if let Some(device) = &state.device {
        fields.extend([
            (DEVICE, value_of(device)),
            (ADVERTS, list_of(&state.adverts)),
            (PAIRED_DEVICES, list_of(&state.paired_devices)),
        ]);
    }
    if let Some(challenge) = &state.challenge {
        fields.push((CHALLENGE, CborValue::Bytes(challenge.to_vec())));
    }
    if !state.proven_devices.is_empty() {
        fields.push((PROVEN_DEVICES, list_of(&state.proven_devices)));
    }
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
    let challenge = match field(CHALLENGE) {
        Some(CborValue::Bytes(bytes)) => Some(bytes.as_slice().try_into().ok()?),
        Some(_) => return None,
        None => None,
    };
    let (device, adverts, paired_devices) = match field(DEVICE) {
        Some(device) => (
            Some(wire_of(device)?),
            list_from(field(ADVERTS)?)?,
            list_from(field(PAIRED_DEVICES)?)?,
        ),
        // Only a challenge is kept for a connection that has announced no device.
        None => {
            challenge?;
            (None, Vec::new(), Vec::new())
        }
    };
    Some(RelayConnectionState {
        device,
        adverts,
        paired_devices,
        challenge,
        proven_devices: field(PROVEN_DEVICES).map_or(Some(Vec::new()), list_from)?,
        most_recent_device: match field(MOST_RECENT_DEVICE) {
            Some(device) => Some(wire_of::<DeviceId>(device)?),
            None => None,
        },
    })
}

/// What a socket carries in place of a state stored under `id`.
#[must_use]
pub fn stored_to_value(id: StateId) -> CborValue {
    let mut map = CanonicalMap::new();
    map.insert(
        CborValue::Text(STORED_STATE.to_owned()),
        CborValue::UInt(id.into()),
    )
    .unwrap_or_else(|_| unreachable!("the map has one key"));
    CborValue::Map(map)
}

/// The number `value` gives of a stored state, or `None` when it gives none.
#[must_use]
pub fn stored_from_value(value: &CborValue) -> Option<StateId> {
    let CborValue::Map(map) = value else {
        return None;
    };
    match map.get(&CborValue::Text(STORED_STATE.to_owned()))? {
        CborValue::UInt(id) => StateId::try_from(*id).ok(),
        _ => None,
    }
}

/// What a socket carries whose state is kept nowhere. No version reads it as a state, so the next hub closes the socket and its client connects again.
#[must_use]
pub fn unsaved_to_value() -> CborValue {
    mark(UNSAVED)
}

/// What a socket carries that the hub has closed. A version that does not know it reads it as no state, and closes the socket again, which does nothing.
#[must_use]
pub fn closed_to_value() -> CborValue {
    mark(CLOSED)
}

fn mark(name: &str) -> CborValue {
    let mut map = CanonicalMap::new();
    map.insert(CborValue::Text(name.to_owned()), CborValue::Bool(true))
        .unwrap_or_else(|_| unreachable!("the map has one key"));
    CborValue::Map(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_kernel::adapters::NodeIdentity;
    use wire_mesh_kernel::domain::sign_peer_advert;
    use wire_mesh_kernel::ports::Identity;
    use wire_mesh_kernel::wire::transport::PeerAdvert;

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
            device: Some(advert.device),
            adverts: vec![advert.clone()],
            paired_devices: vec![peer],
            most_recent_device: Some(peer),
            challenge: None,
            proven_devices: Vec::new(),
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
        fields.push(("mostRecentDevice", peer.clone()));
        assert_eq!(state_to_value(&state), map(fields.clone()));

        let proofs = [
            ("challenge", CborValue::Bytes(vec![3; 32])),
            ("provenDevices", CborValue::Array(vec![peer])),
        ];
        state.challenge = Some([3; 32]);
        state.proven_devices = vec![DeviceId([2; 32])];
        fields.extend(proofs.clone());
        assert_eq!(state_to_value(&state), map(fields.clone()));
        let silent = RelayConnectionState {
            device: None,
            adverts: Vec::new(),
            paired_devices: Vec::new(),
            most_recent_device: None,
            ..state.clone()
        };
        assert_eq!(state_to_value(&silent), map(proofs.to_vec()));
        assert_eq!(state_from_value(&map(proofs.to_vec())), Some(silent));

        fields.push(("fromALaterVersion", CborValue::Bool(true)));
        assert_eq!(state_from_value(&map(fields)), Some(state));
    }

    #[test]
    fn a_stored_states_number_is_told_from_a_state() {
        let value = stored_to_value(7);
        assert_eq!(value, map(vec![("storedState", CborValue::UInt(7))]));
        assert_eq!(stored_from_value(&value), Some(7));
        assert_eq!(state_from_value(&value), None);
        for other in [
            CborValue::Null,
            map(vec![]),
            map(vec![("storedState", text("7"))]),
            map(vec![("storedState", CborValue::UInt(u64::MAX))]),
        ] {
            assert_eq!(stored_from_value(&other), None, "{other:?}");
        }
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
            map(vec![("challenge", CborValue::Bytes(vec![1; 31]))]),
            map(vec![("challenge", text("a"))]),
            map(vec![("provenDevices", none())]),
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
