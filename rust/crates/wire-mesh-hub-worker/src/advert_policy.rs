//! What the public hub carries of a peer-advert's extension tail.
//!
//! Anyone can connect, and an advert is signed, so it goes to every client whole or not at all: whatever an application puts in its tail is published to strangers. The hub carries only the entries listed here, each held to an exact shape, and refuses an advert with anything else.
//!
//! The entries are what an agent tells a hub about itself: its name and harness with the proofs of its principal and its machine, its presence, the versions it runs and the public rooms it hosts. The rest of what it knows (its working directory, process id, private rooms, room descriptions) is for peers it trusts, over sessions of their own.

use std::sync::Arc;

use wire_mesh_kernel::domain::AdvertExtensionPolicy;
use wire_mesh_kernel::wire::value::CborValue;

/// The presence values the hub carries.
const PRESENCE_STATUSES: [&str; 4] = ["active", "idle", "busy", "offline"];

/// Whether `value` is a map holding every `required` key, any of the `optional` ones and nothing else, all with text values.
fn exact_strings(value: &CborValue, required: &[&str], optional: &[&str]) -> bool {
    let CborValue::Map(map) = value else {
        return false;
    };
    let mut found = 0;
    for (key, value) in map.iter() {
        let (CborValue::Text(key), CborValue::Text(_)) = (key, value) else {
            return false;
        };
        if required.contains(&key.as_str()) {
            found += 1;
        } else if !optional.contains(&key.as_str()) {
            return false;
        }
    }
    // A map holds each key once, so as many as are required means all of them.
    found == required.len()
}

/// Whether `value` is a list of public rooms, each exactly a path, a name and its type. A description is refused: a project room's default one names the directory it was made for.
fn public_rooms(value: &CborValue) -> bool {
    let CborValue::Array(rooms) = value else {
        return false;
    };
    rooms.iter().all(|room| {
        let CborValue::Map(fields) = room else {
            return false;
        };
        exact_strings(room, &["path", "name", "type"], &[])
            && fields.get(&CborValue::Text("type".to_owned()))
                == Some(&CborValue::Text("public".to_owned()))
    })
}

/// The hosted hub's policy. Core's own extensions (topology and version) are always carried and are not listed.
#[must_use]
pub fn public_hub_advert_policy() -> AdvertExtensionPolicy {
    AdvertExtensionPolicy::new()
        .allow(
            "agent/self",
            Arc::new(|value| exact_strings(value, &["name", "harness"], &["membership", "machine"])),
        )
        .allow(
            "presence/status",
            Arc::new(|value| {
                matches!(value, CborValue::Text(status) if PRESENCE_STATUSES.contains(&status.as_str()))
            }),
        )
        .allow(
            "agent-comms/version",
            Arc::new(|value| exact_strings(value, &["agentComms"], &["ccPeer"])),
        )
        .allow("room/hosted", Arc::new(public_rooms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_kernel::adapters::NodeIdentity;
    use wire_mesh_kernel::domain::{check_advert_extensions, AdvertExtensionVerdict};
    use wire_mesh_kernel::ports::Identity;
    use wire_mesh_kernel::wire::transport::PeerAdvert;
    use wire_mesh_kernel::wire::value::CanonicalMap;

    fn text(value: &str) -> CborValue {
        CborValue::Text(value.to_owned())
    }

    fn map(entries: &[(&str, CborValue)]) -> CborValue {
        let mut map = CanonicalMap::new();
        for (key, value) in entries {
            map.insert(text(key), value.clone()).expect("unique keys");
        }
        CborValue::Map(map)
    }

    fn verdict(extensions: Vec<(&str, CborValue)>) -> AdvertExtensionVerdict {
        let identity = NodeIdentity::generate_ed25519();
        let advert = PeerAdvert {
            device: *identity.device_id(),
            addresses: Vec::new(),
            snapshot_seconds: 1,
            identity_key: identity.identity_key().clone(),
            signature: Vec::new(),
            extra: extensions
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        };
        check_advert_extensions(&advert, &public_hub_advert_policy())
    }

    fn refused(key: &str) -> AdvertExtensionVerdict {
        AdvertExtensionVerdict::Refused {
            key: key.to_owned(),
        }
    }

    #[test]
    fn carries_what_an_agent_publishes_about_itself() {
        assert_eq!(verdict(vec![]), AdvertExtensionVerdict::Ok);
        for status in PRESENCE_STATUSES {
            assert_eq!(
                verdict(vec![
                    (
                        "agent/self",
                        map(&[
                            ("name", text("a")),
                            ("harness", text("h")),
                            ("membership", text("proof")),
                            ("machine", text("proof")),
                        ]),
                    ),
                    ("presence/status", text(status)),
                    (
                        "agent-comms/version",
                        map(&[("agentComms", text("1.0.0")), ("ccPeer", text("2.0.0"))]),
                    ),
                    ("wire-mesh/version", text("1.0.0")),
                    (
                        "room/hosted",
                        CborValue::Array(vec![map(&[
                            ("path", text("p")),
                            ("name", text("n")),
                            ("type", text("public")),
                        ])]),
                    ),
                ]),
                AdvertExtensionVerdict::Ok
            );
        }
    }

    #[test]
    fn refuses_an_agent_that_says_more_or_less() {
        let named = [("name", text("a")), ("harness", text("h"))];
        for extra in [
            ("cwd", text("/home/x/p")),
            ("pid", CborValue::UInt(1234)),
            ("subscribedRooms", CborValue::Array(vec![text("r")])),
            ("tags", CborValue::Array(vec![text("t")])),
            ("membership", CborValue::UInt(1)),
            ("machine", CborValue::UInt(1)),
            ("machineName", text("m")),
        ] {
            let mut entries = named.to_vec();
            entries.push(extra);
            assert_eq!(
                verdict(vec![("agent/self", map(&entries))]),
                refused("agent/self")
            );
        }
        for value in [
            map(&[("harness", text("h"))]),
            map(&[("name", CborValue::UInt(1)), ("harness", text("h"))]),
            text("a"),
            CborValue::Null,
        ] {
            assert_eq!(verdict(vec![("agent/self", value)]), refused("agent/self"));
        }
    }

    #[test]
    fn refuses_a_room_that_is_not_public_or_says_more() {
        let room = |kind: &str| {
            vec![
                ("path", text("p")),
                ("name", text("n")),
                ("type", text(kind)),
            ]
        };
        let mut described = room("public");
        described.push(("description", text("d")));
        for value in [
            CborValue::Array(vec![map(&room("private"))]),
            CborValue::Array(vec![map(&described)]),
            CborValue::Array(vec![map(&room("public")), map(&room("private"))]),
            CborValue::Array(vec![text("p")]),
            map(&room("public")),
        ] {
            assert_eq!(
                verdict(vec![("room/hosted", value)]),
                refused("room/hosted")
            );
        }
    }

    #[test]
    fn refuses_values_and_keys_it_does_not_know() {
        assert_eq!(
            verdict(vec![("presence/status", text("at /home/x/p"))]),
            refused("presence/status")
        );
        assert_eq!(
            verdict(vec![(
                "agent-comms/version",
                map(&[("agentComms", text("1")), ("note", text("x"))]),
            )]),
            refused("agent-comms/version")
        );
        assert_eq!(
            verdict(vec![("other/thing", text("x"))]),
            refused("other/thing")
        );
    }
}
