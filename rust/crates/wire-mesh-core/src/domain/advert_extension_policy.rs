//! What a hub is willing to hold and forward of a peer-advert's open extension
//! tail, mirrored from the TypeScript core's `domain/advert-extension-policy.ts`.
//!
//! A peer-advert's signature covers every entry, so a hub cannot strip a field
//! from an advert on the way through without invalidating it for every
//! receiver; the only choices it has are to forward an advert whole or to
//! refuse it.

use std::collections::HashMap;
use std::sync::Arc;

use wire_mesh_wire::transport::PeerAdvert;
use wire_mesh_wire::value::CborValue;

use crate::domain::gossip_extensions::{CORE_VERSION_GOSSIP_KEY, RESERVED_PEER_ADVERT_KEYS};
use crate::domain::topology::{topology_peers_from, TOPOLOGY_PEERS_GOSSIP_KEY};

/// Checks whether one extension entry's value is one the hub will carry.
/// Must be strict: a value with a field the validator did not expect should be
/// refused, since nothing unexpected should be broadcast to strangers.
pub type ExtensionValidator = Arc<dyn Fn(&CborValue) -> bool + Send + Sync>;

/// Which application extension entries a hub is willing to carry.
///
/// An advert holding any extension key not listed here, or a listed key whose
/// value fails its validator, is refused whole. `wire-mesh-core`'s own
/// extensions (`topology/peers` and `wire-mesh/version`) need no entry: each is
/// carried in the shape core gives it, a `topology-peers` map and a text, and
/// refused in any other.
#[derive(Clone, Default)]
pub struct AdvertExtensionPolicy {
    pub allowed: HashMap<String, ExtensionValidator>,
}

impl core::fmt::Debug for AdvertExtensionPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut keys: Vec<&str> = self.allowed.keys().map(String::as_str).collect();
        keys.sort_unstable();
        f.debug_struct("AdvertExtensionPolicy")
            .field("allowed_keys", &keys)
            .finish()
    }
}

impl AdvertExtensionPolicy {
    /// Creates a policy that carries only core extensions unless keys are added.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permits `key` when `validator` accepts its value.
    #[must_use]
    pub fn allow(mut self, key: impl Into<String>, validator: ExtensionValidator) -> Self {
        self.allowed.insert(key.into(), validator);
        self
    }
}

/// Result of checking every extension entry of a `PeerAdvert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvertExtensionVerdict {
    Ok,
    Refused { key: String },
}

/// Checks every extension entry of an advert against `policy`. Refuses on the
/// first entry that is not allowed and names its key.
#[must_use]
pub fn check_advert_extensions(
    advert: &PeerAdvert,
    policy: &AdvertExtensionPolicy,
) -> AdvertExtensionVerdict {
    for (key, value) in advert.extra.iter() {
        let key_str = key.as_str();
        let permitted = match key_str {
            TOPOLOGY_PEERS_GOSSIP_KEY => topology_peers_from(value).is_some(),
            CORE_VERSION_GOSSIP_KEY => matches!(value, CborValue::Text(_)),
            _ if RESERVED_PEER_ADVERT_KEYS.contains(&key_str) => true,
            _ => policy
                .allowed
                .get(key_str)
                .is_some_and(|validator| validator(value)),
        };
        if !permitted {
            return AdvertExtensionVerdict::Refused { key: key.clone() };
        }
    }
    AdvertExtensionVerdict::Ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::node_identity::NodeIdentity;
    use crate::ports::Identity;
    use wire_mesh_wire::value::CanonicalMap;

    fn sample_advert(extra: CanonicalMap<String, CborValue>) -> PeerAdvert {
        let id = NodeIdentity::generate_ed25519();
        PeerAdvert {
            device: *id.device_id(),
            addresses: vec!["127.0.0.1:4000".to_owned()],
            snapshot_seconds: 100,
            identity_key: id.identity_key().clone(),
            signature: vec![0; 64],
            extra,
        }
    }

    #[test]
    fn permits_core_extensions_without_listing_them() {
        let mut extra = CanonicalMap::new();
        extra
            .insert(
                CORE_VERSION_GOSSIP_KEY.to_owned(),
                CborValue::Text("0.1.0".to_owned()),
            )
            .expect("insert version");
        extra
            .insert(
                TOPOLOGY_PEERS_GOSSIP_KEY.to_owned(),
                CborValue::Map(
                    [("direct", Vec::new()), ("relayed", Vec::new())]
                        .into_iter()
                        .fold(CanonicalMap::new(), |mut map, (key, devices)| {
                            map.insert(CborValue::Text(key.to_owned()), CborValue::Array(devices))
                                .expect("unique keys");
                            map
                        }),
                ),
            )
            .expect("insert topology");
        let advert = sample_advert(extra);
        let policy = AdvertExtensionPolicy::new();
        assert_eq!(
            check_advert_extensions(&advert, &policy),
            AdvertExtensionVerdict::Ok
        );
    }

    #[test]
    fn refuses_unlisted_or_invalid_application_extensions() {
        let mut extra = CanonicalMap::new();
        extra
            .insert(
                "presence/status".to_owned(),
                CborValue::Text("online".to_owned()),
            )
            .expect("insert status");
        let advert = sample_advert(extra);

        let empty_policy = AdvertExtensionPolicy::new();
        assert_eq!(
            check_advert_extensions(&advert, &empty_policy),
            AdvertExtensionVerdict::Refused {
                key: "presence/status".to_owned(),
            }
        );

        let strict_policy = AdvertExtensionPolicy::new().allow(
            "presence/status",
            Arc::new(|v| matches!(v, CborValue::Text(s) if s == "idle")),
        );
        assert_eq!(
            check_advert_extensions(&advert, &strict_policy),
            AdvertExtensionVerdict::Refused {
                key: "presence/status".to_owned(),
            }
        );

        let permissive_policy = AdvertExtensionPolicy::new().allow(
            "presence/status",
            Arc::new(|v| matches!(v, CborValue::Text(_))),
        );
        assert_eq!(
            check_advert_extensions(&advert, &permissive_policy),
            AdvertExtensionVerdict::Ok
        );
    }

    #[test]
    fn a_core_extension_is_carried_only_in_its_own_shape() {
        let map = |entries: Vec<(&str, CborValue)>| {
            CborValue::Map(entries.into_iter().fold(
                CanonicalMap::new(),
                |mut map, (key, value)| {
                    map.insert(CborValue::Text(key.to_owned()), value)
                        .expect("unique keys");
                    map
                },
            ))
        };
        let list = || CborValue::Array(Vec::new());
        for (key, value) in [
            (
                CORE_VERSION_GOSSIP_KEY,
                map(vec![("note", CborValue::UInt(1))]),
            ),
            (CORE_VERSION_GOSSIP_KEY, CborValue::UInt(1)),
            (TOPOLOGY_PEERS_GOSSIP_KEY, list()),
            (
                TOPOLOGY_PEERS_GOSSIP_KEY,
                map(vec![
                    ("direct", list()),
                    ("relayed", list()),
                    ("another", list()),
                ]),
            ),
        ] {
            let mut extra = CanonicalMap::new();
            extra
                .insert(key.to_owned(), value.clone())
                .expect("one key");
            assert_eq!(
                check_advert_extensions(&sample_advert(extra), &AdvertExtensionPolicy::new()),
                AdvertExtensionVerdict::Refused {
                    key: key.to_owned()
                },
                "{value:?}"
            );
        }
    }
}
