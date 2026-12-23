//! How a connection shows a hub that it holds the key of a device (`conformance/spec/transport.md`).
//!
//! An advert is a public statement a hub passes on to everyone, so it says who a device is and not who is connected. A hub therefore challenges a connection with random bytes, and the device signs them together with the hub it dialled. Naming the hub keeps an answer from being passed on: one made for another hub does not verify here.

use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::transport::{
    device_proof_signing_input, DeviceChallengeFrame, DeviceProofFrame, DEVICE_CHALLENGE_BYTES,
};

use crate::ports::{CoreError, Identity};

/// The schemes an address may have, each with the port it stands for when the address gives none.
const SCHEMES: [(&str, Option<&str>); 6] = [
    ("wss://", Some(":443")),
    ("https://", Some(":443")),
    ("ws://", Some(":80")),
    ("http://", Some(":80")),
    ("tls://", None),
    ("tcp://", None),
];

/// The name a hub at `address` goes by in a proof: the address's host in lower case, with its port unless that is the one its scheme stands for, as the `host` of a URL is in a browser. `None` when the address names no host.
#[must_use]
pub fn hub_name(address: &str) -> Option<String> {
    let lower = address.to_ascii_lowercase();
    let (rest, default_port) = SCHEMES
        .iter()
        .find_map(|(scheme, port)| Some((lower.strip_prefix(scheme)?, *port)))
        .unwrap_or((&lower, None));
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let name = default_port
        .and_then(|port| host.strip_suffix(port))
        .unwrap_or(host);
    (!name.is_empty()).then(|| name.to_owned())
}

/// Answers `challenge` for the device of `identity`, over a connection that dialled `address`.
///
/// # Errors
///
/// A [`CoreError::Transport`] when `address` names no host, and a [`CoreError::Crypto`] when `identity` cannot sign.
pub async fn prove_device(
    identity: &dyn Identity,
    challenge: &DeviceChallengeFrame,
    address: &str,
) -> Result<DeviceProofFrame, CoreError> {
    let hub = hub_name(address)
        .ok_or_else(|| CoreError::Transport(format!("{address:?} names no hub to prove to")))?;
    let input = device_proof_signing_input(&challenge.nonce, identity.device_id(), &hub);
    Ok(DeviceProofFrame {
        signature: identity.sign(&input).await?,
        identity_key: identity.identity_key().clone(),
        hub,
    })
}

/// Why a hub did not accept a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceProofRejection {
    /// It names a hub other than this one.
    OtherHub,
    /// Its signature does not verify, or its key cannot be used.
    BadSignature,
}

/// The device `proof` proves, when it answers a challenge of `nonce` made by a hub that goes by `hub_names`.
///
/// # Errors
///
/// Why it proves nothing.
pub async fn verify_device_proof(
    identity: &dyn Identity,
    nonce: &[u8; DEVICE_CHALLENGE_BYTES],
    hub_names: &[String],
    proof: &DeviceProofFrame,
) -> Result<DeviceId, DeviceProofRejection> {
    if !hub_names.contains(&proof.hub) {
        return Err(DeviceProofRejection::OtherHub);
    }
    let device = identity.derive_device_id(&proof.identity_key.public_key);
    let input = device_proof_signing_input(nonce, &device, &proof.hub);
    match identity
        .verify(&proof.identity_key, &input, &proof.signature)
        .await
    {
        Ok(true) => Ok(device),
        Ok(false) | Err(_) => Err(DeviceProofRejection::BadSignature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::NodeIdentity;

    #[test]
    fn a_hub_goes_by_the_host_of_its_address() {
        for (address, name) in [
            ("wss://hub.example.com/", Some("hub.example.com")),
            ("wss://Hub.Example.COM:443/a?b#c", Some("hub.example.com")),
            ("wss://hub.example.com:8443", Some("hub.example.com:8443")),
            ("wss://hub.example.com:80", Some("hub.example.com:80")),
            ("ws://localhost:80?x", Some("localhost")),
            ("WS://localhost:8787/", Some("localhost:8787")),
            ("https://user@hub.example.com", Some("hub.example.com")),
            ("wss://[2001:db8::443]", Some("[2001:db8::443]")),
            ("wss://[2001:db8::1]:443", Some("[2001:db8::1]")),
            ("192.0.2.1:7443", Some("192.0.2.1:7443")),
            ("tls://192.0.2.1:443", Some("192.0.2.1:443")),
            ("", None),
            ("wss:///path", None),
        ] {
            assert_eq!(hub_name(address).as_deref(), name, "{address}");
        }
    }

    #[tokio::test]
    async fn a_proof_holds_for_its_own_challenge_hub_and_key_only() {
        let challenge = DeviceChallengeFrame { nonce: [1; 32] };
        let names = ["hub.example.com".to_owned()];
        let verifier = NodeIdentity::generate_ed25519();
        for identity in [
            NodeIdentity::generate_ed25519(),
            NodeIdentity::generate_es256(),
        ] {
            let proof = prove_device(&identity, &challenge, "wss://hub.example.com/")
                .await
                .expect("prove");
            let verdict = |nonce, names, proof| verify_device_proof(&verifier, nonce, names, proof);
            assert_eq!(
                verdict(&challenge.nonce, &names, &proof).await,
                Ok(*identity.device_id())
            );
            assert_eq!(
                verdict(&[2; 32], &names, &proof).await,
                Err(DeviceProofRejection::BadSignature)
            );
            let others = ["other.example.com".to_owned()];
            assert_eq!(
                verdict(&challenge.nonce, &others, &proof).await,
                Err(DeviceProofRejection::OtherHub)
            );
            // Renaming the hub breaks the signature.
            let mut renamed = proof.clone();
            renamed.hub.clone_from(&others[0]);
            assert_eq!(
                verdict(&challenge.nonce, &others, &renamed).await,
                Err(DeviceProofRejection::BadSignature)
            );
            let mut claimed = proof.clone();
            claimed.identity_key = verifier.identity_key().clone();
            assert_eq!(
                verdict(&challenge.nonce, &names, &claimed).await,
                Err(DeviceProofRejection::BadSignature)
            );
        }
    }
}
