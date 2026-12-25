//! The security envelopes this kernel and `fabric-schema` exchange are the same bytes. Fabric's golden vectors are read from the revision Cargo.lock pins, so moving the pin tests the kernel against the new ones.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use fabric_schema::guest_rpc::compute_stream_resume_mac;
use fabric_schema::{cose, SchemaError};
use minicbor::{Decode, Encode};
use wire_mesh_kernel::cose::{
    CapabilityToken, CapabilityVerifier, CoseProtectedHeader, CoseSign1, HandleRecord, NodeId,
    PeerAdvert, PublicKey, RevocationEntry, VerificationParams,
};
use wire_mesh_kernel::frame::FramePayload;

fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "{hex}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn json(path: PathBuf) -> serde_json::Value {
    let text = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&text).unwrap()
}

/// The bytes a vector file holds in hex under `name`.
fn vector(file: &serde_json::Value, name: &str) -> Vec<u8> {
    unhex(file[name].as_str().unwrap_or_else(|| panic!("no {name}")))
}

/// The platform this runs on, as Cargo names it.
fn host() -> String {
    let output = Command::new("rustc").arg("-vV").output().unwrap();
    let version = String::from_utf8(output.stdout).unwrap();
    let host = version.lines().find_map(|line| line.strip_prefix("host: "));
    host.unwrap().to_owned()
}

/// The golden envelopes of the fabric revision Cargo builds this against. Cargo checks a Git dependency out whole, so its repository's other files are beside its crates.
fn fabric_vectors() -> serde_json::Value {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--locked", "--offline"])
        // A build downloads only what its own platform needs.
        .args(["--filter-platform", &host()])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let manifest = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["name"] == "fabric-schema")
        .and_then(|package| package["manifest_path"].as_str())
        .unwrap();
    let repository = PathBuf::from(manifest)
        .ancestors()
        .nth(3)
        .unwrap()
        .to_owned();
    json(repository.join("conformance").join("cose_envelopes.json"))
}

/// The golden vectors this repository publishes for the kernel.
fn kernel_vectors() -> serde_json::Value {
    json(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/kernel-vectors.json"))
}

/// Requires `T` to read `bytes` and write the same ones.
fn same_bytes<T>(what: &str, bytes: &[u8]) -> T
where
    T: Encode<()> + for<'b> Decode<'b, ()>,
{
    let value: T = minicbor::decode(bytes).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(minicbor::to_vec(&value).unwrap(), bytes, "{what}");
    value
}

#[test]
fn the_kernel_reads_and_writes_fabrics_envelopes() {
    let vectors = fabric_vectors();
    for name in ["root_cap_cose1_cbor_hex", "child_cap_cose1_cbor_hex"] {
        let envelope: CoseSign1 = same_bytes(name, &vector(&vectors, name));
        same_bytes::<CoseProtectedHeader>(name, &envelope.protected_bytes);
        same_bytes::<CapabilityToken>(name, &envelope.payload);
    }
    same_bytes::<PeerAdvert>("advert", &vector(&vectors, "peer_advert_cbor_hex"));
    same_bytes::<RevocationEntry>("revocation", &vector(&vectors, "revocation_cbor_hex"));
    same_bytes::<HandleRecord>("handle", &vector(&vectors, "handle_record_cbor_hex"));
}

#[test]
fn fabrics_delegated_token_verifies_in_the_kernel() {
    let vectors = fabric_vectors();
    let id = |name| -> [u8; 32] { vector(&vectors, name).try_into().unwrap() };
    let [root, mid, leaf] = ["root_host_hex", "mid_host_hex", "leaf_host_hex"].map(id);
    let keys = [
        (root, id("root_verifying_key_hex")),
        (mid, id("mid_verifying_key_hex")),
    ]
    .map(|(host, key)| {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
        (host, PublicKey::from(key))
    });
    let [root_token, child_token]: [CoseSign1; 2] =
        ["root_cap_cose1_cbor_hex", "child_cap_cose1_cbor_hex"]
            .map(|name| minicbor::decode(&vector(&vectors, name)).unwrap());
    let token = CapabilityVerifier::new()
        .verify_chain(
            &[&root_token, &child_token],
            &VerificationParams {
                now_ms: 10_000,
                max_clock_skew_ms: 0,
                expected_audience: "fabric/lease-fs",
                presenter_id: leaf,
                target_region: Some("uk-lon"),
                trusted_keys: &keys.into(),
                revoked_ids: &BTreeSet::new(),
                external_aad: b"fabric-track0",
            },
        )
        .unwrap();
    assert_eq!(token.charging_chain, [NodeId(root), NodeId(mid)]);
}

#[test]
fn fabric_reads_and_writes_the_kernels_envelopes() {
    let vectors = kernel_vectors();
    let name = "capability_cose1_cbor_hex";
    let envelope: cose::CoseSign1Envelope = same_bytes(name, &vector(&vectors, name));
    same_bytes::<cose::CoseProtectedHeader>(name, &envelope.protected_bytes);
    same_bytes::<cose::CapabilityToken>(name, &envelope.payload);
    let key: [u8; 32] = vector(&vectors, "issuer_verifying_key_hex")
        .try_into()
        .unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
    let verified: Result<_, SchemaError> = envelope.verify_ed25519(&key, b"wm-v1");
    verified.unwrap();

    let name = "capability_es256_cose1_cbor_hex";
    let envelope: cose::CoseSign1Envelope = same_bytes(name, &vector(&vectors, name));
    let header: cose::CoseProtectedHeader = same_bytes(name, &envelope.protected_bytes);
    assert_eq!(header.alg, cose::CoseAlgorithm::Es256);
    same_bytes::<cose::CapabilityToken>(name, &envelope.payload);

    same_bytes::<cose::PeerAdvert>("advert", &vector(&vectors, "peer_advert_cbor_hex"));
    same_bytes::<cose::RevocationEntry>("revocation", &vector(&vectors, "revocation_cbor_hex"));
    same_bytes::<cose::HandleRecord>("handle", &vector(&vectors, "handle_record_cbor_hex"));
}

#[test]
fn fabric_computes_the_resume_code_of_the_kernels_golden_frame() {
    let vectors = kernel_vectors();
    let key: [u8; 32] = vector(&vectors, "stream_resume_key_hex")
        .try_into()
        .unwrap();
    let resumes: Vec<_> = vectors["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|frame| {
            FramePayload::decode_frame(&vector(frame, "frame_hex"))
                .unwrap()
                .0
        })
        .filter_map(|frame| match frame {
            FramePayload::StreamResume {
                stream_id,
                resume_mac,
                ack_seq,
            } => Some((stream_id, resume_mac, ack_seq)),
            _ => None,
        })
        .collect();
    let [(stream_id, resume_mac, ack_seq)] = resumes[..] else {
        panic!("not one STREAM_RESUME: {resumes:?}");
    };
    assert_eq!(
        compute_stream_resume_mac(&key, &stream_id, ack_seq),
        resume_mac
    );
}
