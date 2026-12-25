//! The `device_proof` section of `device-proof.v1.json`: the name a hub goes by for each address, and the verdict on each proof, against the functions a client and a hub use. The signatures were not made by this implementation.

use std::collections::HashMap;

use serde_json::Value;
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::{hub_name, verify_device_proof, DeviceProofRejection};
use wire_mesh_kernel::ports::Identity;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::transport::device_proof_signing_input;
use wire_mesh_kernel::wire::{decode_frame, Frame};

use super::obj::{Check, Obj};
use super::report_first_divergence;

/// The layout of the `device_proof` section this binary reads.
const LAYOUT_VERSION: i64 = 1;

fn frame_of(wires: &HashMap<String, Vec<u8>>, name: &str) -> Result<Frame, String> {
    let wire = wires
        .get(name)
        .ok_or_else(|| format!("no vector is named {name}"))?;
    decode_frame(wire).map_err(|e| format!("{name}: {e}"))
}

fn check_name(mut case: Obj) -> Check {
    let address = case.string("address")?;
    let expected = case.optional_string("name")?;
    case.finish()?;
    let actual = hub_name(&address);
    if actual == expected {
        Ok(())
    } else {
        Err(format!("expected {expected:?}, got {actual:?}"))
    }
}

async fn check_verdict(
    mut case: Obj,
    wires: &HashMap<String, Vec<u8>>,
    verifier: &NodeIdentity,
) -> Check {
    let challenge = case.string("challenge")?;
    let proof = case.string("proof")?;
    let hub_names = case.strings("hub_names")?;
    let signing_input = case.hex("signing_input_hex")?;
    let device = DeviceId(case.fixed::<32>("device_hex")?);
    let outcome = case.string("outcome")?;
    case.finish()?;
    let Frame::DeviceChallenge(challenge) = frame_of(wires, &challenge)? else {
        return Err("its challenge is another frame".to_owned());
    };
    let Frame::DeviceProof(proof) = frame_of(wires, &proof)? else {
        return Err("its proof is another frame".to_owned());
    };
    if verifier.derive_device_id(&proof.identity_key.public_key) != device {
        return Err("the proof's key belongs to another device".to_owned());
    }
    report_first_divergence(
        &signing_input,
        &device_proof_signing_input(&challenge.nonce, &device, &proof.hub),
    )?;
    let expected = match outcome.as_str() {
        "proven" => Ok(device),
        "other-hub" => Err(DeviceProofRejection::OtherHub),
        "bad-signature" => Err(DeviceProofRejection::BadSignature),
        other => return Err(format!("unknown outcome {other}")),
    };
    let actual = verify_device_proof(verifier, &challenge.nonce, &hub_names, &proof).await;
    if actual == expected {
        Ok(())
    } else {
        Err(format!("expected {expected:?}, got {actual:?}"))
    }
}

/// Runs every case of the section, each with its name.
pub(crate) async fn check_section(
    section: &Value,
    wires: &HashMap<String, Vec<u8>>,
) -> Vec<(String, Check)> {
    let read = || {
        let mut section = Obj::new(section, "device_proof")?;
        let layout = section.integer("layout_version")?;
        if layout != LAYOUT_VERSION {
            return Err(format!("layout {layout} is not {LAYOUT_VERSION}"));
        }
        let cases = (section.objects("hub_names")?, section.objects("verdicts")?);
        section.finish()?;
        Ok(cases)
    };
    let (names, verdicts) = match read() {
        Ok(cases) => cases,
        Err(problem) => return vec![("device_proof".to_owned(), Err(problem))],
    };
    let verifier = NodeIdentity::generate_ed25519();
    let mut outcomes = Vec::new();
    for case in names {
        outcomes.push((case.path.clone(), check_name(case)));
    }
    for mut case in verdicts {
        let named = case.string("name");
        let (name, outcome) = match named {
            Ok(name) => (name, check_verdict(case, wires, &verifier).await),
            Err(problem) => (case.path.clone(), Err(problem)),
        };
        outcomes.push((format!("verdict_{name}"), outcome));
    }
    outcomes
}
