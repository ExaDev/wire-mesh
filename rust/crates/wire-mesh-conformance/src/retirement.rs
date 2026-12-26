//! `retirement.v1.json`: a key's retirement as minted, and the verdicts of a verifier that holds it.

use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::mint::mint_key_retirement;
use wire_mesh_kernel::domain::tokens::{verify_capability_token, TokenRejection, TokenVerdict};
use wire_mesh_kernel::domain::RevocationView;
use wire_mesh_kernel::ports::Identity;
use wire_mesh_kernel::wire::management::RevocationEntry;
use wire_mesh_kernel::wire::tokens::CoseSign1;

use crate::mint::FixedClock;

type Check = Result<(), String>;
type Wires = HashMap<String, Vec<u8>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Section {
    layout_version: u64,
    now_ms: u64,
    identities: BTreeMap<String, Key>,
    retirements: Vec<Retirement>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    synthetic: bool,
    secret_hex: String,
    public_key_hex: String,
    device_id_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retirement {
    identity: String,
    retired_at: u64,
    vector: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    token: String,
    revocations: Vec<String>,
    expected: String,
}

fn identity(section: &Section, name: &str) -> Result<NodeIdentity, String> {
    let key = section
        .identities
        .get(name)
        .ok_or_else(|| format!("no identity {name}"))?;
    if !key.synthetic {
        return Err(format!("identity {name} is not marked synthetic"));
    }
    let node = NodeIdentity::from_ed25519_secret(&crate::decode_hex(&key.secret_hex)?)
        .map_err(|e| e.to_string())?;
    crate::report_first_divergence(
        &crate::decode_hex(&key.public_key_hex)?,
        &node.identity_key().public_key,
    )?;
    crate::report_first_divergence(
        &crate::decode_hex(&key.device_id_hex)?,
        node.device_id().as_bytes(),
    )?;
    Ok(node)
}

fn cose(wires: &Wires, name: &str) -> Result<CoseSign1, String> {
    let wire = wires.get(name).ok_or_else(|| format!("no vector {name}"))?;
    CoseSign1::decode_bytes(wire).map_err(|e| e.to_string())
}

async fn check_retirement(section: &Section, wires: &Wires, retirement: &Retirement) -> Check {
    let key = identity(section, &retirement.identity)?;
    let entry = mint_key_retirement(&key, retirement.retired_at)
        .await
        .map_err(|e| e.to_string())?;
    let expected = wires
        .get(&retirement.vector)
        .ok_or_else(|| format!("no vector {}", retirement.vector))?;
    crate::report_first_divergence(expected, &entry.0.encode_to_vec())
}

async fn check_case(section: &Section, wires: &Wires, case: &Case) -> Check {
    // Verifying takes no key of its own; any identity serves.
    let verifier = NodeIdentity::generate_ed25519();
    let mut view = RevocationView::new();
    for name in &case.revocations {
        view.verify_and_insert(&RevocationEntry(cose(wires, name)?), &verifier)
            .await
            .map_err(|e| format!("{name} is not admitted: {e}"))?;
    }
    let verdict = verify_capability_token(
        &verifier,
        &FixedClock(section.now_ms),
        &view,
        &cose(wires, &case.token)?,
        None,
    )
    .await;
    let reached = match verdict {
        TokenVerdict::Valid { .. } => "valid",
        TokenVerdict::Invalid(TokenRejection::Revoked { .. }) => "revoked",
        TokenVerdict::Invalid(why) => return Err(why.to_string()),
    };
    if reached == case.expected {
        Ok(())
    } else {
        Err(format!("expected {}, got {reached}", case.expected))
    }
}

/// Runs every check of the section and names each.
pub(crate) async fn check_section(
    value: &serde_json::Value,
    wires: &Wires,
) -> Vec<(String, Check)> {
    let section = match Section::deserialize(value) {
        Ok(section) if section.layout_version == 1 => section,
        Ok(_) => panic!("retirement.v1.json has an unknown layout_version"),
        Err(e) => panic!("retirement.v1.json is not a valid vector file: {e}"),
    };
    let mut results = Vec::new();
    for retirement in &section.retirements {
        results.push((
            format!("retirement:mint:{}", retirement.identity),
            check_retirement(&section, wires, retirement).await,
        ));
    }
    for case in &section.cases {
        results.push((
            format!("retirement:{}", case.name),
            check_case(&section, wires, case).await,
        ));
    }
    results
}
