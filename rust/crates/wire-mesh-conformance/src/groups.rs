//! The `groups` section of `groups.v1.json`: what each record says, and who is a member by the records a host holds, in every order given. The signatures were not made by this implementation.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::Value;
use wire_mesh_core::adapters::NodeIdentity;
use wire_mesh_core::domain::{bytes_to_hex, device_id_to_hex};
use wire_mesh_group::{Group, Record, RecordHash};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::to_vec;

use super::obj::{Check, Obj};
use super::specification::Specification;
use super::{json_to_cbor, report_first_divergence};

/// The layout of the `groups` section this binary reads.
const LAYOUT_VERSION: i64 = 1;

type Wires = HashMap<String, Vec<u8>>;

fn read_record(wires: &Wires, name: &str) -> Result<Record, String> {
    let wire = wires
        .get(name)
        .ok_or_else(|| format!("no vector is named {name}"))?;
    Record::decode(wire).map_err(|e| format!("{name}: {e}"))
}

/// Holds a record's payload to the grammar and to the claims written out for it, and its hash to the one given.
fn check_claims(
    mut case: Obj,
    wires: &Wires,
    specification: &Specification,
) -> Result<(String, Check), String> {
    let name = case.string("record")?;
    let claims = case.take("claims")?;
    let hash = case.hex("hash_hex")?;
    case.finish()?;
    let check = || {
        let payload = to_vec(&json_to_cbor(&claims)?);
        specification.check("group-claims", &payload)?;
        let record = read_record(wires, &name)?;
        report_first_divergence(&payload, record.payload())?;
        report_first_divergence(&hash, &record.hash().0)
    };
    let outcome = check();
    Ok((name, outcome))
}

fn devices<'a>(ids: impl IntoIterator<Item = &'a DeviceId>) -> Vec<String> {
    ids.into_iter().map(device_id_to_hex).collect()
}

fn hashes<'a>(hashes: impl IntoIterator<Item = &'a RecordHash>) -> Vec<String> {
    hashes
        .into_iter()
        .map(|hash| bytes_to_hex(&hash.0))
        .collect()
}

fn same<T: PartialEq + std::fmt::Debug>(what: &str, expected: &T, actual: &T) -> Check {
    if expected == actual {
        Ok(())
    } else {
        Err(format!("{what}: expected {expected:?}, got {actual:?}"))
    }
}

/// Offers a host the records of each order and compares what it makes of them.
async fn check_scenario(mut case: Obj, wires: &Wires, founding: &Record) -> Check {
    let Value::Array(orders) = case.take("orders")? else {
        return Err("orders is not an array".to_owned());
    };
    let refused: BTreeSet<String> = case.strings("refused")?.into_iter().collect();
    let members = case.strings("members")?;
    let forked = case.strings("forked")?;
    let missing = case.strings("missing")?;
    let conflict = case
        .optional_object("conflict")?
        .map(|mut conflict| {
            let read = (
                conflict.unsigned("number")?,
                conflict.strings("records")?,
                conflict.strings("double_signers")?,
            );
            conflict.finish().map(|()| read)
        })
        .transpose()?;
    case.finish()?;
    if orders.is_empty() {
        return Err("it has no order to deliver the records in".to_owned());
    }
    let verifier = NodeIdentity::generate_ed25519();
    for (at, order) in orders.iter().enumerate() {
        let order: Vec<String> =
            serde_json::from_value(order.clone()).map_err(|e| format!("order {at}: {e}"))?;
        let mut group = Group::found(&verifier, founding.group(), founding.clone())
            .await
            .map_err(|e| format!("the founding record: {e}"))?;
        let mut turned_away = BTreeSet::new();
        for name in order {
            if let Err(refusal) = group.accept(&verifier, read_record(wires, &name)?).await {
                if !refused.contains(&name) {
                    return Err(format!("order {at}: {name} was refused: {refusal}"));
                }
                turned_away.insert(name);
            }
        }
        let of = |what: &str| format!("order {at}, {what}");
        same(&of("refused"), &refused, &turned_away)?;
        same(&of("members"), &members, &devices(&group.members()))?;
        let forks: BTreeMap<_, _> = group.forks().into_iter().map(|f| (f.admin, f)).collect();
        same(&of("forked"), &forked, &devices(forks.keys()))?;
        same(&of("missing"), &missing, &hashes(&group.missing()))?;
        let found = group.conflict().map(|conflict| {
            (
                conflict.number,
                hashes(&conflict.records),
                devices(&conflict.double_signers),
            )
        });
        same(&of("conflict"), &conflict, &found)?;
    }
    Ok(())
}

/// Runs every case of the section, each with its name.
pub(crate) async fn check_section(
    section: &Value,
    wires: &Wires,
    specification: &Specification,
) -> Vec<(String, Check)> {
    let read = || {
        let mut section = Obj::new(section, "groups")?;
        let layout = section.integer("layout_version")?;
        if layout != LAYOUT_VERSION {
            return Err(format!("layout {layout} is not {LAYOUT_VERSION}"));
        }
        let founding = read_record(wires, &section.string("founding")?)?;
        let mut unread: BTreeSet<&String> = wires.keys().collect();
        let mut claims = Vec::new();
        for case in section.objects("claims")? {
            let (name, outcome) = check_claims(case, wires, specification)?;
            unread.remove(&name);
            claims.push((format!("claims_{name}"), outcome));
        }
        if let Some(name) = unread.first() {
            return Err(format!("the claims of {name} are not written out"));
        }
        let scenarios = section.objects("scenarios")?;
        section.finish()?;
        Ok((founding, claims, scenarios))
    };
    let (founding, mut outcomes, scenarios) = match read() {
        Ok(cases) => cases,
        Err(problem) => return vec![("groups".to_owned(), Err(problem))],
    };
    for mut case in scenarios {
        let named = case.string("name");
        outcomes.push(match named {
            Ok(name) => (
                format!("scenario_{name}"),
                check_scenario(case, wires, &founding).await,
            ),
            Err(problem) => (case.path.clone(), Err(problem)),
        });
    }
    outcomes
}
