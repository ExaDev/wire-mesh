//! The `groups` section of `groups.v1.json`: what each record says, and who is a member by the records a host holds, in every order given. The signatures were not made by this implementation.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::Value;
use wire_mesh_group::{Group, Record, RecordHash};
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::{bytes_to_hex, device_id_to_hex};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::to_vec;

use super::obj::{Check, Obj};
use super::specification::Specification;
use super::{json_to_cbor, report_first_divergence};

/// The layout of the `groups` section this binary reads.
const LAYOUT_VERSION: i64 = 1;

pub(crate) type Wires = HashMap<String, Vec<u8>>;

fn read_record(wires: &Wires, name: &str) -> Result<Record, String> {
    let wire = wires
        .get(name)
        .ok_or_else(|| format!("no vector is named {name}"))?;
    Record::decode(wire).map_err(|e| format!("{name}: {e}"))
}

/// Holds the payload of every vector to the claims written out for it, and its hash to the one given. `read` checks the expected payload of the vector it is given the name of against the grammar, and returns the payload and hash the vector has.
pub(crate) fn check_record_claims(
    cases: Vec<Obj>,
    wires: &Wires,
    read: impl Fn(&str, &[u8]) -> Result<(Vec<u8>, RecordHash), String>,
) -> Result<Vec<(String, Check)>, String> {
    let mut unread: BTreeSet<&String> = wires.keys().collect();
    let mut outcomes = Vec::new();
    for mut case in cases {
        let name = case.string("record")?;
        let claims = case.take("claims")?;
        let hash = case.hex("hash_hex")?;
        case.finish()?;
        let check = || {
            let expected = to_vec(&json_to_cbor(&claims)?);
            let (payload, found) = read(&name, &expected)?;
            report_first_divergence(&expected, &payload)?;
            report_first_divergence(&hash, &found.0)
        };
        let outcome = check();
        unread.remove(&name);
        outcomes.push((format!("claims_{name}"), outcome));
    }
    match unread.first() {
        Some(name) => Err(format!("the claims of {name} are not written out")),
        None => Ok(outcomes),
    }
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

pub(crate) fn same<T: PartialEq + std::fmt::Debug>(what: &str, expected: &T, actual: &T) -> Check {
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
        let claims = check_record_claims(section.objects("claims")?, wires, |name, expected| {
            specification.check("group-claims", expected)?;
            let record = read_record(wires, name)?;
            Ok((record.payload().to_vec(), record.hash()))
        })?;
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
