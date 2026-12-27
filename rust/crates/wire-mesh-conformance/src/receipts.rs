//! The `receipts` section of `receipts.v1.json`: what each receipt says, and the balance that two members have by those they hold. The signatures were not made by this implementation.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use wire_mesh_group::RecordHash;
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_receipt::{Balance, Ledger, Receipt, Tally, Unit};

use super::groups::{check_record_claims, same, Wires};
use super::obj::{Check, Obj};
use super::specification::Specification;

/// The layout of the `receipts` section this binary reads.
const LAYOUT_VERSION: i64 = 1;

fn read(wires: &Wires, name: &str) -> Result<Receipt, String> {
    let wire = wires
        .get(name)
        .ok_or_else(|| format!("no vector is named {name}"))?;
    Receipt::decode(wire).map_err(|e| format!("{name}: {e}"))
}

fn read_tallies(tallies: Vec<Obj>) -> Result<BTreeMap<Unit, Tally>, String> {
    let mut read = BTreeMap::new();
    for mut one in tallies {
        let (unit, of) = (one.string("unit")?, one.optional_string("of")?);
        let unit = match (unit.as_str(), of) {
            ("input-tokens", Some(model)) => Unit::InputTokens(model),
            ("cached-tokens", Some(model)) => Unit::CachedTokens(model),
            ("output-tokens", Some(model)) => Unit::OutputTokens(model),
            ("hardware-milliseconds", Some(hardware)) => Unit::HardwareMilliseconds(hardware),
            ("byte-milliseconds", None) => Unit::ByteMilliseconds,
            (other, _) => return Err(format!("{} is in no unit {other}", one.path)),
        };
        // Written as text, for a product of two numbers can be more than JSON readers hold.
        let mut amount = |key: &str| {
            let text = one.string(key)?;
            text.parse().map_err(|e| format!("{text}: {e}"))
        };
        let tally = Tally {
            total: amount("total")?,
            disputed: amount("disputed")?,
        };
        one.finish()?;
        if read.insert(unit, tally).is_some() {
            return Err("a unit is given twice".to_owned());
        }
    }
    Ok(read)
}

/// Gives both members the receipts, in the order given and in the opposite one, and compares what they make of them.
async fn check_case(mut case: Obj, wires: &Wires) -> Check {
    let member = DeviceId(case.fixed("member")?);
    let other = DeviceId(case.fixed("other")?);
    let mut names = case.strings("receipts")?;
    let mut refused = BTreeSet::new();
    for mut one in case.objects("refused")? {
        refused.insert((one.string("receipt")?, one.string("reason")?));
        one.finish()?;
    }
    let balance = Balance {
        lent: read_tallies(case.objects("lent")?)?,
        borrowed: read_tallies(case.objects("borrowed")?)?,
    };
    case.finish()?;
    let verifier = NodeIdentity::generate_ed25519();
    let sides = [
        (member, other, balance.clone()),
        (other, member, balance.mirrored()),
    ];
    for order in ["the order given", "the opposite order"] {
        for (whose, with, expected) in &sides {
            let mut ledger = Ledger::new(*whose);
            let mut turned_away = BTreeSet::new();
            for name in &names {
                let receipt = read(wires, name)?;
                if let Err(refusal) = ledger.record(&verifier, receipt).await {
                    turned_away.insert((name.clone(), refusal.code().to_owned()));
                }
            }
            let of = |what: &str| format!("{what} of {whose:?} in {order}");
            // What one member did for itself is refused by the other as between others, so only the first is held to the reasons.
            if *whose == member {
                same(&of("refused"), &refused, &turned_away)?;
            }
            same(&of("balance"), expected, &ledger.balance(with))?;
        }
        names.reverse();
    }
    Ok(())
}

/// Runs every case of the section, each with its name.
pub(crate) async fn check_section(
    section: &Value,
    wires: &Wires,
    specification: &Specification,
) -> Vec<(String, Check)> {
    let read_section = || {
        let mut section = Obj::new(section, "receipts")?;
        let layout = section.integer("layout_version")?;
        if layout != LAYOUT_VERSION {
            return Err(format!("layout {layout} is not {LAYOUT_VERSION}"));
        }
        let claims = check_record_claims(section.objects("claims")?, wires, |name, expected| {
            specification.check("usage-receipt-claims", expected)?;
            let receipt = read(wires, name)?;
            let request = &receipt.claims().request;
            specification.check("usage-request", &request.encode())?;
            specification.check("usage-request-claims", request.payload())?;
            Ok((receipt.payload().to_vec(), RecordHash(receipt.hash())))
        })?;
        let cases = section.objects("cases")?;
        section.finish()?;
        Ok((claims, cases))
    };
    let (mut outcomes, cases) = match read_section() {
        Ok(cases) => cases,
        Err(problem) => return vec![("receipts".to_owned(), Err(problem))],
    };
    for mut case in cases {
        let named = case.string("name");
        outcomes.push(match named {
            Ok(name) => (format!("case_{name}"), check_case(case, wires).await),
            Err(problem) => (case.path.clone(), Err(problem)),
        });
    }
    outcomes
}
