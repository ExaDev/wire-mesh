//! The `freshness` section of `freshness.v1.json`: what each record says, and what a host makes of them once it has been offered some. The signatures were not made by this implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;
use wire_mesh_group::{
    Completion, Freshness, FreshnessError, GroupStore, Record, RecordHash, Refusal, SignerRecord,
    SignerRefusal, Standing, StoreError,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::domain::bytes_to_hex;
use wire_mesh_kernel::ports::Clock;

use super::groups::{check_record_claims, same, Wires};
use super::obj::{Check, Obj};
use super::specification::Specification;

/// The layout of the `freshness` section this binary reads.
const LAYOUT_VERSION: i64 = 1;

/// A record of the group, or one of its signers'.
pub(crate) enum Offered {
    Group(Record),
    Signers(SignerRecord),
}

impl Offered {
    pub(crate) fn decode(wire: &[u8]) -> Result<Self, String> {
        // The payload names its type, so no bytes are both.
        Record::decode(wire)
            .map(Offered::Group)
            .or_else(|_| SignerRecord::decode(wire).map(Offered::Signers))
            .map_err(|error| error.to_string())
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Offered::Group(record) => record.encode(),
            Offered::Signers(record) => record.encode(),
        }
    }

    /// The rule that describes it.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            Offered::Group(_) => "group-record",
            Offered::Signers(_) => "group-signer-record",
        }
    }

    pub(crate) fn payload_rule(&self) -> &'static str {
        match self {
            Offered::Group(_) => "group-claims",
            Offered::Signers(_) => "group-signer-claims",
        }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        match self {
            Offered::Group(record) => record.payload(),
            Offered::Signers(record) => record.payload(),
        }
    }

    pub(crate) fn hash(&self) -> RecordHash {
        match self {
            Offered::Group(record) => record.hash(),
            Offered::Signers(record) => record.hash(),
        }
    }
}

fn read(wires: &Wires, name: &str) -> Result<Offered, String> {
    let wire = wires
        .get(name)
        .ok_or_else(|| format!("no vector is named {name}"))?;
    Offered::decode(wire).map_err(|e| format!("{name}: {e}"))
}

fn read_founding(wires: &Wires, name: &str) -> Result<Record, String> {
    match read(wires, name)? {
        Offered::Group(record) => Ok(record),
        Offered::Signers(_) => Err(format!("{name} founds no group")),
    }
}

fn reason(refusal: &SignerRefusal) -> &'static str {
    match refusal {
        SignerRefusal::OtherGroup => "other-group",
        SignerRefusal::Missing(_) => "missing",
        SignerRefusal::TooFewSignatures { .. } => "too-few-signatures",
        SignerRefusal::NotInOffice { .. } => "not-in-office",
        SignerRefusal::Expired { .. } => "expired",
        SignerRefusal::Behind(_) => "behind",
        SignerRefusal::Rival => "rival",
        SignerRefusal::Invalid(_) => "invalid",
    }
}

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_unix_ms(&self) -> u64 {
        self.0
    }
}

fn completion(completion: Option<Completion>) -> Value {
    match completion {
        None => Value::Null,
        Some(Completion::Complete) => "complete".into(),
        Some(Completion::Void) => "void".into(),
        Some(Completion::Incomplete { acknowledged, .. }) => acknowledged.len().into(),
    }
}

async fn check_scenario(mut case: Obj, wires: &Wires, founding: &Record) -> Check {
    let clock = Arc::new(FixedClock(case.unsigned("now")?));
    let offered = case.strings("offered")?;
    let refused: BTreeMap<String, String> =
        serde_json::from_value(case.take("refused")?).map_err(|e| format!("refused: {e}"))?;
    let current_until = case.optional_unsigned("current_until")?;
    let term = case.string("term")?;
    let holds_window = case.boolean("holds_window")?;
    let removals: BTreeMap<String, Value> =
        serde_json::from_value(case.take("removals")?).map_err(|e| format!("removals: {e}"))?;
    case.finish()?;

    let store = GroupStore::found(
        Arc::new(MemoryStorage::new()),
        Arc::new(NodeIdentity::generate_ed25519()),
        founding.group(),
        founding.clone(),
    )
    .await
    .map_err(|e| format!("the founding record: {e}"))?;
    let store = Arc::new(store);
    let freshness = Freshness::open(Arc::clone(&store), clock)
        .await
        .map_err(|e| e.to_string())?;
    let mut turned_away = BTreeMap::new();
    for name in offered {
        match read(wires, &name)? {
            Offered::Group(record) => match store.accept(&record.encode()).await {
                Ok(_) => {}
                Err(StoreError::Refused(Refusal::Settled { .. })) => {
                    turned_away.insert(name, "settled".to_owned());
                }
                Err(error) => return Err(format!("{name}: {error}")),
            },
            Offered::Signers(record) => match freshness.accept(&record.encode()).await {
                Ok(_) => {}
                Err(FreshnessError::Refused(refusal)) => {
                    turned_away.insert(name, reason(&refusal).to_owned());
                }
                Err(error) => return Err(format!("{name}: {error}")),
            },
        }
    }
    same("refused", &refused, &turned_away)?;
    let until = match freshness.standing().await {
        Standing::Current { until } => Some(until),
        Standing::Lapsed { .. } | Standing::Unstated => None,
    };
    same("current_until", &current_until, &until)?;
    let office = freshness.office().await;
    same("term", &read(wires, &term)?.hash(), &office.term)?;
    same("holds_window", &holds_window, &office.holds_window)?;
    let mut incomplete = BTreeSet::new();
    for (name, expected) in removals {
        let removal = read(wires, &name)?.hash();
        let found = completion(freshness.completion(&removal).await);
        same(&name, &expected, &found)?;
        if found.is_number() {
            incomplete.insert(bytes_to_hex(&removal.0));
        }
    }
    let listed: BTreeSet<String> = freshness
        .incomplete_removals()
        .await
        .iter()
        .map(|removal| bytes_to_hex(&removal.0))
        .collect();
    same("the incomplete removals", &incomplete, &listed)
}

/// Runs every case of the section, each with its name.
pub(crate) async fn check_section(
    section: &Value,
    wires: &Wires,
    specification: &Specification,
) -> Vec<(String, Check)> {
    let read_section = || {
        let mut section = Obj::new(section, "freshness")?;
        let layout = section.integer("layout_version")?;
        if layout != LAYOUT_VERSION {
            return Err(format!("layout {layout} is not {LAYOUT_VERSION}"));
        }
        let founding = read_founding(wires, &section.string("founding")?)?;
        let claims = check_record_claims(section.objects("claims")?, wires, |name, expected| {
            let offered = read(wires, name)?;
            specification.check(offered.payload_rule(), expected)?;
            Ok((offered.payload().to_vec(), offered.hash()))
        })?;
        let scenarios = section.objects("scenarios")?;
        section.finish()?;
        Ok((founding, claims, scenarios))
    };
    let (founding, mut outcomes, scenarios) = match read_section() {
        Ok(cases) => cases,
        Err(problem) => return vec![("freshness".to_owned(), Err(problem))],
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
