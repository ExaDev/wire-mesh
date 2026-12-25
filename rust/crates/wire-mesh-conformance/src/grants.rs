//! The `grants` section of `grants.v1.json`: what each record and grant says, and whether a host goes by a credential once it has been offered some records and statements. The signatures were not made by this implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;
use wire_mesh_group::{
    Credential, Federation, Freshness, GroupId, GroupStore, RecordHash, Right, Rules, Source,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::domain::RevocationView;
use wire_mesh_kernel::ports::Clock;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb};

use super::freshness::Offered;
use super::groups::{check_record_claims, same, Wires};
use super::obj::{Check, Obj};
use super::specification::Specification;

/// The layout of the `grants` section this binary reads.
const LAYOUT_VERSION: i64 = 1;

/// A record or statement of a group, or what somebody shows a host.
pub(crate) enum Vectored {
    Offered(Offered),
    Shown(Credential),
}

impl Vectored {
    pub(crate) fn decode(wire: &[u8]) -> Result<Self, String> {
        // A record and a grant are maps with other keys, and a token is a list, so no bytes are two of them.
        Offered::decode(wire).map(Vectored::Offered).or_else(|_| {
            Credential::decode(wire)
                .map(Vectored::Shown)
                .map_err(|error| error.to_string())
        })
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Vectored::Offered(offered) => offered.encode(),
            Vectored::Shown(credential) => credential.encode(),
        }
    }

    /// The rule that describes it.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            Vectored::Offered(offered) => offered.rule(),
            Vectored::Shown(Credential::Grant(_)) => "group-grant",
            Vectored::Shown(Credential::Token(_)) => "capability-token",
        }
    }
}

fn read(wires: &Wires, name: &str) -> Result<Vectored, String> {
    let wire = wires
        .get(name)
        .ok_or_else(|| format!("no vector is named {name}"))?;
    Vectored::decode(wire).map_err(|e| format!("{name}: {e}"))
}

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_unix_ms(&self) -> u64 {
        self.0
    }
}

fn read_right(from: &mut Obj) -> Result<Right, String> {
    let mut scope = from.object("scope")?;
    let right = Right {
        capability: CapabilityVerb(from.string("capability")?),
        scope: CapabilityScope {
            kind: scope.string("kind")?,
            path: scope.optional_string("path")?,
        },
    };
    scope.finish()?;
    Ok(right)
}

async fn check_case(mut case: Obj, wires: &Wires, foundings: &[String]) -> Check {
    let now = case.unsigned("now")?;
    let offered = case.strings("offered")?;
    let Vectored::Shown(credential) = read(wires, &case.string("credential")?)? else {
        return Err("the credential is a record".to_owned());
    };
    let member = DeviceId(case.fixed("member")?);
    let mut wanted = case.object("wanted")?;
    let asked = read_right(&mut wanted)?;
    wanted.finish()?;
    let mut honoured = Vec::new();
    for mut one in case.objects("honours")? {
        honoured.push((one.fixed::<32>("word_of")?, read_right(&mut one)?));
        one.finish()?;
    }
    let mut outcome = case.object("outcome")?;
    let until = outcome.optional_unsigned("until")?;
    let refused = outcome.optional_string("refused")?;
    outcome.finish()?;
    case.finish()?;
    let expected = match (until, refused) {
        (Some(until), None) => Ok(until),
        (None, Some(reason)) => Err(reason),
        _ => return Err("the outcome is either a time or a reason".to_owned()),
    };

    let clock: Arc<dyn Clock> = Arc::new(FixedClock(now));
    let mut kept: BTreeMap<GroupId, Arc<Freshness>> = BTreeMap::new();
    for name in foundings {
        let Vectored::Offered(Offered::Group(founding)) = read(wires, name)? else {
            return Err(format!("{name} founds no group"));
        };
        let store = GroupStore::found(
            Arc::new(MemoryStorage::new()),
            Arc::new(NodeIdentity::generate_ed25519()),
            founding.group(),
            founding.clone(),
        )
        .await
        .map_err(|e| format!("{name}: {e}"))?;
        let freshness = Freshness::open(Arc::new(store), Arc::clone(&clock))
            .await
            .map_err(|e| e.to_string())?;
        kept.insert(founding.group(), Arc::new(freshness));
    }
    for name in offered {
        let of = |group: GroupId| {
            kept.get(&group)
                .ok_or_else(|| format!("{name} is of no group that is kept"))
        };
        match read(wires, &name)? {
            Vectored::Offered(Offered::Group(record)) => {
                let store = of(record.group())?.store();
                store
                    .accept(&record.encode())
                    .await
                    .map_err(|e| format!("{name}: {e}"))?;
            }
            Vectored::Offered(Offered::Signers(record)) => {
                of(record.claims().group())?
                    .accept(&record.encode())
                    .await
                    .map_err(|e| format!("{name}: {e}"))?;
            }
            Vectored::Shown(_) => return Err(format!("{name} is no record")),
        }
    }
    let mut rules = Rules {
        honours: BTreeMap::new(),
        blocked: BTreeSet::new(),
    };
    for (whose, right) in honoured {
        let group = GroupId(whose);
        let source = if kept.contains_key(&group) {
            Source::Group(group)
        } else {
            Source::Member(DeviceId(whose))
        };
        rules.honours.entry(source).or_default().push(right);
    }
    let federation = Federation::new(
        kept.into_values(),
        Arc::new(NodeIdentity::generate_ed25519()),
        clock,
        Arc::new(RevocationView::new()),
    );
    let found = federation
        .check(&credential, member, &asked, &rules)
        .await
        .map(|granted| granted.until)
        .map_err(|refusal| refusal.code().to_owned());
    same("the outcome", &expected, &found)
}

/// Runs every case of the section, each with its name.
pub(crate) async fn check_section(
    section: &Value,
    wires: &Wires,
    specification: &Specification,
) -> Vec<(String, Check)> {
    let read_section = || {
        let mut section = Obj::new(section, "grants")?;
        let layout = section.integer("layout_version")?;
        if layout != LAYOUT_VERSION {
            return Err(format!("layout {layout} is not {LAYOUT_VERSION}"));
        }
        let foundings = section.strings("founding")?;
        // What a token says is pinned by the token vectors, and what it does here by the cases.
        let mut written_out = Wires::new();
        for (name, wire) in wires {
            if !matches!(
                Vectored::decode(wire)?,
                Vectored::Shown(Credential::Token(_))
            ) {
                written_out.insert(name.clone(), wire.clone());
            }
        }
        let claims = check_record_claims(
            section.objects("claims")?,
            &written_out,
            |name, expected| match read(wires, name)? {
                Vectored::Offered(offered) => {
                    specification.check(offered.payload_rule(), expected)?;
                    Ok((offered.payload().to_vec(), offered.hash()))
                }
                Vectored::Shown(Credential::Grant(grant)) => {
                    specification.check("group-grant", expected)?;
                    Ok((grant.encode(), RecordHash(grant.hash().0)))
                }
                Vectored::Shown(Credential::Token(_)) => Err("it is a token".to_owned()),
            },
        )?;
        let cases = section.objects("cases")?;
        section.finish()?;
        Ok((foundings, claims, cases))
    };
    let (foundings, mut outcomes, cases) = match read_section() {
        Ok(cases) => cases,
        Err(problem) => return vec![("grants".to_owned(), Err(problem))],
    };
    for mut case in cases {
        let named = case.string("name");
        outcomes.push(match named {
            Ok(name) => (
                format!("case_{name}"),
                check_case(case, wires, &foundings).await,
            ),
            Err(problem) => (case.path.clone(), Err(problem)),
        });
    }
    outcomes
}
