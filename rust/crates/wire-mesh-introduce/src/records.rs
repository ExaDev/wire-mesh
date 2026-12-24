//! What a host has been passed, and what follows from it under its rules.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use wire_mesh_core::domain::gossip_directory::{is_admissible_length, MAX_DIRECTORY_DEVICES};
use wire_mesh_core::domain::mint::MAX_EXACT_INTEGER;
use wire_mesh_core::domain::{verify_peer_advert, PeerAdvertVerdict, RevocationCheck};
use wire_mesh_core::ports::{Clock, Identity};
use wire_mesh_group::Group;
use wire_mesh_invite::{verify_device_certificate, CredentialRefusal};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::tokens::CoseSign1;
use wire_mesh_wire::transport::PeerAdvert;

use crate::passed::{read_introduction, Passed};
use crate::rules::{Introducer, Peer, Rules};

/// Why a host does not take what it is passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The host blocks the member or the device.
    Blocked,
    /// The advert is too long or the device it names did not sign it.
    Advert,
    /// The certificate does not hold for the advert's device.
    Certificate(CredentialRefusal),
    /// The introduction does not hold.
    Vouch,
    /// The introduction is of another member than the certificate's.
    VouchForAnother,
    /// No more is held.
    Full,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Blocked => f.write_str("the host blocks that peer"),
            Refusal::Advert => f.write_str("the advert is not one its device signed"),
            Refusal::Certificate(refusal) => write!(f, "the device's certificate: {refusal}"),
            Refusal::Vouch => f.write_str("the introduction does not hold"),
            Refusal::VouchForAnother => f.write_str("the introduction is of another member"),
            Refusal::Full => f.write_str("no more peers are held"),
        }
    }
}

impl std::error::Error for Refusal {}

/// The most devices held, and the most introductions.
pub const MAX_HELD: usize = MAX_DIRECTORY_DEVICES;

/// The most introductions held that one member made.
pub const MAX_VOUCHES_PER_VOUCHER: usize = MAX_HELD / 8;

/// The most devices held of one member. With [`MAX_VOUCHES_PER_VOUCHER`], those one introducer vouches for itself take at most half the room.
pub const MAX_DEVICES_PER_MEMBER: usize = 4;

/// The introductions of one member by one member, by token-id.
type Vouches = BTreeMap<(DeviceId, DeviceId, Vec<u8>), (u64, CoseSign1)>;

#[derive(Debug, Clone)]
struct Device {
    certificate: CoseSign1,
    expires: u64,
    advert: PeerAdvert,
}

/// The records a host holds about peers passed to it: at most [`MAX_HELD`] devices and as many introductions, [`MAX_DEVICES_PER_MEMBER`] devices of one member and [`MAX_VOUCHES_PER_VOUCHER`] introductions by one.
///
/// When a new record finds no room, those that have expired or been revoked are dropped, and then those about members the rules as they are do not reach.
#[derive(Debug, Clone, Default)]
pub struct Records {
    vouches: Vouches,
    /// By member and device.
    devices: BTreeMap<(DeviceId, DeviceId), Device>,
}

/// What one path of introductions gives each member it reaches.
type Reached<P> = BTreeMap<DeviceId, BTreeSet<P>>;

/// Everyone reached from `first` in at most `depth` introductions, each with no more than `cap` or than the member that introduced it holds.
fn walk<P: Ord + Clone>(
    rules: &Rules<P>,
    vouched: &BTreeMap<DeviceId, BTreeSet<DeviceId>>,
    first: &BTreeSet<DeviceId>,
    cap: &BTreeSet<P>,
    depth: NonZeroU8,
) -> Reached<P> {
    let mut reached = Reached::new();
    let mut hop: Reached<P> = first
        .iter()
        .filter(|member| !rules.blocked.contains(member))
        .map(|member| (*member, cap.clone()))
        .collect();
    for _ in 0..depth.get() {
        let mut next = Reached::new();
        for (member, rights) in hop {
            let holds = rules.direct.get(&member).unwrap_or(&rights);
            let passes: BTreeSet<P> = cap.intersection(holds).cloned().collect();
            for introduced in vouched.get(&member).into_iter().flatten() {
                if !rules.blocked.contains(introduced) {
                    next.entry(*introduced).or_default().extend(passes.clone());
                }
            }
            reached.entry(member).or_default().extend(rights);
        }
        hop = next;
    }
    reached
}

impl Records {
    /// Takes what `passed` holds if it proves itself, whoever passed it on. Whether it introduces anyone is for [`Records::peers`]. `verifier` lends its signature check and nothing of its own.
    ///
    /// Returns the member it is about.
    ///
    /// # Errors
    ///
    /// [`Refusal`], which leaves the records as they were.
    pub async fn take<P: Ord + Clone>(
        &mut self,
        verifier: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
        rules: &Rules<P>,
        groups: &[&Group],
        passed: Passed,
    ) -> Result<DeviceId, Refusal> {
        let Passed {
            vouch,
            certificate,
            advert,
        } = passed;
        let device = advert.device;
        if rules.blocked.contains(&device) {
            return Err(Refusal::Blocked);
        }
        if advert.snapshot_seconds.unsigned_abs() > MAX_EXACT_INTEGER
            || !is_admissible_length(&advert)
            || verify_peer_advert(verifier, &advert).await != PeerAdvertVerdict::Valid
        {
            return Err(Refusal::Advert);
        }
        let certified =
            verify_device_certificate(verifier, clock, revocations, &certificate, device)
                .await
                .map_err(Refusal::Certificate)?;
        let member = certified.member;
        if rules.blocked.contains(&member) {
            return Err(Refusal::Blocked);
        }
        let vouch = match vouch {
            None => None,
            Some(token) => {
                let read = read_introduction(verifier, clock, revocations, &token)
                    .await
                    .ok_or(Refusal::Vouch)?;
                if read.introduced != member {
                    return Err(Refusal::VouchForAnother);
                }
                Some(((read.voucher, member, read.token_id), (read.expires, token)))
            }
        };
        let vouch_key = vouch.as_ref().map(|(key, _)| key);
        if !self.has_room(member, device, vouch_key) {
            self.make_room(verifier, clock, revocations, rules, groups)
                .await;
            if !self.has_room(member, device, vouch_key) {
                return Err(Refusal::Full);
            }
        }

        if let Some((key, (expires, token))) = vouch {
            if self.vouches.get(&key).is_none_or(|held| held.0 < expires) {
                self.vouches.insert(key, (expires, token));
            }
        }
        // The newest of each wins, by what its signer says and never by arrival.
        let held = self
            .devices
            .entry((member, device))
            .or_insert_with(|| Device {
                certificate: certificate.clone(),
                expires: certified.expires,
                advert: advert.clone(),
            });
        if certified.expires > held.expires {
            held.certificate = certificate;
            held.expires = certified.expires;
        }
        if advert.snapshot_seconds >= held.advert.snapshot_seconds {
            held.advert = advert;
        }
        Ok(member)
    }

    fn has_room(
        &self,
        member: DeviceId,
        device: DeviceId,
        vouch: Option<&(DeviceId, DeviceId, Vec<u8>)>,
    ) -> bool {
        let device_fits = self.devices.contains_key(&(member, device))
            || (self.devices.len() < MAX_HELD
                && self.devices.keys().filter(|key| key.0 == member).count()
                    < MAX_DEVICES_PER_MEMBER);
        let vouch_fits = vouch.is_none_or(|new| {
            self.vouches.contains_key(new)
                || (self.vouches.len() < MAX_HELD
                    && self.vouches.keys().filter(|key| key.0 == new.0).count()
                        < MAX_VOUCHES_PER_VOUCHER)
        });
        device_fits && vouch_fits
    }

    /// Drops what no longer holds, and then what is about members `rules` do not reach.
    async fn make_room<P: Ord + Clone>(
        &mut self,
        verifier: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
        rules: &Rules<P>,
        groups: &[&Group],
    ) {
        let mut lapsed = Vec::new();
        for (key, (_, token)) in &self.vouches {
            if read_introduction(verifier, clock, revocations, token)
                .await
                .is_none()
            {
                lapsed.push(key.clone());
            }
        }
        for key in lapsed {
            self.vouches.remove(&key);
        }
        let mut lapsed = Vec::new();
        for (key, held) in &self.devices {
            let certified =
                verify_device_certificate(verifier, clock, revocations, &held.certificate, key.1);
            if certified.await.is_err() {
                lapsed.push(*key);
            }
        }
        for key in lapsed {
            self.devices.remove(&key);
        }

        let mut vouched: BTreeMap<DeviceId, BTreeSet<DeviceId>> = BTreeMap::new();
        for (voucher, introduced, _) in self.vouches.keys() {
            vouched.entry(*voucher).or_default().insert(*introduced);
        }
        let mut reached: BTreeSet<DeviceId> = rules.direct.keys().copied().collect();
        for (introducer, marked) in &rules.introducers {
            if let Some(first) = vouched.get(introducer) {
                let none = BTreeSet::<P>::new();
                reached.extend(walk(rules, &vouched, first, &none, marked.depth).into_keys());
            }
        }
        for group in groups {
            if let Some(rule) = rules.groups.get(&group.id()) {
                let none = BTreeSet::<P>::new();
                let depth = rule.introduced.depth;
                reached.extend(walk(rules, &vouched, &group.members(), &none, depth).into_keys());
            }
        }
        self.devices
            .retain(|(member, _), _| reached.contains(member));
        self.vouches.retain(|(voucher, _, _), _| {
            rules.introducers.contains_key(voucher) || reached.contains(voucher)
        });
    }

    /// The members the host may deal with now under `rules`: those it set rights for, and those a marked introducer reaches. A group is asked only if it is among `groups`.
    ///
    /// A member named in [`Rules::direct`] has exactly those rights. Another has what the paths that reach it give together, and is listed only while a device of its own can be shown. A revocation store that cannot answer leaves whatever it was asked about out.
    pub async fn peers<P: Ord + Clone>(
        &self,
        verifier: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
        rules: &Rules<P>,
        groups: &[&Group],
    ) -> BTreeMap<DeviceId, Peer<P>> {
        let mut vouched: BTreeMap<DeviceId, BTreeSet<DeviceId>> = BTreeMap::new();
        for (_, token) in self.vouches.values() {
            if let Some(vouch) = read_introduction(verifier, clock, revocations, token).await {
                if !rules.blocked.contains(&vouch.voucher) {
                    vouched
                        .entry(vouch.voucher)
                        .or_default()
                        .insert(vouch.introduced);
                }
            }
        }

        let mut paths: Vec<(Introducer, Reached<P>)> = Vec::new();
        for (introducer, marked) in &rules.introducers {
            let Some(first) = vouched.get(introducer) else {
                continue;
            };
            let cap = match rules.direct.get(introducer) {
                Some(holds) => marked.rights.intersection(holds).cloned().collect(),
                None => BTreeSet::new(),
            };
            let reached = walk(rules, &vouched, first, &cap, marked.depth);
            paths.push((Introducer::Peer(*introducer), reached));
        }
        for group in groups {
            let Some(rule) = rules.groups.get(&group.id()) else {
                continue;
            };
            let cap = rule
                .introduced
                .rights
                .intersection(&rule.holds)
                .cloned()
                .collect();
            let reached = walk(
                rules,
                &vouched,
                &group.members(),
                &cap,
                rule.introduced.depth,
            );
            paths.push((Introducer::Group(group.id()), reached));
        }

        let mut adverts: BTreeMap<DeviceId, Vec<PeerAdvert>> = BTreeMap::new();
        for ((member, device), held) in &self.devices {
            if rules.blocked.contains(member) || rules.blocked.contains(device) {
                continue;
            }
            let certified =
                verify_device_certificate(verifier, clock, revocations, &held.certificate, *device);
            if certified.await.is_ok() {
                adverts
                    .entry(*member)
                    .or_default()
                    .push(held.advert.clone());
            }
        }

        let mut peers: BTreeMap<DeviceId, Peer<P>> = BTreeMap::new();
        for (introducer, reached) in paths {
            for (member, rights) in reached {
                if !adverts.contains_key(&member) {
                    continue;
                }
                let peer = peers.entry(member).or_insert_with(|| Peer {
                    rights: BTreeSet::new(),
                    introduced_by: BTreeSet::new(),
                    adverts: Vec::new(),
                });
                peer.rights.extend(rights);
                peer.introduced_by.insert(introducer);
            }
        }
        for (member, rights) in &rules.direct {
            if rules.blocked.contains(member) {
                continue;
            }
            peers
                .entry(*member)
                .or_insert_with(|| Peer {
                    rights: BTreeSet::new(),
                    introduced_by: BTreeSet::new(),
                    adverts: Vec::new(),
                })
                .rights
                .clone_from(rights);
        }
        for (member, peer) in &mut peers {
            peer.adverts = adverts.remove(member).unwrap_or_default();
        }
        peers
    }
}
