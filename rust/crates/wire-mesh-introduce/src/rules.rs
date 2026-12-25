//! What a host allows, and what it makes of an introduced peer.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use wire_mesh_group::GroupId;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::transport::PeerAdvert;

/// What a host set for those one introducer vouches for. `P` is one thing the host may let a peer do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marked<P> {
    /// What an introduced peer may do, as far as the introducer may do it too.
    pub rights: BTreeSet<P>,
    /// How many introductions may lie between the introducer and a peer. One means only those it vouches for itself.
    pub depth: NonZeroU8,
}

impl<P> Marked<P> {
    /// `rights` for those the introducer vouches for itself and nobody further.
    #[must_use]
    pub fn new(rights: BTreeSet<P>) -> Self {
        Marked {
            rights,
            depth: NonZeroU8::MIN,
        }
    }
}

/// A group whose admins a host takes as introducers of its members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupIntroducer<P> {
    /// What the host set for the group, which no peer it introduces exceeds.
    pub holds: BTreeSet<P>,
    /// What the host set for those it introduces.
    pub introduced: Marked<P>,
}

/// A host's own rules. A member is named by the hash of its key, as a device is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules<P> {
    /// What the host set for a member by name. It holds whatever anyone introduces.
    pub direct: BTreeMap<DeviceId, BTreeSet<P>>,
    /// The members marked as introducers. One introduces no more than `direct` gives it.
    pub introducers: BTreeMap<DeviceId, Marked<P>>,
    /// The groups whose admins are marked as introducers.
    pub groups: BTreeMap<GroupId, GroupIntroducer<P>>,
    /// Members and devices refused whatever any record or other rule says.
    pub blocked: BTreeSet<DeviceId>,
}

impl<P> Default for Rules<P> {
    fn default() -> Self {
        Rules {
            direct: BTreeMap::new(),
            introducers: BTreeMap::new(),
            groups: BTreeMap::new(),
            blocked: BTreeSet::new(),
        }
    }
}

/// Who a peer was introduced by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Introducer {
    /// A marked member.
    Peer(DeviceId),
    /// The admins of a marked group. What rests on a group also rests on the host's records of it being current.
    Group(GroupId),
}

/// A member the host may deal with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer<P> {
    /// What it may do here.
    pub rights: BTreeSet<P>,
    /// The marked introducers it is reached from now. What it uses counts against each of their branches. Empty for a member the host set rights for that nobody introduces.
    pub introduced_by: BTreeSet<Introducer>,
    /// The adverts its devices signed, for those devices a certificate of its own holds for now.
    pub adverts: Vec<PeerAdvert>,
}
