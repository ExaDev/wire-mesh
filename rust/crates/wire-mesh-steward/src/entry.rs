//! What stewards agree on, and which entry can follow which.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use wire_mesh_kernel::wire::fields::{bytes, map, FieldError, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;

use crate::terms::Terms;

/// Names an entry: the SHA-256 of its encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryHash(pub [u8; 32]);

/// One entry of the order that stewards agree on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// The host `holder` has the lease under `number`, which is one more than the last. The host still needs a grant for it.
    Lease {
        /// Counted from 1.
        number: u64,
        /// The host.
        holder: DeviceId,
    },
    /// The lease `number` is over before its time, as when its holder was removed or its device revoked. Nothing more is recorded under it.
    Ended {
        /// The last lease.
        number: u64,
    },
    /// The state of the job that a host may go on from, stored at the job's destination.
    Checkpoint {
        /// The lease it was made under, which is the last.
        number: u64,
        /// The name of its content.
        content: [u8; 32],
    },
    /// What the job came to. There is one, and no lease or checkpoint after it.
    Result {
        /// The lease it was made under, which is the last.
        number: u64,
        /// The name of its content.
        content: [u8; 32],
    },
    /// Others decide from now on. It is the last entry.
    Handover {
        /// Names who does, as the job's owner has it: the hash of the terms of other stewards, or of the job's next record.
        authority: [u8; 32],
    },
}

const LEASE: &str = "lease";
const ENDED: &str = "ended";
const CHECKPOINT: &str = "checkpoint";
const RESULT: &str = "result";
const HANDOVER: &str = "handover";

impl Entry {
    pub(crate) fn value(&self) -> CborValue {
        let text = |text: &str| Some(CborValue::Text(text.to_owned()));
        let number = |number: &u64| Some(CborValue::UInt(*number));
        match self {
            Entry::Lease { number: of, holder } => map([
                ("type", text(LEASE)),
                ("number", number(of)),
                ("holder", Some(bytes(holder.as_ref()))),
            ]),
            Entry::Ended { number: of } => map([("type", text(ENDED)), ("number", number(of))]),
            Entry::Checkpoint {
                number: of,
                content,
            } => map([
                ("type", text(CHECKPOINT)),
                ("number", number(of)),
                ("content", Some(bytes(content))),
            ]),
            Entry::Result {
                number: of,
                content,
            } => map([
                ("type", text(RESULT)),
                ("number", number(of)),
                ("content", Some(bytes(content))),
            ]),
            Entry::Handover { authority } => map([
                ("type", text(HANDOVER)),
                ("authority", Some(bytes(authority))),
            ]),
        }
    }

    pub(crate) fn read(mut fields: Fields) -> Result<Self, FieldError> {
        let kind = fields.text("type")?;
        let entry = match kind.as_str() {
            LEASE => Entry::Lease {
                number: fields.uint("number")?,
                holder: DeviceId(fields.hash("holder")?),
            },
            ENDED => Entry::Ended {
                number: fields.uint("number")?,
            },
            CHECKPOINT => Entry::Checkpoint {
                number: fields.uint("number")?,
                content: fields.hash("content")?,
            },
            RESULT => Entry::Result {
                number: fields.uint("number")?,
                content: fields.hash("content")?,
            },
            HANDOVER => Entry::Handover {
                authority: fields.hash("authority")?,
            },
            _ => return Err(FieldError("it is an entry of no known type".to_owned())),
        };
        fields.finish()?;
        Ok(entry)
    }

    /// Names it.
    #[must_use]
    pub fn hash(&self) -> EntryHash {
        EntryHash(Sha256::digest(to_vec(&self.value())).into())
    }

    /// Whether whoever votes for it can sign no more grants of the lease before it.
    pub(crate) fn replaces(&self) -> bool {
        matches!(self, Entry::Lease { .. } | Entry::Handover { .. })
    }
}

/// What the entries agreed so far come to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Standing {
    /// The last lease and its holder.
    pub(crate) lease: Option<(u64, DeviceId)>,
    /// Whether that lease is over by an entry.
    pub(crate) ended: bool,
    /// The checkpoints recorded under that lease.
    checkpoints: BTreeSet<[u8; 32]>,
    pub(crate) result: bool,
    pub(crate) handed_over: bool,
}

impl Standing {
    /// Whether `entry` can come next.
    pub(crate) fn takes(&self, entry: &Entry, terms: &Terms) -> bool {
        if self.handed_over {
            return false;
        }
        let last = self.lease.map_or(0, |(number, _)| number);
        let current = |number: u64| number == last && last > 0 && !self.ended && !self.result;
        match entry {
            // A host that runs the job is none of its stewards.
            Entry::Lease { number, holder } => {
                !self.result && *number == last + 1 && !terms.stewards().contains(holder)
            }
            // Every steward that heard of one wants it recorded, which it is once.
            Entry::Checkpoint { number, content } => {
                current(*number) && !self.checkpoints.contains(content)
            }
            Entry::Ended { number } | Entry::Result { number, .. } => current(*number),
            Entry::Handover { .. } => !self.result,
        }
    }

    pub(crate) fn enter(&mut self, entry: &Entry) {
        match entry {
            Entry::Lease { number, holder } => {
                self.lease = Some((*number, *holder));
                self.ended = false;
                self.checkpoints.clear();
            }
            Entry::Ended { .. } => self.ended = true,
            Entry::Checkpoint { content, .. } => {
                self.checkpoints.insert(*content);
            }
            Entry::Result { .. } => self.result = true,
            Entry::Handover { .. } => self.handed_over = true,
        }
    }

    /// Whether the lease `number` can still be granted and renewed.
    pub(crate) fn runs(&self, number: u64) -> bool {
        let current = self.lease.is_some_and(|(last, _)| last == number);
        current && !self.ended && !self.result && !self.handed_over
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const HOST: DeviceId = DeviceId([9; 32]);

    fn lease(number: u64) -> Entry {
        Entry::Lease {
            number,
            holder: HOST,
        }
    }

    fn of(number: u64) -> [Entry; 3] {
        let content = [1; 32];
        [
            Entry::Ended { number },
            Entry::Checkpoint { number, content },
            Entry::Result { number, content },
        ]
    }

    fn terms() -> Terms {
        let stewards = [1, 2, 3, 4].map(|byte| DeviceId([byte; 32]));
        Terms::new([0; 32], 1, stewards, Duration::from_secs(60)).expect("terms")
    }

    #[test]
    fn an_entry_is_read_as_it_was_written() {
        let [ended, checkpoint, result] = of(3);
        let handover = Entry::Handover { authority: [2; 32] };
        for entry in [lease(1), ended, checkpoint, result, handover] {
            let fields = Fields::of(entry.value()).expect("a map");
            assert_eq!(Entry::read(fields), Ok(entry));
        }
        let more = map([
            ("type", Some(CborValue::Text(ENDED.to_owned()))),
            ("number", Some(CborValue::UInt(1))),
            ("odd", Some(CborValue::UInt(1))),
        ]);
        assert!(Entry::read(Fields::of(more).expect("a map")).is_err());
    }

    #[test]
    fn numbers_go_up_by_one_and_only_the_last_lease_is_written_under() {
        let terms = terms();
        let mut standing = Standing::default();
        assert!(!of(0).iter().any(|entry| standing.takes(entry, &terms)));
        assert!(!standing.takes(&lease(2), &terms) && standing.takes(&lease(1), &terms));
        standing.enter(&lease(1));
        assert!(!standing.takes(&lease(1), &terms));
        assert!(of(1).iter().all(|entry| standing.takes(entry, &terms)));
        standing.enter(&lease(2));
        assert!(!of(1).iter().any(|entry| standing.takes(entry, &terms)));
        assert!(of(2).iter().all(|entry| standing.takes(entry, &terms)));
        let own = Entry::Lease {
            number: 3,
            holder: DeviceId([1; 32]),
        };
        assert!(!standing.takes(&own, &terms));
    }

    #[test]
    fn a_checkpoint_is_recorded_once_under_a_lease() {
        let terms = terms();
        let mut standing = Standing::default();
        standing.enter(&lease(1));
        let checkpoint = |number, content| Entry::Checkpoint {
            number,
            content: [content; 32],
        };
        standing.enter(&checkpoint(1, 1));
        assert!(!standing.takes(&checkpoint(1, 1), &terms));
        assert!(standing.takes(&checkpoint(1, 2), &terms));
        // The next host may have gone on from it and changed nothing yet.
        standing.enter(&lease(2));
        assert!(standing.takes(&checkpoint(2, 1), &terms));
    }

    #[test]
    fn nothing_is_recorded_under_a_lease_that_ended_nor_after_a_result_or_a_handover() {
        let terms = terms();
        let handover = Entry::Handover { authority: [2; 32] };
        let mut standing = Standing::default();
        standing.enter(&lease(1));
        let mut ended = standing.clone();
        ended.enter(&of(1)[0]);
        assert!(!of(1).iter().any(|entry| ended.takes(entry, &terms)));
        assert!(!ended.runs(1) && ended.takes(&lease(2), &terms));
        for last in [of(1)[2].clone(), handover.clone()] {
            let mut standing = standing.clone();
            standing.enter(&last);
            assert!(!standing.runs(1));
            for entry in of(1).iter().chain([&lease(2), &handover]) {
                assert!(!standing.takes(entry, &terms), "{entry:?} after {last:?}");
            }
        }
    }
}
