//! How much the hub's mailbox holds. One SQLite-backed Durable Object is given 10 GB (<https://developers.cloudflare.com/durable-objects/platform/limits/>) and stored data is billed by size, so the worst case is kept to a small part of that.

use wire_mesh_core::domain::MailboxLimits;

const KIB: usize = 1024;

/// The most every log together may hold: one gibibyte.
pub const MAILBOX_BUDGET_BYTES: usize = KIB * KIB * KIB;

/// How many devices' logs are held.
const MAX_LOGS: usize = 256;

/// The size of entry at which a log full of them holds as many entries as it may. What an application stores is a signed record or a sealed message, which is larger, so its logs fill by size.
const SMALLEST_USUAL_ENTRY_BYTES: usize = 64;

/// How many devices the hub remembers to have proven themselves, besides those with a log. Each takes a row of about a hundred bytes, so a full record is a tenth of the mailbox.
pub const MAX_PROVEN_DEVICES: usize = 1_000_000;

/// The limits of the hosted hub's mailbox: the budget shared equally between the logs, entries no larger than the smallest value limit the storage API documents, and replies of a bounded number of entries.
pub const MAILBOX_LIMITS: MailboxLimits = MailboxLimits {
    max_logs: MAX_LOGS,
    max_log_bytes: MAILBOX_BUDGET_BYTES / MAX_LOGS,
    max_log_entries: (MAILBOX_BUDGET_BYTES / MAX_LOGS / SMALLEST_USUAL_ENTRY_BYTES) as u64,
    max_entry_bytes: 128 * KIB,
    read_batch: 32,
};
