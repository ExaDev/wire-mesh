//! How much one source may have the hub write.
//!
//! The state of a connection that is more than its socket holds is stored, and so are the logs of devices, and the account is charged for each row. The account has a daily number of rows, so without a bound one client could spend them all, and the hub would then serve nobody.
//!
//! What a source has spent is one time: when, at the rate it earns rows, it will have earned back all it spent. That is all there is to store, and a time that has passed says nothing.

const MS_PER_MINUTE: u64 = 60_000;

/// How many rows a source may cause at once after a quiet spell: enough for every machine of one site to pair again after a deployment.
const BURST_ROWS: u64 = 3_000;

/// How many a minute it earns back. With the burst, a whole day of it stays under a quarter of the 100,000 rows a day that the Workers Free plan allows (<https://developers.cloudflare.com/durable-objects/platform/pricing/>).
const ROWS_PER_MINUTE: u64 = 15;

const MS_PER_ROW: u64 = MS_PER_MINUTE / ROWS_PER_MINUTE;

/// Whether a source that will have earned back what it spent at `even_at_ms` may, at `now_ms`, have saved what its clients cannot make good: a pairing or a proof.
#[must_use]
pub fn may_save(even_at_ms: u64, now_ms: u64) -> bool {
    owed(even_at_ms, now_ms) < BURST_ROWS
}

/// Whether it may have saved what its connections announce: which devices they have and what those say. That stops halfway, so that a source with much to announce can still pair, whoever has it announce so much.
#[must_use]
pub fn may_refresh(even_at_ms: u64, now_ms: u64) -> bool {
    owed(even_at_ms, now_ms) < BURST_ROWS / 2
}

/// The most rows that one write to a log may cost: enough for as many entries as clients send at once, several times over, and for emptying a log that holds as many as it may. Together with where [`may_store`] stops, it leaves a quarter of the burst for pairings.
pub const ROWS_PER_WRITE: u64 = BURST_ROWS / 4;

/// Whether it may have `rows` more written for the logs of its devices. That stops where what is announced does, however many rows they are, so that many small writes keep no larger one from its turn.
#[must_use]
pub fn may_store(even_at_ms: u64, now_ms: u64, rows: u64) -> bool {
    rows <= ROWS_PER_WRITE && may_refresh(even_at_ms, now_ms)
}

fn owed(even_at_ms: u64, now_ms: u64) -> u64 {
    even_at_ms.saturating_sub(now_ms).div_ceil(MS_PER_ROW)
}

/// When that source will have earned back what it spent once it has also paid for `saved` rows of states: each of them, another for each since a state is written or removed again when a pairing or its connection ends, and one for noting this.
#[must_use]
pub fn even_after(even_at_ms: u64, now_ms: u64, saved: u64) -> u64 {
    even_after_rows(even_at_ms, now_ms, saved.saturating_mul(2))
}

/// When it will have once it has also paid for `rows` written or removed, and one for noting this.
#[must_use]
pub fn even_after_rows(even_at_ms: u64, now_ms: u64, rows: u64) -> u64 {
    even_at_ms
        .max(now_ms)
        .saturating_add(rows.saturating_add(1).saturating_mul(MS_PER_ROW))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROWS_PER_DAY: u64 = 100_000;

    /// How many rows a source causes that pairs whenever it may, `every_ms`, for `for_ms`.
    fn caused(for_ms: u64, every_ms: u64) -> u64 {
        let (start, mut even_at, mut rows) = (1_861_833_600_000, 0, 0);
        for now in (start..start + for_ms).step_by(every_ms as usize) {
            if may_save(even_at, now) {
                even_at = even_after(even_at, now, 1);
                rows += 3;
            }
        }
        rows
    }

    #[test]
    fn a_source_has_a_burst_and_then_a_rate() {
        let burst = caused(1_000, 1);
        assert!((BURST_ROWS..BURST_ROWS + 5).contains(&burst), "{burst}");
        let minute_more = caused(1_000 + MS_PER_MINUTE, 1) - burst;
        assert!(minute_more <= ROWS_PER_MINUTE + 3, "{minute_more}");
    }

    #[test]
    fn what_is_announced_leaves_half_the_burst_for_pairings() {
        let now = 1_861_833_600_000;
        let mut even_at = 0;
        while may_refresh(even_at, now) {
            even_at = even_after(even_at, now, 1);
        }
        assert!(may_save(even_at, now));
        assert!(may_save(even_at + (BURST_ROWS / 2 - 5) * MS_PER_ROW, now));
    }

    #[test]
    fn what_is_stored_leaves_room_to_pair_and_most_of_the_rows() {
        let start = 1_861_833_600_000;
        // One entry at a time, and as many as a client sends at once.
        for rows in [4, 130] {
            let (mut even_at, mut written) = (0, 0);
            for now in (start..start + 24 * 60 * MS_PER_MINUTE).step_by(1_000) {
                while may_store(even_at, now, rows) {
                    even_at = even_after_rows(even_at, now, rows);
                    written += rows + 1;
                }
                assert!(may_save(even_at, now));
            }
            assert!(written < ROWS_PER_DAY / 4, "{written}");
        }
        assert!(!may_store(0, start, u64::MAX));
    }

    #[test]
    fn a_large_write_gets_its_turn_after_many_small_ones() {
        let (now, small, large) = (1_861_833_600_000, 4, ROWS_PER_WRITE);
        let mut even_at = 0;
        while may_store(even_at, now, small) {
            even_at = even_after_rows(even_at, now, small);
        }
        assert!(!may_store(even_at, now, large));
        let later = now + MS_PER_MINUTE;
        assert!(may_store(even_at, later, large));
        assert!(may_save(even_after_rows(even_at, later, large), later));
    }

    #[test]
    fn a_full_log_can_be_emptied_at_once() {
        let steps = crate::mailbox_limits::MAILBOX_LIMITS
            .max_log_entries
            .div_ceil(128);
        assert!(may_store(0, 1_861_833_600_000, steps + 4));
    }

    #[test]
    fn a_whole_day_of_pairing_leaves_most_of_the_rows() {
        assert!(caused(24 * 60 * MS_PER_MINUTE, 1_000) < ROWS_PER_DAY / 4);
    }
}
