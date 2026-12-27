//! How much one source may have the hub write.
//!
//! The state of a connection that is more than its socket holds is stored, and the account is charged for the row. The account has a daily number of rows, so without a bound one client could spend them all, and the hub would then serve nobody.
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

fn owed(even_at_ms: u64, now_ms: u64) -> u64 {
    even_at_ms.saturating_sub(now_ms).div_ceil(MS_PER_ROW)
}

/// When that source will have earned back what it spent once it has also paid for `saved` rows of states: each of them, another for each since a state is written or removed again when a pairing or its connection ends, and one for noting this.
#[must_use]
pub fn even_after(even_at_ms: u64, now_ms: u64, saved: u64) -> u64 {
    let rows = saved.saturating_mul(2).saturating_add(1);
    even_at_ms
        .max(now_ms)
        .saturating_add(rows.saturating_mul(MS_PER_ROW))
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
    fn a_whole_day_of_pairing_leaves_most_of_the_rows() {
        assert!(caused(24 * 60 * MS_PER_MINUTE, 1_000) < ROWS_PER_DAY / 4);
    }
}
