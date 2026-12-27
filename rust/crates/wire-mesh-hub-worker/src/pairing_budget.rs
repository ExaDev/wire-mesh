//! How much one source may have the hub write by pairing its devices.
//!
//! A pairing is saved at once, since a client whose pairing is lost waits for ever, and the save is a row the account is charged for when a connection's state is more than its socket holds. The account has a daily number of rows, so without a bound one client that keeps pairing could spend them all, and the hub would then serve nobody.
//!
//! What a source has spent is one time: when, at the rate it earns rows, it will have earned back all it spent. That is all there is to store, and a time that has passed says nothing.

const MS_PER_MINUTE: u64 = 60_000;

/// How many rows a source may cause at once after a quiet spell: enough for every machine of one site to pair again after a deployment.
const BURST_ROWS: u64 = 3_000;

/// How many a minute it earns back. With the burst, a whole day of it stays under a quarter of the 100,000 rows a day that the Workers Free plan allows (<https://developers.cloudflare.com/durable-objects/platform/pricing/>).
const ROWS_PER_MINUTE: u64 = 15;

const MS_PER_ROW: u64 = MS_PER_MINUTE / ROWS_PER_MINUTE;

/// Whether a source may pair at `now_ms` that will have earned back what it spent at `even_at_ms`.
#[must_use]
pub fn may_pair(even_at_ms: u64, now_ms: u64) -> bool {
    even_at_ms.saturating_sub(now_ms) < BURST_ROWS * MS_PER_ROW
}

/// When that source will have earned back what it spent once it has also paid for `saves` states that pairing made the hub save: a row for each, another for each when the pairing ends, and one for noting this.
#[must_use]
pub fn even_after(even_at_ms: u64, now_ms: u64, saves: u64) -> u64 {
    let rows = saves.saturating_mul(2).saturating_add(1);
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
            if may_pair(even_at, now) {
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
    fn a_whole_day_of_pairing_leaves_most_of_the_rows() {
        assert!(caused(24 * 60 * MS_PER_MINUTE, 1_000) < ROWS_PER_DAY / 4);
    }
}
