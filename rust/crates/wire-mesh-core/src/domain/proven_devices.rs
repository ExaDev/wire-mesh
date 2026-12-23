//! The devices that have proven themselves to a hub, kept in its storage so that a restart forgets none.

use std::sync::Arc;

use wire_mesh_wire::identity::DeviceId;

use crate::domain::room_path::device_id_to_hex;
use crate::ports::{CoreError, KeyValueStorage, SourceTag};

const COUNT_KEY: &str = "proven-device-count";
const MS_PER_DAY: u64 = 24 * 60 * 60 * 1_000;

fn device_key(device: &DeviceId) -> String {
    format!("proven-device/{}", device_id_to_hex(device))
}

/// Under it are the last day on which connections from `source` had devices recorded, counted from the epoch, and how many they had.
fn source_key(source: SourceTag) -> String {
    format!("proven-device-source/{source}")
}

/// How many devices are recorded. The record forgets none, so what fills it stays, and each limit keeps a few parties from filling it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenLimits {
    /// How many there may be in all.
    pub devices: usize,
    /// How many of the devices one connection proves are recorded if they are new: the first ones. A client proves its own device, so a few are enough.
    pub per_connection: usize,
    /// How many new ones a day the connections from one source may have recorded. It does not hold for a connection that does not say where it comes from ([`Connection::source`](crate::ports::Connection::source)).
    pub per_source_daily: u32,
}

impl Default for ProvenLimits {
    fn default() -> Self {
        Self {
            devices: 1_000_000,
            per_connection: 4,
            per_source_daily: 64,
        }
    }
}

/// The connection that proves a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenBy {
    /// How many other devices it has proven.
    pub others: usize,
    pub source: Option<SourceTag>,
    /// The time, in Unix milliseconds.
    pub now_ms: u64,
}

/// Why a device that has proven itself is not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unrecorded {
    /// The record holds as many devices as it may.
    Full,
    /// The connection has proven as many devices as it can have recorded.
    ConnectionLimit,
    /// The connections from the same source have had as many devices recorded today as they may.
    SourceLimit,
}

/// A bounded record of devices. Anyone can make keys and prove them, so it never drops a device to admit another: that would let strangers wear a device's protection away.
#[derive(Clone)]
pub struct ProvenDevices {
    storage: Arc<dyn KeyValueStorage>,
    limits: ProvenLimits,
}

impl core::fmt::Debug for ProvenDevices {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvenDevices")
            .field("limits", &self.limits)
            .finish()
    }
}

impl ProvenDevices {
    /// The record in `storage`, which holds what `limits` allow besides the devices with a log ([`ProvenDevices::remember_owner`]).
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>, limits: ProvenLimits) -> Self {
        Self { storage, limits }
    }

    /// Whether `device` has proven itself.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    pub async fn contains(&self, device: &DeviceId) -> Result<bool, CoreError> {
        Ok(self.storage.get(&device_key(device)).await?.is_some())
    }

    async fn text(&self, key: &str) -> Result<Option<String>, CoreError> {
        self.storage
            .get(key)
            .await?
            .map(|raw| String::from_utf8(raw).map_err(|_| unreadable(key)))
            .transpose()
    }

    async fn count(&self) -> Result<usize, CoreError> {
        self.text(COUNT_KEY).await?.map_or(Ok(0), |text| {
            text.parse().map_err(|_| unreadable(COUNT_KEY))
        })
    }

    /// How many devices `source` has had recorded on `day`.
    async fn count_from(&self, source: SourceTag, day: u64) -> Result<u32, CoreError> {
        let key = source_key(source);
        let Some(text) = self.text(&key).await? else {
            return Ok(0);
        };
        let (on, count) = text
            .split_once(' ')
            .and_then(|(on, count)| Some((on.parse::<u64>().ok()?, count.parse::<u32>().ok()?)))
            .ok_or_else(|| unreadable(&key))?;
        Ok(if on == day { count } else { 0 })
    }

    /// Records `device`, which `by` has proven it speaks for, and gives the reason when it is not recorded. Two calls must not run at once, or one of them goes uncounted.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    pub async fn remember(
        &self,
        device: &DeviceId,
        by: &ProvenBy,
    ) -> Result<Option<Unrecorded>, CoreError> {
        if self.contains(device).await? {
            return Ok(None);
        }
        if by.others >= self.limits.per_connection {
            return Ok(Some(Unrecorded::ConnectionLimit));
        }
        let count = self.count().await?;
        if count >= self.limits.devices {
            return Ok(Some(Unrecorded::Full));
        }
        if let Some(source) = by.source {
            let day = by.now_ms / MS_PER_DAY;
            let today = self.count_from(source, day).await?;
            if today >= self.limits.per_source_daily {
                return Ok(Some(Unrecorded::SourceLimit));
            }
            self.storage
                .set(
                    &source_key(source),
                    format!("{day} {}", today + 1).into_bytes(),
                )
                .await?;
        }
        self.remember_owner(device).await?;
        self.storage
            .set(COUNT_KEY, (count + 1).to_string().into_bytes())
            .await?;
        Ok(None)
    }

    /// Records `device` whatever the limits say, for one whose log the hub holds: the number of logs is bounded and a recorded device keeps its log, so the number of these is bounded too.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    pub async fn remember_owner(&self, device: &DeviceId) -> Result<(), CoreError> {
        if self.contains(device).await? {
            return Ok(());
        }
        self.storage.set(&device_key(device), b"1".to_vec()).await
    }
}

fn unreadable(key: &str) -> CoreError {
    CoreError::Storage(format!("what is stored under {key} cannot be read"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::memory_storage::MemoryStorage;

    fn record(limits: ProvenLimits) -> ProvenDevices {
        ProvenDevices::new(Arc::new(MemoryStorage::new()), limits)
    }

    fn device(byte: u8) -> DeviceId {
        DeviceId([byte; 32])
    }

    const ALONE: ProvenBy = ProvenBy {
        others: 0,
        source: None,
        now_ms: 0,
    };

    #[tokio::test]
    async fn a_full_record_keeps_what_it_has_and_takes_only_owners_of_logs() {
        let [first, second] = [1, 2].map(device);
        let record = record(ProvenLimits {
            devices: 1,
            ..ProvenLimits::default()
        });
        assert!(!record.contains(&first).await.expect("contains"));
        assert_eq!(record.remember(&first, &ALONE).await, Ok(None));
        // Known already, so it takes no more room.
        assert_eq!(record.remember(&first, &ALONE).await, Ok(None));
        assert_eq!(
            record.remember(&second, &ALONE).await,
            Ok(Some(Unrecorded::Full))
        );
        assert!(!record.contains(&second).await.expect("contains"));
        assert!(record.contains(&first).await.expect("contains"));
        record.remember_owner(&second).await.expect("owner");
        assert!(record.contains(&second).await.expect("contains"));
    }

    #[tokio::test]
    async fn one_connection_has_a_few_new_devices_recorded() {
        let limits = ProvenLimits::default();
        let record = record(limits);
        for others in 0..10 {
            let by = ProvenBy { others, ..ALONE };
            let device = device(u8::try_from(others).expect("few"));
            let recorded = others < limits.per_connection;
            assert_eq!(
                record.remember(&device, &by).await,
                Ok((!recorded).then_some(Unrecorded::ConnectionLimit))
            );
            assert_eq!(record.contains(&device).await, Ok(recorded));
        }
        // One that is known already counts for nothing.
        let by = ProvenBy {
            others: 100,
            ..ALONE
        };
        assert_eq!(record.remember(&device(0), &by).await, Ok(None));
    }

    #[tokio::test]
    async fn one_source_has_a_bounded_number_of_new_devices_recorded_a_day() {
        let record = record(ProvenLimits {
            per_source_daily: 2,
            ..ProvenLimits::default()
        });
        let [here, there] =
            ["192.0.2.1", "192.0.2.2"].map(|ip| Some(SourceTag::of(ip.parse().expect("ip"))));
        let limited = Some(Unrecorded::SourceLimit);
        for (at, (source, now_ms, outcome)) in [
            (here, 0, None),
            (here, 1, None),
            (here, 2, limited),
            (there, 3, None),
            (None, 4, None),
            (here, MS_PER_DAY - 1, limited),
            (here, MS_PER_DAY, None),
        ]
        .into_iter()
        .enumerate()
        {
            let by = ProvenBy {
                others: 0,
                source,
                now_ms,
            };
            let device = device(u8::try_from(at).expect("few"));
            assert_eq!(record.remember(&device, &by).await, Ok(outcome), "{at}");
        }
    }
}
