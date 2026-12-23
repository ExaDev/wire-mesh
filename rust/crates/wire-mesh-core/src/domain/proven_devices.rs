//! The devices that have proven themselves to a hub, kept in its storage so that a restart forgets none.

use std::sync::Arc;

use wire_mesh_wire::identity::DeviceId;

use crate::domain::room_path::device_id_to_hex;
use crate::ports::{CoreError, KeyValueStorage};

const COUNT_KEY: &str = "proven-device-count";

fn device_key(device: &DeviceId) -> String {
    format!("proven-device/{}", device_id_to_hex(device))
}

/// A bounded record of devices. Anyone can make keys and prove them, so it never drops a device to admit another: that would let strangers wear a device's protection away.
#[derive(Clone)]
pub struct ProvenDevices {
    storage: Arc<dyn KeyValueStorage>,
    max_devices: usize,
}

impl core::fmt::Debug for ProvenDevices {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvenDevices")
            .field("max_devices", &self.max_devices)
            .finish()
    }
}

impl ProvenDevices {
    /// The record in `storage`, which holds `max_devices` besides those with a log ([`ProvenDevices::remember_owner`]).
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>, max_devices: usize) -> Self {
        Self {
            storage,
            max_devices,
        }
    }

    /// Whether `device` has proven itself.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    pub async fn contains(&self, device: &DeviceId) -> Result<bool, CoreError> {
        Ok(self.storage.get(&device_key(device)).await?.is_some())
    }

    async fn count(&self) -> Result<usize, CoreError> {
        let Some(raw) = self.storage.get(COUNT_KEY).await? else {
            return Ok(0);
        };
        std::str::from_utf8(&raw)
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| CoreError::Storage(format!("{COUNT_KEY} is not a count")))
    }

    /// Records `device`, and says whether it is recorded: a full record takes no more. Two calls must not run at once, or one of them goes uncounted.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    pub async fn remember(&self, device: &DeviceId) -> Result<bool, CoreError> {
        if self.contains(device).await? {
            return Ok(true);
        }
        let count = self.count().await?;
        if count >= self.max_devices {
            return Ok(false);
        }
        self.remember_owner(device).await?;
        self.storage
            .set(COUNT_KEY, (count + 1).to_string().into_bytes())
            .await?;
        Ok(true)
    }

    /// Records `device` even when the record is full, for one whose log the hub holds: the number of logs is bounded, and so are these.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::memory_storage::MemoryStorage;

    #[tokio::test]
    async fn a_full_record_keeps_what_it_has_and_takes_only_owners_of_logs() {
        let record = || ProvenDevices::new(Arc::new(MemoryStorage::new()), 1);
        let [first, second] = [1, 2].map(|byte| DeviceId([byte; 32]));
        let record = record();
        assert!(!record.contains(&first).await.expect("contains"));
        assert!(record.remember(&first).await.expect("remember"));
        // Known already, so it takes no more room.
        assert!(record.remember(&first).await.expect("remember"));
        assert!(!record.remember(&second).await.expect("remember"));
        assert!(!record.contains(&second).await.expect("contains"));
        assert!(record.contains(&first).await.expect("contains"));
        record.remember_owner(&second).await.expect("owner");
        assert!(record.contains(&second).await.expect("contains"));
    }
}
