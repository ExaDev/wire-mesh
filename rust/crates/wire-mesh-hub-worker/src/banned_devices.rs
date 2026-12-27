//! Reads the list of devices the hub's operator has banned.

use std::collections::HashSet;

use wire_mesh_kernel::domain::device_id_from_hex;
use wire_mesh_kernel::wire::identity::DeviceId;

/// A list of banned devices as it was read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BannedDevices {
    pub devices: HashSet<DeviceId>,
    /// How many entries are no device id. The others still count: a slip in one must neither lift the other bans nor take the hub out of service.
    pub unreadable: usize,
}

/// Reads `list`, device ids in hex with commas or white space between them.
#[must_use]
pub fn banned_devices(list: &str) -> BannedDevices {
    let mut banned = BannedDevices::default();
    let entries = list.split(|c: char| c == ',' || c.is_whitespace());
    for entry in entries.filter(|entry| !entry.is_empty()) {
        match device_id_from_hex(&entry.to_ascii_lowercase()) {
            Some(device) => {
                banned.devices.insert(device);
            }
            None => banned.unreadable += 1,
        }
    }
    banned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_readable_entry_counts() {
        let (a, b) = ("0a".repeat(32), "0b".repeat(32));
        let banned = banned_devices(&format!(" {a},\n{},, {a} not-a-device", b.to_uppercase()));
        let expected = [a, b].map(|hex| device_id_from_hex(&hex).expect("a device id"));
        assert_eq!(banned.devices, HashSet::from(expected));
        assert_eq!(banned.unreadable, 1);
        assert_eq!(banned_devices(""), BannedDevices::default());
    }
}
