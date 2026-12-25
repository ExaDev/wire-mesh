//! The directory a peer keeps its identity, its settings and its revocations in.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::ports::KeyValueStorage;
use wire_mesh_relay::RelaySettings;
use wire_mesh_tokio::adapters::FsStorage;
use zeroize::Zeroizing;

use crate::Outcome;

/// What `settings.json` holds.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub relay: RelaySettings,
}

pub struct Home(PathBuf);

impl Home {
    pub fn open(dir: PathBuf) -> Outcome<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    /// The peer's identity, made on first use and the same ever after.
    pub fn identity(&self) -> Outcome<Arc<NodeIdentity>> {
        let path = self.0.join("identity.key");
        let secret = match std::fs::read(&path) {
            Ok(secret) => Zeroizing::new(secret),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let made = NodeIdentity::generate_ed25519();
                write_secret(&path, &made.export_secret()[..])?;
                return Ok(Arc::new(made));
            }
            Err(error) => return Err(format!("{}: {error}", path.display()).into()),
        };
        Ok(Arc::new(NodeIdentity::from_ed25519_secret(&secret)?))
    }

    pub fn storage(&self) -> Arc<dyn KeyValueStorage> {
        Arc::new(FsStorage::new(self.0.join("storage")))
    }

    fn settings_path(&self) -> PathBuf {
        self.0.join("settings.json")
    }

    pub fn settings(&self) -> Outcome<Settings> {
        let path = self.settings_path();
        match std::fs::read(&path) {
            Ok(text) => serde_json::from_slice(&text)
                .map_err(|error| format!("{}: {error}", path.display()).into()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Settings::default()),
            Err(error) => Err(format!("{}: {error}", path.display()).into()),
        }
    }

    pub fn save(&self, settings: &Settings) -> Outcome<()> {
        let mut text = serde_json::to_vec_pretty(settings)?;
        text.push(b'\n');
        std::fs::write(self.settings_path(), text)?;
        Ok(())
    }
}

/// Writes a file only its owner can read, and fails when there is one already.
fn write_secret(path: &Path, secret: &[u8]) -> Outcome<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(secret)?;
    file.sync_all()?;
    Ok(())
}
