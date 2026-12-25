//! A filesystem-backed `KeyValueStorage`, the durable counterpart of [`super::MemoryStorage`], with the layout of the TypeScript `createNodeFsStorage` ([`wire_mesh_kernel::domain::fs_layout`]): a key is the path of a file under the directory, and the file holds the value and nothing else.
//!
//! Each `set` writes atomically and durably: it creates a unique temporary file (`.wire-mesh-tmp.<pid>.<seq>`) in the target directory, flushes the file with `sync_all`, atomically renames it into place, and syncs the parent directory handle where supported. A key the layout refuses is an error, never rewritten into another name. A listing skips temporary files (`.wire-mesh-tmp.*`) and any file whose name the layout refuses (one with a backslash, or a name that is not UTF-8), so crashed leftovers never surface and every listed key can be passed to `get`, `set` and `delete`.
//!
//! The text of an error names the host path of the file, so log it and never send it to a peer.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wire_mesh_kernel::domain::fs_layout::{
    file_contents, key_to_relative_path, relative_path_to_key, value_from_file_contents,
};
use wire_mesh_kernel::ports::{CoreError, KeyValueStorage};

const TEMP_FILE_PREFIX: &str = ".wire-mesh-tmp.";
static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Key-value storage in a directory. The directory is created on the first write.
#[derive(Debug, Clone)]
pub struct FsStorage {
    dir: PathBuf,
}

fn storage_error(what: &str, path: &Path, error: &std::io::Error) -> CoreError {
    CoreError::Storage(format!("{what} {}: {error}", path.display()))
}

fn write_atomic_durable(path: &Path, contents: &[u8]) -> Result<(), CoreError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            std::fs::create_dir_all(parent)
                .map_err(|error| storage_error("cannot create", parent, &error))?;
            parent
        }
        _ => Path::new("."),
    };
    let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!("{TEMP_FILE_PREFIX}{}.{seq}", std::process::id());
    let temp_path = parent.join(temp_name);

    let write_and_rename = || -> Result<(), CoreError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|error| storage_error("cannot create", &temp_path, &error))?;
        file.write_all(contents)
            .map_err(|error| storage_error("cannot write", &temp_path, &error))?;
        file.sync_all()
            .map_err(|error| storage_error("cannot sync", &temp_path, &error))?;
        drop(file);
        std::fs::rename(&temp_path, path)
            .map_err(|error| storage_error("cannot rename", path, &error))?;
        Ok(())
    };
    if let Err(err) = write_and_rename() {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }

    match std::fs::File::open(parent) {
        Ok(dir) => match dir.sync_all() {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidInput | ErrorKind::Unsupported | ErrorKind::PermissionDenied
                ) => {}
            Err(error) => return Err(storage_error("cannot sync", parent, &error)),
        },
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::InvalidInput | ErrorKind::Unsupported | ErrorKind::PermissionDenied
            ) => {}
        Err(error) => return Err(storage_error("cannot open", parent, &error)),
    }

    Ok(())
}

impl FsStorage {
    /// Storage under `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FsStorage { dir: dir.into() }
    }

    /// Whether a file that was not found at `path` is absent, rather than unreachable because the key before one of its slashes holds a value. Windows gives both the same error.
    async fn is_absent(&self, path: &Path) -> bool {
        for above in path
            .ancestors()
            .skip(1)
            .take_while(|above| *above != self.dir)
        {
            if let Ok(found) = tokio::fs::metadata(above).await {
                return found.is_dir();
            }
        }
        true
    }

    fn file_of(&self, key: &str) -> Result<PathBuf, CoreError> {
        let relative = key_to_relative_path(key)
            .map_err(|refusal| CoreError::Storage(format!("invalid key {key:?}: {refusal}")))?;
        Ok(self.dir.join(relative))
    }
}

/// Every regular file under `dir`, as a path relative to it, skipping leftover `.wire-mesh-tmp.*` staging files. A symbolic link to a directory is not entered, and one to a file is a file, as Node's recursive `readdir` followed by `stat` has it. A missing `dir` holds nothing.
async fn files_under(dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let mut found = Vec::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        let here = dir.join(&relative);
        let mut entries = match tokio::fs::read_dir(&here).await {
            Ok(entries) => entries,
            Err(error)
                if error.kind() == ErrorKind::NotFound && relative.as_os_str().is_empty() =>
            {
                return Ok(Vec::new());
            }
            Err(error) => return Err(storage_error("cannot list", &here, &error)),
        };
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|error| storage_error("cannot list", &here, &error))?
        {
            let file_name = entry.file_name();
            if file_name
                .to_str()
                .is_some_and(|name| name.starts_with(TEMP_FILE_PREFIX))
            {
                continue;
            }
            let path = entry.path();
            let child = relative.join(file_name);
            let kind = entry
                .file_type()
                .await
                .map_err(|error| storage_error("cannot stat", &path, &error))?;
            if kind.is_dir() {
                pending.push(child);
            } else if kind.is_file() {
                found.push(child);
            } else if kind.is_symlink() {
                // A link to a file is a file; a dangling link or a link to a directory is neither.
                if tokio::fs::metadata(&path)
                    .await
                    .is_ok_and(|meta| meta.is_file())
                {
                    found.push(child);
                }
            }
        }
    }
    Ok(found)
}

#[async_trait::async_trait]
impl KeyValueStorage for FsStorage {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        let path = self.file_of(key)?;
        match tokio::fs::read(&path).await {
            Ok(contents) => Ok(Some(value_from_file_contents(&contents).to_vec())),
            Err(error) if error.kind() == ErrorKind::NotFound && self.is_absent(&path).await => {
                Ok(None)
            }
            Err(error) => Err(storage_error("cannot read", &path, &error)),
        }
    }

    async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
        let path = self.file_of(key)?;
        let contents = file_contents(&value).to_vec();
        tokio::task::spawn_blocking(move || write_atomic_durable(&path, &contents))
            .await
            .map_err(|error| CoreError::Storage(format!("storage write task failed: {error}")))?
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        let path = self.file_of(key)?;
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound && self.is_absent(&path).await => {
                Ok(())
            }
            Err(error) => Err(storage_error("cannot remove", &path, &error)),
        }
    }

    async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
        let mut keys = Vec::new();
        for relative in files_under(&self.dir).await? {
            if let Ok(key) = relative_path_to_key(&relative) {
                if key.starts_with(prefix) {
                    keys.push(key);
                }
            }
        }
        keys.sort();
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// A fresh empty directory path that does not exist yet, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            TempDir(
                std::env::temp_dir()
                    .join(format!("wire-mesh-fs-storage-{}-{n}", std::process::id())),
            )
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn a_value_round_trips_and_a_missing_key_is_none() {
        let dir = TempDir::new();
        let storage = FsStorage::new(&dir.0);
        assert_eq!(storage.get("a").await, Ok(None));
        storage.set("a/b/c", vec![0, 1, 255]).await.expect("set");
        assert_eq!(storage.get("a/b/c").await, Ok(Some(vec![0, 1, 255])));
        assert_eq!(
            std::fs::read(dir.0.join("a").join("b").join("c")).expect("the file"),
            vec![0, 1, 255]
        );
    }

    #[tokio::test]
    async fn a_second_set_replaces_the_value_and_a_delete_removes_it_and_tolerates_absence() {
        let dir = TempDir::new();
        let storage = FsStorage::new(&dir.0);
        storage.set("k", vec![1, 2, 3]).await.expect("set");
        storage.set("k", vec![9]).await.expect("overwrite");
        assert_eq!(storage.get("k").await, Ok(Some(vec![9])));
        storage.delete("k").await.expect("delete");
        assert_eq!(storage.get("k").await, Ok(None));
        storage.delete("k").await.expect("delete of an absent key");
    }

    #[tokio::test]
    async fn keys_lists_the_files_under_the_prefix_in_order_and_an_absent_directory_holds_nothing()
    {
        let dir = TempDir::new();
        let storage = FsStorage::new(&dir.0);
        assert_eq!(storage.keys("").await, Ok(vec![]));
        for key in ["b/2", "a/1", "a/10", "a/2", "c"] {
            storage.set(key, vec![0]).await.expect("set");
        }
        assert_eq!(
            storage.keys("a/").await,
            Ok(vec!["a/1".to_owned(), "a/10".to_owned(), "a/2".to_owned()])
        );
        assert_eq!(storage.keys("").await.expect("all").len(), 5);
        assert_eq!(storage.keys("nothing").await, Ok(vec![]));
    }

    #[tokio::test]
    async fn a_key_the_layout_refuses_is_an_error_for_every_operation_and_writes_nothing() {
        let dir = TempDir::new();
        let storage = FsStorage::new(&dir.0);
        for key in ["", "../x", "a/../x", "a//b", "/abs", "a/./b", "a/", "a\\b"] {
            assert!(
                matches!(storage.get(key).await, Err(CoreError::Storage(_))),
                "{key:?}"
            );
            assert!(
                matches!(storage.set(key, vec![1]).await, Err(CoreError::Storage(_))),
                "{key:?}"
            );
            assert!(
                matches!(storage.delete(key).await, Err(CoreError::Storage(_))),
                "{key:?}"
            );
        }
        assert!(!dir.0.exists(), "a refused key created the directory");
    }

    // It needs a file name with a backslash, which Windows does not allow.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_listing_skips_a_file_whose_name_is_not_a_key_so_every_listed_key_can_be_read() {
        let dir = TempDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        std::fs::write(dir.0.join("a\\b"), b"x").expect("write");
        let storage = FsStorage::new(&dir.0);
        storage.set("kept/a", vec![1]).await.expect("set");
        let listed = storage.keys("").await.expect("a listing");
        assert_eq!(listed, vec!["kept/a".to_owned()]);
        assert!(matches!(
            storage.get("a\\b").await,
            Err(CoreError::Storage(_))
        ));
        for key in listed {
            assert!(matches!(storage.get(&key).await, Ok(Some(_))));
        }
    }

    #[tokio::test]
    async fn a_key_under_a_file_or_naming_a_directory_is_an_io_error_not_absence() {
        let dir = TempDir::new();
        let storage = FsStorage::new(&dir.0);
        storage.set("f", vec![1]).await.expect("set");
        storage.set("d/e", vec![1]).await.expect("set");
        assert!(matches!(
            storage.get("f/g").await,
            Err(CoreError::Storage(_))
        ));
        assert!(matches!(
            storage.delete("f/g").await,
            Err(CoreError::Storage(_))
        ));
        assert!(matches!(
            storage.set("f/g", vec![1]).await,
            Err(CoreError::Storage(_))
        ));
        assert!(matches!(storage.get("d").await, Err(CoreError::Storage(_))));
        assert!(matches!(
            storage.set("d", vec![1]).await,
            Err(CoreError::Storage(_))
        ));
    }

    #[tokio::test]
    async fn leftover_temp_files_are_ignored_and_concurrent_sets_stay_atomic() {
        let dir = TempDir::new();
        let storage = Arc::new(FsStorage::new(&dir.0));
        storage
            .set("nested/kept", b"real".to_vec())
            .await
            .expect("set");
        std::fs::write(dir.0.join(".wire-mesh-tmp.99999.0"), b"partial").expect("root tmp");
        std::fs::write(
            dir.0.join("nested").join(".wire-mesh-tmp.99999.1"),
            b"partial",
        )
        .expect("nested tmp");

        assert_eq!(
            storage.keys("").await.expect("keys"),
            vec!["nested/kept".to_owned()]
        );
        assert_eq!(
            storage.keys("nested/").await.expect("nested keys"),
            vec!["nested/kept".to_owned()]
        );

        let value_a = vec![b'A'; 4096];
        let value_b = vec![b'B'; 4096];
        let s1 = Arc::clone(&storage);
        let s2 = Arc::clone(&storage);
        let a_clone = value_a.clone();
        let b_clone = value_b.clone();
        let writer_a = tokio::spawn(async move {
            for _ in 0..25 {
                s1.set("shared", a_clone.clone()).await.expect("set A");
            }
        });
        let writer_b = tokio::spawn(async move {
            for _ in 0..25 {
                s2.set("shared", b_clone.clone()).await.expect("set B");
            }
        });
        for _ in 0..30 {
            if let Some(observed) = storage.get("shared").await.expect("get") {
                assert!(
                    observed == value_a || observed == value_b,
                    "observed torn write of length {}",
                    observed.len()
                );
            }
        }
        writer_a.await.expect("writer A");
        writer_b.await.expect("writer B");

        let remaining_entries: Vec<String> = std::fs::read_dir(&dir.0)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(remaining_entries.iter().any(|name| name == "shared"));
        // Every completed write leaves zero new .wire-mesh-tmp.* files behind (only the one pre-seeded root test file remains in dir.0, alongside the nested one).
        let tmp_count = remaining_entries
            .iter()
            .filter(|name| name.starts_with(TEMP_FILE_PREFIX))
            .count();
        assert_eq!(tmp_count, 1);
    }
}
