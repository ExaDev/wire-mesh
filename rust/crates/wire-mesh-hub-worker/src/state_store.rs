//! Where the relay state of a connection is kept when its socket cannot hold it.
//!
//! A socket is written and read within one call of the runtime's, and so is the object's SQLite database, whose tables are apart from the key-value storage of the mailbox.

use wire_mesh_kernel::ports::CoreError;
use worker::{SqlStorage, SqlStorageValue};

/// The number a state is stored under. No two sockets of one Durable Object share one.
pub type StateId = u32;

/// Storage for states, each written and read whole.
pub trait StateStore: Send + Sync + 'static {
    /// Stores `state` under `id`, in place of what was there.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn put(&self, id: StateId, state: &[u8]) -> Result<(), CoreError>;

    /// What is stored under `id`, if anything is.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn get(&self, id: StateId) -> Result<Option<Vec<u8>>, CoreError>;

    /// Removes what is stored under `id`, if anything is.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn remove(&self, id: StateId) -> Result<(), CoreError>;

    /// Every number something is stored under.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn ids(&self) -> Result<Vec<StateId>, CoreError>;
}

/// The most of a state put in one row, which SQLite in a Durable Object holds no more than 2 MB of (<https://developers.cloudflare.com/durable-objects/platform/limits/>).
const PART_BYTES: usize = 1024 * 1024;

/// The database of the object the hub runs in.
pub struct SqlStateStore(SqlStorage);

impl SqlStateStore {
    /// Wraps `sql`, which the object's storage hands out.
    #[must_use]
    pub fn new(sql: SqlStorage) -> Self {
        // A failure is not lost: without its table, every use of this store fails and says why.
        let _ = sql.exec(
            "CREATE TABLE IF NOT EXISTS connection_state (id INTEGER, part INTEGER, state BLOB, PRIMARY KEY (id, part))",
            None,
        );
        Self(sql)
    }

    /// Runs `query` and gives the first column of its rows.
    fn run(
        &self,
        query: &str,
        bindings: Vec<SqlStorageValue>,
    ) -> Result<Vec<SqlStorageValue>, CoreError> {
        let rows = || {
            self.0
                .exec(query, bindings)?
                .raw()
                .filter_map(|row| row.map(|columns| columns.into_iter().next()).transpose())
                .collect::<worker::Result<Vec<_>>>()
        };
        rows().map_err(|error| CoreError::Storage(format!("connection state: {error}")))
    }
}

fn number(value: usize) -> Result<SqlStorageValue, CoreError> {
    i64::try_from(value)
        .map(SqlStorageValue::Integer)
        .map_err(|_| CoreError::Storage("a number out of range".to_owned()))
}

fn unexpected() -> CoreError {
    CoreError::Storage("connection state: a column of another type".to_owned())
}

impl StateStore for SqlStateStore {
    fn put(&self, id: StateId, state: &[u8]) -> Result<(), CoreError> {
        // The runtime commits what one call writes as a whole.
        self.remove(id)?;
        for (part, bytes) in state.chunks(PART_BYTES).enumerate() {
            self.run(
                "INSERT INTO connection_state (id, part, state) VALUES (?, ?, ?)",
                vec![
                    SqlStorageValue::Integer(id.into()),
                    number(part)?,
                    SqlStorageValue::Blob(bytes.to_vec()),
                ],
            )?;
        }
        Ok(())
    }

    fn get(&self, id: StateId) -> Result<Option<Vec<u8>>, CoreError> {
        let parts = self.run(
            "SELECT state FROM connection_state WHERE id = ? ORDER BY part",
            vec![SqlStorageValue::Integer(id.into())],
        )?;
        if parts.is_empty() {
            return Ok(None);
        }
        let mut state = Vec::new();
        for part in parts {
            let SqlStorageValue::Blob(bytes) = part else {
                return Err(unexpected());
            };
            state.extend(bytes);
        }
        Ok(Some(state))
    }

    fn remove(&self, id: StateId) -> Result<(), CoreError> {
        self.run(
            "DELETE FROM connection_state WHERE id = ?",
            vec![SqlStorageValue::Integer(id.into())],
        )
        .map(|_| ())
    }

    fn ids(&self) -> Result<Vec<StateId>, CoreError> {
        self.run("SELECT DISTINCT id FROM connection_state", Vec::new())?
            .into_iter()
            .map(|id| match id {
                SqlStorageValue::Integer(id) => StateId::try_from(id).map_err(|_| unexpected()),
                _ => Err(unexpected()),
            })
            .collect()
    }
}
