//! Where the relay state of a connection is kept when its socket cannot hold it.
//!
//! A socket is written and read within one call of the runtime's, and so is the object's SQLite database, whose tables are apart from the key-value storage of the mailbox.

use wire_mesh_kernel::ports::{CoreError, SourceTag};
use worker::{SqlStorage, SqlStorageValue};

/// The number a state is stored under. No two sockets of one Durable Object share one.
pub type StateId = u32;

/// A state as it was stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredState {
    /// When it was, in Unix milliseconds.
    pub saved_at_ms: u64,
    pub state: Vec<u8>,
}

/// What the next object is told of the clients of this one, and what it found of earlier ones.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Restarts {
    /// Whether the hub has clients. An object that finds this set and no socket follows one whose clients were all cut off with it.
    pub has_clients: bool,
    /// When that last changed, in Unix milliseconds, or 0.
    pub changed_at_ms: u64,
    /// How many objects have found that.
    pub count: u64,
    /// When the last one did, in Unix milliseconds, or 0. An object is built for the first request after the cut, so the cut was no later.
    pub noticed_at_ms: u64,
}

/// Storage for states, each written and read whole.
pub trait StateStore: Send + Sync + 'static {
    /// Stores `state` under `id`, in place of what was there.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn put(&self, id: StateId, state: &StoredState) -> Result<(), CoreError>;

    /// What is stored under `id`, if anything is.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn get(&self, id: StateId) -> Result<Option<StoredState>, CoreError>;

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

    /// When `source` will have earned back what it had the hub write ([`row_budget`](crate::row_budget)), in Unix milliseconds, or 0 when nothing is noted of it.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn even_at(&self, source: SourceTag) -> Result<u64, CoreError>;

    /// Notes that time for `source`, in place of an earlier one.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn set_even_at(&self, source: SourceTag, at_ms: u64) -> Result<(), CoreError>;

    /// Forgets every such time that is not after `now_ms`.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn forget_even(&self, now_ms: u64) -> Result<(), CoreError>;

    /// What was last noted of restarts, or the default when nothing was.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn restarts(&self) -> Result<Restarts, CoreError>;

    /// Notes `restarts` in place of what was noted.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    fn set_restarts(&self, restarts: Restarts) -> Result<(), CoreError>;
}

/// The most of a state put in one row, whose number [`rows_of`] gives, which SQLite in a Durable Object holds no more than 2 MB of (<https://developers.cloudflare.com/durable-objects/platform/limits/>).
const PART_BYTES: usize = 1024 * 1024;

/// The table the states are in. The account is charged for each row written, and for each entry of an index apart from its table, so there is no such index and a state is updated in place.
const CREATE: &str = "CREATE TABLE IF NOT EXISTS connection_states (id INTEGER, part INTEGER, saved_at INTEGER NOT NULL, state BLOB NOT NULL, PRIMARY KEY (id, part)) WITHOUT ROWID";

/// How many rows `state` takes.
#[must_use]
pub fn rows_of(state: &[u8]) -> u64 {
    state.len().div_ceil(PART_BYTES) as u64
}

/// How long the key of this object's [`SourceTag`]s is.
const SOURCE_KEY_BYTES: usize = 32;

/// The table of that key, which is its one row.
const CREATE_KEY: &str =
    "CREATE TABLE IF NOT EXISTS source_key (id INTEGER PRIMARY KEY, key BLOB NOT NULL)";

/// The table of what sources have spent. As above, it has no index apart from it.
const CREATE_SPENT: &str = "CREATE TABLE IF NOT EXISTS rows_spent (source TEXT PRIMARY KEY, even_at INTEGER NOT NULL) WITHOUT ROWID";

/// The table of the hub's [`Restarts`], which are its one row.
const CREATE_RESTARTS: &str = "CREATE TABLE IF NOT EXISTS restarts (id INTEGER PRIMARY KEY, has_clients INTEGER NOT NULL, changed_at INTEGER NOT NULL, count INTEGER NOT NULL, noticed_at INTEGER NOT NULL)";

/// Takes over what an earlier version stored in a table of its own, whose sockets still refer to it. It did not note when, so the first change to such a state is saved at once.
const TAKE_OVER: [&str; 3] = [
    "DELETE FROM connection_states WHERE id IN (SELECT id FROM connection_state)",
    "INSERT INTO connection_states (id, part, saved_at, state) SELECT id, part, 0, state FROM connection_state",
    "DROP TABLE connection_state",
];

/// The database of the object the hub runs in.
pub struct SqlStateStore(SqlStorage);

impl SqlStateStore {
    /// Wraps `sql`, which the object's storage hands out.
    #[must_use]
    pub fn new(sql: SqlStorage) -> Self {
        let store = Self(sql);
        // A failure is not lost: without its table, every use of this store fails and says why, and a state that was not taken over is one its socket's connection is closed for.
        let _ = store.prepare();
        store
    }

    fn prepare(&self) -> Result<(), CoreError> {
        self.run(CREATE, Vec::new())?;
        self.run(CREATE_SPENT, Vec::new())?;
        self.run(CREATE_KEY, Vec::new())?;
        self.run(CREATE_RESTARTS, Vec::new())?;
        let earlier = self.run(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'connection_state'",
            Vec::new(),
        )?;
        if !earlier.is_empty() {
            for query in TAKE_OVER {
                self.run(query, Vec::new())?;
            }
        }
        Ok(())
    }

    /// The key this object makes its [`SourceTag`]s with, drawn when it is first asked for. It outlives the object, so that a source has the same tag in the next.
    ///
    /// # Errors
    ///
    /// When the storage fails.
    pub fn source_key(&self) -> Result<Vec<u8>, CoreError> {
        let rows = self.run("SELECT key FROM source_key", Vec::new())?;
        match rows.into_iter().flatten().next() {
            Some(SqlStorageValue::Blob(key)) => Ok(key),
            Some(_) => Err(unexpected()),
            None => {
                let drawn: [u8; SOURCE_KEY_BYTES] = rand::random();
                self.run(
                    "INSERT INTO source_key (id, key) VALUES (0, ?)",
                    vec![SqlStorageValue::Blob(drawn.to_vec())],
                )?;
                Ok(drawn.to_vec())
            }
        }
    }

    /// Runs `query` and gives its rows.
    fn run(
        &self,
        query: &str,
        bindings: Vec<SqlStorageValue>,
    ) -> Result<Vec<Vec<SqlStorageValue>>, CoreError> {
        let rows = || {
            self.0
                .exec(query, bindings)?
                .raw()
                .collect::<worker::Result<Vec<_>>>()
        };
        rows().map_err(|error| CoreError::Storage(format!("connection state: {error}")))
    }
}

fn number(value: impl TryInto<i64>) -> Result<SqlStorageValue, CoreError> {
    value
        .try_into()
        .map(SqlStorageValue::Integer)
        .map_err(|_| CoreError::Storage("a number out of range".to_owned()))
}

fn unexpected() -> CoreError {
    CoreError::Storage("connection state: a column of another type".to_owned())
}

impl StateStore for SqlStateStore {
    fn put(&self, id: StateId, state: &StoredState) -> Result<(), CoreError> {
        // The runtime commits what one call writes as a whole.
        let parts = state.state.chunks(PART_BYTES);
        self.run(
            "DELETE FROM connection_states WHERE id = ? AND part >= ?",
            vec![SqlStorageValue::Integer(id.into()), number(parts.len())?],
        )?;
        for (part, bytes) in parts.enumerate() {
            self.run(
                "INSERT INTO connection_states (id, part, saved_at, state) VALUES (?, ?, ?, ?) ON CONFLICT (id, part) DO UPDATE SET saved_at = excluded.saved_at, state = excluded.state",
                vec![
                    SqlStorageValue::Integer(id.into()),
                    number(part)?,
                    number(state.saved_at_ms)?,
                    SqlStorageValue::Blob(bytes.to_vec()),
                ],
            )?;
        }
        Ok(())
    }

    fn get(&self, id: StateId) -> Result<Option<StoredState>, CoreError> {
        let parts = self.run(
            "SELECT saved_at, state FROM connection_states WHERE id = ? ORDER BY part",
            vec![SqlStorageValue::Integer(id.into())],
        )?;
        let mut stored: Option<StoredState> = None;
        for part in parts {
            let Ok([SqlStorageValue::Integer(saved_at), SqlStorageValue::Blob(bytes)]) =
                <[_; 2]>::try_from(part)
            else {
                return Err(unexpected());
            };
            stored
                .get_or_insert(StoredState {
                    saved_at_ms: u64::try_from(saved_at).map_err(|_| unexpected())?,
                    state: Vec::new(),
                })
                .state
                .extend(bytes);
        }
        Ok(stored)
    }

    fn remove(&self, id: StateId) -> Result<(), CoreError> {
        self.run(
            "DELETE FROM connection_states WHERE id = ?",
            vec![SqlStorageValue::Integer(id.into())],
        )
        .map(|_| ())
    }

    fn ids(&self) -> Result<Vec<StateId>, CoreError> {
        self.run("SELECT DISTINCT id FROM connection_states", Vec::new())?
            .into_iter()
            .map(|row| match row[..] {
                [SqlStorageValue::Integer(id)] => StateId::try_from(id).map_err(|_| unexpected()),
                _ => Err(unexpected()),
            })
            .collect()
    }

    fn even_at(&self, source: SourceTag) -> Result<u64, CoreError> {
        let rows = self.run(
            "SELECT even_at FROM rows_spent WHERE source = ?",
            vec![SqlStorageValue::String(source.to_string())],
        )?;
        match rows.first().map(Vec::as_slice) {
            None => Ok(0),
            Some([SqlStorageValue::Integer(at_ms)]) => {
                u64::try_from(*at_ms).map_err(|_| unexpected())
            }
            Some(_) => Err(unexpected()),
        }
    }

    fn set_even_at(&self, source: SourceTag, at_ms: u64) -> Result<(), CoreError> {
        self.run(
            "INSERT INTO rows_spent (source, even_at) VALUES (?, ?) ON CONFLICT (source) DO UPDATE SET even_at = excluded.even_at",
            vec![SqlStorageValue::String(source.to_string()), number(at_ms)?],
        )
        .map(|_| ())
    }

    fn forget_even(&self, now_ms: u64) -> Result<(), CoreError> {
        self.run(
            "DELETE FROM rows_spent WHERE even_at <= ?",
            vec![number(now_ms)?],
        )
        .map(|_| ())
    }

    fn restarts(&self) -> Result<Restarts, CoreError> {
        let rows = self.run(
            "SELECT has_clients, changed_at, count, noticed_at FROM restarts",
            Vec::new(),
        )?;
        match rows.first().map(Vec::as_slice) {
            None => Ok(Restarts::default()),
            Some(
                [SqlStorageValue::Integer(has_clients), SqlStorageValue::Integer(changed_at), SqlStorageValue::Integer(count), SqlStorageValue::Integer(noticed_at)],
            ) => Ok(Restarts {
                has_clients: *has_clients != 0,
                changed_at_ms: u64::try_from(*changed_at).map_err(|_| unexpected())?,
                count: u64::try_from(*count).map_err(|_| unexpected())?,
                noticed_at_ms: u64::try_from(*noticed_at).map_err(|_| unexpected())?,
            }),
            Some(_) => Err(unexpected()),
        }
    }

    fn set_restarts(&self, restarts: Restarts) -> Result<(), CoreError> {
        self.run(
            "INSERT INTO restarts (id, has_clients, changed_at, count, noticed_at) VALUES (0, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET has_clients = excluded.has_clients, changed_at = excluded.changed_at, count = excluded.count, noticed_at = excluded.noticed_at",
            vec![
                SqlStorageValue::Integer(restarts.has_clients.into()),
                number(restarts.changed_at_ms)?,
                number(restarts.count)?,
                number(restarts.noticed_at_ms)?,
            ],
        )
        .map(|_| ())
    }
}
