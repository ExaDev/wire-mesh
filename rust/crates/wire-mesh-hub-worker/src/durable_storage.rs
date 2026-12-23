//! A Durable Object's storage as core's [`KeyValueStorage`] port, so what the mailbox holds outlives the object being evicted.
//!
//! Each value is stored as a JavaScript `Uint8Array`. That is the form in which the logs already held were written, and the only one the hub that wrote them reads, so a rollback to it finds every log intact.

use serde_bytes::ByteBuf;
use wire_mesh_core::ports::{CoreError, KeyValueStorage};
use worker::js_sys::Uint8Array;
use worker::send::{IntoSendFuture, SendWrapper};
use worker::{ListOptions, Storage};

/// The most keys the runtime deletes in one call (<https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/>).
const KEYS_AT_ONCE: usize = 128;

/// The storage of the object the hub runs in.
pub struct DurableStorage(SendWrapper<Storage>);

impl DurableStorage {
    /// Wraps `storage`, which the object's state hands out.
    #[must_use]
    pub fn new(storage: Storage) -> Self {
        Self(SendWrapper::new(storage))
    }
}

fn failed(operation: &str, key: &str, error: &worker::Error) -> CoreError {
    CoreError::Storage(format!("{operation} of {key} failed: {error}"))
}

#[async_trait::async_trait]
impl KeyValueStorage for DurableStorage {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        self.0
            .get::<ByteBuf>(key)
            .into_send()
            .await
            .map(|value| value.map(ByteBuf::into_vec))
            .map_err(|e| failed("read", key, &e))
    }

    async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
        async {
            self.0
                .put_raw(key, Uint8Array::from(value.as_slice()))
                .await
        }
        .into_send()
        .await
        .map_err(|e| failed("write", key, &e))
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        self.0
            .delete(key)
            .into_send()
            .await
            .map(|_| ())
            .map_err(|e| failed("delete", key, &e))
    }

    async fn delete_all(&self, keys: &[String]) -> Result<(), CoreError> {
        for some in keys.chunks(KEYS_AT_ONCE) {
            self.0
                .delete_multiple(some.iter().map(String::as_str).collect())
                .into_send()
                .await
                .map_err(|e| failed("delete", &some[0], &e))?;
        }
        Ok(())
    }

    async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
        async {
            let held = self
                .0
                .list_with_options(ListOptions::new().prefix(prefix))
                .await?;
            held.keys()
                .into_iter()
                .map(|key| {
                    key?.as_string()
                        .ok_or_else(|| worker::Error::from("a storage key is not text"))
                })
                .collect::<worker::Result<Vec<String>>>()
        }
        .into_send()
        .await
        .map_err(|e| failed("list", prefix, &e))
    }
}
