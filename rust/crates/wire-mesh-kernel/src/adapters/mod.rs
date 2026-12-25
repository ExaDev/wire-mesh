//! Implementations of the ports that need no socket, file or runtime. Those that do are in `wire-mesh-tokio`.

pub mod memory_storage;
pub mod monotonic_clock;
pub mod node_identity;
pub mod system_clock;

pub use memory_storage::MemoryStorage;
pub use monotonic_clock::MonotonicClock;
pub use node_identity::NodeIdentity;
pub use system_clock::SystemClock;
