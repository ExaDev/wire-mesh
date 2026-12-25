//! Domain logic that waits, times out and runs tasks, and so needs a runtime: the session, and what is carried on it. The rest is in [`wire_mesh_kernel::domain`].
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod bulk;
pub mod capability_grant;
pub mod capability_request;
pub mod direct_paths;
pub mod relay_channels;
pub mod relay_client;
pub mod session;
pub mod stream;
pub mod topology;

pub use bulk::FileBulkSource;
pub use bulk::{
    build_bulk_cancel_command, build_bulk_open_command, build_bulk_resume_command,
    bulk_ack_seq_key, bulk_chunk_key, bulk_opener_key, bulk_window_key, compute_source_digest,
    parse_bulk_cancel, parse_bulk_open, parse_bulk_resume, parse_device_id_hex, random_transfer_id,
    resolve_peer_device, sha256_chunks, transfer_id_from_slice, transfer_id_hex,
    verify_stored_transfer_digest, BulkChunkStream, BulkCompleteCallback, BulkConnection, BulkLink,
    BulkOfferDecision, BulkOfferEvent, BulkOpenOptions, BulkOpenParams, BulkReceiveResult,
    BulkReceiver, BulkResumeOutcome, BulkSendOutcome, BulkSendStatus, BulkSender,
    BulkSenderOptions, BulkSource, ParsedBulkCancel, ParsedBulkOpen, ParsedBulkResume,
    SliceBulkSource, StoredTransferSource, TransferId, BULK_READ_CAPABILITY, BULK_WRITE_CAPABILITY,
    DEFAULT_ACK_TIMEOUT, DEFAULT_CHUNK_SIZE, TRANSFER_ID_BYTE_LENGTH,
};
pub use bulk::{BulkOfferHandler, BulkResumedCallback, RelayedManageSender, SessionBulkLink};
pub use capability_grant::send_capability_grant_via;
pub use capability_grant::{
    build_capability_grant_command, parse_capability_grant, send_capability_grant,
    CapabilityGrantCallback, CapabilityGrantEvent, CapabilityGrantHandler,
    CapabilityGrantHandlerOptions, CAPABILITY_GRANT_VERB,
};
pub use capability_request::request_capability_via;
pub use capability_request::{
    build_capability_request_command, request_capability, CapabilityGrantDecision,
    CapabilityGrantRequestEvent, CapabilityRequestCallback, CapabilityRequestError,
    CapabilityRequestHandler, CapabilityRequestHandlerOptions, MANAGE_REQUEST_CAPABILITY,
};
pub use direct_paths::{DirectOptions, PeerPolicy, MAX_CANDIDATES};
pub use session::{
    dial_with_reconnect, BulkFrame, DataFrame, HandlerRegistry, IncomingManageRequest,
    ManageRequestHandler, ReconnectPolicy, Session, SessionEvent, SessionOptions,
};
pub use stream::{
    ByteStream, StreamError, StreamEvent, StreamExit, StreamHost, DEFAULT_STREAM_WINDOW,
};
pub use topology::TopologyGetHandler;
