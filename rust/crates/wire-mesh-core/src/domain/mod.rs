//! Domain logic: depends only on the port traits and the wire types, never on an adapter or a global/platform API, so runtime and storage stay swappable composition concerns at the edges.

pub mod advert_extension_policy;
pub mod bulk;
pub mod capability_grant;
pub mod capability_request;
pub mod coordinator_election;
pub mod cose;
pub mod data_sync;
pub mod device_proof;
#[cfg(feature = "net")]
pub mod direct_paths;
pub mod erasure_coding;
pub mod fault_report;
pub mod fs_layout;
pub mod gossip_directory;
pub mod gossip_extensions;
pub mod group_key;
pub mod handshake;
pub mod hub_mailbox;
pub mod identity_key;
pub mod mint;
pub mod path_trace;
pub mod peer_advert;
pub mod predicates;
pub mod proven_devices;
pub mod relay_channels;
pub mod relay_client;
pub mod relay_hub;
pub mod revocation;
pub mod room;
pub mod room_path;
pub mod room_token_verification;
pub mod secure_channel;
pub mod self_advert;
#[cfg(feature = "net")]
pub mod session;
pub mod shard_manifest;
#[cfg(feature = "net")]
pub mod stream;
pub mod tokens;
pub mod topology;

pub use advert_extension_policy::{
    check_advert_extensions, AdvertExtensionPolicy, AdvertExtensionVerdict, ExtensionValidator,
};
#[cfg(not(target_arch = "wasm32"))]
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
#[cfg(feature = "net")]
pub use bulk::{BulkOfferHandler, BulkResumedCallback, RelayedManageSender, SessionBulkLink};
#[cfg(feature = "net")]
pub use capability_grant::send_capability_grant_via;
pub use capability_grant::{
    build_capability_grant_command, parse_capability_grant, send_capability_grant,
    CapabilityGrantCallback, CapabilityGrantEvent, CapabilityGrantHandler,
    CapabilityGrantHandlerOptions, CAPABILITY_GRANT_VERB,
};
#[cfg(feature = "net")]
pub use capability_request::request_capability_via;
pub use capability_request::{
    build_capability_request_command, request_capability, CapabilityGrantDecision,
    CapabilityGrantRequestEvent, CapabilityRequestCallback, CapabilityRequestError,
    CapabilityRequestHandler, CapabilityRequestHandlerOptions, MANAGE_REQUEST_CAPABILITY,
};
pub use coordinator_election::{
    is_supersedable_term, ClaimRefusal, CoordinatorClaim, CoordinatorElection, EvaluationOutcome,
};
pub use device_proof::{hub_name, prove_device, verify_device_proof, DeviceProofRejection};
#[cfg(feature = "net")]
pub use direct_paths::{DirectOptions, PeerPolicy, MAX_CANDIDATES};
pub use handshake::{negotiate, NegotiationResult, SUPPORTED_PROTOCOL_VERSION};
pub use hub_mailbox::{
    is_data_frame, HubMailbox, MailboxLimits, MailboxRefusalReason, MailboxSender,
};
pub use peer_advert::{
    sign_peer_advert, verify_peer_advert, PeerAdvertRejection, PeerAdvertVerdict,
};
pub use proven_devices::{ProvenBy, ProvenDevices, ProvenLimits, Unrecorded};
pub use relay_hub::{
    AdvertLimits, AdvertRefusal, AdvertRefusalReason, DeviceProofOptions, HubConnection,
    MailboxRefusal, ProofRefusalReason, RelayConnectionRestore, RelayConnectionState, RelayHub,
    RelayHubOptions,
};
pub use revocation::{
    RevocationCheck, RevocationError, RevocationStore, RevocationUnavailable, RevocationView,
};
pub use room::{
    compare_room_notices, create_room_notice, verify_room_notice, NewRoomNotice,
    RoomNoticeRejection, RoomNoticeVerdict,
};
pub use room_path::{
    bytes_from_hex, bytes_to_hex, device_id_from_hex, device_id_to_hex, dm_room_path,
    owner_named_room_path, parse_room_path, slug_room_name, ParsedRoomPath, RoomPath,
    RoomPathError,
};
pub use room_token_verification::{
    verify_room_token, RoomTokenRejection, RoomTokenVerdict, ROOM_MEMBER_CAPABILITY,
};
#[cfg(feature = "net")]
pub use session::{
    dial_with_reconnect, BulkFrame, DataFrame, HandlerRegistry, IncomingManageRequest,
    ManageRequestHandler, ReconnectPolicy, Session, SessionEvent, SessionOptions,
};
#[cfg(feature = "net")]
pub use stream::{
    ByteStream, StreamError, StreamEvent, StreamExit, StreamHost, DEFAULT_STREAM_WINDOW,
};
pub use tokens::{
    verify_capability_token, verify_link, widening, Limits, TokenRejection, TokenVerdict, Widening,
};
