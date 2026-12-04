//! Domain logic: depends only on the port traits and the wire types, never on an adapter or a global/platform API, so runtime and storage stay swappable composition concerns at the edges.

pub mod advert_extension_policy;
pub mod coordinator_election;
pub mod cose;
pub mod data_sync;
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
pub mod tokens;
pub mod topology;

pub use advert_extension_policy::{
    check_advert_extensions, AdvertExtensionPolicy, AdvertExtensionVerdict, ExtensionValidator,
};
pub use coordinator_election::{
    is_supersedable_term, ClaimRefusal, CoordinatorClaim, CoordinatorElection, EvaluationOutcome,
};
pub use handshake::{negotiate, NegotiationResult, SUPPORTED_PROTOCOL_VERSION};
pub use hub_mailbox::{is_data_frame, HubMailbox, MailboxLimits, MailboxRefusalReason};
pub use peer_advert::{
    sign_peer_advert, verify_peer_advert, PeerAdvertRejection, PeerAdvertVerdict,
};
pub use relay_hub::{
    AdvertRefusal, HubConnection, MailboxRefusal, RelayConnectionRestore, RelayConnectionState,
    RelayHub, RelayHubOptions,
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
pub use tokens::{verify_capability_token, TokenRejection, TokenVerdict};
