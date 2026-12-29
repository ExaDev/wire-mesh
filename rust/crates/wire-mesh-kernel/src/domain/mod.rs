//! Domain logic: depends only on the port traits and the wire types, never on an adapter, a runtime or a platform API, so runtime and storage stay swappable composition concerns at the edges.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod advert_extension_policy;
pub mod advert_memory;
pub mod coordinator_election;
pub mod cose;
pub mod credential;
pub mod data_sync;
pub mod device_certificate;
pub mod device_proof;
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
pub mod relay_hub;
pub mod revocation;
pub mod room;
pub mod room_path;
pub mod room_token_verification;
pub mod self_advert;
pub mod shard_manifest;
pub mod tokens;
pub mod topology;

pub use advert_extension_policy::{
    check_advert_extensions, AdvertExtensionPolicy, AdvertExtensionVerdict, ExtensionValidator,
};
pub use coordinator_election::{
    is_supersedable_term, ClaimRefusal, CoordinatorClaim, CoordinatorElection, EvaluationOutcome,
};
pub use credential::{verify_direct, CredentialRefusal};
pub use device_certificate::{
    device_certificate_id, issue_device_certificate, verify_device_certificate, CertifiedDevice,
    DEFAULT_CERTIFICATE_LIFETIME, MEMBER_DEVICE_CAPABILITY,
};
pub use device_proof::{hub_name, prove_device, verify_device_proof, DeviceProofRejection};
pub use handshake::{negotiate, NegotiationResult, SUPPORTED_PROTOCOL_VERSION};
pub use hub_mailbox::{
    is_data_frame, HubMailbox, MailboxLimits, MailboxRefusalReason, MailboxSender, WriteBudget,
};
pub use peer_advert::{
    sign_peer_advert, verify_peer_advert, PeerAdvertRejection, PeerAdvertVerdict,
};
pub use proven_devices::{ProvenBy, ProvenDevices, ProvenLimits, Unrecorded};
pub use relay_hub::{
    AdvertLimits, AdvertRefusal, AdvertRefusalReason, DeviceProofOptions, DirectoryLimits,
    HubConnection, MailboxRefusal, Pairing, ProofRefusalReason, RelayConnectionRestore,
    RelayConnectionState, RelayHub, RelayHubOptions,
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
pub use tokens::{
    verify_capability_token, verify_link, widening, Limits, TokenRejection, TokenVerdict, Widening,
};
