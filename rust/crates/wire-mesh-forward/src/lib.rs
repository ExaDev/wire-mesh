//! Carries a connection to a service on another peer over a mesh stream (`conformance/spec/forward.md`).
//!
//! The peer that has the service answers with a [`ForwardHandler`], which a [`ForwardHost`] makes for each session. For every connection asked for, the host's [`ForwardTarget`] decides whether the caller may have it and opens it. [`GrantedTcp`] is the target for ordinary TCP services: it takes a token this device issued, or one delegated from it, whose scope covers the host and port. An application with rules of its own, or one that has to look inside the connection, supplies another target.
//!
//! The peer that wants the service asks with [`open_forward`] and joins the stream to a connection with [`carry`], or lets a [`LocalForward`] do both for every connection made to an address on its own machine.
//!
//! The stream has the session's own protection: mutual TLS when the peers are connected directly, and the secure channel between them when they meet through a relay, which then sees only sealed bytes.
//!
//! Nothing here runs until it is asked to. A session whose handlers do not include a [`ForwardHandler`] refuses every forward, and only [`LocalForward::bind`] opens a port.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod carry;
mod grant;
mod host;
mod local;
mod request;
mod service;

pub use carry::{carry, CarryError};
pub use grant::{mint_forward_grant, verify_forward_grant, GrantRefusal, GrantedTcp};
pub use host::{
    ForwardHandler, ForwardHost, ForwardLimits, ForwardRefusal, ForwardRequest, ForwardTarget,
    ServiceConnection,
};
pub use local::{ForwardOpener, LocalForward};
pub use request::{open_forward, ForwardVia, FORWARD_CONNECT_CAPABILITY};
pub use service::{Service, ServiceError, SERVICE_SCOPE_KIND};
