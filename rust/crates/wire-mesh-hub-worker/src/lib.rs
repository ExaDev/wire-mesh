//! The hosted relay hub: [`wire_mesh_kernel`]'s `RelayHub` and `HubMailbox` run as a Cloudflare Worker with one Durable Object.
//!
//! The protocol's logic is all in that crate. What is here is what the runtime makes necessary: sockets that outlive the object serving them ([`hibernating_hub`], [`attachment`], [`js_value`], [`state_store`]), the object's storage as core's storage port ([`durable_storage`]), what a hub open to strangers carries, holds and counts them by ([`advert_policy`], [`mailbox_limits`], [`limiter_key`], [`row_budget`]), how much may wait to be sent ([`unsent`]), whom it refuses ([`banned_devices`]), and the Worker itself ([`entry`]).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod advert_policy;
pub mod attachment;
pub mod banned_devices;
pub mod durable_storage;
pub mod entry;
pub mod hibernating_hub;
pub mod js_value;
pub mod limiter_key;
pub mod mailbox_limits;
pub mod row_budget;
pub mod state_store;
pub mod unsent;
pub mod verifier;
