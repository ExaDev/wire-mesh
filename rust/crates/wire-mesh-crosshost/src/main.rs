//! Runs every wire-mesh module between separate processes, on one machine or on several, and reports which work.
//!
//! ```text
//! cross-host hub <listen>                       a relay hub, and an audit of what it saw on the next port
//! cross-host node <listen> <hub>                a peer: plain TCP on the port, TLS and the kernel transport on the next two
//! cross-host check <hub> <node> <second node>   runs the checks and exits 0 only when every one went as expected
//! cross-host meet <hub> <stun>                  waits for a peer to meet, and prints the device-id to give it
//! cross-host meet <hub> <stun> <device>         meets that peer: exits 0 only when a direct path opened and carried everything
//! ```
//!
//! Every address is `host:port`, and the hub `meet` joins may also be a `ws://` or `wss://` URL. A hub answers STUN on the UDP port of the same number as its own. The hub and the nodes serve until they are stopped, and print `READY` once they can be reached. They answer anyone who connects, so run them only on a network you trust and only for as long as a check needs.
#![forbid(unsafe_code)]

mod check;
mod hub;
mod meet;
mod node;
mod support;

use std::process::ExitCode;

const USAGE: &str =
    "usage: cross-host hub <listen> | node <listen> <hub> | check <hub> <node> <second node> | meet <hub> <stun> [<device>]";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["hub", listen] => hub::run(listen).await.map(|()| true),
        ["node", listen, hub] => node::run(listen, hub).await.map(|()| true),
        ["check", hub, node, second] => check::run(hub, node, second).await,
        ["meet", hub, stun] => meet::wait(hub, stun).await.map(|()| true),
        ["meet", hub, stun, device] => meet::meet(hub, stun, device).await,
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
