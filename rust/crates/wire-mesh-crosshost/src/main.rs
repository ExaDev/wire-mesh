//! Runs every wire-mesh module between separate processes, on one machine or on several, and reports which work.
//!
//! ```text
//! cross-host hub <listen>                       a relay hub, and an audit of what it saw on the next port
//! cross-host node <listen> <hub>                a peer: plain TCP on the port, TLS and the kernel transport on the next two
//! cross-host check <hub> <node> <second node>   runs the checks and exits 0 only when every one went as expected
//! ```
//!
//! Every address is `host:port`. The hub and the nodes serve until they are stopped, and print `READY` once they can be reached. They answer anyone who connects, so run them only on a network you trust and only for as long as a check needs.

mod check;
mod hub;
mod node;
mod support;

use std::process::ExitCode;

const USAGE: &str =
    "usage: cross-host hub <listen> | node <listen> <hub> | check <hub> <node> <second node>";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["hub", listen] => hub::run(listen).await.map(|()| true),
        ["node", listen, hub] => node::run(listen, hub).await.map(|()| true),
        ["check", hub, node, second] => check::run(hub, node, second).await,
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
