//! Two peers that can reach only the hub and no address of each other's: whether a direct path opens between them, and whether the hub then sees any of what they exchange.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use wire_mesh_kernel::adapters::{NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::path_trace::{build_path_trace_command, path_trace_scope};
use wire_mesh_kernel::domain::{device_id_from_hex, device_id_to_hex};
use wire_mesh_kernel::ports::{Identity, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageOutcome, ManageParams};
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::{decode_frame, Frame};
use wire_mesh_tokio::adapters::{
    HolePunchConfig, HolePuncher, TcpTransport, TlsIdentity, WsTransport,
};
use wire_mesh_tokio::domain::direct_paths::{DirectOptions, PeerPolicy};
use wire_mesh_tokio::domain::session::{
    HandlerRegistry, IncomingManageRequest, ManageRequestHandler, SessionEvent,
};

use crate::hub::{Seen, Tapped};
use crate::support::{
    drive, eventually, join_over, ok, refused, relayed, Fields, HubSession, Outcome, DRIVE_VERB,
    STEP,
};

/// How long a direct path may take to open: longer than the exchange, the probes and the handshake that open one together may take.
const PATH_WINDOW: Duration = Duration::from_secs(25);

/// What one exchange sends each way: a run of blocks, each in a request that is answered with the same block.
const BLOCKS: u64 = 32;
const BLOCK_LEN: usize = 64 * 1024;

/// How often a block is sent again when its request fails, as one does whose path is lost.
const TRIES: usize = 3;

struct Echo;

#[async_trait::async_trait]
impl ManageRequestHandler for Echo {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let ManageParams::Json(params) = request.command.params else {
            return refused("malformed", "not a drive command".to_owned());
        };
        Fields(params)
            .bytes("block")
            .and_then(|block| ok(vec![("block", CborValue::Bytes(block))]))
            .unwrap_or_else(|e| refused("failed", e.to_string()))
    }
}

/// Joins the hub as a new device that may have direct paths with whom `may_connect` allows, and keeps count of what the hub carries for it.
async fn join(hub: &str, stun: &str, may_connect: PeerPolicy) -> Outcome<(HubSession, Seen)> {
    let identity = Arc::new(NodeIdentity::generate_ed25519());
    let connection = if hub.starts_with("ws://") || hub.starts_with("wss://") {
        WsTransport::new().connect(hub).await?
    } else {
        TcpTransport::new().connect(hub).await?
    };
    let seen = Seen::default();
    let tapped = Box::new(Tapped {
        inner: connection,
        seen: Arc::clone(&seen),
    });
    let options = relayed(&identity, hub)?.direct_paths(DirectOptions {
        finder: Arc::new(HolePuncher::new(
            HolePunchConfig {
                stun_servers: vec![stun.to_owned()],
                ..HolePunchConfig::default()
            },
            TlsIdentity::of(&identity)?,
        )),
        may_connect,
        clock: Arc::new(SystemClock),
    });
    let registry = HandlerRegistry::new().register(DRIVE_VERB, Arc::new(Echo));
    let joined = join_over(tapped, options, registry).await?;
    println!("DEVICE {}", device_id_to_hex(identity.device_id()));
    Ok((joined, seen))
}

/// The bytes of the `relay-data` among `frames`. A hub others use also sends this connection their adverts, which are no part of what it relays.
fn relayed_bytes(frames: &[Vec<u8>]) -> usize {
    frames
        .iter()
        .filter(|frame| matches!(decode_frame(frame), Ok(Frame::RelayData(_))))
        .map(Vec::len)
        .sum()
}

fn bytes(seen: &Seen) -> usize {
    relayed_bytes(&seen.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Serves whoever asks until the hub connection ends. Until then anyone on the hub can learn this machine's addresses by asking for a direct path, since whom it will meet is not known yet.
pub async fn wait(hub: &str, stun: &str) -> Outcome<()> {
    let (mut joined, _) = join(hub, stun, Arc::new(|_: &DeviceId| true)).await?;
    while let Some(event) = joined.events.recv().await {
        if let SessionEvent::Disconnected { reason } = event {
            return Err(reason.into());
        }
    }
    Ok(())
}

/// Sends every block to `peer` and checks what comes back. Says which way they went and how many bytes the hub carried meanwhile, and returns whether it carried none.
async fn exchange(joined: &HubSession, seen: &Seen, peer: DeviceId) -> Outcome<bool> {
    let before = bytes(seen);
    for number in 0..BLOCKS {
        let block = vec![number as u8; BLOCK_LEN];
        let mut tries = 0;
        let answer = loop {
            tries += 1;
            let fields = vec![("block", CborValue::Bytes(block.clone()))];
            match drive(&joined.session, Some(peer), "echo", fields, None).await {
                Ok(answer) => break answer,
                Err(error) if tries == TRIES => return Err(error),
                Err(error) => eprintln!("block {number} is sent again: {error}"),
            }
        };
        if answer.bytes("block")? != block {
            return Err(format!("block {number} came back changed").into());
        }
    }
    let path = if joined.session.is_direct(&peer) {
        "direct"
    } else {
        "relay"
    };
    let relayed = bytes(seen) - before;
    println!(
        "EXCHANGED path={path} bytes={} relayed={relayed}",
        2 * BLOCKS as usize * BLOCK_LEN
    );
    Ok(path == "direct" && relayed == 0)
}

/// Whether a request to `peer` reaches it over the direct path. It then answers over it too, since it has the path.
async fn arrives_directly(joined: &HubSession, peer: DeviceId) -> Outcome<bool> {
    let answer = joined
        .session
        .send_manage_request_via(
            peer,
            build_path_trace_command(),
            path_trace_scope(),
            None,
            Some(STEP),
        )
        .await?;
    Ok(matches!(
        answer,
        ManageOutcome::Ok(ok) if ok.extra.get(&"relayed".to_owned()) == Some(&CborValue::Bool(false))
    ))
}

/// Meets the peer `device`: reaches it through the hub, waits for a direct path and exchanges blocks with it whether or not one opened, then once more for each line on standard input. Returns whether the first exchange went directly with none of it through the hub.
pub async fn meet(hub: &str, stun: &str, device: &str) -> Outcome<bool> {
    let peer = device_id_from_hex(device).ok_or("a device is 64 lower-case hex digits")?;
    let (mut joined, seen) = join(hub, stun, Arc::new(move |asking| *asking == peer)).await?;
    // The peer's advert may reach the hub after this node does, and the hub pairs only devices it knows.
    let session = Arc::clone(&joined.session);
    eventually("reaching the peer through the hub", || {
        let session = Arc::clone(&session);
        async move {
            let command = build_path_trace_command();
            let wait = Some(Duration::from_secs(3));
            let answer = session
                .send_manage_request_via(peer, command, path_trace_scope(), None, wait)
                .await?;
            Ok(matches!(answer, ManageOutcome::Ok(_)).then_some(()))
        }
    })
    .await?;
    let opened = async {
        while let Some(event) = joined.events.recv().await {
            if matches!(event, SessionEvent::DirectPathOpened { .. }) {
                return true;
            }
        }
        false
    };
    if tokio::time::timeout(PATH_WINDOW, opened)
        .await
        .unwrap_or(false)
    {
        eventually("a request over the direct path", || async {
            Ok(arrives_directly(&joined, peer).await?.then_some(()))
        })
        .await?;
    } else {
        println!("NO PATH opened, so the hub carries what follows");
    }
    let direct = exchange(&joined, &seen, peer).await?;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while lines.next_line().await?.is_some() {
        exchange(&joined, &seen, peer).await?;
    }
    Ok(direct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_kernel::wire::encode_frame;
    use wire_mesh_kernel::wire::transport::{GossipFrame, PingFrame, RelayDataFrame};

    #[test]
    fn only_what_the_hub_relays_counts_and_not_what_others_make_it_send() {
        let relayed = encode_frame(&Frame::RelayData(RelayDataFrame {
            payload: vec![1; 100],
            to_device: None,
            from_device: None,
        }));
        let others = [
            Frame::Gossip(GossipFrame { peers: Vec::new() }),
            Frame::Ping(PingFrame),
        ];
        let mut frames: Vec<Vec<u8>> = others.iter().map(encode_frame).collect();
        assert_eq!(relayed_bytes(&frames), 0);
        frames.push(relayed.clone());
        assert_eq!(relayed_bytes(&frames), relayed.len());
    }
}
