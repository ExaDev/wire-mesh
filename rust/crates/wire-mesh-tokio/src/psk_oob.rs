#![forbid(unsafe_code)]
//! Live OOB `PSK_*` post-quantum rotation driver over physical underlays (refusing `"wg-*"`
//! interfaces) with `BootTime` `5 s` retry / `15 s` `PSK_RESYNC_REQ` watchdog.

use std::collections::BTreeMap;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

use crate::TokioMeshTransport;

/// Wire prefix tagging OOB `PSK_*` control messages transported outside `"wg-*"` interfaces.
pub const PSK_OOB_WIRE_MAGIC: &[u8] = b"FABRIC_PSK_OOB1";

pub const PSK_RETRY_INTERVAL_MS: u64 = 5_000;
pub const PSK_WATCHDOG_TIMEOUT_MS: u64 = 15_000;

/// OOB `PSK_*` CBOR control frames sent over physical underlays or blind mailboxes.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum PskOobFrame {
    #[n(0)]
    Propose {
        #[n(0)]
        peer_id: [u8; 32],
        #[n(1)]
        boot_nonce: [u8; 16],
        #[n(2)]
        psk_epoch: u64,
        #[n(3)]
        psk_material: [u8; 32],
    },
    #[n(1)]
    Ack {
        #[n(0)]
        peer_id: [u8; 32],
        #[n(1)]
        boot_nonce: [u8; 16],
        #[n(2)]
        psk_epoch: u64,
    },
    #[n(2)]
    ResyncReq {
        #[n(0)]
        peer_id: [u8; 32],
        #[n(1)]
        expected_epoch: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPskState {
    pub current_epoch: u64,
    pub pending_epoch: Option<u64>,
    pub boot_nonce: [u8; 16],
    pub psk_material: [u8; 32],
    pub last_retry_boot: BootTime,
    pub waiting_since_boot: Option<BootTime>,
}

/// Asynchronous OOB `PSK_*` rotation driver over `TokioMeshTransport`.
pub struct PskOobDriver {
    transport: TokioMeshTransport,
    sessions: BTreeMap<HostId, PeerPskState>,
}

impl PskOobDriver {
    pub fn new(transport: TokioMeshTransport) -> Self {
        Self {
            transport,
            sessions: BTreeMap::new(),
        }
    }

    pub fn transport(&self) -> &TokioMeshTransport {
        &self.transport
    }

    pub fn state(&self, peer_id: HostId) -> Option<&PeerPskState> {
        self.sessions.get(&peer_id)
    }

    /// Encode a `PskOobFrame` with `PSK_OOB_WIRE_MAGIC` prefix.
    pub fn encode_wire(frame: &PskOobFrame) -> FabricResult<Vec<u8>> {
        let mut out = Vec::from(PSK_OOB_WIRE_MAGIC);
        let payload = minicbor::to_vec(frame)
            .map_err(|e| FabricError::InvalidState(format!("encode PskOobFrame: {e}")))?;
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Initiate OOB `PSK_PROPOSE` over `underlay_iface` (refusing `"wg-*"` tunnels), enforcing
    /// asymmetric tie-break `local_host_id < peer_id`.
    pub async fn propose_psk(
        &mut self,
        underlay_iface: &str,
        peer_id: HostId,
        boot_nonce: [u8; 16],
        psk_epoch: u64,
        psk_material: [u8; 32],
        now_boot: BootTime,
    ) -> FabricResult<()> {
        if self.transport.local_host_id() >= peer_id {
            return Err(FabricError::Denied(
                "PSK_PROPOSE initiator restricted to smaller node_id (local < peer)".into(),
            ));
        }
        let wire = Self::encode_wire(&PskOobFrame::Propose {
            peer_id: self.transport.local_host_id().0,
            boot_nonce,
            psk_epoch,
            psk_material,
        })?;
        self.transport
            .send_oob_psk_on_underlay(underlay_iface, peer_id, wire)
            .await?;

        self.sessions.insert(
            peer_id,
            PeerPskState {
                current_epoch: self
                    .sessions
                    .get(&peer_id)
                    .map(|s| s.current_epoch)
                    .unwrap_or(0),
                pending_epoch: Some(psk_epoch),
                boot_nonce,
                psk_material,
                last_retry_boot: now_boot,
                waiting_since_boot: Some(now_boot),
            },
        );
        Ok(())
    }

    /// Process inbound OOB `PSK_*` frames received by `TokioMeshTransport`, sending `Ack` replies
    /// on `underlay_iface` cleanly.
    pub async fn poll_inbound(&mut self, underlay_iface: &str) -> FabricResult<Vec<(HostId, u64)>> {
        let mut rotated = Vec::new();
        for (from_id, raw) in self.transport.drain_inbound_oob_psk() {
            let Ok(frame) = minicbor::decode::<PskOobFrame>(&raw) else {
                continue;
            };
            match frame {
                PskOobFrame::Propose {
                    peer_id,
                    boot_nonce,
                    psk_epoch,
                    psk_material,
                } => {
                    let sender = HostId(peer_id);
                    if sender != from_id {
                        continue;
                    }
                    self.sessions.insert(
                        sender,
                        PeerPskState {
                            current_epoch: psk_epoch,
                            pending_epoch: None,
                            boot_nonce,
                            psk_material,
                            last_retry_boot: BootTime::now(),
                            waiting_since_boot: None,
                        },
                    );
                    let ack = Self::encode_wire(&PskOobFrame::Ack {
                        peer_id: self.transport.local_host_id().0,
                        boot_nonce,
                        psk_epoch,
                    })?;
                    self.transport
                        .send_oob_psk_on_underlay(underlay_iface, sender, ack)
                        .await?;
                    rotated.push((sender, psk_epoch));
                }
                PskOobFrame::Ack {
                    peer_id,
                    boot_nonce,
                    psk_epoch,
                } => {
                    let sender = HostId(peer_id);
                    if sender != from_id {
                        continue;
                    }
                    if let Some(st) = self.sessions.get_mut(&sender) {
                        if st.boot_nonce == boot_nonce && st.pending_epoch == Some(psk_epoch) {
                            st.current_epoch = psk_epoch;
                            st.pending_epoch = None;
                            st.waiting_since_boot = None;
                            rotated.push((sender, psk_epoch));
                        }
                    }
                }
                PskOobFrame::ResyncReq { .. } => {}
            }
        }
        Ok(rotated)
    }

    /// Evaluate `BootTime` watchdog for pending proposals: retries at `5 s` and emits `ResyncReq` past `15 s`.
    pub async fn tick_watchdog(
        &mut self,
        underlay_iface: &str,
        now_boot: BootTime,
    ) -> FabricResult<Vec<PskOobFrame>> {
        let mut emitted = Vec::new();
        let peers: Vec<(HostId, PeerPskState)> = self
            .sessions
            .iter()
            .filter_map(|(k, v)| v.pending_epoch.map(|_| (*k, v.clone())))
            .collect();

        for (peer_id, st) in peers {
            let Some(pending) = st.pending_epoch else {
                continue;
            };
            if let Some(started) = st.waiting_since_boot {
                if now_boot.saturating_sub_ms(started) >= PSK_WATCHDOG_TIMEOUT_MS {
                    let f = PskOobFrame::ResyncReq {
                        peer_id: self.transport.local_host_id().0,
                        expected_epoch: pending,
                    };
                    self.transport
                        .send_oob_psk_on_underlay(underlay_iface, peer_id, Self::encode_wire(&f)?)
                        .await?;
                    emitted.push(f);
                    if let Some(mut_st) = self.sessions.get_mut(&peer_id) {
                        mut_st.last_retry_boot = now_boot;
                    }
                    continue;
                }
            }
            if now_boot.saturating_sub_ms(st.last_retry_boot) >= PSK_RETRY_INTERVAL_MS {
                let f = PskOobFrame::Propose {
                    peer_id: self.transport.local_host_id().0,
                    boot_nonce: st.boot_nonce,
                    psk_epoch: pending,
                    psk_material: st.psk_material,
                };
                self.transport
                    .send_oob_psk_on_underlay(underlay_iface, peer_id, Self::encode_wire(&f)?)
                    .await?;
                emitted.push(f);
                if let Some(mut_st) = self.sessions.get_mut(&peer_id) {
                    mut_st.last_retry_boot = now_boot;
                }
            }
        }
        Ok(emitted)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ed25519_dalek::SigningKey;
    use fabric_schema::otel::W3cTraceContext;
    use fabric_traits::{MeshTransport, QosClass, TransportEvent};
    use wire_mesh_core::adapters::{SystemClock, TlsIdentity};
    use wire_mesh_core::ports::Clock;
    use wire_mesh_domains::DOMAIN_CORE_DATA;

    use super::*;
    use crate::stream_token::sign_stream_token;

    #[tokio::test]
    async fn live_tcp_oob_psk_rotation_refuses_wg_and_recovers_1rtt_stream_resume() {
        let mut hosts = [TlsIdentity::generate_p256(), TlsIdentity::generate_p256()]
            .map(|id| TokioMeshTransport::new(id, "uk-lon", vec!["uk-lon".into()]).unwrap());
        // Only the smaller id may propose.
        hosts.sort_by_key(TokioMeshTransport::local_host_id);
        let [t_a, t_b] = hosts;
        let (id_a, id_b) = (t_a.local_host_id(), t_b.local_host_id());
        let issuer = HostId([0x77; 32]);
        let issuer_key = SigningKey::from_bytes(&[0x42; 32]);
        t_b.trust_issuer(issuer, issuer_key.verifying_key())
            .unwrap();

        let addr_a = t_a
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr_b = t_b
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        t_a.register_peer_addr(id_b, addr_b).await;
        t_b.register_peer_addr(id_a, addr_a).await;

        let mut drv_a = PskOobDriver::new(t_a.clone());
        let mut drv_b = PskOobDriver::new(t_b.clone());

        // Refuses OOB PSK over wg-* tunnels.
        assert!(drv_a
            .propose_psk(
                "wg-0",
                id_b,
                [0xaa; 16],
                1,
                [0x99; 32],
                BootTime::from_millis(100)
            )
            .await
            .is_err());

        // Refuses reverse tie-break (larger node_id -> smaller).
        assert!(drv_b
            .propose_psk(
                "eth0",
                id_a,
                [0xbb; 16],
                1,
                [0x99; 32],
                BootTime::from_millis(100)
            )
            .await
            .is_err());

        // Live TCP OOB PSK_PROPOSE on physical underlay eth0 -> B receives & responds with PSK_ACK.
        drv_a
            .propose_psk(
                "eth0",
                id_b,
                [0xaa; 16],
                7,
                [0x77; 32],
                BootTime::from_millis(1_000),
            )
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(30)).await;
        let rot_b = drv_b.poll_inbound("eth0").await.unwrap();
        assert_eq!(rot_b, vec![(id_a, 7)]);

        tokio::time::sleep(Duration::from_millis(30)).await;
        let rot_a = drv_a.poll_inbound("eth0").await.unwrap();
        assert_eq!(rot_a, vec![(id_b, 7)]);
        assert_eq!(drv_a.state(id_b).unwrap().current_epoch, 7);
        assert!(drv_a.state(id_b).unwrap().pending_epoch.is_none());

        // Live TCP NAT drop + 1-RTT 0x0A STREAM_RESUME replay verification.
        let trace = W3cTraceContext {
            trace_id: [2u8; 16],
            span_id: [3u8; 8],
            trace_flags: 1,
            tracestate: None,
            baggage: Vec::new(),
        };
        let expires = SystemClock.now_unix_ms() + 3_600_000;
        let cap = sign_stream_token(issuer, &issuer_key, id_a, DOMAIN_CORE_DATA, expires).unwrap();
        let stream = t_a
            .open_stream(
                id_b,
                DOMAIN_CORE_DATA,
                QosClass::P1InteractiveRpc,
                &cap,
                trace,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        t_b.queue_kernel_outbound(stream.stream_id, 1, b"already-acked".to_vec())
            .unwrap();
        t_b.queue_kernel_outbound(stream.stream_id, 2, b"missed-after-nat-drop".to_vec())
            .unwrap();

        t_a.simulate_nat_drop_lane(id_b, crate::TrafficLane::Lane1Interactive)
            .await;
        let mac = t_a.resume_mac_for(stream.stream_id, 1).unwrap();
        t_a.resume_stream(stream.stream_id, &mac, 1).await.unwrap();

        let events = t_a.poll_events().await.unwrap();
        assert!(events.iter().any(|ev| matches!(
            ev,
            TransportEvent::StreamData { seq: 2, payload, .. }
            if payload == b"missed-after-nat-drop"
        )));
    }
}
