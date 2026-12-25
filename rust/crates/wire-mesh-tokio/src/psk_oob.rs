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

/// What a pass over the driver's peers did. A peer that could not be reached is listed and holds up no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PskPass<T> {
    pub done: Vec<T>,
    pub failed: Vec<(HostId, FabricError)>,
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
    /// asymmetric tie-break `local_host_id < peer_id`. The epoch must be later than any used or proposed with the peer,
    /// which refuses an earlier one without an answer. A host that restarts has to carry on from the last epoch it used.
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
        if self
            .sessions
            .get(&peer_id)
            .is_some_and(|state| psk_epoch <= state.pending_epoch.unwrap_or(state.current_epoch))
        {
            return Err(FabricError::InvalidState(format!(
                "epoch {psk_epoch} is not later than the last one"
            )));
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
    /// on `underlay_iface` cleanly. Returns each peer whose key was rotated, with the epoch now in use. A key stays
    /// in use when its `Ack` could not be sent: the peer proposes it again, and is answered then.
    pub async fn poll_inbound(&mut self, underlay_iface: &str) -> PskPass<(HostId, u64)> {
        let mut rotated = Vec::new();
        let mut failed = Vec::new();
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
                } if HostId(peer_id) == from_id => {
                    match self.take_proposal(from_id, boot_nonce, psk_epoch, psk_material) {
                        Proposal::Refused => continue,
                        Proposal::Repeated => {}
                        Proposal::Taken => rotated.push((from_id, psk_epoch)),
                    }
                    let ack = PskOobFrame::Ack {
                        peer_id: self.transport.local_host_id().0,
                        boot_nonce,
                        psk_epoch,
                    };
                    if let Err(error) = self.send(underlay_iface, from_id, &ack).await {
                        failed.push((from_id, error));
                    }
                }
                PskOobFrame::Ack {
                    peer_id,
                    boot_nonce,
                    psk_epoch,
                } if HostId(peer_id) == from_id => {
                    if let Some(st) = self.sessions.get_mut(&from_id) {
                        if st.boot_nonce == boot_nonce && st.pending_epoch == Some(psk_epoch) {
                            st.current_epoch = psk_epoch;
                            st.pending_epoch = None;
                            st.waiting_since_boot = None;
                            rotated.push((from_id, psk_epoch));
                        }
                    }
                }
                PskOobFrame::Propose { .. }
                | PskOobFrame::Ack { .. }
                | PskOobFrame::ResyncReq { .. } => {}
            }
        }
        PskPass {
            done: rotated,
            failed,
        }
    }

    /// Puts a proposed key into use when `from` may propose and the epoch is later than the one in use.
    fn take_proposal(
        &mut self,
        from: HostId,
        boot_nonce: [u8; 16],
        psk_epoch: u64,
        psk_material: [u8; 32],
    ) -> Proposal {
        // Only the smaller id proposes, or two proposals could cross.
        if from >= self.transport.local_host_id() {
            return Proposal::Refused;
        }
        if let Some(state) = self.sessions.get(&from) {
            let same = state.boot_nonce == boot_nonce && state.psk_material == psk_material;
            if psk_epoch == state.current_epoch && same {
                return Proposal::Repeated;
            }
            if psk_epoch <= state.current_epoch {
                return Proposal::Refused;
            }
        }
        self.sessions.insert(
            from,
            PeerPskState {
                current_epoch: psk_epoch,
                pending_epoch: None,
                boot_nonce,
                psk_material,
                last_retry_boot: BootTime::now(),
                waiting_since_boot: None,
            },
        );
        Proposal::Taken
    }

    async fn send(
        &self,
        underlay_iface: &str,
        peer: HostId,
        frame: &PskOobFrame,
    ) -> FabricResult<()> {
        self.transport
            .send_oob_psk_on_underlay(underlay_iface, peer, Self::encode_wire(frame)?)
            .await
    }

    /// Evaluate `BootTime` watchdog for pending proposals: retries at `5 s` and emits `ResyncReq` past `15 s`. Returns the frames sent.
    pub async fn tick_watchdog(
        &mut self,
        underlay_iface: &str,
        now_boot: BootTime,
    ) -> PskPass<PskOobFrame> {
        let mut emitted = Vec::new();
        let mut failed = Vec::new();
        let peers: Vec<(HostId, PeerPskState)> = self
            .sessions
            .iter()
            .filter_map(|(k, v)| v.pending_epoch.map(|_| (*k, v.clone())))
            .collect();

        for (peer_id, st) in peers {
            let Some(pending) = st.pending_epoch else {
                continue;
            };
            let overdue = st.waiting_since_boot.is_some_and(|started| {
                now_boot.saturating_sub_ms(started) >= PSK_WATCHDOG_TIMEOUT_MS
            });
            let frame = if overdue {
                PskOobFrame::ResyncReq {
                    peer_id: self.transport.local_host_id().0,
                    expected_epoch: pending,
                }
            } else if now_boot.saturating_sub_ms(st.last_retry_boot) >= PSK_RETRY_INTERVAL_MS {
                PskOobFrame::Propose {
                    peer_id: self.transport.local_host_id().0,
                    boot_nonce: st.boot_nonce,
                    psk_epoch: pending,
                    psk_material: st.psk_material,
                }
            } else {
                continue;
            };
            if let Err(error) = self.send(underlay_iface, peer_id, &frame).await {
                failed.push((peer_id, error));
                continue;
            }
            emitted.push(frame);
            if let Some(mut_st) = self.sessions.get_mut(&peer_id) {
                mut_st.last_retry_boot = now_boot;
            }
        }
        PskPass {
            done: emitted,
            failed,
        }
    }
}

/// What became of a proposal.
enum Proposal {
    /// Its key is now in use.
    Taken,
    /// Its key was in use already, so the peer has not seen the answer.
    Repeated,
    Refused,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::adapters::TlsIdentity;
    use ed25519_dalek::SigningKey;
    use fabric_schema::otel::W3cTraceContext;
    use fabric_traits::{MeshTransport, QosClass, TransportEvent};
    use wire_mesh_domains::DOMAIN_CORE_DATA;
    use wire_mesh_kernel::adapters::SystemClock;
    use wire_mesh_kernel::ports::Clock;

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
        let rot_b = drv_b.poll_inbound("eth0").await.done;
        assert_eq!(rot_b, vec![(id_a, 7)]);

        tokio::time::sleep(Duration::from_millis(30)).await;
        let rot_a = drv_a.poll_inbound("eth0").await.done;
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

    /// Two hosts that serve and know each other, the one that may propose first.
    async fn known_pair() -> [TokioMeshTransport; 2] {
        let mut hosts = [TlsIdentity::generate_p256(), TlsIdentity::generate_p256()]
            .map(|id| TokioMeshTransport::new(id, "uk-lon", vec!["uk-lon".into()]).unwrap());
        hosts.sort_by_key(TokioMeshTransport::local_host_id);
        let mut addresses = Vec::new();
        for host in &hosts {
            let bind = "127.0.0.1:0".parse().unwrap();
            addresses.push(host.bind_and_serve(bind).await.unwrap());
        }
        let [proposer, answerer] = &hosts;
        proposer
            .register_peer_addr(answerer.local_host_id(), addresses[1])
            .await;
        answerer
            .register_peer_addr(proposer.local_host_id(), addresses[0])
            .await;
        hosts
    }

    fn proposal(from: HostId, epoch: u64, material: u8) -> Vec<u8> {
        PskOobDriver::encode_wire(&PskOobFrame::Propose {
            peer_id: from.0,
            boot_nonce: [1; 16],
            psk_epoch: epoch,
            psk_material: [material; 32],
        })
        .unwrap()
    }

    /// Queues `frame` as if `from` had sent it.
    fn arrives(at: &TokioMeshTransport, from: HostId, frame: &[u8]) {
        let body = frame.strip_prefix(PSK_OOB_WIRE_MAGIC).unwrap().to_vec();
        at.inbound_psk_oob.lock().unwrap().push_back((from, body));
    }

    #[tokio::test]
    async fn a_proposal_that_cannot_be_answered_costs_no_other_proposal() {
        let [proposer, answerer] = known_pair().await;
        let (known, unknown) = (proposer.local_host_id(), HostId([0; 32]));
        for order in [[unknown, known], [known, unknown]] {
            for from in order {
                arrives(&answerer, from, &proposal(from, 1, 2));
            }
            let mut driver = PskOobDriver::new(answerer.clone());
            let pass = driver.poll_inbound("eth0").await;
            assert!(pass.done.contains(&(known, 1)), "{order:?}: {pass:?}");
            let failed: Vec<HostId> = pass.failed.iter().map(|(peer, _)| *peer).collect();
            assert_eq!(failed, [unknown]);
        }
    }

    #[tokio::test]
    async fn an_epoch_is_never_replaced_by_an_older_one_or_another_key_for_it() {
        let [proposer, answerer] = known_pair().await;
        let from = proposer.local_host_id();
        let mut driver = PskOobDriver::new(answerer);
        for (epoch, material) in [(5, 1), (4, 2), (5, 3)] {
            arrives(driver.transport(), from, &proposal(from, epoch, material));
            driver.poll_inbound("eth0").await;
            let state = driver.state(from).unwrap();
            assert_eq!((state.current_epoch, state.psk_material), (5, [1; 32]));
        }
    }

    #[tokio::test]
    async fn a_proposal_made_again_is_answered_again_and_rotates_nothing() {
        let [proposer, answerer] = known_pair().await;
        let from = proposer.local_host_id();
        let mut driver = PskOobDriver::new(answerer);
        for rotated in [vec![(from, 5)], Vec::new()] {
            arrives(driver.transport(), from, &proposal(from, 5, 1));
            assert_eq!(driver.poll_inbound("eth0").await.done, rotated);
        }
        let answers = tokio::time::timeout(Duration::from_secs(10), async {
            let mut answers = 0;
            while answers < 2 {
                answers += proposer.drain_inbound_oob_psk().len();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        answers.await.expect("a proposal went unanswered");
    }

    #[tokio::test]
    async fn only_the_smaller_id_may_propose() {
        let [proposer, answerer] = known_pair().await;
        let from = answerer.local_host_id();
        arrives(&proposer, from, &proposal(from, 1, 1));
        let mut driver = PskOobDriver::new(proposer);
        let nothing = PskPass {
            done: Vec::new(),
            failed: Vec::new(),
        };
        assert_eq!(driver.poll_inbound("eth0").await, nothing);
        assert!(driver.state(from).is_none());
    }

    #[tokio::test]
    async fn a_key_is_proposed_only_for_a_later_epoch() {
        let [proposer, answerer] = known_pair().await;
        let to = answerer.local_host_id();
        let mut driver = PskOobDriver::new(proposer);
        let now = BootTime::from_millis(1);
        let mut propose = async |epoch| {
            driver
                .propose_psk("eth0", to, [1; 16], epoch, [1; 32], now)
                .await
        };
        propose(5).await.unwrap();
        assert!(propose(5).await.is_err());
        propose(6).await.unwrap();
    }
}
