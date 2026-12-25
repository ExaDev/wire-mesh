//! The relay: a `RelayHub`, reached only through [`verify_relay_admission`].

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_core::Stream;
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, RwLock};
use tokio::time::Instant;
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::gossip_directory::is_admissible_length;
use wire_mesh_kernel::domain::{
    RelayHub, RelayHubOptions, RevocationCheck, RevocationStore, RevocationUnavailable,
    RevocationView,
};
use wire_mesh_kernel::ports::{
    Clock, Connection, CoreError, Identity, KeyValueStorage, ListenGuard, Stopped,
};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageError, ManageOk, ManageOutcome, ManageRequestFrame, ManageResponseFrame, RevocationClaims,
};
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::transport::{GossipFrame, PeerAdvert, PingFrame};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::Frame;
use wire_mesh_tokio::adapters::{StunResponder, TlsIdentity, TlsTransport};

use crate::admission::{
    is_relay_use, relay_refused_command, relay_scope, signers, verify_relay_admission, Admission,
    AdmissionRefusal, RefusedToken,
};
use crate::link::Link;

/// The settings by which a peer switches its relay on. It is off unless they say otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelaySettings {
    /// Whether this peer relays for others.
    pub enabled: bool,
    /// The `host:port` the relay listens on, which its members must be able to reach.
    pub listen: String,
}

/// The times a relay goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayOptions {
    /// How long a device has to present its token once connected.
    pub admission_timeout: Duration,
    /// How often the revocations in storage are read again and every member's token is checked against them. A revoked member is served for no longer than two of these, and the time it takes to pass on the frame being handled.
    pub recheck_interval: Duration,
    /// How often a member is pinged, which keeps the address translation of a router between it and the relay from lapsing.
    pub ping_interval: Duration,
    /// How long a member may leave one frame untaken before its connection is ended. Until then it holds up each member that is sending to it, one that is joining included.
    pub send_timeout: Duration,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            admission_timeout: Duration::from_secs(10),
            recheck_interval: Duration::from_secs(5),
            ping_interval: Duration::from_secs(25),
            send_timeout: Duration::from_secs(5),
        }
    }
}

/// Why a member is no longer served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndReason {
    /// It disconnected.
    Left,
    /// Its token stopped being valid.
    Refused(AdmissionRefusal),
    /// It stopped reading what it was sent.
    Stalled,
    /// The relay was switched off.
    SwitchedOff,
}

/// Something that happened to a device's connection, for a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEvent {
    /// The device is served from now on, and the other members can reach it if it announced itself.
    Admitted {
        /// The device.
        device: DeviceId,
        /// When its token expires, in milliseconds since the Unix epoch.
        expires: u64,
    },
    /// The device was turned away.
    Refused {
        /// The device.
        device: DeviceId,
        /// Why.
        refusal: AdmissionRefusal,
    },
    /// The device was served and no longer is.
    Ended {
        /// The device.
        device: DeviceId,
        /// Why.
        reason: EndReason,
    },
}

/// Takes each [`RelayEvent`] as it happens.
pub type RelayLog = Arc<dyn Fn(RelayEvent) + Send + Sync>;

/// The revocations in storage as they were last read. A storage that could not be read answers nothing, so no token verifies until it can be.
struct Revocations(RwLock<Result<RevocationView, String>>);

impl Revocations {
    async fn read(
        storage: &Arc<dyn KeyValueStorage>,
        relay: &NodeIdentity,
    ) -> Result<RevocationView, String> {
        match RevocationStore::load(Arc::clone(storage), relay).await {
            Ok(store) => Ok(store.view_snapshot().await),
            Err(error) => Err(error.to_string()),
        }
    }
}

#[async_trait::async_trait]
impl RevocationCheck for Revocations {
    async fn entries_for(
        &self,
        token_id: &[u8],
    ) -> Result<Vec<RevocationClaims>, RevocationUnavailable> {
        match &*self.0.read().await {
            Ok(view) => Ok(view.entries_for(token_id).to_vec()),
            Err(reason) => Err(RevocationUnavailable {
                reason: reason.clone(),
            }),
        }
    }
}

type Frames = Pin<Box<dyn Stream<Item = Frame> + Send>>;

async fn next_frame(frames: &mut Frames) -> Option<Frame> {
    poll_fn(|cx| frames.as_mut().poll_next(cx)).await
}

/// The last advert of `gossip` that `device` made about itself. A member speaks for no other device: adverts are not secret, so one naming another device could be a copy sent to draw that device's traffic, or would let a device in that was never admitted.
fn own_advert(gossip: GossipFrame, device: DeviceId) -> Option<PeerAdvert> {
    let advert = gossip
        .peers
        .into_iter()
        .rfind(|advert| advert.device == device)?;
    // The bound a session's own directory puts on an advert, so a longer one would reach nobody.
    is_admissible_length(&advert).then_some(advert)
}

fn announcement(advert: PeerAdvert) -> Frame {
    Frame::Gossip(GossipFrame {
        peers: vec![advert],
    })
}

fn answer(request_id: u64, verdict: &Result<Admission, AdmissionRefusal>) -> Frame {
    let outcome = match verdict {
        Ok(admission) => {
            let mut extra = CanonicalMap::new();
            // The first key of a map cannot be a duplicate, which is all an insertion fails for.
            let _ = extra.insert("expires".to_owned(), CborValue::UInt(admission.expires));
            ManageOutcome::Ok(ManageOk { extra })
        }
        Err(refusal) => ManageOutcome::Error(ManageError {
            code: refusal.code().to_owned(),
            message: None,
        }),
    };
    Frame::ManageResponse(ManageResponseFrame {
        request_id,
        outcome,
    })
}

struct Shared {
    hub: RelayHub,
    /// The connections of the devices being served, by device.
    members: Mutex<HashMap<DeviceId, Arc<Link>>>,
    notices: AtomicU64,
    identity: Arc<NodeIdentity>,
    clock: Arc<dyn Clock>,
    revocations: Revocations,
    options: RelayOptions,
    log: RelayLog,
}

impl Shared {
    async fn verify(
        &self,
        token: Option<&CoseSign1>,
        device: DeviceId,
    ) -> Result<Admission, AdmissionRefusal> {
        let token = token.ok_or(AdmissionRefusal::NoToken)?;
        verify_relay_admission(
            &*self.identity,
            &*self.clock,
            &self.revocations,
            token,
            device,
        )
        .await
    }

    fn members(&self) -> MutexGuard<'_, HashMap<DeviceId, Arc<Link>>> {
        // Every change is one insert or one remove, so a panic elsewhere leaves the map whole.
        self.members.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells the members who signed part of `token` that `device` was refused with it. The device cannot reach them to say so, and the relay's own log is its owner's.
    async fn tell_signers(&self, token: &CoseSign1, device: DeviceId, refusal: &AdmissionRefusal) {
        let Ok(command) = relay_refused_command(&RefusedToken {
            device,
            code: refusal.code().to_owned(),
        }) else {
            return;
        };
        for signer in signers(&*self.identity, token).await {
            let member = self.members().get(&signer).cloned();
            let Some(member) = member.filter(|_| signer != device) else {
                continue;
            };
            // A member that has just left misses the notice, as one that was not there does.
            let _ = member
                .send(Frame::ManageRequest(Box::new(ManageRequestFrame {
                    request_id: self.notices.fetch_add(1, Ordering::Relaxed),
                    command: command.clone(),
                    scope: relay_scope(),
                    token: None,
                })))
                .await;
        }
    }

    /// When to check a token next: at the next recheck, or as it expires if that comes first.
    fn next_check(&self, admission: Admission) -> Instant {
        let left = admission.expires.saturating_sub(self.clock.now_unix_ms());
        Instant::now() + Duration::from_millis(left).min(self.options.recheck_interval)
    }

    /// Reads up to the request that presents a token. A session announces itself before it can ask for anything, so the advert that came first is returned with the request.
    async fn presentation(
        frames: &mut Frames,
        device: DeviceId,
    ) -> Result<(ManageRequestFrame, Option<PeerAdvert>), AdmissionRefusal> {
        let mut advert = None;
        while let Some(frame) = next_frame(frames).await {
            match frame {
                Frame::Handshake(_) | Frame::Ping(_) => {}
                Frame::Gossip(gossip) => advert = own_advert(gossip, device).or(advert),
                Frame::ManageRequest(request) if is_relay_use(&request.command) => {
                    return Ok((*request, advert));
                }
                _ => break,
            }
        }
        Err(AdmissionRefusal::NoToken)
    }

    async fn serve(&self, mut connection: Box<dyn Connection>, switched_off: watch::Receiver<()>) {
        // The transport accepts nobody without a certificate, so there is always a device.
        let Some(device) = connection.peer_device_id() else {
            return;
        };
        let Ok(mut frames) = connection.receive() else {
            return;
        };
        let link = Arc::new(Link::new(connection, device, self.options.send_timeout));
        self.serve_device(device, &link, &mut frames, switched_off)
            .await;
        link.shut().await;
    }

    async fn serve_device(
        &self,
        device: DeviceId,
        link: &Arc<Link>,
        frames: &mut Frames,
        mut switched_off: watch::Receiver<()>,
    ) {
        let presented = tokio::select! {
            _ = switched_off.changed() => return,
            presented = tokio::time::timeout(
                self.options.admission_timeout,
                Self::presentation(frames, device),
            ) => presented.unwrap_or(Err(AdmissionRefusal::TimedOut)),
        };
        let (request, advert) = match presented {
            Ok(presented) => presented,
            Err(refusal) => return (self.log)(RelayEvent::Refused { device, refusal }),
        };
        let verdict = self.verify(request.token.as_ref(), device).await;
        let (Ok(admission), Some(token)) = (&verdict, &request.token) else {
            // The device may have gone already, which changes nothing here.
            let _ = link.send(answer(request.request_id, &verdict)).await;
            if let Err(refusal) = verdict {
                if let Some(token) = &request.token {
                    self.tell_signers(token, device, &refusal).await;
                }
                (self.log)(RelayEvent::Refused { device, refusal });
            }
            return;
        };

        let handle = self
            .hub
            .register_connection(Arc::clone(link) as Arc<dyn Connection>);
        self.members().insert(device, Arc::clone(link));
        let mut member = Member {
            shared: self,
            device,
            link,
            handle: &handle,
            token: token.clone(),
            check_at: self.next_check(*admission),
        };
        // Announced before it is answered or logged, so a member that is said to be on the relay can be reached there.
        if let Some(advert) = advert {
            member.pass(&announcement(advert)).await;
        }
        (self.log)(RelayEvent::Admitted {
            device,
            expires: admission.expires,
        });
        let _ = link.send(answer(request.request_id, &verdict)).await;
        let reason = tokio::select! {
            _ = switched_off.changed() => EndReason::SwitchedOff,
            () = link.stalled() => EndReason::Stalled,
            reason = member.run(frames) => reason,
        };
        self.hub.on_disconnect(&handle);
        {
            let mut members = self.members();
            // A device that connected again has a newer link there.
            if members
                .get(&device)
                .is_some_and(|current| Arc::ptr_eq(current, link))
            {
                members.remove(&device);
            }
        }
        (self.log)(RelayEvent::Ended { device, reason });
    }
}

/// An admitted device.
struct Member<'a> {
    shared: &'a Shared,
    device: DeviceId,
    link: &'a Link,
    handle: &'a wire_mesh_kernel::domain::HubConnection,
    token: CoseSign1,
    check_at: Instant,
}

impl Member<'_> {
    async fn pass(&self, frame: &Frame) {
        // The hub fails only on its mailbox's storage, and this one keeps no mailbox.
        let _ = self.shared.hub.on_frame(self.handle, frame).await;
    }

    async fn run(&mut self, frames: &mut Frames) -> EndReason {
        let mut ping_at = Instant::now() + self.shared.options.ping_interval;
        loop {
            tokio::select! {
                // In this order, so a member that never stops sending is still checked.
                biased;
                () = tokio::time::sleep_until(self.check_at) => {
                    match self.shared.verify(Some(&self.token), self.device).await {
                        Ok(admission) => self.check_at = self.shared.next_check(admission),
                        Err(refusal) => return EndReason::Refused(refusal),
                    }
                }
                () = tokio::time::sleep_until(ping_at) => {
                    let _ = self.link.send(Frame::Ping(PingFrame)).await;
                    ping_at = Instant::now() + self.shared.options.ping_interval;
                }
                frame = next_frame(frames) => match frame {
                    None | Some(Frame::Close(_)) => return EndReason::Left,
                    Some(frame) => self.on_frame(frame).await,
                },
            }
        }
    }

    async fn on_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Gossip(gossip) => {
                if let Some(advert) = own_advert(gossip, self.device) {
                    self.pass(&announcement(advert)).await;
                }
            }
            // A newer token takes the place of the one the member is served under, so a ticket can be renewed without leaving. One that is refused changes nothing.
            Frame::ManageRequest(request) if is_relay_use(&request.command) => {
                let verdict = self
                    .shared
                    .verify(request.token.as_ref(), self.device)
                    .await;
                match (&verdict, request.token) {
                    (Ok(admission), Some(token)) => {
                        self.token = token;
                        self.check_at = self.shared.next_check(*admission);
                    }
                    (Err(refusal), Some(token)) => {
                        self.shared.tell_signers(&token, self.device, refusal).await;
                    }
                    (_, None) => {}
                }
                let _ = self.link.send(answer(request.request_id, &verdict)).await;
            }
            // What a member answers a notice with.
            Frame::ManageResponse(_) => {}
            other => self.pass(&other).await,
        }
    }
}

/// A running relay. Dropping it switches the relay off: it stops listening and ends every member's connection.
pub struct Relay {
    address: String,
    listening: Box<dyn ListenGuard>,
    reflecting: StunResponder,
    _switch: watch::Sender<()>,
}

impl Relay {
    /// Starts the relay `settings` describe, or nothing when they leave it switched off. It also answers STUN on the UDP port of the number it is told to listen on, or on one the system chooses ([`Self::stun_address`]) when that is 0. Members use it to find direct paths, and it tells anyone who asks only the address they asked from.
    ///
    /// `identity` is the peer's own, and must be the same after a restart: it is what the grants the peer has given are signed with. `storage` is where the peer keeps the revocations it has made ([`RevocationStore`]), which are read again while the relay runs.
    ///
    /// # Errors
    ///
    /// A [`CoreError`] when the address cannot be listened on over TCP and UDP, or the revocations cannot be read.
    pub async fn start(
        settings: &RelaySettings,
        identity: Arc<NodeIdentity>,
        storage: Arc<dyn KeyValueStorage>,
        clock: Arc<dyn Clock>,
        options: RelayOptions,
        log: RelayLog,
    ) -> Result<Option<Self>, CoreError> {
        if !settings.enabled {
            return Ok(None);
        }
        let revocations = Revocations::read(&storage, &identity)
            .await
            .map_err(CoreError::Storage)?;
        let transport = TlsTransport::new(TlsIdentity::of(&identity)?).require_client_cert(true);
        let shared = Arc::new(Shared {
            hub: RelayHub::new(RelayHubOptions::new(
                Arc::clone(&identity) as Arc<dyn Identity>,
                Arc::clone(&clock),
            )),
            members: Mutex::default(),
            notices: AtomicU64::new(0),
            identity,
            clock,
            revocations: Revocations(RwLock::new(Ok(revocations))),
            options,
            log,
        });
        let (switch, switched_off) = watch::channel(());

        let serving = Arc::clone(&shared);
        let off = switched_off.clone();
        let (listening, reflecting) = StunResponder::beside(
            &transport,
            &settings.listen,
            Arc::new(move |connection| {
                let serving = Arc::clone(&serving);
                let off = off.clone();
                tokio::spawn(async move { serving.serve(connection, off).await });
            }),
        )
        .await?;
        let address = listening.address();

        let mut off = switched_off;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = off.changed() => return,
                    () = tokio::time::sleep(shared.options.recheck_interval) => {}
                }
                let read = Revocations::read(&storage, &shared.identity).await;
                *shared.revocations.0.write().await = read;
            }
        });
        Ok(Some(Self {
            address,
            listening,
            reflecting,
            _switch: switch,
        }))
    }

    /// The `host:port` listened on, with the port the system chose when the settings gave port 0.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The `host:port` that answers STUN over UDP. Its port is that of [`Self::address`] unless the settings gave port 0, which leaves the system to choose each.
    #[must_use]
    pub fn stun_address(&self) -> String {
        self.reflecting.address()
    }

    /// Resolves with the reason once the relay can no longer accept members, and never while it can. Members already on it are still served until it is dropped.
    pub fn stopped(&self) -> Stopped {
        self.listening.stopped()
    }
}
