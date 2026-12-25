//! The relay role: a [`RelayHub`] with a mailbox, whose every frame in either direction is also kept, so a check can ask whether the relay ever saw a given run of bytes.

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use wire_mesh_kernel::adapters::{MemoryStorage, MonotonicClock, NodeIdentity};
use wire_mesh_kernel::domain::hub_mailbox::{HubMailbox, MailboxLimits};
use wire_mesh_kernel::domain::relay_hub::{MailboxRefusal, RelayHub, RelayHubOptions};
use wire_mesh_kernel::ports::{Connection, CoreError, Identity, ListenGuard, SourceTag, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageOutcome, ManageParams};
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::{encode_frame, Frame};
use wire_mesh_tokio::adapters::{StunResponder, TcpTransport};
use wire_mesh_tokio::domain::session::{
    HandlerRegistry, IncomingManageRequest, ManageRequestHandler,
};

use crate::support::{direct_session, ok, refused, shifted, Fields, Outcome, DRIVE_VERB};

/// The offset from the hub's port to the one its own questions are answered on.
pub const AUDIT_OFFSET: u16 = 1;

/// Every frame the hub received or sent, encoded. The encoding is canonical, so these are the bytes that were on the wire.
pub type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

fn record(seen: &Seen, frame: &Frame) {
    seen.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(encode_frame(frame));
}

type FrameStream = Pin<Box<dyn futures_core::Stream<Item = Frame> + Send>>;

/// A connection that keeps a copy of every frame that crosses it.
pub struct Tapped {
    pub inner: Box<dyn Connection>,
    pub seen: Seen,
}

struct TappedStream {
    inner: FrameStream,
    seen: Seen,
}

impl futures_core::Stream for TappedStream {
    type Item = Frame;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Frame>> {
        let polled = self.inner.as_mut().poll_next(cx);
        if let std::task::Poll::Ready(Some(frame)) = &polled {
            record(&self.seen, frame);
        }
        polled
    }
}

#[async_trait::async_trait]
impl Connection for Tapped {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        record(&self.seen, &frame);
        self.inner.send(frame).await
    }

    fn receive(&mut self) -> Result<FrameStream, CoreError> {
        Ok(Box::pin(TappedStream {
            inner: self.inner.receive()?,
            seen: Arc::clone(&self.seen),
        }))
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        self.inner.close().await
    }

    fn peer_device_id(&self) -> Option<DeviceId> {
        self.inner.peer_device_id()
    }

    fn dialled_address(&self) -> Option<&str> {
        self.inner.dialled_address()
    }

    fn source(&self) -> Option<SourceTag> {
        self.inner.source()
    }
}

struct Audit {
    seen: Seen,
    refusals: Arc<Mutex<Vec<MailboxRefusal>>>,
}

impl Audit {
    fn answer(&self, params: ManageParams) -> Outcome<ManageOutcome> {
        let ManageParams::Json(params) = params else {
            return Err("not a drive command".into());
        };
        let fields = Fields(params);
        match fields.text("verb")?.as_str() {
            // How many frames held `needle`, of how many frames and bytes in all.
            "seen" => {
                let needle = fields.bytes("needle")?;
                let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
                let hits = seen
                    .iter()
                    .filter(|frame| {
                        frame
                            .windows(needle.len())
                            .any(|window| window == needle.as_slice())
                    })
                    .count();
                let bytes: usize = seen.iter().map(Vec::len).sum();
                ok(vec![
                    ("hits", CborValue::UInt(hits as u64)),
                    ("frames", CborValue::UInt(seen.len() as u64)),
                    ("bytes", CborValue::UInt(bytes as u64)),
                ])
            }
            "mailbox-refusals" => {
                let refusals = self.refusals.lock().unwrap_or_else(|e| e.into_inner());
                ok(vec![("count", CborValue::UInt(refusals.len() as u64))])
            }
            other => Err(format!("unknown action {other}").into()),
        }
    }
}

#[async_trait::async_trait]
impl ManageRequestHandler for Audit {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        self.answer(request.command.params)
            .unwrap_or_else(|e| refused("failed", e.to_string()))
    }
}

/// Serves a hub on `listen` until the process is stopped, and answers STUN on the UDP port of the same number.
pub async fn run(listen: &str) -> Outcome<()> {
    let address = tokio::net::lookup_host(listen)
        .await?
        .next()
        .ok_or("the address to listen on names no host")?;
    let reflecting = StunResponder::bind(address).await?;
    let seen = Seen::default();
    let refusals = Arc::new(Mutex::new(Vec::new()));
    let mut options = RelayHubOptions::new(
        Arc::new(NodeIdentity::generate_ed25519()) as Arc<dyn Identity>,
        Arc::new(MonotonicClock::new()),
    );
    options.mailbox = Some(HubMailbox::new(
        Arc::new(MemoryStorage::new()),
        MailboxLimits::default(),
    ));
    let recorded = Arc::clone(&refusals);
    options.on_mailbox_refused = Some(Arc::new(move |refusal| {
        recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(refusal);
    }));
    let hub = Arc::new(RelayHub::new(options));

    let tap = Arc::clone(&seen);
    let relaying = TcpTransport::new()
        .listen(
            listen,
            Arc::new(move |connection| {
                let hub = Arc::clone(&hub);
                let tapped = Box::new(Tapped {
                    inner: connection,
                    seen: Arc::clone(&tap),
                });
                tokio::spawn(async move {
                    if let Err(error) = hub.handle_connection(tapped).await {
                        eprintln!("hub connection: {error}");
                    }
                });
            }),
        )
        .await?;

    let audit = Arc::new(Audit { seen, refusals });
    let auditing = TcpTransport::new()
        .listen(
            &shifted(listen, AUDIT_OFFSET)?,
            Arc::new(move |connection| {
                let registry =
                    HandlerRegistry::new().register(DRIVE_VERB, Arc::clone(&audit) as Arc<_>);
                tokio::spawn(async move {
                    // The session answers until its peer leaves, from a task of its own; the events are drained so it is kept.
                    match direct_session(connection, registry).await {
                        Ok((_session, mut events)) => while events.recv().await.is_some() {},
                        Err(error) => eprintln!("audit connection: {error}"),
                    }
                });
            }),
        )
        .await?;
    println!("READY hub {listen}");
    let reason = tokio::select! {
        reason = relaying.stopped() => reason,
        reason = auditing.stopped() => reason,
        reason = reflecting.stopped() => reason,
    };
    Err(reason.into())
}
