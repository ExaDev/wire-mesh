use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::oneshot;
use wire_mesh_kernel::wire::management::{ManageCommand, ManageOk, ManageOutcome, ManageParams};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};

use super::*;
use crate::adapters::TcpTransport;
use crate::domain::session::{
    HandlerRegistry, IncomingManageRequest, ManageRequestHandler, OpenStreamError, Session,
};
use wire_mesh_kernel::ports::Transport;

const WINDOW: u64 = 1_000;

/// One direction between two tables: hands each frame to the far one, and keeps a copy.
#[derive(Default)]
struct Wire {
    far: Mutex<Option<Arc<StreamTable>>>,
    sent: Mutex<Vec<Frame>>,
}

#[async_trait::async_trait]
impl StreamRoute for Wire {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        // A real connection yields here.
        tokio::task::yield_now().await;
        locked(&self.sent).push(frame.clone());
        let far = locked(&self.far).clone();
        if let Some(far) = far {
            far.on_frame(None, frame);
        }
        Ok(())
    }
}

impl Wire {
    fn ends(&self) -> Vec<StreamEndFrame> {
        locked(&self.sent)
            .iter()
            .filter_map(|frame| match frame {
                Frame::StreamEnd(end) => Some(*end),
                _ => None,
            })
            .collect()
    }
}

struct Pair {
    owner: Arc<StreamTable>,
    asker: Arc<StreamTable>,
    from_owner: Arc<Wire>,
    from_asker: Arc<Wire>,
}

fn pair() -> Pair {
    let (owner, asker) = (
        Arc::new(StreamTable::default()),
        Arc::new(StreamTable::default()),
    );
    let (from_owner, from_asker) = (Arc::new(Wire::default()), Arc::new(Wire::default()));
    *locked(&from_owner.far) = Some(Arc::clone(&asker));
    *locked(&from_asker.far) = Some(Arc::clone(&owner));
    Pair {
        owner,
        asker,
        from_owner,
        from_asker,
    }
}

impl Pair {
    fn serve(&self) -> ByteStream {
        self.owner
            .serve(None, self.from_owner.clone(), WINDOW)
            .expect("serve")
    }

    fn attach(&self, session: StreamSession) -> ByteStream {
        self.asker
            .attach(None, session, self.from_asker.clone(), WINDOW)
            .expect("attach")
    }

    fn open(&self) -> (ByteStream, ByteStream) {
        let served = self.serve();
        let asked = self.attach(served.session());
        (served, asked)
    }
}

/// A stream whose peer is this test, which writes that peer's frames itself.
fn against_a_hand_written_peer() -> (Arc<StreamTable>, ByteStream, Arc<Wire>) {
    let (table, wire) = (Arc::new(StreamTable::default()), Arc::new(Wire::default()));
    let stream = table.serve(None, wire.clone(), WINDOW).expect("serve");
    (table, stream, wire)
}

fn ack(session: StreamSession, ack_seq: u64, window: u64) -> Frame {
    Frame::StreamAck(StreamAckFrame {
        session,
        ack_seq,
        window,
    })
}

fn data(session: StreamSession, seq: u64, bytes: usize) -> Frame {
    Frame::StreamData(StreamDataFrame {
        session,
        seq,
        channel: "in".to_owned(),
        bytes: vec![7; bytes],
    })
}

async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// Reads `stream` until it ends, and returns what came on each channel and how it ended.
async fn drain(stream: &ByteStream) -> (HashMap<String, Vec<u8>>, Result<StreamExit, StreamError>) {
    let mut held: HashMap<String, Vec<u8>> = HashMap::new();
    loop {
        match stream.recv().await {
            Ok(StreamEvent::Data { channel, bytes }) => {
                held.entry(channel).or_default().extend(bytes);
            }
            Ok(StreamEvent::ChannelEnd { .. }) => {}
            Ok(StreamEvent::End(exit)) => return (held, Ok(exit)),
            Err(error) => return (held, Err(error)),
        }
    }
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|i| (i * 31 % 251) as u8).collect()
}

#[tokio::test]
async fn a_long_write_arrives_whole_and_never_exceeds_the_credit_given() {
    let pair = pair();
    let (served, asked) = pair.open();
    let written = pattern(WINDOW as usize * 50 + 7);
    let copy = written.clone();
    let writer = tokio::spawn(async move {
        served.send("out", &copy).await.expect("send");
        served.end_channel("out").await.expect("end channel");
        served.end(StreamExit::Code(3)).await.expect("end");
    });
    let (held, ended) = drain(&asked).await;
    writer.await.expect("writer");
    assert_eq!(held["out"], written);
    assert_eq!(ended, Ok(StreamExit::Code(3)));
    // The end stays readable.
    assert_eq!(
        asked.recv().await,
        Ok(StreamEvent::End(StreamExit::Code(3)))
    );

    let mut costs = vec![0];
    for frame in locked(&pair.from_owner.sent).iter() {
        if let Frame::StreamData(frame) = frame {
            assert_eq!(frame.seq as usize, costs.len(), "sequence starts at 1");
            costs.push(costs[costs.len() - 1] + cost(&frame.bytes));
        }
    }
    let most = locked(&pair.from_asker.sent)
        .iter()
        .filter_map(|frame| match frame {
            Frame::StreamAck(ack) => Some(costs[ack.ack_seq as usize] + ack.window),
            _ => None,
        })
        .max()
        .expect("acknowledgements");
    assert!(costs[costs.len() - 1] <= most);
}

#[tokio::test]
async fn both_sides_send_at_once_on_channels_of_their_own() {
    let pair = pair();
    let (served, asked) = pair.open();
    let (served, asked) = (Arc::new(served), Arc::new(asked));
    let bytes = pattern(20_000);
    let mut tasks = Vec::new();
    for (stream, channel) in [(&served, "out"), (&served, "err"), (&asked, "in")] {
        let (stream, bytes) = (Arc::clone(stream), bytes.clone());
        tasks.push(tokio::spawn(async move {
            stream.send(channel, &bytes).await.expect("send");
        }));
    }
    let read = |stream: Arc<ByteStream>, total: usize| async move {
        let mut held: HashMap<String, Vec<u8>> = HashMap::new();
        while held.values().map(Vec::len).sum::<usize>() < total {
            if let StreamEvent::Data { channel, bytes } = stream.recv().await.expect("recv") {
                held.entry(channel).or_default().extend(bytes);
            }
        }
        held
    };
    let (at_owner, at_asker) = tokio::join!(
        read(Arc::clone(&served), bytes.len()),
        read(Arc::clone(&asked), 2 * bytes.len())
    );
    for task in tasks {
        task.await.expect("sender");
    }
    assert_eq!(at_owner["in"], bytes);
    assert_eq!(at_asker["out"], bytes);
    assert_eq!(at_asker["err"], bytes);
}

#[tokio::test]
async fn a_reader_that_stops_holds_back_its_own_stream_and_no_other() {
    let pair = pair();
    let (stalled, unread) = pair.open();
    let (flowing, read) = pair.open();
    let progress = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&progress);
    let blocked = tokio::spawn(async move {
        for _ in 0..10 {
            stalled.send("out", &[1; 500]).await.expect("send");
            count.fetch_add(500, Ordering::SeqCst);
        }
        stalled
    });
    let sender = tokio::spawn(async move {
        flowing.send("out", &pattern(50_000)).await.expect("send");
        flowing.end(StreamExit::Code(0)).await.expect("end");
    });
    assert_eq!(drain(&read).await.0["out"], pattern(50_000));
    sender.await.expect("sender");
    settle().await;
    assert_eq!(progress.load(Ordering::SeqCst), WINDOW);

    let mut held = 0;
    while held < 5_000 {
        if let StreamEvent::Data { bytes, .. } = unread.recv().await.expect("recv") {
            held += bytes.len();
        }
    }
    blocked.await.expect("the stalled sender goes on");
}

#[tokio::test]
async fn nothing_is_sent_on_a_stream_before_its_peer_attaches() {
    let pair = pair();
    let served = pair.serve();
    let session = served.session();
    let short = tokio::spawn(async move {
        served.send("out", b"hello").await.expect("send");
        served.end(StreamExit::Code(0)).await.expect("end");
    });
    let given_up = pair.serve();
    let abandoned = given_up.session();
    drop(given_up);
    settle().await;
    assert!(locked(&pair.from_owner.sent).is_empty());

    let (held, ended) = drain(&pair.attach(session)).await;
    assert_eq!(
        (&held["out"][..], ended),
        (&b"hello"[..], Ok(StreamExit::Code(0)))
    );
    short.await.expect("owner");
    let late = pair.attach(abandoned);
    assert_eq!(late.recv().await, Err(StreamError::Abandoned));
}

#[tokio::test(start_paused = true)]
async fn a_stream_nobody_attaches_to_is_given_up() {
    let pair = pair();
    let served = pair.serve();
    assert_eq!(served.send("out", b"x").await, Err(StreamError::Unattached));
    settle().await;
    assert!(locked(&pair.owner.live).streams.is_empty());
}

#[tokio::test]
async fn an_end_waits_until_everything_before_it_is_acknowledged() {
    let (table, stream, wire) = against_a_hand_written_peer();
    let session = stream.session();
    table.on_frame(None, ack(session, 0, WINDOW));
    stream.send("out", b"tail").await.expect("send");
    let ending = tokio::spawn(stream.end(StreamExit::Code(0)));
    settle().await;
    assert!(wire.ends().is_empty());
    table.on_frame(None, ack(session, 1, WINDOW));
    ending.await.expect("task").expect("end");
    assert_eq!(wire.ends().len(), 1);
}

#[tokio::test]
async fn a_peer_that_breaks_a_rule_ends_its_stream() {
    let session = StreamSession(0);
    let long_channel = Frame::StreamData(StreamDataFrame {
        session,
        seq: 1,
        channel: "c".repeat(MAX_CHANNEL_LENGTH + 1),
        bytes: vec![1],
    });
    let broken = [
        ("a gap", vec![data(session, 2, 1)]),
        ("a repeat", vec![data(session, 1, 1), data(session, 1, 1)]),
        ("a sequence from zero", vec![data(session, 0, 1)]),
        ("too much at once", vec![data(session, 1, 1_001)]),
        (
            "too much in all",
            vec![data(session, 1, 600), data(session, 2, 401)],
        ),
        ("a long channel name", vec![long_channel]),
        ("an acknowledgement of nothing", vec![ack(session, 1, 1)]),
    ];
    for (what, frames) in broken {
        let (table, stream, wire) = against_a_hand_written_peer();
        let named = |frame: Frame| match frame {
            Frame::StreamData(f) => Frame::StreamData(StreamDataFrame {
                session: stream.session(),
                ..f
            }),
            Frame::StreamAck(f) => Frame::StreamAck(StreamAckFrame {
                session: stream.session(),
                ..f
            }),
            other => other,
        };
        table.on_frame(None, ack(stream.session(), 0, WINDOW));
        settle().await;
        for frame in frames {
            table.on_frame(None, named(frame));
        }
        settle().await;
        let ended = drain(&stream).await.1;
        assert!(
            matches!(ended, Err(StreamError::Protocol(_))),
            "{what}: {ended:?}"
        );
        let ends = wire.ends();
        assert!(
            matches!(
                ends[..],
                [StreamEndFrame {
                    exit_code: None,
                    exit_signal: None,
                    ..
                }]
            ),
            "{what}: {ends:?}"
        );
        assert!(locked(&table.live).streams.is_empty(), "{what}");
    }
}

#[tokio::test]
async fn credit_is_neither_taken_back_nor_given_twice() {
    let (table, stream, wire) = against_a_hand_written_peer();
    let session = stream.session();
    let stream = Arc::new(stream);
    let sender = Arc::clone(&stream);
    let sending = tokio::spawn(async move { sender.send("out", &[1; 5_000]).await });
    let sent = || -> usize {
        locked(&wire.sent)
            .iter()
            .map(|frame| match frame {
                Frame::StreamData(frame) => frame.bytes.len(),
                _ => 0,
            })
            .sum()
    };
    for (acknowledged, window, expected) in [
        (0, 100, 100),
        // The same credit again, and then less of it.
        (0, 100, 100),
        (0, 50, 100),
        (1, 200, 300),
        // Older than one already seen.
        (0, 5_000, 300),
    ] {
        table.on_frame(None, ack(session, acknowledged, window));
        settle().await;
        assert_eq!(sent(), expected, "after ({acknowledged}, {window})");
    }
    sending.abort();
}

#[tokio::test]
async fn dropping_either_end_gives_the_stream_up_after_what_was_sent() {
    let pair = pair();
    let (served, asked) = pair.open();
    served.send("out", b"part").await.expect("send");
    drop(served);
    let (held, ended) = drain(&asked).await;
    assert_eq!(held["out"], b"part");
    assert_eq!(ended, Err(StreamError::Abandoned));

    let (served, asked) = pair.open();
    let blocked = tokio::spawn(async move { served.send("out", &[1; 5_000]).await });
    settle().await;
    drop(asked);
    assert_eq!(blocked.await.expect("task"), Err(StreamError::Abandoned));
    settle().await;
    for table in [&pair.owner, &pair.asker] {
        assert!(locked(&table.live).streams.is_empty());
    }
}

#[tokio::test]
async fn only_the_owner_says_how_a_stream_finished() {
    let pair = pair();
    let (served, asked) = pair.open();
    assert!(matches!(
        asked.end(StreamExit::Code(0)).await,
        Err(StreamError::Refused(_))
    ));
    assert_eq!(served.recv().await, Err(StreamError::Abandoned));

    let (table, stream, _wire) = against_a_hand_written_peer();
    table.on_frame(None, ack(stream.session(), 0, WINDOW));
    table.on_frame(
        None,
        Frame::StreamEnd(StreamEndFrame {
            session: stream.session(),
            exit_code: Some(0),
            exit_signal: None,
        }),
    );
    assert_eq!(stream.recv().await, Err(StreamError::Abandoned));
}

#[tokio::test]
async fn the_end_of_the_connection_wakes_everyone_waiting() {
    let pair = pair();
    let (served, asked) = pair.open();
    let served = Arc::new(served);
    let sender = Arc::clone(&served);
    let sending = tokio::spawn(async move { sender.send("out", &[1; 5_000]).await });
    let receiving = tokio::spawn(async move { served.recv().await });
    let (ending, _unread) = pair.open();
    let ending = tokio::spawn(async move {
        ending.send("out", &[1; WINDOW as usize]).await?;
        ending.send("out", &[1]).await?;
        ending.end(StreamExit::Code(0)).await
    });
    settle().await;
    pair.owner.disconnect("gone");
    let gone = StreamError::Disconnected("gone".to_owned());
    assert_eq!(sending.await.expect("task"), Err(gone.clone()));
    assert_eq!(receiving.await.expect("task"), Err(gone.clone()));
    assert_eq!(ending.await.expect("task"), Err(gone.clone()));
    assert_eq!(
        pair.owner
            .serve(None, pair.from_owner.clone(), WINDOW)
            .err(),
        Some(gone)
    );
    drop(asked);
}

#[tokio::test]
async fn a_call_that_is_dropped_leaves_the_stream_usable() {
    let pair = pair();
    let (served, asked) = pair.open();
    for _ in 0..20 {
        // Each is dropped at whatever point its first few polls reach.
        let _ = tokio::time::timeout(Duration::ZERO, served.send("out", b"x")).await;
        let _ = tokio::time::timeout(Duration::ZERO, asked.recv()).await;
        tokio::task::yield_now().await;
    }
    served.send("last", b"done").await.expect("send");
    let ending = tokio::spawn(served.end(StreamExit::Code(0)));
    let (held, ended) = drain(&asked).await;
    assert_eq!(held["last"], b"done");
    assert_eq!(ended, Ok(StreamExit::Code(0)));
    ending.await.expect("task").expect("end");
}

#[tokio::test]
async fn a_stream_belongs_to_the_peer_it_was_opened_with() {
    let table = Arc::new(StreamTable::default());
    let wire = Arc::new(Wire::default());
    let (one, other) = (Some(DeviceId([1; 32])), Some(DeviceId([2; 32])));
    let session = StreamSession(5);
    let stream = table
        .attach(one, session, wire.clone(), WINDOW)
        .expect("attach");
    settle().await;
    for peer in [other, None] {
        table.on_frame(peer, data(session, 1, 3));
        table.on_frame(
            peer,
            Frame::StreamEnd(StreamEndFrame {
                session,
                exit_code: Some(0),
                exit_signal: None,
            }),
        );
    }
    table.on_frame(one, data(session, 1, 4));
    assert!(matches!(
        stream.recv().await,
        Ok(StreamEvent::Data { bytes, .. }) if bytes.len() == 4
    ));
    assert!(matches!(
        table.attach(one, session, wire.clone(), WINDOW),
        Err(StreamError::Refused(_))
    ));
    table
        .attach(other, session, wire, WINDOW)
        .expect("the same id with another peer is another stream");
}

/// Echoes what arrives on `in` back on `out`, and finishes when `in` ends.
struct Echo;

#[async_trait::async_trait]
impl ManageRequestHandler for Echo {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let stream = request.streams.open(WINDOW).expect("open");
        let mut extra = CanonicalMap::new();
        extra
            .insert("session".to_owned(), CborValue::UInt(stream.session().0))
            .expect("one key");
        tokio::spawn(async move {
            while let Ok(event) = stream.recv().await {
                match event {
                    StreamEvent::Data { bytes, .. } => {
                        stream.send("out", &bytes).await.expect("send");
                    }
                    StreamEvent::ChannelEnd { .. } => {
                        return stream.end(StreamExit::Code(0)).await.expect("end");
                    }
                    StreamEvent::End(_) => return,
                }
            }
        });
        ManageOutcome::Ok(ManageOk { extra })
    }
}

/// Accepts a request and names no stream.
struct Silent;

#[async_trait::async_trait]
impl ManageRequestHandler for Silent {
    async fn handle(&self, _request: IncomingManageRequest) -> ManageOutcome {
        ManageOutcome::Ok(ManageOk {
            extra: CanonicalMap::new(),
        })
    }
}

#[tokio::test]
async fn sessions_carry_several_streams_at_once_over_one_connection() {
    let (accepted, accepting) = oneshot::channel();
    let accepted = Mutex::new(Some(accepted));
    let guard = TcpTransport::new()
        .listen(
            "127.0.0.1:0",
            Arc::new(move |connection| {
                if let Some(accepted) = locked(&accepted).take() {
                    let _ = accepted.send(connection);
                }
            }),
        )
        .await
        .expect("listen");
    let dialled = TcpTransport::new()
        .connect(&guard.address())
        .await
        .expect("connect");
    let registry = HandlerRegistry::new()
        .register("test:echo", Arc::new(Echo))
        .register("test:silent", Arc::new(Silent));
    let (_server, _server_events) =
        Session::accept(accepting.await.expect("connection"), [], registry)
            .await
            .expect("server");
    let (client, _events) = Session::accept(dialled, [], HandlerRegistry::new())
        .await
        .expect("client");
    let open = |verb: &str| {
        let mut params = CanonicalMap::new();
        params
            .insert("verb".to_owned(), CborValue::Text(verb.to_owned()))
            .expect("one key");
        client.open_stream(
            ManageCommand {
                verb: CapabilityVerb(verb.to_owned()),
                params: ManageParams::Json(params),
            },
            CapabilityScope {
                kind: "node".to_owned(),
                path: None,
            },
            None,
            Some(Duration::from_secs(10)),
            WINDOW,
        )
    };

    let mut echoes = Vec::new();
    for length in [30_000, 1, 200_000] {
        let stream = Arc::new(open("test:echo").await.expect("open").1);
        echoes.push(tokio::spawn(async move {
            let sent = pattern(length);
            let sender = Arc::clone(&stream);
            let bytes = sent.clone();
            let sending = tokio::spawn(async move {
                sender.send("in", &bytes).await?;
                sender.end_channel("in").await
            });
            let (held, ended) = drain(&stream).await;
            sending.await.expect("task").expect("send");
            assert_eq!(ended, Ok(StreamExit::Code(0)));
            assert_eq!(held["out"], sent);
        }));
    }
    for echo in echoes {
        echo.await.expect("echo");
    }

    assert!(matches!(
        open("test:silent").await,
        Err(OpenStreamError::NoSession)
    ));
    assert!(matches!(
        open("test:unknown").await,
        Err(OpenStreamError::Refused(_))
    ));
    let (_, cut) = open("test:echo").await.expect("open");
    client.close().await.expect("close");
    assert!(matches!(
        cut.recv().await,
        Err(StreamError::Disconnected(_))
    ));
}
