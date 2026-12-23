# streaming

The generic streaming/backpressure pattern — reusable by any capability domain that carries a live byte stream (core/exec's stdio today; a future audio stream, or a different agent-comms transport, tomorrow), so backpressure is a property of the protocol, not something each domain reinvents. A consumer advertises a credit window; the producer must never send past it, so a slow consumer throttles the producer rather than the node buffering unboundedly.

A manage-request opens a stream. The side that answers it owns the stream: it names the session, and its manage-ok carries that id as `session`. Both sides then send stream-data on it, each numbering its own frames and giving the other credit of its own.

```cddl
stream-session = uint   ; opaque, scoped to one connection and the two devices the stream is between

stream-data-frame = {
  type: "stream-data",
  session: stream-session,
  seq: uint,          ; per session and sender: 1 for a sender's first frame, one more for each after it
  channel: tstr,       ; domain-defined tag, e.g. core/exec's "stdin"/"stdout"/"stderr" — each domain owns its own channel vocabulary
  bytes: bstr,
}

stream-ack-frame = {
  type: "stream-ack",
  session: stream-session,
  ack-seq: uint,       ; highest contiguous sequence accepted, 0 before the first
  window: uint,         ; credit, in bytes, the consumer will accept past ack-seq
}
```

The owner sends a stream-end exactly once, on the session's terminal exit, saying how it ended. Not credit-gated: it carries no sequence number and is routed to the stream's registered consumer without an ack. Either side may instead send one with neither exit field, which gives the stream up: the stream did not finish, and neither side sends anything more on it.

```cddl
stream-end-frame = {
  type: "stream-end",
  session: stream-session,
  ? exit-code: int,
  ? exit-signal: int,
}
```

Obligations, none of which the grammar can express:

1. Both sides can name sessions on one connection, and a frame does not say which of them named its session, so an owner MUST draw the id at random from 1 to 2^53 - 1 and MUST NOT use one already in use with that peer.
2. A stream frame acts only on a stream open with the device it is authenticated as coming from: the connection's own peer, or the peer of the secure channel it arrived in (secure-channel.md). One for any other session is ignored, since frames for a stream just given up may still be on their way.
3. The side that asked for the stream sends a stream-ack as soon as it has the answer. The owner MUST NOT send anything on the session before that, or it could overtake the answer that names it.
4. A stream-data frame costs credit equal to the length of its `bytes`, and 1 when it has none. A producer MUST NOT send a frame that would take the cost of its frames after `ack-seq` past `window`. Before the first stream-ack it has no credit. A consumer MUST NOT take back credit: `window` may shrink only by the cost of the frames `ack-seq` moved past.
5. A stream-data frame with no `bytes` says its sender sends nothing more on that `channel`.
6. A `channel` is at most 64 bytes of UTF-8. Credit does not count it.
7. Nothing is sent twice. A consumer that receives a `seq` other than the next, a frame beyond the credit it gave, or a `channel` that is too long MUST give the stream up, and so MUST a producer told of an `ack-seq` it never sent.
8. An owner MUST NOT send the stream-end that says how the session ended until every stream-data frame it sent has been acknowledged. A stream-end has no sequence number, so a consumer could not otherwise tell a complete stream from one whose last frames were lost.
9. A stream does not outlive the connection it was opened on, nor, through a relay, the pairing. A domain whose sessions do offers a command of its own to attach to them again.
