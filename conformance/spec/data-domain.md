# data-domain

core/data — the opaque, per-application data domain. Generalises Cascade's own oplog: each peer's own log is a single-writer, append-only sequence, so two peers' logs never block-conflict, and distributing them between peers is replication. The frame envelope (owning peer, sequence range, length of the entry set) is fixed here; the entry itself is opaque bytes to this schema and to any peer relaying it, so different applications — an agent-comms room message, a Cascade operation-log entry, anything else — can share a mesh without the transport layer needing to understand any of their content. A domain implementing core/data defines its own entry schema separately, in its own application-level spec, not here.

Durability is opportunistic by design, not guaranteed by the protocol: a peer's own log lives on exactly that one device until some other peer independently chooses to replicate it via data-have/data-request below -- there is no mandated minimum replication factor, and there shouldn't be one baked into the wire shape, since how much redundancy is worth the cost is an application/deployment policy question, not a protocol one. A peer that wants durability for its own data doesn't need a new mechanism for it: proactively pushing its own log to its own discovery.md mailboxes (already redundant, already devices it trusts to stay current) is the same fan-out this file already defines, just initiated by the owner instead of waited on passively -- a recommended usage pattern of an existing mechanism, not a new one.

`peer` names whose log is being asked about; it is deliberately independent of which connection the frame travels over. A peer that has already replicated another device's log may answer data-have/data-request for that device on its own behalf — this is fan-out: a follower reaches an audience of any size by asking whichever already-replicating peer it can reach, not by holding a direct link to the original author. No wire change is needed for this; it follows from `peer` already being a plain reference rather than an implicit "you" per connection. A relay/mailbox device (see discovery.md's `mailboxes` field) answering on behalf of a currently-offline peer is the same mechanism, not a separate one: it is simply a replicator that is reachable when the original author is not.

```cddl
data-have-frame    = { type: "data-have", peer: device-id, head-seq: uint }
data-request-frame = { type: "data-request", peer: device-id, from-seq: uint }   ; exclusive lower bound
```

The i-th entry (zero-based) carries sequence (from-seq + 1 + i); a receiver rejects a data-entries-frame whose from-seq would leave a gap against what it already holds for that peer.

```cddl
data-entries-frame = { type: "data-entries", peer: device-id, from-seq: uint, entries: [* bstr] }
```

Starting over: a hub that holds a device's log MAY have taken entries for it from another party before the device first proved itself (transport.md). The device has the hub remove them with a `data-reset`, and then sends its log anew.

```cddl
data-reset-frame = { type: "data-reset", peer: device-id }
```

1. A hub MUST NOT act on one unless the connection it arrived on has proven that it speaks for `peer`, whatever the hub asks of other writes. It MAY hold one until the proof has come, as it does other frames.
2. It removes every entry it holds for `peer` and answers with a `data-have` whose `head-seq` is 0. From then on it takes entries from sequence 1. A hub that bounds how much its clients have it write MAY leave one unanswered, with some or all of the entries still there, and the device sends it again later.
3. A hub MUST NOT remove a log because its device proves itself. The entries are most often the device's own.

Any other receiver ignores the frame. A replica elsewhere keeps what it holds, so an application that lets others replicate its log from a hub tells them itself when it has started over.

A hub that bounds how many logs it holds MAY remove one to make room for another when its device has not been heard from for a long time, neither by an advert nor about its log. It MUST NOT do so to a device that has proven itself. A device whose log was removed learns it as it would of any replica that is behind, from the `data-request` that answers its `data-have`.
