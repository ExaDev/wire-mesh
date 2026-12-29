# rust/

The Rust implementation of wire-mesh. `wire-mesh-kernel` and `wire-mesh-tokio` between them mirror the generated/ports/adapters/domain split of the TypeScript core, whose source is kept at [`wire-mesh@3.6.37`](https://github.com/ExaDev/wire-mesh/tree/wire-mesh%403.6.37/ts) and which is what comments here mean by "the TypeScript core".

```
crates/
  wire-mesh-kernel/            The logic of both protocols, with no socket, file or runtime.
                               Always there, and no_std: the fixed-binary format of hosts (frames, COSE
                               envelopes, a state machine), pinned by conformance/kernel-vectors.json.
                               With the "cbor" feature, the CBOR protocol of devices, rooms and hubs:
                               wire (the CDDL model and CDE codec, one hand-written module per CDDL rule
                               family), ports (Transport, KeyValueStorage, Identity, Clock), domain
                               (handshake negotiation, capability tokens, revocation, RelayHub and
                               HubMailbox, core/data sync, coordinator election, gossip,
                               rooms, erasure coding) and the adapters that
                               need no I/O (MemoryStorage, clocks, Ed25519/ES256 NodeIdentity).
                               The two are not interoperable.
  wire-mesh-tokio/             Both protocols on Tokio: TokioMeshTransport, which carries the kernel format
                               over mutual TLS, with cluster RPC and, with the "direct-links" feature, the probe
                               overwire measures links between hosts with; and for the CBOR protocol the Session
                               runtime with reconnect, streams, core/bulk resumable transfers, RelayClient and
                               the TLS channel between two devices that meet at a hub,
                               capability.request and capability.grant, and the adapters that do I/O
                               (atomic durable FsStorage, TCP, mutual-TLS TlsTransport, QuicTransport,
                               WebSocket WsTransport, UDP multicast LanDiscovery, UDP hole punching
                               with a STUN responder).
  wire-mesh-threshold/         FROST(Ed25519, SHA-512) threshold signing (RFC 9591) among a
                               person's own devices, wrapping the audited frost-ed25519 and
                               frost-core crates: distributed key generation, proactive resharing,
                               two-round signing, share envelopes, a nonce-store port, and
                               wire-driven coordinator and participant roles over manage-requests.
  wire-mesh-conformance/       The conformance-check binary gating the specification in
                               conformance/spec and the frozen vectors in conformance/*.v1.json, and the
                               cross-host binary, which runs every module between separate machines and
                               reports which work (see Checking across machines).
  wire-mesh-domains/           Domain multiplexing for kernel streams.
  wire-mesh-relay/             A relay any peer can switch on, serving only the devices it granted and those they
                               gave a ticket, as a library and a program (see A relay of your own).
  wire-mesh-invite/            Private invitations redeemed once, peer grants between members, and device
                               certificates that are short-lived, renewed and revocable (see Inviting a peer).
  wire-mesh-forward/           A TCP or HTTP connection carried to a service on another peer, to the services
                               and callers its owner allows (see Reaching a service on a peer).
  wire-mesh-http/              HTTP requests signed with a device's key, for services that speak HTTP outside
                               a mesh session (conformance/spec/signed-http.md).
  wire-mesh-group/             Groups with no coordinator: an admin chain that M of N admins sign, one log of
                               admissions and removals per admin, and who is a member by them (see Groups).
  wire-mesh-introduce/         Peers learned from a peer or a group marked as an introducer, given no more than
                               the host set for it (see Introductions).
  wire-mesh-receipt/           Receipts of what one member used of another's, signed by both, and the balance in
                               each unit (conformance/spec/receipts.md).
  wire-mesh-steward/           Devices that look after a job while its submitter is away: they agree on its
                               lease and results by 2f+1 of 3f+1, and hold its key in parts (see Stewards).
  wire-mesh-hub-worker/        The hosted relay hub as a Cloudflare Worker: RelayHub and HubMailbox over
                               the hibernating WebSockets and storage of one Durable Object.
  wire-mesh-hub-deploy/        The hub-deploy binary: rolls a hub version out in stages and checks a
                               running hub as a client sees it (see The hosted hub).
  wire-mesh-bindings/          The C ABI of the kernel's frame header.
  xtask/                       Repository tasks: kernel vectors, SDK emission and the source guards.
```

## Codec guarantees

Every wire type implements `minicbor` `Encode`/`Decode` by hand (minicbor is pinned to an exact version because its 2.x trait shapes differ from the widely documented 0.2x series) with two invariants:

- **CDE by construction** (RFC 8949 4.2 core deterministic encoding, the rules DAG-CBOR builds on): map keys are written in encoded-length-first-then-bytewise order, integer heads are minimal-length, lengths are always definite. Closed-key structs hard-code the order (pinned by the conformance vectors); open maps go through `CanonicalMap`; mixed typed-plus-tail maps through `CdeMapBuilder`, because an extension key can sort anywhere among the typed fields.
- **Strict decode**: unknown keys, wrong arity, indefinite lengths, floats, tags, duplicate keys, unsorted keys, non-minimal integer/string/array/map heads, non-32-byte device-ids, bad enum literals, and trailing bytes are all rejected — matching what cbor2's `cdeDecodeOptions` enforces on the TypeScript side, so both implementations accept exactly the same byte strings and any input that decodes also re-encodes to identical bytes.

## Running

```
cargo build --all-features
cargo test --all-features --locked
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
cargo run --bin conformance-check
```

The root `justfile` already dispatches the workspace checks (`just build`, `just test`, `just lint`, `just conformance`); `just conformance` runs this binary.

## Checking across machines

`cross-host` runs identity, tokens and delegation, revocation, gossip, data sync, the hub mailbox, the relay, the channel between two devices through it, bulk transfer, streams, the kernel transport, threshold signing, group records and their removals, what one group grants another, and usage receipts, between separate processes, each with the cases it must refuse. CI runs it on one machine, which cannot show what a network does. To run it across machines, start a hub and two nodes, each on an address the others can reach, then the check:

```
cross-host hub 192.0.2.1:7000
cross-host node 192.0.2.2:7000 192.0.2.1:7000
cross-host node 192.0.2.3:7000 192.0.2.1:7000
cross-host check 192.0.2.1:7000 192.0.2.2:7000 192.0.2.3:7000
```

A hub also listens on the next port and a node on the next two. They answer anyone who connects, so run them on a network you trust and stop them afterwards. A module known not to work is printed as `KNOWN` with the issue tracking it. The run fails when one starts to work. On macOS, keep the shell that started a hub or a node open: a process left behind by a closed `ssh` session can lose its connections.

## Direct paths

A session over a relay hub can move what it exchanges with a peer onto a direct path, so the relay carries only what arranges it. Build `wire-mesh-tokio` with `hole-punching` and give the session `SessionOptions::direct_paths`: a `HolePuncher`, a policy that names the peers that may know this node's addresses, and a clock. An attempt starts when the session sends to such a peer, `SessionEvent::DirectPathOpened` says that it succeeded, and nothing about sending changes. Between routers that give every destination another port, or where UDP is blocked, no path opens and the relay carries on. If a path ends, waiting requests and streams with the peer fail as they do when a connection ends, and new ones go through the relay. A bulk transfer waits for its ack timeout unless the application tells its sender the connection ended, and can then be resumed.

A node behind a NAT learns its outside address from a STUN server, and none is asked unless it is configured. A relay of your own answers STUN on the UDP port of the number it was told to listen on, as `cross-host hub` does, so a member outside the relay's own network can name the relay itself. To a member on the same network as the relay it shows only the address it has there, so such a member needs a STUN server beyond its router to meet anyone elsewhere. `StunResponder` is the part that answers.

`just -f rust/crates/wire-mesh-relay/justfile nat` opens paths between simulated NATs, on Linux as a user who can `sudo`. To try two real networks, run the first command in one and the second in the other, with the device-id the first prints:

```
cross-host meet <hub> <stun host:port>
cross-host meet <hub> <stun host:port> <device>
```

The hub is `host:port` or a `ws://` or `wss://` URL. The STUN server must be outside both networks. While the first command runs, anyone on the hub can learn that machine's addresses by asking to meet it, so stop it afterwards. The second prints `EXCHANGED path=direct bytes=... relayed=0` and exits 0 only when a path opened and the hub carried none of the exchange.

## The kernel transport

`TokioMeshTransport` runs the kernel's frames over TLS 1.3 with a certificate at both ends. A host's id is the device-id of its certificate's key, and every frame is attributed to the host the handshake authenticated: one that names another sender, or another host's stream, ends the connection.

A host opens a stream by presenting a capability token (`sign_stream_token`) that an issuer the receiver was told to trust (`trust_issuer`) signed for that host, with the stream's domain as its audience. A receiver that trusts nobody admits no streams. A token opens one stream, and `STREAM_OPEN` carries one token, so a delegated token cannot be presented. A stream's resume key is exported from the TLS connection it was opened on.

A lane is one dialled connection. Once it ends, as when the peer refuses a frame and closes it, the next send dials a new one; a frame written before the close arrived is lost with it. A resume follows `STREAM_RESUME` with a `PING`, so it returns once the `PONG` shows that everything replayed, if anything, has arrived.

A stream keeps the frames its peer has not acknowledged, up to `STREAM_BUFFER_BYTES`. Frames already sent make way for newer ones, and a resume that would need one of those is refused rather than leaving a gap. Queueing fails when only frames never sent are left. `close_stream` ends a stream at both ends; a host may have a limited number open with each peer (`MAX_STREAMS_PER_PEER`), so close those that are finished, one the peer refused included. A peer past its own limit here (`MAX_STREAMS_FROM_PEER`), as after restarts that lost track of its streams, has its least recently used one closed.

Any host can connect with a key of its own, so a connection is limited until its peer is known: a host this one registered (`register_peer_addr`) or trusts (`trust_peer`), or one with a stream open here. Until then its frames must be short, and it is closed after 30 seconds. `PeerDisconnected` is reported only for known peers. Adverts, relay offers and election messages change nothing unless `trust_peer` named their sender, and `PSK_*` messages are taken only from registered hosts.

Data waits in the transport until `poll_events` takes it. Once a stream's unread data reaches `STREAM_BUFFER_BYTES`, the connection it comes on is not read until there is room, which slows the sender down and loses nothing. A sender gives up on a peer that takes nothing for 30 seconds.

## A relay of your own

`wire-mesh-relay` is `RelayHub` behind mutual TLS and an admission check, for a peer that others can reach to carry traffic for the devices its owner chooses. It needs no other service. A device is served only while it holds a `relay:use` token whose chain starts at the relay: a grant the relay's owner made for it, or a ticket that the holder of a grant made for another device, which expires no later than the grant. The grant says how many tickets may follow from it in a row. When a token is refused, the members who signed part of it are told, because the device that presented it cannot reach them. Any other connection is closed before it learns or reaches anything. The rules are in [`transport.md`](../conformance/spec/transport.md). The hosted hub makes no such check and stays open to its clients.

Each peer keeps its key, settings and revocations in a directory of its own. The relay is off until the settings switch it on:

```
wire-mesh-relay --home relay device                               # the relay's device-id
wire-mesh-relay --home relay enable --listen 0.0.0.0:7443         # writes relay/settings.json
wire-mesh-relay --home relay run
wire-mesh-relay --home relay grant <device-id> --for 90d > grant  # give this file to the device
wire-mesh-relay --home relay revoke grant                         # ends the device and every ticket it gave
wire-mesh-relay --home relay backup-key copy                      # the key itself, for a second holder; then delete the file
```

A member needs the relay's address and its grant, which also says which relay to expect:

```
wire-mesh-relay --home me device                                  # the device-id to be granted
wire-mesh-relay --home me join 192.0.2.1:7443 --token grant       # stay reachable
wire-mesh-relay --home me ticket <device-id> --grant grant --for 12h > ticket
wire-mesh-relay --home guest reach <device-id> 192.0.2.1:7443 --token ticket
```

The relay's address must be reachable from every member's network, so a relay behind a router needs its port forwarded. It answers STUN on the UDP port of the same number, to anyone and only with the asker's own address, so that members can find [direct paths](#direct-paths) to each other; forward that too for them to work. Told to listen on port 0, it takes a number for each protocol that need not be the same, and `Relay::stun_address` says which the UDP one is. `wire-mesh-relay run` prints both once members can join, as `READY <device-id> on <host:port> stun <host:port>`. A running relay notices a revocation within seconds. Only a grant can be revoked, by the relay's owner: a ticket ends with its grant or when it expires, so give it a short life. The relay's key is what every grant comes from. `backup-key` writes its recovery copy to a file only its owner can read and prints nothing, and `restore-key` gives a new home that key. Keeping, retiring and replacing an issuing key is in [`key-rotation.md`](../conformance/spec/key-rotation.md).

A peer that embeds the relay calls `Relay::start` with its own `RelaySettings`, and joins one with `join_relay`, whose `direct` field asks for direct paths.

`just -f rust/crates/wire-mesh-relay/justfile networks` checks this between separate networks: it puts a relay and two peers in network namespaces where the peers can reach the relay and not each other. It needs Linux and root.

## Inviting a peer

`wire-mesh-invite` makes a device that shares nothing with yours a peer, from one text you send its owner privately. [`invitations.md`](../conformance/spec/invitations.md) has the rules.

- `InvitationBook::invite` makes the text: who you are, where your device is, a secret that works once until it expires, and a ticket for each relay your device holds a grant for. The grant must permit two delegations, as `wire-mesh-relay grant` gives.
- `join` redeems it on the other device, by the first route that works. Your device issues a grant to the other member, or a certificate when the device is one of your own.
- `renew` gets the same again with later expiries. A device certificate lasts a day by default.
- `InvitationBook::withdraw` ends an invitation and what it gave, and `revoke_device` ends a device's certificate and every later one. Both end the relay tickets given with them, and return the revocations for you to pass on.
- `BookOptions::removals` tells the book who was removed from a group, so that an invitation into it gives them nothing more. `KeptGroups` of `wire-mesh-group` answers from the groups you keep: give it each with `keep` when you found or join it, because one it does not have has removed nobody. An application without groups gives `NoGroups`.

The book answers through an `InvitationHandler` on sessions your application accepts, so the crate opens no port of its own. It reports each redemption and each refusal to its `log`, and a relay reports a refused ticket to `JoinRelay::on_token_refused`, so an owner sees every attempt. A revocation takes effect where it is known: telling other peers of one is the application's to do. A relay admits a ticket until its owner knows of the revocation or the ticket ends.

## Reaching a service on a peer

`wire-mesh-forward` carries connections to a service on another peer, such as a web server or an SSH server, over streams of an existing session. [`forward.md`](../conformance/spec/forward.md) has the rules. It forwards single connections to services the owner names. It is not a VPN: no addresses, routes or packets are shared.

- The peer with the service makes a `ForwardHost` and registers its `handler` on each session. `GrantedTcp` lets in the bearer of a grant from this device (`mint_forward_grant`), whose scope names a host and a port. A grant can be handed on for less than it covers and revoked. An application with its own rules, or one that has to look at each request inside the connection, implements `ForwardTarget`.
- The other peer binds a `LocalForward` to an address on its own machine, or opens one forward at a time with `open_forward` and `carry`.

Each connection has its own flow control, so one that is read slowly holds up no other. Through a relay the bytes are sealed between the two peers. When either end of a connection breaks, the other is closed, so a server learns that its client has gone.

## Groups

`wire-mesh-group` lets several people share a group that none of them runs. [`groups.md`](../conformance/spec/groups.md) has the rules.

- `Record::sign` with `AdminClaims::founding` founds a group. The admins each sign the same claims, `Record::merge` gathers the signatures, and the record's hash is the group's id.
- `GroupStore` keeps the records. `accept` takes one from anyone who passes it on, and `group().await.members()` says who is a member.
- `Admin` signs for one admin. `admit` and `remove` add to that admin's log, where `admit` takes the removals that the admin confirms when it lets someone back in, and `sign` signs a change that `Group::propose` made, once for each number.
- `Group::effect_of` shows whose membership a change would end or bring back, before anyone signs it.
- `read_membership_request` reads the grant from a redeemed invitation whose group was the group's id, and says which removals of its bearer count. The invitee is a member once enough admins admit them.

Watch `Group::conflict` and `Group::forks`: a conflict stops the group from taking members, and ends it unless the freshness signers settle on one side, and a fork means that an admin's key is in other hands. Keep an admin's key and store on one device, and never put back an old copy of the store. `accept` stores what it is given; `Exchange` below sends records to other hosts, and `Group::records` lists them for an application that has a channel of its own. A host that is sent several takes them with `accept_all`, so that it never shows a member whom one of them removes.

Members are not to be served on the records alone, which cannot say that a removal is missing. [`freshness.md`](../conformance/spec/freshness.md) has the rules for that.

- `Signer` signs for one of the group's freshness signers. `propose` makes a statement of the records held, `sign` signs it on each signer's device, and `SignerRecord::merge` gathers the signatures. `acknowledge` promises never to leave a record out.
- `Freshness` keeps what signers signed. `accept` takes it from anyone. `completion` says whether a removal is complete, and `incomplete_removals` lists those that are not, for whoever made them to see.
- `Gate` is what to ask before taking work from a member and before sending one work, data or a key. It refuses without a current statement, and refuses someone removed, or whose device certificate has ended. `delegation` reads a token that members passed on, and `verify_group_grant` a peer grant from an invitation into the group, with whether the records it was judged by are current.
- `GroupGrant` is what the group grants to another group or to one member: the capability, the scope that is its ceiling, how often it may be passed on and when it ends ([`grants.md`](../conformance/spec/grants.md)). Add its hash to the `grants` of the terms you propose, and have enough admins sign with `Admin::sign_granting`, each shown the grant. Leaving the hash out of a later record withdraws it. A member passes it on with `Credential::pass_on`.
- `Federation` keeps the groups that a host deals with. `check` says whether a `Credential` lets a member do what they ask, by the owner's `Rules`, which allow nothing until told to.
- A record that changes the signers waits until enough of the old ones have called `stop`. `Freshness::office` shows who is in office, what a change waits for, and whether the last one was forced and so does not hold the window.

`Exchange` passes all of this between devices. `keep_up` exchanges with a connected peer at once and whenever something new is held, so run it for every connection, and `ExchangeHandler` answers. A device that is a signer gives the exchange its `Signer`, which then acknowledges removals and stops for a change as it hears of them, and `state` has the other signers sign a new statement. Call it well before the last one ends. Two groups that deal with each other each grant the other `records_right`. Their devices keep both groups, give each exchange the `Federation` with `across`, and show the other group's grant with `show_grant`, so a removal in one reaches the hosts of the other.

Keep a signer's key and store on one device as well, and never put back an old copy of the store: it forgets a promise.

## Introductions

`wire-mesh-introduce` lets a host learn a peer from one it already trusts. [`introductions.md`](../conformance/spec/introductions.md) has the rules.

- `Rules` is what the host allows: rights set for members by name, the members and groups marked as introducers, with the rights and depth for each, and blocks.
- `mint_introduction` vouches for a member. `Passed` is what one host sends another about a peer, over any channel: the peer's own certificate and advert, and the introduction.
- `Records::take` keeps what proves itself. `Records::peers` says whom the host may deal with now, and with what rights.

The rules and the records are the application's to keep. Both take the `Freshness` of each group you marked, and a group whose records are not known to be current introduces nobody.

## Usage receipts

`wire-mesh-receipt` keeps account of what members use of each other's devices. The requester's device signs a `UsageRequest` with the most the work may use. The host checks it with `UsageRequest::verify`, does the work, signs a `Receipt` of what it measured and calls `offer`, which puts the receipt in the host's own `LedgerStore` and asks the requester to sign it too. The requester answers with an `OfferHandler`, registered for `USAGE_RECEIPT_VERB`, whose `Judge` compares the receipt with what the requester measured itself.

A receipt that the requester did not sign counts on both sides, marked disputed. No receipt counts for more than its request allows. `Ledger::balance` gives each unit by itself, tokens of one model never added to those of another, and says how much of it is disputed. A host that may lend nothing, because of the terms it holds its hardware under, signs with `Receipt::sign_as_evidence`: such a receipt says what was used and counts for nothing on either side. Both members have the same balance once they hold the same receipts, so offer the disputed ones again when a requester that was away comes back. The balance is a record: whether to work for a member who is far ahead is the application's decision.

A group can agree on a `FairOrder` in its admin chain (`Terms::fair_order`), by which its hosts serve first whoever was served least. Keep the receipts that members show each other in a `SharedStore`, and order the requests that wait by `SharedReceipts::used`, whose last argument says which receipts count: those whose host is a member of the group. How receipts pass between hosts is the application's: `SharedReceipts::after` gives a peer only those that came since it last asked.

## Stewards

`wire-mesh-steward` lets 3f+1 devices look after a job whose submitter is away, though f of them are dishonest or off (`conformance/spec/stewards.md`). `Terms` name the job, its stewards and how long a lease lasts. Each of them opens a `Steward`, which agrees with the others on one order of `Entry`s: leases under numbers that only go up, checkpoints, one result, and a handover to others.

- It does no networking. `want`, `receive` and `tick` return the `Word`s to send to every other steward, by any channel, and a word can be lost, repeated or late. Call `tick` about once a second.
- The application's `Judge` says which host may have the job and whether content is stored where it should be.
- A host asks every steward for a grant with an `Ask`, merges what they sign into one `Grant` and checks it with `Grant::holds`. It counts its lease from before it asked.
- `share_key` seals the job's key and makes a part for each steward, and `open_key` opens it with 2f+1 of them. Send a part only over an encrypted session.

What a steward promised is in its storage, so run one on one device only and never put an old copy of its storage back.

## The hosted hub

`wire-mesh-hub-worker` is the hub at `mesh.exadev.io`: `RelayHub` and `HubMailbox` as a Cloudflare Worker with one Durable Object, serving the web console on the same origin. Anyone can connect to it and read its directory, so it carries only the advert extensions in `src/advert_policy.rs`, each in an exact shape, and its mailbox is bounded by `src/mailbox_limits.rs`. That file also bounds how many logs, and how many newly proven devices a day, come from one address. The Worker refuses an address that connects too often before its request reaches the object (`CONNECT_LIMITER` in `wrangler.toml`). When a new log needs room, the log of a device that has never proven itself makes way once the device has not been heard from for a long time. A proven device's log never does. Every `RelayHub` bounds what one connection gossips (`AdvertLimits`): how many devices it announces, how long an advert is and how often it sends one. What is beyond a limit is ignored, and the connection stays open. An application that must keep a name or a room private keeps it out of its advert.

The hub asks every connection to prove which device it speaks for (`conformance/spec/transport.md`), and remembers the devices that have. From then on it takes such a device's adverts and log entries only from a connection that has proven it. A `Session` that gossips over a connection it dialled answers by itself. A client that does not know the question passes over it and is served as before, for a device that has never answered. Once a device has, every client that uses its key has to be one that does. Entries written before the first proof stay in the log. An owner that wants them gone calls `Session::reset_log` and writes its log anew. A session answers only over a connection that says what it dialled (`Connection::dialled_address`), so a wrapper has to pass that on. `REQUIRE_PROOF_FOR_WRITES` in `wrangler.toml` asks a proof for every write to a log, and `HUB_NAME` is the host a proof must name. A `RelayHub` of another application does none of this unless it is given `RelayHubOptions::device_proof`. Read its documentation first: clients on `wire-mesh-core` 0.1.0 end a TCP or TLS connection on a frame they do not know.

What waits to be sent to a client is held in the object's memory, which all clients share, and closing a connection does not free it. `src/unsent.rs` therefore bounds what may wait for one client, for the clients of one address and for all of them. A client is closed when it cannot be sent something it needs, and can connect again. What it was sent counts until it has taken it or the runtime has let go of the socket, though only for a few minutes once its connection has ended. An advert that finds no room is left out, since devices announce themselves again. In `/health/hub`, `unsentBytes` says how much waits, and `seesUnsent` whether the runtime tells the hub at all.

The runtime can restart the object, which ends every connection. The hub notes in storage whether it has clients, at most once a minute, so an object that starts without their sockets knows they were cut off. In `/health/hub`, `restarts` says how often an object has found that, and `restartNoticedAt` when the last one did, in Unix milliseconds; both are missing when they cannot be read. A new version of the hub may count as a restart. One is missed while the hub has no client, or when its clients came back within a minute of the last having left or been cut off and nothing has reached it since that minute, and one too many is counted when the last client leaves and the object cannot be told.

The runtime discards the object when it is idle and keeps its sockets open, so each connection's relay state is kept on its own socket and a pairing outlives the object. State that is more than a socket holds, as a gateway's with many devices is, goes to a table of the object's database (`src/state_store.rs`) and the socket keeps its number. That holds across a deployment too, so every version must read what the others keep there (`src/attachment.rs`). A pairing or a new device is saved there at once and what else a connection announces at most once a minute, and `src/row_budget.rs` bounds how much one source may have saved. The entries it stores in logs spend from the same budget (`WriteBudget`), until half of it is spent. A frame of entries after that is refused whole until enough has been earned back, and one that would cost more than a quarter of the budget always is, so a client sends a long log in several frames. Entries after a refused frame leave a gap and are refused too, until the client sends a `data-have` and the hub asks for what it lacks. A `data-reset` spends as well. When what is left does not cover it, it goes unanswered and the client sends it again later. A device whose id is in the Worker secret `BANNED_DEVICES`, a list with commas between, is refused with its adverts, pairings, proofs and logs, also on connections from before. `wrangler secret put BANNED_DEVICES` deploys a list, and a busy object takes it up [within five minutes](https://developers.cloudflare.com/durable-objects/deployments/durable-objects-code-updates/), restarting as after any deployment. `unreadableBans` in `/health/hub` says how many entries of the list the object could not read, which ban nobody. A new device id costs nothing, so a ban ends one identity and keeps nobody out. Stored logs belong to the Durable Object class and object name in `wrangler.toml` and `src/entry.rs`; changing either loses them.

Watching the hub's live log disconnects every client at once, both when `wrangler tail` starts and when it ends, as a deployment does. Clients come back by themselves. For a question about a while ago use the account's Workers analytics, which cost nobody a connection. Where only the live log will do, one long watch costs less than several short ones.

```
just hub-tools                         # once: the Worker builder
just hub-build                         # the Worker and the console
just hub-serve                         # at ws://localhost:8787
just hub-check ws://localhost:8787/    # relay through a running hub, before and after a quiet spell
just hub-test                          # serve and check in one go, as CI does, also with released clients
```

`hub-deploy rollout` puts a build into service. It uploads the build without traffic and checks it by name, gives it a tenth of the traffic, then all of it, and then relays through it as a client. `/health` names the Worker version that answered and `/health/hub` the version the Durable Object runs, so an answer from the old version is never taken for the new one. The latter also says in `seesSource` whether the object can tell where a client connects from, which its limits for each address need. Storage holds only a 16-bit hash in place of an address (`SourceTag`), made with a key that the object draws for itself. If any step fails the previous version is put back. Promoting a version restarts a running object, which closes its sockets, and clients reconnect; one that has hibernated keeps them and wakes on the new version.

The `Deploy hub` workflow (`.github/workflows/deploy-hub.yml`) does this when the hub, or a crate it is made of, changes on `main`. A new entry under `migrations` in `wrangler.toml` can be neither staged nor rolled back, and needs the workflow run by hand with `mode: direct`.

## Publishing

`wire-mesh-kernel` and `wire-mesh-threshold` are published to crates.io, in that order, and every other workspace crate is private with `publish = false`. All publishable crates share `[workspace.package].version` and declare matching sibling path+version constraints so multi-crate packaging and `cargo-deny` (`wildcards = "deny"`) succeed cleanly.

CI verifies packaging on every run in the `crates` job of `.github/workflows/ci.yml` using `cargo metadata --locked --no-deps --format-version 1` and `jq` (checking that all publishable crates share `[workspace.package].version` and matching sibling path dependency constraints, and ordering them topologically), followed by `cargo package --locked --list` and `cargo publish --locked --dry-run`. Actual uploads run in `publish-crates` on `refs/tags/v*` pushes and manual `workflow_dispatch` runs using OIDC trusted publishing (`rust-lang/crates-io-auth-action`), querying `https://index.crates.io` with `curl` and `jq` so only versions not yet on crates.io are published in dependency order with `cargo publish --locked`. Because crates.io trusted publishing configures crates that already exist (or pending publishers), perform a one-time initial crates.io registration and first publish with an API token (or register a pending publisher) and configure each crate's trusted publisher for `ExaDev/wire-mesh` and `ci.yml` before `publish-crates` can upload releases automatically.

`conformance-check` proves every frozen vector in `conformance/*.v1.json` three ways per vector: a match of its bytes against the grammar in `conformance/spec`, a typed decode, validate, re-encode and byte-compare loop (with a first-divergence hex diff on mismatch), and a reverse message-JSON to `CborValue` DOM to CDE encode to byte-compare loop that pins the `{"hex": ...}` byte-string convention and rejects non-integral JSON numbers rather than truncating them. For the three COSE vectors it additionally round-trips the nested protected headers and claims through the on-demand accessors, proving those re-encode identically too. Section checkers verify `bulk`, `mint`, `coordinator_election`, `data_sync`, `file_storage` (against `FsStorage`), `room_params`, `gossip_directory` and `introspection`, failing on any unread field or unaccounted vector file.

## Known upstream quirk (flagged, worked around)

The frozen `tokens.v1.json` protected headers encode the RFC 9052 `alg`/`kid` labels as *text* keys `"1"`/`"4"` (bytes `0x61 0x31`/`0x61 0x34`), not the CDDL's integer labels 1/4 (`0x01`/`0x04`) — a JS-object-key quirk from the vector generator. The codec accepts both forms on decode (`HeaderLabel::Int` vs `HeaderLabel::Text`), but only the integer form is canonical for *emitted* tokens: `CoseTokenHeaders`'s typed `alg`/`kid` fields populate from integer labels and re-emit as integer labels, while a text form decodes into `extra` verbatim so byte-exact round-tripping still holds. The vector generator should eventually be fixed to emit true integer labels and re-frozen; worth doing before more implementations hard-code the quirk.

## Scope and deferrals

`wire-mesh-kernel` and `wire-mesh-tokio` have full protocol and adapter parity with the TypeScript core across transport adapters (Tokio `TcpTransport`, mutual-TLS `TlsTransport`, which speaks only TLS 1.3 with the `X25519MLKEM768` key exchange, with pure-Rust P-256 X.509/PKCS#8 identities and `DeviceId` pinning, `QuicTransport`, which does the same over UDP, `WsTransport` for RFC 6455 `ws://` and `wss://`, the latter with that key exchange too, so a hub behind a proxy without it cannot be dialled, and feature-gated UDP IPv4 multicast `LanDiscovery`), storage (in-memory `MemoryStorage` and atomic durable `FsStorage` with temp-file staging, `sync_all`, rename and parent directory sync), handshake negotiation (version min plus order-independent domain intersection, retired `core/federation` rejected distinctly), capability tokens (COSE_Sign1 per RFC 9052 `Sig_structure`, self-certifying `sha256(device-id)` check, minting with narrowing/expiry-clamping, `predicates` evaluation, `RevocationView` and `KeyValueStorage`-backed `RevocationStore` persistence, plus `capability.request` and `capability.grant` primitives), gossiped peer-advert verification and `GossipDirectory`, `RelayHub` (with `AdvertExtensionPolicy` filtering, `HubMailbox` store-and-forward, uplink chaining and connection state export/restore), `RelayClient` and the end-to-end channel between two relayed devices (`ChannelTls`, the TLS of `TlsTransport` inside `relay-data`), `core/bulk` resumable SHA-256-verified transfers (`BulkSender`/`BulkReceiver`/`SliceBulkSource`/`FileBulkSource`/`StoredTransferSource`/`SessionBulkLink`), `core/data` sync, `CoordinatorElection` (term and lowest-device-id tiebreak), rooms (`room_path`, `room_token_verification`, `room` notices, `group_key` rekeying), erasure coding and shard manifests byte-identical with TypeScript, threshold signing (`wire-mesh-threshold`), and the `Session` runtime (`HandlerRegistry`, semaphore-bounded manage dispatch, `path.trace`, `topology.get`, `version.get`, `ReconnectPolicy` and `dial_with_reconnect`). What remains schema-only or deferred:

- **Exec engine**: `core/exec` (process spawning and PTY handling) decodes, encodes and validates in `wire-mesh-kernel`, with no runtime engine. The streams its stdio would travel on have one: `Session::open_stream` asks for a stream and `IncomingManageRequest::streams` serves one.
- **DNS handle fetching**: `handle-record` verification and wire shapes exist (`HandleClaims`, `HandleRecord`), while live HTTPS fetching of `/.well-known/wire-mesh/<local-part>` remains unimplemented.
- **NAT traversal of the kernel transport**: `TokioMeshTransport` can exchange UDP candidate probes and nothing uses what they find. Its lanes are TCP, directly or through a relay, so only sessions have punched paths.
- **CDDL-to-Rust drift mitigation**: there is no CDDL-to-Rust generator (`cddl.js` emits TypeScript/Zod only), so beyond the frozen vectors, drift is caught by the per-family unit tests derived from the CDDL text (key order, regex tiers over the registry's examples, arity, and unknown-key rejection). `conformance-check` matches the same vectors against the grammar in `conformance/spec`, so a rule changed on one side only fails it.
