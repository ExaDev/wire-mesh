# wire-mesh

[![GitHub](https://img.shields.io/badge/GitHub-181717?logo=github&logoColor=white)](https://github.com/ExaDev/wire-mesh) [![npm](https://img.shields.io/badge/npm-CB3837?logo=npm&logoColor=white)](https://www.npmjs.com/package/wire-mesh-core) [![Release](https://img.shields.io/github/v/release/ExaDev/wire-mesh)](https://github.com/ExaDev/wire-mesh/releases/latest) [![CI](https://img.shields.io/github/actions/workflow/status/ExaDev/wire-mesh/ci.yml?branch=main)](https://github.com/ExaDev/wire-mesh/actions)

An application-neutral peer-mesh wire protocol. Any tool that speaks it — a file-sync client, an agent communication bus, a terminal broker — can be a first-class peer in the same mesh as any other tool. No single implementation is the canonical runtime. The protocol is the contract; no codebase is.

> **Status: schema complete for the domains it defines, implemented in Rust.** The specification is [`conformance/spec/`](conformance/spec/README.md): prose with a real, RFC 8610-valid grammar, which CI parses and matches against the golden vectors beside it in [`conformance/`](conformance/README.md). The workspace under [`rust/`](rust/README.md) implements the handshake, capability tokens (minting, conditions, delegation, revocation and `RevocationStore` persistence, plus `capability.request` and `capability.grant`), signed peer adverts and `GossipDirectory`, `RelayHub` (with `AdvertExtensionPolicy` and `HubMailbox` store-and-forward), the end-to-end secure channel for relayed traffic, `core/bulk` resumable transfer, `core/data` sync, coordinator election, rooms and FROST threshold signing, alongside mutual TLS, WebSocket, atomic durable filesystem storage and UDP multicast LAN discovery. A session carries flow-controlled streams, on which `wire-mesh-forward` carries connections to a peer's services. The exec commands remain schema only: nothing spawns a process or a PTY. The TypeScript implementation is not on this branch: its source is at [`wire-mesh@3.6.37`](https://github.com/ExaDev/wire-mesh/tree/wire-mesh%403.6.37/ts).

## Why this exists

Two independent projects converged on the same shape of problem: peers identified by a public key, an authenticated transport, capability-scoped authorisation, and NAT traversal via relay.

- [Cascade](https://github.com/Mearman/cascade) is a peer-to-peer cloud storage filesystem, written in Rust. It already publishes its own wire-protocol specification, explicitly intended to let other tools join its mesh without depending on the Cascade binary at runtime.
- [agent-comms](https://github.com/ExaDev/agent-comms) is a cross-harness LLM-agent communication mesh, written in TypeScript.

Rather than have agent-comms couple to Cascade's specific implementation, or have the two projects maintain parallel, incompatible protocols for the same problem, wire-mesh is the neutral third artefact both refactor onto as equal peers. Any future application is free to implement it independently.

## Comparison to alternatives

Several existing protocols cover overlapping ground. None combines wire-mesh's specific set of properties — direct P2P topology, public-key identity, capability-token authorisation, and an opaque per-application content domain — in one protocol.

The first table is a set of objective presence checks — does the protocol have this specific mechanism at all (🟢 present, 🟡 present via a different layer or only partially, 🔴 absent) — tracking the bullets from [What the protocol specifies](#what-the-protocol-specifies). Hover any emoji for the detail behind the rating.

| Protocol | Handshake / capability negotiation | Relay / NAT traversal | Domain & capability registry | Handle discovery | Federation |
|---|---|---|---|---|---|
| **wire-mesh** | <abbr title="Explicit capability-domain negotiation; the usable set for a connection is the intersection of what both sides advertise">🟢</abbr> | <abbr title="A relay carries traffic as an opaque, unreadable byte pipe when peers cannot connect directly">🟢</abbr> | <abbr title="A registry so unrelated applications' own capability domains and verbs don't collide">🟢</abbr> | <abbr title="DNS-anchored resolution to a self-certifying record, mirroring WebFinger">🟢</abbr> | <abbr title="Selective, explicit cross-mesh sharing, distinct from ordinary intra-mesh relay">🟢</abbr> |
| [libp2p](https://libp2p.io/) | <abbr title="multistream-select negotiates supported protocols per connection, but as protocol selection, not a capability-domain intersection">🟡</abbr> | <abbr title="Circuit relay v2 and hole punching">🟢</abbr> | <abbr title="Protocol IDs are free-form strings; no formal collision-avoiding registry">🔴</abbr> | <abbr title="DHT/peer-routing discovery exists, but no DNS-anchored self-certifying handle scheme">🔴</abbr> | <abbr title="One flat overlay network; no concept of federation between independent meshes">🔴</abbr> |
| [Secure Scuttlebutt](https://scuttlebutt.nz/) | <abbr title="No negotiation; a connection is direct feed replication">🔴</abbr> | <abbr title="No relay primitive; pubs provide store-and-forward replication, not a transport relay">🔴</abbr> | <abbr title="None">🔴</abbr> | <abbr title="Invite codes and pub identifiers, not DNS-anchored resolution">🔴</abbr> | <abbr title="None">🔴</abbr> |
| [Syncthing](https://docs.syncthing.net/specs/bep-v1.html) (BEP) | <abbr title="Protocol-version negotiation only, not a capability-domain intersection">🔴</abbr> | <abbr title="Dedicated relay servers for NAT traversal">🟢</abbr> | <abbr title="None">🔴</abbr> | <abbr title="Device IDs plus discovery servers, not DNS-anchored resolution">🔴</abbr> | <abbr title="None">🔴</abbr> |
| [Matrix](https://spec.matrix.org/) | <abbr title="None">🔴</abbr> | <abbr title="Not peer-to-peer; homeservers are expected to be directly reachable">🔴</abbr> | <abbr title="None">🔴</abbr> | <abbr title="DNS-based homeserver discovery (.well-known/SRV) resolves to a server, not a self-certifying signed record">🟡</abbr> | <abbr title="Federation between homeservers is the primary topology itself, not a distinct selective layer on top of direct peering">🟡</abbr> |
| [ActivityPub](https://www.w3.org/TR/activitypub/) | <abbr title="None">🔴</abbr> | <abbr title="Not peer-to-peer; 'relay' actors rebroadcast activities between servers, not a transport relay">🔴</abbr> | <abbr title="None">🔴</abbr> | <abbr title="WebFinger handle discovery is standard in Fediverse deployments (e.g. Mastodon), but not part of the ActivityPub spec itself">🟡</abbr> | <abbr title="Unconditional inbox delivery to every known follower, not selective cross-mesh sharing">🔴</abbr> |

The second table describes each protocol's own approach in prose, for direct comparison against wire-mesh's own choice as described in [What the protocol specifies](#what-the-protocol-specifies).

| Protocol | Topology | Peer identity | Authorisation | Application content | Wire encoding |
|---|---|---|---|---|---|
| **wire-mesh** | Direct P2P, with relay for NAT traversal; no discrete mesh boundary — "mesh" is just the live connected set of reachable peers, and cross-scope sharing is ordinary capability-token delegation to a bearer outside the issuer's own group | Hash of a self-signed public key | Signed, revocable, delegatable capability tokens; delegation can only narrow authority | Opaque per-application payload; only identity, handshake, tokens and relay are protocol-native | CBOR/DAG-CBOR, signed via COSE, schema in CDDL |
| [libp2p](https://libp2p.io/) | Direct P2P mesh, with circuit relay and hole punching for NAT traversal | Multihash of a public key | Not built in; left to the application or its own protocols | Defined per protocol via multistream-select and application-registered protocol IDs | Protocol-specific; commonly Protobuf, which is not canonical across languages or library versions |
| [Secure Scuttlebutt](https://scuttlebutt.nz/) | P2P gossip replication of append-only logs; no relay primitive for NAT traversal | Ed25519 public key | None; a feed's own author key is its sole authority | Fixed: an append-only log of an identity's own signed messages | JSON, hashed for signing; no CBOR-style canonical encoding standard |
| [Syncthing](https://docs.syncthing.net/specs/bep-v1.html) (BEP) | Direct P2P mesh, with relay servers for NAT traversal | SHA-256 of a self-signed certificate | Access is device-list based, not token-scoped | Fixed: file blocks and index metadata for folder sync | Protobuf; not canonical across languages or library versions |
| [Matrix](https://spec.matrix.org/) | Federated client-server and server-server; not peer-to-peer | Homeserver-issued user ID; no peer key | Room-level power levels and access-control lists, not bearer capability tokens | Fixed: room events under a defined event-type schema | JSON, with a canonical-JSON scheme used specifically for event signing and federation |
| [ActivityPub](https://www.w3.org/TR/activitypub/) | Federated server-to-server, one-to-many broadcast | Server-hosted actor URI; no peer key | None; visibility is addressing-based (public, followers, etc), not capability tokens | Fixed: JSON-LD activity vocabulary | JSON-LD; no canonical signing scheme built into the base spec |

## Architecture

### What the protocol specifies

- **Identity.** A node's identity is the hash of a self-generated, self-signed public key. Peer connections are mutually authenticated: a peer is exactly the holder of the private key for the certificate whose hash is its ID.
- **A capability-negotiation handshake.** Nodes advertise which capability domains they implement. The usable set for a connection is the intersection of what both sides advertise. Heterogeneous peers — one node with capabilities the other lacks — are the normal case, not an error.
- **Authorisation via signed, revocable capability tokens.** Authority is a verb over a scope, carried as a token signed by the issuing node's key. A bearer presents a token; the verifier checks signature, expiry, and revocation. Delegation forms bounded chains: each hop can only narrow authority, never widen it.
- **Keeping and replacing an issuing key.** A second holder keeps the key itself in a recovery copy, and a key retires itself with an ordinary revocation entry that verifiers check offline ([`key-rotation.md`](conformance/spec/key-rotation.md)).
- **Relay and NAT traversal.** When two peers cannot connect directly, a relay carries their traffic as an opaque, unreadable byte pipe. The relay never holds the keys to decrypt what it forwards.
- **Authenticated peer discovery.** Every gossiped `peer-advert` is signed by the device it names and carries that device's own key, so it is self-certifying in the same way a capability token is: a receiver checks one with no prior contact with the advertised device and no directory to consult. This is what lets an advert travel beyond its author, which it must, since a hub re-broadcasts what it receives and a gateway forwards the adverts of the local peers it fronts. A hub is a facilitator for the directory, never an authority over it, so a receiver verifies each advert itself rather than trusting whoever forwarded it, and freshness (`snapshot-seconds`) decides which connection a device is routed over so a replayed advert cannot capture its traffic.
- **An opaque, per-application data domain.** The protocol carries structured content for the domains it defines natively (identity, handshake, tokens, relay). It leaves application-specific payloads — a chat message, a file block, an operation-log entry — as opaque bytes to any peer that does not need to interpret them. Different applications can therefore share one mesh without understanding each other's content.
- **A domain and capability registry**, so unrelated applications extending the protocol with their own capability domains or verbs do not collide on the same identifier.
- **Handle discovery.** Three bootstrap channels — a DNS-anchored resolution convention mirroring WebFinger, an out-of-band-delivered record, or local broadcast (mDNS/Bonjour) — for reaching a principal you have never interacted with, all resolving to the same self-certifying record signed by the same key it claims, safe to serve through an untrusted intermediary regardless of which channel delivered it. The same record's optional mailbox hints unify discovery with offline delivery: fan-out and delivery to a currently-offline peer both fall out of any peer being able to answer for another device's data-domain log, not a separate mechanism.
- **Coordinator election.** A lightweight, gossiped, term-based claim to the introduction/rendezvous role among whichever peers are currently reachable — any node can hold it, and any live peer can take over if it disappears, without relying on OS-level port contention to do the electing.

**The test for whether a proposed concept belongs in this list, rather than being left to applications:** does it do genuine, orthogonal work that identity, capability tokens, and connectivity/discovery don't already cover between them — or is it a bespoke wrapper around some combination of those three that would work exactly as well expressed directly? `mesh-id` and a dedicated federation link-and-share protocol both failed this test on review — reachability was already discovery's job, authorisation was already tokens' job, and the wrapper contributed no property either didn't already provide on its own; both were removed in favour of expressing the same outcomes directly. Coordinator election and mailbox delivery both passed it — a rendezvous role and a bootstrap anchor with an explicit trust signal are work identity, tokens, and discovery genuinely cannot do by themselves. Apply the same test to the next proposed addition before assuming a new frame, domain, or field is the right shape for it.

### Encoding

The wire format is [CBOR](https://datatracker.ietf.org/doc/html/rfc8949), using the [DAG-CBOR](https://ipld.io/specs/codecs/dag-cbor/spec/) canonical profile for anything that is signed, hashed, or content-addressed. This was chosen over Protocol Buffers: Protobuf's own documentation states its serialisation is [not canonical across languages or library versions](https://protobuf.dev/programming-guides/serialization-not-canonical/), which makes it unsafe as the basis for a signature without inventing a separate canonicalisation scheme on top. CBOR's deterministic encoding is part of its own standard, and the DAG-CBOR profile has years of proven, multi-language, production interoperability across the IPFS/Filecoin ecosystem.

Capability tokens are signed using [COSE](https://www.rfc-editor.org/rfc/rfc9052.html) (RFC 9052) rather than a bespoke "sign the canonical bytes" scheme. COSE defines a purpose-built structure for exactly this, narrowing the correctness surface to one well-specified construction instead of a general canonicalisation algorithm every implementation must get bit-perfect.

The schema is described in [CDDL](https://datatracker.ietf.org/doc/html/rfc8610) (RFC 8610), the IETF standard for specifying CBOR structures. Interoperability between independent implementations must be proven by shared, language-neutral conformance vectors — golden test cases every implementation's own CI runs — not by documentation alone.

### Ports and adapters

`core` is domain logic; it depends only on contracts, never on the runtime it executes in or the backend that holds its data. Every runtime-specific or vendor-specific concern lives in an adapter at the edge, satisfying one of these ports:

- **Transport**: send, broadcast, connect, receive. Adapters include Tokio TCP, mutual TLS (`TlsTransport`), WebSocket (`WsTransport` for `ws://` and `wss://`), and UDP multicast LAN discovery (`LanDiscovery`). Streaming operations carry backpressure at the contract level (Cascade's own credit-window design for exec stdio is the precedent) so each adapter's signal (a TCP socket's `drain` event, a WebSocket's `bufferedAmount`) satisfies the same abstract contract rather than leaking into `core`.
- **Storage**: `get`/`set`/`delete`/`keys`. Adapters include `MemoryStorage` (ephemeral nodes), and the atomic durable `FsStorage` (write-to-temp, `sync_all`, rename, parent directory sync).
- **Identity/crypto**: key generation, signing, verification. `NodeIdentity` serves Ed25519 and ES256 keys; a platform keystore or a threshold group key is another adapter behind the same port.
- **Clock**: a first-class port, not incidental detail. `core` doesn't read the system time directly, for the same reason it doesn't touch a socket directly: a test harness and a running node want to supply it differently.

The bar for each of these: could a second implementation, built on a completely different vendor's primitives, satisfy the exact same contract with zero changes to the contract or its callers?

## Repository structure

```
conformance/                       the contract: what an implementation must do
conformance/spec/                  the protocol specification, prose and grammar
conformance/*.v1.json              golden test vectors for it
conformance/kernel-vectors.json    golden vectors for the fixed-binary kernel format
rust/                              the implementation, a Cargo workspace
```

`conformance/` is the actual contract. `rust/` is an implementation of it and is not privileged over any other: one in another language is as welcome, and proves itself against the same vectors. The root `justfile` dispatches to `cargo`.

The source committed here is Rust only, which `cargo run -p xtask -- check-pure-rust` enforces, so the grammar is fenced blocks in Markdown rather than `.cddl` files, and bindings for other languages are generated and never committed.

Two wire formats live in the workspace. `wire-mesh-kernel` holds the logic of both and `wire-mesh-tokio` runs both over sockets. The specification describes the CBOR protocol of devices, rooms and hubs, which is the kernel's `cbor` feature. Hosts speak a separate, fixed-binary format that `kernel-vectors.json` pins and the specification does not describe; a peer of one cannot talk to a peer of the other.

## Implementations

The Rust workspace is described in [`rust/README.md`](rust/README.md). `wire-mesh-kernel` is the logic (the grammar as hand-written types over a canonical, strict CBOR codec, the ports a program supplies and the domain logic over them), `wire-mesh-tokio` the sessions and transports, and `wire-mesh-threshold` the signing that several devices do together.

The hub at `mesh.exadev.io` is built from it too (see [The hosted hub](rust/README.md#the-hosted-hub)).

The TypeScript implementation (the npm packages `wire-mesh-core`, `wire-mesh-browser` and `wire-mesh`, and a browser console the hosted hub still serves) was removed when the workspace became Rust only. Its source is at [`wire-mesh@3.6.37`](https://github.com/ExaDev/wire-mesh/tree/wire-mesh%403.6.37/ts), the last release that carried it.

Two projects share the protocol:

- **[Cascade](https://github.com/Mearman/cascade)**, a peer-to-peer storage filesystem.
- **[agent-comms](https://github.com/ExaDev/agent-comms)**, an agent-communication mesh.

### An always-on hub is a node

A public, always-on hub is an ordinary mesh **node** that other peers dial for reach beyond a local mesh, and it can serve two remote peers with no other infrastructure. It combines two roles from the specification: **relay** ([`transport.md`](conformance/spec/transport.md)'s `relay-offer`, `relay-connect`, `relay-data` and `relay-inbound` frames, an opaque byte pipe when two peers cannot connect directly, whose keys the hub never holds) and **announcer** ([`discovery.md`](conformance/spec/discovery.md)'s `mailboxes`, where the hub holds a peer's `handle-record` as a `core/data` entry so a peer with no address of its own can still be found through it). Neither role requires the other. A hub cannot introduce two strangers with no other information: whichever side is resolving must already know the other's handle or device-id from somewhere, most commonly an out-of-band invite.

### Versioning

Two different things need their own versioning discipline, and neither substitutes for the other: the **wire protocol version**, negotiated at the handshake so mixed-version deployments degrade gracefully, and each **package's own semver**, since a package's public API can break independently of the wire format staying compatible. A protocol-version bump doesn't require a major package bump, and vice versa.

## Potential future applications

Two examples of what the design above already supports without further protocol changes — not committed and not built, unlike the consumers in [Implementations](#implementations).

**A Tailscale-style mesh VPN.** The transport frames already cover the coordination layer a peer-to-peer VPN needs: peer discovery (`gossip-frame`/`peer-advert`), NAT traversal (`candidates-frame`, `sync-punch-frame`, `observed-address-frame`), and relay fallback when a direct connection fails (`relay-offer-frame`/`relay-connect-frame`/`relay-data-frame`) — structurally the same job Tailscale's control plane and DERP relays do around WireGuard. This would be a coordination layer *for* WireGuard (or an equivalent), not a replacement for it: wire-mesh specifies no tunnel-encryption layer of its own, and WireGuard's own cryptography is exactly the part worth leaving alone rather than reinventing. What a wire-mesh-based coordination layer could do better than Tailscale specifically:

- No single vendor's coordination server — any node can claim the coordinator role via `coordinator-frame`'s gossiped, term-based election (a higher term always supersedes a lower one; equal terms break by lowest device-id), giving the same crash-recovery property a port-race coordinator has without relying on OS-level port contention. Cross-scope sharing needs no dedicated federation protocol at all: a capability token handed to a bearer outside the issuer's own group already is the explicit, signed, auditable act of agreement a bilateral link-negotiation step would only redundantly restate (Tailscale's control plane is Tailscale's own hosted service; Headscale is a reverse-engineered clone, not a first-class alternative).
- Capability tokens are delegable and narrowing rather than a flat, centrally-evaluated ACL file, and are self-certifying — a bearer can verify one offline with no callback to the issuer, where Tailscale's ACLs require reaching the control plane.
- The same mesh session (same identity, same tokens, same peer discovery) could carry this domain alongside file transfer or messaging at once, rather than needing an unrelated coordination system and trust domain per use case the way networking (Tailscale), file sync (Syncthing), and messaging (Slack) are three separate tools today.

**File transfer.** `core/data`'s have/request/entries frames (`data-have-frame`/`data-request-frame`/`data-entries-frame`) are already a have/request/send chunk-exchange pattern, generalised directly from Cascade's own BEP-derived block exchange. A file-transfer application would define its own chunk/file-metadata schema inside the domain's already-opaque entry payload — the same way an agent-comms room message or a Cascade operation-log entry would, per [What the protocol specifies](#what-the-protocol-specifies).

## Contributing

This is early enough that the most useful contribution is scrutiny of the design decisions above, before anything is built against them. Open an issue.

## References

- [Cascade](https://github.com/Mearman/cascade) — the peer-to-peer storage filesystem whose own wire-protocol spec motivated this repository.
- [agent-comms](https://github.com/ExaDev/agent-comms) — the agent-communication mesh that will refactor onto this protocol alongside Cascade.
- [cddl.js](https://github.com/ExaDev/cddl.js) — TypeScript code generation from CDDL, which the TypeScript implementation used.
