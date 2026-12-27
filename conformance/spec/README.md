# The wire-mesh protocol specification

The normative description of the CBOR wire protocol that `wire-mesh-kernel` implements with its `cbor` feature. One file per area: the prose states what a conformant implementation must do, and the fenced `cddl` blocks give the shape of every structure in [CDDL](https://datatracker.ietf.org/doc/html/rfc8610) (RFC 8610). [`frame.md`](frame.md) lists every frame, so start there.

- [`frame.md`](frame.md), [`handshake.md`](handshake.md), [`transport.md`](transport.md), [`version.md`](version.md) and [`webtransport-binding.md`](webtransport-binding.md): connections, the frames every peer speaks, and relaying.
- [`identity.md`](identity.md), [`tokens.md`](tokens.md), [`management.md`](management.md), [`key-rotation.md`](key-rotation.md) and [`secure-channel.md`](secure-channel.md): who a peer is, what it may do, revocation, keeping and replacing an issuing key, and end-to-end encryption through a relay.
- [`signed-http.md`](signed-http.md): how a service that speaks HTTP outside a session knows which device asks.
- [`invitations.md`](invitations.md): how a device becomes a peer of one it has never met, and how a member's devices are certified.
- [`groups.md`](groups.md): groups of members with no coordinator, whose admins change it M of N at a time and admit members in logs of their own.
- [`freshness.md`](freshness.md): how a device knows that it has heard of every removal from a group, and when a removal can no longer be kept from it.
- [`grants.md`](grants.md): how a group lets another group or person do something, how far that can be passed on and what ends it.
- [`introductions.md`](introductions.md): how a host learns a peer from one it marked as an introducer, and how little that gives.
- [`receipts.md`](receipts.md): what a request may use at most, the receipt of what was used, and the balance between two members in each unit.
- [`stewards.md`](stewards.md): how devices agree on which host has a job and what it made while its submitter is away, though some of them are dishonest, and hold its key in parts.
- [`discovery.md`](discovery.md), [`data-domain.md`](data-domain.md), [`room.md`](room.md), [`bulk.md`](bulk.md), [`streaming.md`](streaming.md), [`exec.md`](exec.md), [`forward.md`](forward.md), [`webrtc.md`](webrtc.md), [`threshold.md`](threshold.md) and the retired [`federation.md`](federation.md): the domains built on them.
- [`CONVENTIONS.md`](CONVENTIONS.md) collects idioms to reuse when adding a structure, and [`PATTERNS.md`](PATTERNS.md) ways to compose the existing ones.
- [`registry/`](registry/core-domains.md) holds the append-only lists of core domain names and [capability verbs](registry/core-capabilities.md).

`wire-mesh-kernel` speaks a separate, fixed-binary format that is not described here. Its frames are defined by that crate and pinned by `kernel-vectors.json`.

## How it is checked

The grammar is every `cddl` block in this directory taken together, whichever file holds it, so a rule may refer to one in another file and a rule name is unique across all of them. CI runs `conformance-check` (`rust/crates/wire-mesh-conformance`), which fails when the grammar does not parse, defines a rule twice or refers to a rule it does not define; when a vector in the parent directory does not match the rule describing it, or a deliberately invalid one does; and when a frame kind has no vector.

A grammar cannot express a signature, an expiry or an ordering. Those are the verifier obligations each file states in prose, and the vector sections and the crates' own tests are what check them.

Two sockets are the extension seams: `$frame-variant` for a frame and `$manage-command-params` for a management command. A file adds to one with `/=`, on one line, without editing the file that defines it.
