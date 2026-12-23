# room

core/room — communication membership: a set of devices, regardless of who owns them, that may send and receive messages together. Unifies what would otherwise be two primitives (a named, multi-member room and a two-party direct message) into one: a DM is simply a room whose membership happens to be exactly two participants, addressed by a deterministic path derived from the pair rather than requiring an explicit room-creation step.

Like core/exec and core/webrtc, control travels as manage-command, never as a dedicated frame kind. No new frame shape is needed: `room.send` and `room.read` ride the existing manage-request-frame/manage-response-frame pair, `room.join`'s grant rides its own explicit room-join-ok response rule (a manage-ok extended with the freshly minted token and the room's membership), and `room.invite`'s grant travels in the request itself, since there is no approval round-trip on the invite path to carry it back.

`room` is deliberately a different scope kind from `group` (tokens.cddl): both use the identical capability-token mechanism, but they encode different relationships. `group` is ownership — full administrative control, delegated the ordinary way. `room` is participation — a room owner can revoke someone's membership, but never act as their device. Collapsing the two would lose exactly the distinction a verifier needs: whether holding a grant means "you control this" or merely "you may be here".

Membership proof is rooted in the scope's own path, mirroring how a device-id is the hash of its own key: `room-path` names the device-id(s) whose signature makes a membership token valid, so a verifier recovers the root authority by parsing the scope it was handed, with no member list, no prior contact with the room's owner, and no gossip required.

Two shapes, two different trust roots, for a real security reason:

- `<owner-hex>/<local-name>` (a named, persistent room): the acceptable root is the owner named in the path. These two shapes are the room instances of the general chain-root rule tokens.cddl states, which also governs tokens minted under a grant-capability's authorised-by link. A member honours another member's token because that token's own chain terminates at the owner, and the verifying member already accepted that owner's authority the moment it accepted its own membership token.
- `<lower-hex>+<higher-hex>` (a DM — the sorted pair of exactly the two participants, lower device-id hex first): the only acceptable root is THE VERIFIER ITSELF. If either named party were an acceptable root, a sender could self-issue a token for a path it appears in and message a stranger unsolicited — the entire point of gating room:member at all. Requiring the verifier's own key as root makes the token mean "I consented to hear from this bearer", which self-issuance cannot forge. A consequence worth stating plainly: a DM path is verifiable only by the two members it names — nothing else needs it to be.

Six verifier obligations, the same register as tokens.cddl's own narrowing and delegations-remaining rules:

1. A `room:member` token's delegation chain MUST terminate at the correct root for the path's own shape (owner for a named room, either verifier for a DM — see above).
2. `bearer` MUST equal the peer identity actually authenticated on the arriving connection — for a relay-routed request, the identity authenticated by the end-to-end session tunnelled inside `relay-data`, NEVER `relay-inbound-frame.source-device`, which the relay merely asserts and is therefore untrusted.
3. `scope.kind` MUST be `"room"` and `scope.path` MUST equal the room path the request claims to act on — a token scoped to one room authorises nothing in another, however similar the paths look.
4. Ordinary token-claims obligations apply unchanged: signature, expiry (and `not-before` if present), and revocation, walking the full `parent` chain, not just the leaf.
5. `delegations-remaining` (tokens.cddl), if present anywhere in the chain, bounds further re-delegation the same way it does for any other capability — an owner wanting controlled admission sets `0` on every grant it issues directly.
6. A verifier that does not recognise an entry's `content-type` (or, for a threshold-signed subject elsewhere in this spec, an unrecognised `kind`) MUST refuse to act on it rather than proceed blindly — the general "don't trust what you can't understand" obligation this spec applies everywhere an open discriminator appears.

```cddl
room-path = owner-named-room-path / dm-room-path
```

64 lowercase hex characters = the 32-byte device-id, hex-encoded.

```cddl
device-id-hex = tstr .regexp "[0-9a-f]{64}"

owner-named-room-path = tstr .regexp "[0-9a-f]{64}/[A-Za-z0-9_-]+"
```

The verifier obligation the regex cannot express: the two hex components MUST be the bytewise-ascending sorted pair of the two participants' device-ids, lower first. A path constructed with the pair in the wrong order, or naming a device twice, is not a valid DM path at all -- there is exactly one canonical path per unordered pair.

```cddl
dm-room-path = tstr .regexp "[0-9a-f]{64}\\+[0-9a-f]{64}"
```

One capability authorises all four ordinary-membership verbs, the same "one resource, not several" pattern `exec:pty` already uses for its own four inner verbs — the resource being authorised is "participation in this room", not each action independently.

```cddl
$manage-command-params /= room-send / room-read / room-leave / room-members
```

`* tstr => any` on every verb params map below, matching token-claims/ room-notice-claims/manage-ok/cose-token-headers' own already-established open-extension convention: an application field with nowhere else to live (e.g. agent-comms' own delivery-timing hint) can ride this tail with no further schema change, the same reasoning capability-scope.kind's own "open on purpose" precedent already applies to a discriminator.

```cddl
room-send    = { verb: "room.send", "message-id": bstr, "sent-at": uint, text: tstr, ? "content-type": tstr, ? refs: [* message-ref], * tstr => any }
```

The verifier obligation the array type cannot express: `messages` MUST be non-empty -- a read receipt for zero messages is not a request, and `[+ bstr]` (CDDL's own one-or-more indicator) is written here as `[* bstr]` only because cddl.js's own emitter does not yet support a fixed-array occurrence indicator other than `*` (tracked separately, not a spec decision -- every other array in this spec is genuinely zero-or-more).

```cddl
room-read    = { verb: "room.read", messages: [* bstr], at: uint, * tstr => any }
room-leave   = { verb: "room.leave", * tstr => any }
room-members = { verb: "room.members", * tstr => any }
```

A reference to another message -- reply, forwarding, or any future relation -- expressed as one typed edge rather than a separate ad-hoc field per relation, mirroring capability-scope.kind's own "open on purpose" precedent so a new relation never needs a schema change. "reply" and "forward" are the two relations needed today; a message may carry more than one (replying to, or synthesising, more than one prior message). Forwarding needs no separate verification mechanism beyond this structural hint: the actual proof of what was forwarded is nesting the original, still-independently-verifiable content (see room-notice-claims' content-type in the noticeboard extension of this domain), never re-attributed by the act of forwarding it, since the original's own signature travels with it.

```cddl
message-ref = { id: bstr, relation: tstr }
```

Ungated by design -- deliberately relies on manage-request-frame's `token` field being optional rather than requiring one, the first verb in this spec to do so. Access control is a human's explicit approval in the receiving UI, a different but no lesser control than a pre-shared token: a room (or DM pair) with no prior relationship has no token to gate on in the first place, so gating this would make the very first contact impossible to establish at all. Approving mints a `room:member` token on the spot and returns it as an extension field on the SAME manage-response rather than a separate grant frame -- manage-ok's own `* tstr => any` already permits this, so no new response shape is needed.

```cddl
$manage-command-params /= room-join / room-invite
room-join   = { verb: "room.join", * tstr => any }
```

token carries the freshly minted room:member grant, pushed unprompted by the owner -- room.join is a pull (the requester asks, the owner mints and returns a grant on the SAME response), room.invite is the push half of the identical relationship (the owner mints unprompted and delivers the grant in the request itself, since there is no approval round-trip to carry it on the way back). Without this field the verb could tell an invitee it is invited but hand it nothing it can actually act on.

```cddl
room-invite = { verb: "room.invite", invitee: device-id, token: capability-token, * tstr => any }
```

Distributes (or rotates) a room's symmetric content-encryption key (wire-mesh#141), sent directed (manage-request/manage-response, the same per-recipient delivery room.notify already established) to every CURRENT member at the moment a room opts into encryption, and to every REMAINING member on rotation (a kick, or an owner-initiated rekey). MUST be sent by whoever currently holds the room's admission/kick authority -- not a new capability, the same room:member grant room.join/kickFromRoom already gate on.

wrapped-key is ECIES (ECDH over the recipient's own already-published identity-key, HKDF, AES-256-GCM) -- no separate encryption key needs distributing, trusting, or revoking as its own concept. A bare bstr grants only the CURRENT epoch (the default, "members-at-the-time" policy: a joining member cannot read pre-join history); an array grants every named historical epoch in the same admission-time message (the "full history" policy a room may choose instead) -- see room-notice-claims' own key-epoch field below for how a reader locates the right one. Historical readability is an explicit, named per-room policy choice, not a fixed protocol decision, mirroring how room.type already varies per room.

The verifier obligation the array type alone cannot express: entry i (0-indexed) of an array wrapped-key is the wrapping of epoch i+1's content-encryption key -- i.e. the array covers epochs 1..key-epoch inclusive, in order, with no gaps. This is safe because key-epoch is REQUIRED to increase by exactly 1 on every room.rekey (never skipped, see below), so position alone unambiguously identifies which epoch an entry is for with no extra per-entry field needed.

A kicked member's own already-held wrapped keys for epochs up to and including their own membership are NOT revoked or invalidated by this message -- they already have the plaintext (or can derive it); rotation protects only future content, never attempts retroactive erasure.

```cddl
$manage-command-params /= room-rekey
room-rekey = {
  verb: "room.rekey",
  "key-epoch": uint,               ; increases by exactly 1 on every room.rekey for this room, starting at 1 -- never skipped, never reused (see the array-ordering obligation above)
  "wrapped-key": bstr / [* bstr],  ; ECIES(recipient's own identity-key, cek) -- see above
  * tstr => any,
}
```

One member as it appears in a room-members-ok/room-join-ok member list -- deliberately minimal (core/room itself has no notion of a display name or any other application metadata), with the same open tail as everything else in this domain so an application can attach what it needs (e.g. agent-comms' own agent name) without a schema change.

```cddl
room-member = { device: device-id, * tstr => any }
```

The response to an approved room.join: manage-ok extended with the freshly minted token AND the room's current membership, so a joiner learns who else is here on the same round trip that grants it membership. A denial is an ordinary manage-error (a `code` such as "denied" is an application convention, not a wire requirement).

```cddl
room-join-ok = { result: "ok", "granted-token": capability-token, members: [* room-member], * tstr => any }
```

The response to room.members -- a plain membership refresh, no grant involved (the requester must already hold a valid room:member token to have reached this verb at all).

```cddl
room-members-ok = { result: "ok", members: [* room-member], * tstr => any }
```

Kick rides the existing revocation-announce-frame unchanged: only a token's own issuer may revoke it (management.cddl), so an owner revoking its own direct grant to a member removes exactly that member (and, correctly, everyone that member had gone on to invite -- the same ancestor-walking obligation tokens.cddl already states), with no new mechanism required here.

Noticeboard entries -- core/room's own application-level entry schema for core/data (data-domain.cddl explicitly defers to each application for this; entries there are opaque bstr). A room member posts durable, catch-up-able content by appending a room-notice to their OWN peer log, tagged as belonging to this room -- data-domain.cddl is deliberately single-writer-per-peer, so there is no single shared log to write into, and no central gatekeeper: every reader verifies a notice's posting authority independently from the entry itself, not from who happened to relay it.

room-notice is self-certifying, the identical pattern capability-token and revocation-entry already use: a bare cose-sign1 whose payload carries its own signer's key, so a verifier needs no prior contact with the poster to check it, only the entry itself.

```cddl
room-notice = cose-sign1   ; payload = bstr .cbor room-notice-claims
```

`room` and `poster`/`poster-key` travel INSIDE the signed payload, not as sidecar metadata a replicating peer could strip or rewrite -- exactly why capability-scope and token-claims already embed what they embed. `token` is the poster's own room:member capability-token, embedded in full (never a bare token-id reference), so a reader with no other context can verify posting authority from the notice alone.

Six verifier obligations, beyond token-claims' own (signature, expiry, not-before, revocation, delegations-remaining):

1. sha256(poster-key.public-key) MUST equal poster -- the same self-certification check every other signed payload in this spec requires of its own embedded key.
2. token.token-claims.bearer MUST equal poster. A live room.send binds a token's bearer to the authenticated connection it arrived on; a notice has no connection to bind to, so this check is what the entry's own signature carries instead -- without it, any peer could wrap someone else's valid token around its own content.
3. token.token-claims.scope.kind MUST be "room" and scope.path MUST equal this notice's own `room` field -- a token scoped to one room authorises posting nothing in another.
4. Cross-author ordering (there is no single shared log to order entries with a plain per-writer sequence number) sorts by (posted-at, poster, notice-id), the same deterministic-tiebreak idiom coordinator-frame's lowest-device-id rule already uses for equal-term claims. `posted-at` MUST be non-decreasing within one poster's own log (makes back-dating within your own history unrepresentable, not merely detectable); an implausibly-future timestamp SHOULD be held rather than displayed.
5. Revocation is posting-time valid, not retroactive: a member's prior notices stay valid after that member is kicked, bounded three ways -- a reader's own locally-observed sequence cut at the moment a revocation arrives, the poster's own token's signed validity window, and ordinary ancestor-walking (tokens.cddl). Different readers can genuinely disagree about a notice's validity depending on when they joined; this is not closable without a trusted clock or sequencer, neither of which this design has, deliberately.
6. An optional `? valid-until` bounds the notice's own displayable validity, independent of and in addition to obligation 5's revocation-based invalidity -- a notice becomes invalid because its poster's authority was revoked, OR because its own stated lifetime elapsed, whichever comes first. Unlike obligation 5, this check is closable: it is a signed timestamp compared against the reader's own local clock, not dependent on when a revocation happened to arrive. Checked at read time, not at post time.
7. An optional `? key-epoch` (wire-mesh#141) names which room.rekey epoch `content` is encrypted under, present if and only if `content-type` names an encrypted content-type -- a reader without that epoch's own wrapped-key (never gossiped or distributed, only ever sent directed via room.rekey) cannot decrypt, but can still verify every other obligation above unchanged: encryption is layered on top of this envelope's own signing as encrypt-then-sign, so `content`'s own interpretation is the only thing this field affects.

   An encrypted content-type is the notice's own TRUE content-type with the literal suffix `+aes256gcm` appended (e.g. `text/plain` posted encrypted becomes `text/plain+aes256gcm`), the same suffix convention MIME subtypes like `application/jose+json` already use -- never a separate, generic "this is encrypted" sentinel with the true type embedded in the decrypted bytes instead. This deliberately keeps `content` itself as pure ciphertext with no structured envelope of its own, and lets a reader WITHOUT that epoch's key still learn the notice's general kind (a message, a forward, ...) without needing to decrypt anything -- a small, accepted metadata leak no different from what content-type already reveals for any plaintext notice.

```cddl
room-notice-claims = {
  room: room-path,
  poster: device-id,
  poster-key: identity-key,
  token: capability-token,
  "notice-id": bstr,
  "posted-at": uint,           ; Unix ms, self-asserted -- see obligation 4
  "content-type": tstr,
  content: bstr,
  ? refs: [* message-ref],
  ? "valid-until": uint,        ; Unix ms -- see obligation 6
  ? "key-epoch": uint,          ; see obligation 7
  * tstr => any,                ; forward-compatible extension claims, the same tail token-claims already carries
}
```

Forwarding needs no separate verification mechanism: the proof of what was forwarded is nesting the ORIGINAL notice's own still-independently- verifiable room-notice (a bstr .cbor room-notice) as this notice's own `content`, with content-type naming it as such (e.g. "application/x-room-notice"). Because room/poster/poster-key are signed inside the ORIGINAL envelope, a forwarder cannot strip or misattribute it no matter how many times it is re-forwarded -- unforgeable provenance through an arbitrary forwarding chain, for free, the same "one signed envelope inside another's payload" idiom federation-envelope-frame uses elsewhere in this spec. A ref naming a notice in a room the reader isn't a member of is a dangling, unverifiable pointer -- the same limit any reference into content you lack access to already has.

A real structural limit, not closed here: noticeboards authenticate authorship and posting authority, not confidentiality of readership. data-domain.cddl's replication unit is a whole peer log, not a room, so a member posting in both a public and a secret room hands over both when replicating for either, and entries are plaintext at rest (the transport is encrypted, the replica is not). Filtering by room is not a fix either: data-request-frame's gap-rejection contract makes a filtered response indistinguishable from a corrupted one. Scoped explicitly for v1: a noticeboard is for content whose access control is about who may POST, not confidentiality of who may READ -- anything genuinely confidential stays on live room.send, which never lands in a replicated log.
