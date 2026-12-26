# management

The management domain — a verb command set dispatched by scope and capability token, gated by per-command authorisation and audited. `$manage-command-params` is a socket, not a closed union: a capability domain that needs its own management verbs (core/exec's pty.\*/proc.\* commands, or any future domain) extends it from its own schema file rather than editing this one.

```cddl
manage-command = { verb: capability-verb, params: $manage-command-params }
$manage-command-params = {* tstr => any}

manage-request-frame = {
  type: "manage-request",
  request-id: uint,
  command: manage-command,
  scope: capability-scope,
  ? token: capability-token,
}

manage-ok    = { result: "ok", * tstr => any }
manage-error = { result: "error", code: tstr, ? message: tstr }
manage-response-frame = { type: "manage-response", request-id: uint, outcome: manage-ok / manage-error }
```

The generic ungated capability request/grant primitive (wire-mesh#77/#78): lifts core/room's own room.join shape (an ungated ask, held open, a human decides, approval mints and returns a token on the same response) out of that one domain so any capability can use it, not just room:member. No scope field in params -- manage-request-frame's own top-level scope already carries this, and restating it here would just be a second copy of the same fact that could silently disagree with the first, the same reasoning room-join's own params already omit it for (conformance/spec/room.md). Granted via capability-grant-ok, mirroring room-join-ok's own shape (freshly minted token on the same response) rather than inventing a new response frame; a denial is an ordinary manage-error, the same convention room.join's own denial already uses. valid-until (wire-mesh#82) lets a requester bound how long its own ask is worth granting -- a receiver refuses a request whose deadline has already passed outright rather than presenting a stale ask to a human for approval, and a future relay/facilitator forwarding the request can drop it once expired rather than keep holding or forwarding it. Reuses the same message/token-lifetime concept the plan's own section E already names as its own open item, rather than inventing a second TTL field. The outer manage-command.verb for a capability-request MUST be the capability string itself -- the same value as this map's own `capability` field below -- never a generic literal: routing by capability (the same pattern room.send/room.join already share under one shared room:member outer verb) is how a receiver's own per-capability handler knows which grant this ask is even for. The right to request a capability is itself a permission (wire-mesh#324): `manage:request`, a grantable, condition-bearing token presented in manage-request-frame's own `token` field. The gate is OPTIONAL per verb and scope, on the receiving side: open by default, so a stranger's first contact (a first DM is a request with no token behind it) still reaches the receiver's own decision, and required exactly where a receiver opts in. This gate protects only what is reachable through an earlier relationship: a requester can only present a request-permission someone granted it, so it constrains known parties and pre-authorises a class of requesters without a human prompt; it does not close the stranger case, and a receiver that wants to hear from strangers leaves the gate open for them. Re-granting a request-permission goes through manage:grant like any other capability (`grants-capability: "manage:request"`); its own conditions (subject-mode or ordinary) bind exactly as tokens.md defines.

```cddl
$manage-command-params /= capability-request
capability-request = { verb: "capability.request", capability: tstr, ? valid-until: uint, * tstr => any }
capability-grant-ok = { result: "ok", "granted-token": capability-token, * tstr => any }
```

The generic unsolicited push-grant counterpart to capability-request (wire-mesh#117): lifts core/room's own room.invite shape (the owner mints a token unprompted and delivers it in the request itself, since there is no approval round-trip to carry a grant back) out of that one domain the same way capability-request already lifted room.join's own pull half. No scope field in params, for the identical reason capability-request already omits one: manage-request-frame's own top-level scope already carries it. No invitee field either -- the recipient is already the request's own destination, so naming it a second time inside params could only ever disagree with who the request was actually sent to. The outer manage-command.verb MUST be the target capability itself, matching capability-request's own convention (a receiver's per-capability handler is how it knows which grant this push is even for).

Verification is entirely the receiving side's own job; there is no protocol-level approval round trip -- a receiver responds manage-error only for a validation failure (malformed, the token itself doesn't verify), never a human "no" (an application MAY still surface the grant to a human before treating it as active, but that is application policy, not a wire obligation, mirroring room.invite's own existing design). Four verifier obligations:

1. granted-token.bearer MUST equal the verifying party's own device-id -- never a relay-asserted hint. An unsolicited push names its own recipient by who it was actually sent to, not by a claim inside the payload, so a token bearing anyone else's device-id was misdirected (or malicious) and must be refused, exactly as agent-comms' own existing room.invite handling already checks the pushed token against its own local identity rather than the sender's.
2. granted-token.capability MUST equal the outer manage-command.verb, the same "outer verb is the capability" convention capability-request already established.
3. granted-token MUST independently pass every ordinary verifyCapabilityToken obligation (signature, expiry, valid-until, not-before, revocation, full ancestor-chain walk) -- a recipient verifies an unsolicited grant exactly as it would any other token, not merely because it arrived wrapped in this verb.
4. granted-token.scope MUST equal, or be an acceptable root for, the enclosing manage-request-frame's own top-level scope -- the same equal-or-root relation tokens.md's own delegation narrowing already defines, applied here to check the pushed token against the scope the request claims to act on rather than against a parent in a delegation chain.

```cddl
$manage-command-params /= capability-grant
capability-grant = { verb: "capability.grant", "granted-token": capability-token, * tstr => any }
```

Revocation — new, not present in Cascade's frozen set. Gossiped revocation entries let a peer check a token against a shared revocation view without a synchronous lookup against the issuer for every use of the token.

Self-certifying, the same COSE_Sign1 pattern as capability-token and handle-record, deliberately: a bare, unsigned {token-id, revoked-at} pair would let any peer falsely announce any other peer's valid token as revoked with no attribution at all, a real denial-of-service vector this closes rather than merely documents. issuer-key travels inside the signed payload for the same reason it does in token-claims — self-certifying, no prior contact with the issuer needed to verify the claim, only the claim itself.

A verifier MUST check revocation-claims.issuer against the \*token's own\* issuer field, not merely that some signature verifies — only a token's own issuer, or a party holding a currently-valid delegated `authorization` from that issuer (below), may revoke it. A verifier walking a token's parent chain (see tokens.md's `parent` field) MUST check every ancestor's own token-id against the revocation view, not only the leaf token's: revoking one ancestor thereby revokes every token delegated beneath it, without needing to individually re-revoke each descendant. Both are verifier obligations, not something CDDL itself can enforce, the same way delegation's narrowing rule is.

Delegated revoke authority (wire-mesh#84) — `authorization`, when present, lets a party outside a token's own issuing chain exercise revoke authority over it, e.g. a security-team member who never personally minted the grant they need to pull. It is a fully self-contained, nested COSE_Sign1 capability-token, the same embedded-token idiom `token-claims.parent` and `room-notice-claims.token` already use. Reuses the ordinary capability-token narrowing/`delegations-remaining`/`expires` machinery entirely unchanged: `manage:revoke` (conformance/spec/registry/core-capabilities.md) is just another capability string, so `mintCapabilityToken`/`canGrant` need no special-casing for it. (A bare `"revoke"` verb, as first sketched in the issue that proposed this, does not itself satisfy `core-capability`'s own `subsystem:action` grammar in tokens.md -- `manage:revoke` follows the same registered-verb convention every other core capability here does.)

A verifier obligation, additive to the issuer-match rule above — a revocation-entry counts against a token when EITHER holds, not only the issuer-match: `authorization`, when present, MUST be decoded and independently verified as an ordinary capability-token (signature, expiry, not-before, valid-until, revocation, full ancestor-chain walk), with `expectedBearer` set to THIS revocation-entry's own `issuer` — this is what proves the authorization was actually granted to the party submitting the revocation, not merely referenced from someone else's. The verified token's own `capability` MUST equal `manage:revoke`, and its own `scope` MUST narrow (`tokens.md`'s own scope-narrowing relation) the scope of the token this entry is attempting to revoke. An `authorization` that fails any of this makes the entry no more valid than if the field were absent — it does NOT fall back to weakening the issuer-match rule.

```cddl
revocation-claims = {
  token-id: bstr,
  issuer: device-id,
  issuer-key: identity-key,   ; verifier checks sha256(issuer-key.public-key) == issuer
  revoked-at: uint,
  ? authorization: bstr,      ; bstr .cbor capability-token — see the comment above for the full verifier obligation this carries
}
revocation-entry = cose-sign1   ; payload = bstr .cbor revocation-claims
revocation-announce-frame = { type: "revocation-announce", entries: [* revocation-entry] }
```

A revocation-entry whose `token-id` is the bytes of its own `issuer` retires that key: see [`key-rotation.md`](key-rotation.md), a verifier obligation.

Path tracing (wire-mesh#181): "is my path to a peer direct or relayed, and via which hub, and what's the real round-trip time" -- the narrower, honest analogue of IP traceroute this protocol's own transport model actually supports (transport.md's own relay-\* frames: a connection is either direct or exactly one relay hop, never more). Answered over the existing manage-request/manage-response round trip, which already gives real end-to-end RTT for free -- no dedicated frame kind needed for this half, unlike the ping/pong addition transport.md makes for isolating the sender-to-hub leg specifically.

Deliberately ungated, but for a different reason than room.join/ room.invite's own "no prior relationship, so no token to gate on" -- path:trace names no real capability at all: there is nothing here to authorise, only registered as a namespaced wire identifier so manage-command.verb's own capability-verb grammar has something syntactically valid to carry (registry/core-capabilities.md). The same reasoning wire-mesh#179's version.get already establishes: the answer discloses nothing a peer doesn't already know about its own connection.

```cddl
$manage-command-params /= path-trace
path-trace = { verb: "path.trace" }
```

The answer: manage-ok extended with the RECEIVER's own local knowledge of whether the connection this request arrived on is itself relayed through a hub and, if so, that hub's own dialled address -- relayed is exactly incoming.fromDevice !== undefined (a request that arrived wrapped in relay-data), and hub-address is the address this receiver itself dialled to reach the hub, which is already tracked locally as ConnectionState's own `address` field, needing no new session-level bookkeeping. The sender already has the identical knowledge for its own side (whether targetDevice required an established relay pairing, and which address it dialled to reach it) without asking anyone, which is why only the receiver's half ever needs to travel on the wire at all.

```cddl
path-trace-ok = { result: "ok", relayed: bool, ? "hub-address": tstr, * tstr => any }
```

Topology introspection (wire-mesh#180): a node's own live connection edges -- which peer device-id it holds a direct connection to right now, and which relay pairings it currently holds and via which hub -- self- advertised under the gossiped `topology/peers` extension key (peer- advert's own open tail) for a cheap, possibly-stale answer, or fetched fresh on demand via `topology.get` below. `direct` and `relayed[].via` name a peer/hub by device-id only when one is actually known: a session dialled straight into an anonymous, identity-less relay hub (wire-mesh- node/cloudflare-hub's own bare RelayHub, which never gossips a self-advert of its own) has no device-id to report for its own direct connection, so this is honestly empty rather than guessed from whichever third-party advert the hub happens to forward first as gossip catch-up.

```cddl
topology-peers = {
  direct: [* device-id],
  relayed: [* { device: device-id, ? via: device-id }],
}
```

Ungated, the same reasoning `version.get` (wire-mesh#179) already establishes for itself: topology is not a secret, and requiring a capability grant just to ask a node what it is currently connected to would need bootstrapping a token for no security benefit. A manage- response-frame answering topology.get carries manage-ok extended with `peers: topology-peers` -- the live, cache-bust answer; the gossiped `topology/peers` extension above is the cheap, possibly-stale one.

```cddl
$manage-command-params /= topology-get
topology-get = { verb: "topology.get" }
```
