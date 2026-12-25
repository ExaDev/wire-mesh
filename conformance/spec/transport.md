# transport

Transport frames — domain-independent; every peer speaks these regardless of the negotiated capability set, since they carry the connection itself rather than any one domain's content. Field layouts transcribed directly from Cascade's own BepMessage/Candidate/CandidateKind types, re-expressed in CDDL rather than XDR.

Cascade's own `content` domain (BEP block exchange: ClusterConfig, Index, IndexUpdate, Request, Response) is deliberately out of scope here — it has no analogue in agent-comms and doesn't fit any of wire-mesh's generic patterns. It remains Cascade's own extension, pluggable into the $frame-variant socket (see frame.md) from Cascade's own schema file, never part of the core protocol.

```cddl
ping-frame  = { type: "ping" }
```

A bare echo of ping-frame (wire-mesh#181), sent by a hub in reply to a ping it receives -- deliberately not itself a request/response pair with any correlation id, matching ping-frame's own no-id shape: a connection carries at most one outstanding ping/pong exchange's worth of ambiguity at a time, the same tolerance an ordinary ICMP-style liveness probe already accepts. This is what lets a client isolate its own sender-to-hub leg of a relayed round trip: time a bare ping/pong over the same connection a relayed manage-request/response travelled, then subtract that leg from path.trace's own end-to-end RTT (core/management's path:trace, conformance/spec/management.md) to recover the hub-to-target leg. Deliberately below the manage-command/capability layer entirely, the same reasoning ping-frame and gossip-frame already exempt themselves from webrtc.md's own comment on why they carry no comparable receiver-side effect worth gating.

```cddl
pong-frame  = { type: "pong" }
close-frame = { type: "close", ? reason: tstr }
```

The extension tail mirrors token-claims' own `* tstr => any` (tokens.md) and is the generalised gossip-extension point named in the agent-comms migration design's own P4 refinement: a node's presence status, its own accept/refuse policy for a claim class (e.g. "does not accept messages carrying a valid-until claim"), and any future domain's own gossiped fact all ride this one open tail, added once rather than as a series of separately-named fields each time a new fact needs advertising. A field here is covered by the advert's own signature (see below), so it is authentic — it really was asserted by the device the advert names — but it is still self-asserted: the signature proves who said it, never that what was said is true. A reader treats an unrecognised key the same verifier-obligation way an unrecognised value in an open discriminator is treated elsewhere in this spec: ignored, never acted on without understanding it, never treated as an error.

A key here MUST be domain-qualified as "\<domain>/\<field>" (e.g. "presence/status", not bare "status") — see conformance/spec/CONVENTIONS.md's gossip-extension-namespacing convention. This is what lets two independent applications advertising over the same session coexist without one's extension silently shadowing the other's identically-named field. A key here MUST also never repeat one of this map's own typed field names (device/addresses/snapshot-seconds/identity-key/signature) — an implementation MUST reject an attempt to advertise under one of those names rather than let it shadow the real field.

Every advert is signed by the device it names, and is worthless without that signature. An advert legitimately travels beyond its own author — a hub re-broadcasts what it receives, and a gateway forwards adverts for the local peers it fronts — so binding an advert to the connection it arrived on cannot work: the signature, not the connection, is what ties an advert to the device it claims to describe. `identity-key` travels inside the signed content exactly as token-claims' own `issuer-key` does, making an advert self-certifying: no prior contact with the advertised device, and no directory to consult, is needed to check one.

Validity is two checks, both verifier obligations rather than CDDL constraints. First, self-certification: sha256(identity-key.public-key) MUST equal `device`, the same obligation CONVENTIONS.md's own glossary already states for every other embedded identity-key. Second, the signature MUST verify under that same embedded key over the signing input defined below. A verifier that cannot check both MUST refuse the advert rather than apply it, the same fail-closed treatment an unrecognised open discriminator already gets.

The signing input is the domain-separation string "wire-mesh/peer-advert/ v1" followed by one zero byte, concatenated with the canonical CDE encoding of this map with the `signature` entry removed and nothing else changed. Every other entry is therefore covered, extension tail included, so no gossiped fact can be altered, added, or dropped without invalidating the signature. Deliberately NOT tokens.md's COSE Sig_structure, despite that being the reused construction everywhere else a signature appears here: an advert's extension tail is an open `* tstr => any` map, so an attacker can craft an advert whose encoding also satisfies token-claims, and a Sig_structure over it would then be replayable as a capability token's own signed payload. The prefix makes the two byte strings disjoint by construction — a Sig_structure always begins with the CBOR encoding of a 4-element array whose first element is "Signature1", never the ASCII "w" this input starts with.

Signatures alone do not stop a connection replaying a victim's genuine, correctly-signed advert to draw that device's routed traffic to itself, so a hub applies one further receiver obligation when registering which connection a device is reachable over. An advert naming a device currently registered to a DIFFERENT live connection takes that registration over only when its `snapshot-seconds` is strictly greater than the registered advert's; an advert from the connection that already holds the registration updates it when `snapshot-seconds` is greater than or equal. The known limitation this leaves, stated rather than papered over: a device that reconnects within the same second while its previous connection is still open does not displace that connection until its next gossip carries a later second. A device that has proven itself to the hub, below, is registered only to a connection that has too.

```cddl
peer-advert = {
  device: device-id,
  addresses: [* tstr],      ; "host:port" strings
  snapshot-seconds: int,     ; Unix-seconds snapshot time
  identity-key: identity-key,   ; the advertised device's own key; sha256(public-key) MUST equal `device`
  signature: bstr,           ; over the signing input described above, under identity-key
  * tstr => any,
}
gossip-frame = { type: "gossip", peers: [* peer-advert] }

candidate-kind = "host" / "server-reflexive" / "relayed"
wire-candidate = { address: tstr, kind: candidate-kind, priority: uint }   ; address = "ip:port"
candidates-frame = { type: "candidates", candidates: [* wire-candidate] }

sync-punch-frame = { type: "sync-punch", nonce: uint, deadline-unix-ms: uint }
observed-address-frame = { type: "observed-address", address: tstr }
```

Proving a device: an advert says who a device is and not who sent it, so a hub that has to know asks. It sends a connection it accepts one `device-challenge` holding 32 random bytes made for that connection, before any other frame. It MAY send another later if it has lost what it knew of the connection, and then takes answers to that one only. A client answers each with a `device-proof` for its own device, signed over the domain-separation string "wire-mesh/device-proof/v1" followed by one zero byte, the 32 bytes of `nonce`, the 32 bytes of the device-id that `identity-key` hashes to, and the UTF-8 bytes of `hub`. A connection may send a proof for each of several devices whose keys it holds. A transport that authenticates the device at the far end, as mutual TLS does, has proven that device already, and a hub sends no challenge over it.

`hub` is the host of the address the client dialled, in lower case and followed by its port unless that is the one its scheme stands for (443 for `wss`, 80 for `ws`), as the `host` of a URL is. A client MUST take it from the address it really dialled, MUST NOT take it from anything the hub says, and answers no challenge on a connection it accepted. A hub MUST refuse a proof whose `hub` is not a name of its own. This is what keeps a hub from answering another hub's challenge with a proof its own client made. The name leaves out the scheme and the path, so a proof made for one hub holds for any other at the same host and port: a hub MUST be the only one there, or run under the same authority as every other.

From the first proof of a device on, a hub that sends challenges:

1. MUST remember that the device has proven itself, also after it leaves and across a restart. A hub that bounds what it remembers MUST NOT forget a device to make room for another, and what it does when it is at a bound is given below.
2. MUST NOT register the device to a connection that has not proven it, forward its advert from one, or take a `data-have` or `data-entries` for its log from one. A connection that had the device registered without proof loses it, and its pairings with it. This holds for a connection whose state the hub restores, too.
3. MUST serve such a connection for the other devices it speaks for as if the refused advert had not been there. An uplink of the hub's own is excepted from obligation 2 while no connection here has proven the device: it announces the devices of another hub.

Anyone can make keys and prove them, so a hub that remembers a bounded number of devices SHOULD also bound, far lower, how many new ones it remembers from one connection and, where it can tell where a connection comes from, from one source in a given time. A proof of a device it does not remember, because of one of these bounds or because it remembers as many as it can, still holds:

- The obligations above apply to the device for as long as a connection that has proven it lasts. After that the device is served as one that has never proven itself, until it proves itself again.
- A device whose log the hub holds MUST be remembered whatever the bounds are.
- The client is not told. The hub SHOULD report it to its operator, since a device that is not remembered is not protected while it is away.

A client sends its first frames before it has seen the challenge. A hub therefore holds, up to a bound, the frames it would refuse only for want of a proof, and handles them in their order once the proof has come. A frame beyond the bound, or one that has to make room for others, is lost as one sent to a hub that has restarted is, and a client that repeats its adverts and offers recovers.

A device that has never proven itself is served as before, so a client that does not know the challenge keeps working: it passes over the frame, as it does any frame outside its schema. A hub MAY require a proof for every write to a log, and then takes none from such a client. A hub does not send challenges over a transport whose clients end the connection on a frame they do not know. A gateway cannot prove the devices behind it, so a device that has proven itself to a hub is reached there over a connection of its own.

```cddl
device-challenge-frame = { type: "device-challenge", nonce: bstr .size 32 }
device-proof-frame = {
  type: "device-proof",
  hub: tstr,                    ; the host the sender dialled
  identity-key: identity-key,   ; the key of the device it proves
  signature: bstr,              ; over the signing input described above, under identity-key
}
```

Direct paths: two devices paired through a relay may move what they exchange onto a path of their own. Each sends the other one `candidates` and then one `sync-punch`, sealed in their secure channel (secure-channel.md) and carried by the relay: the addresses it might be reached at, and a random nonce made for this attempt. A device that receives the pair with no attempt under way answers with its own pair; one that has already sent its pair does not send another. A device that does not know of direct paths, or does not want one with this peer, sends nothing back, and the relay goes on carrying everything. The nonces are secret to the two devices, so the exchange MUST NOT take place unsealed, and a pair that arrives any other way MUST be ignored. Candidates tell a peer where a device is and have it send packets to where the peer says, so an implementation asks its application which peers may have a path. `deadline-unix-ms` is when the sender gives the attempt up, on its own clock. Clocks differ, so a receiver MUST NOT refuse an attempt because of it.

What opens the path is outside this grammar, and two devices need the same means. The path MUST deliver frames reliably and in order, and MUST protect them as a channel does: mutual TLS 1.3 under the profile of secure-channel.md except for its application protocol, in which each end proves the device the other one arranged the path with. Each end MUST also prove that it knows both nonces, bound to the path, before a frame is accepted from it. UDP hole punching as this repository implements it sends probes from one socket to every candidate, each with an HKDF-SHA256 tag over the nonces, and then runs QUIC on that socket with the proofs, bound to its TLS exporter, at the head of its one stream.

A path carries `path-data-frame`s, which count on in the channel the relay carried and are not wrapped in `relay-data`. A frame is attributed to the device the path authenticated, which is the one the channel did. The `channel-tls-frame`s of a handshake always go through the relay, and a path does not outlive the relay connection it was arranged over. A sender MAY put its next frame on the path as soon as it is open, and from then on sends no frame through the relay while the path lasts. Frames it sent through the relay before may still be on their way, and a channel refuses a frame that arrives after a later one, so a receiver holds the first frame of a path until every frame with a lower counter has arrived or a bounded time has passed. When a path ends, what was on its way is lost, and both sides send through the relay again. The two may notice at different times: a frame that opens after arriving through the relay, when the path has already delivered one, shows that its sender has left the path, and the receiver MUST leave it too.

Relay: when two peers cannot connect directly, a relay carries their traffic as an opaque, unreadable byte pipe. The relay never holds the keys to decrypt what it forwards — relay-data-frame's payload is ciphertext established one layer above the transport (secure-channel.md defines that layer), not something this frame interprets. Who is allowed to use a given relay as a service is deliberately not part of this shape: relay-connect-frame carries no capability-token field, so an operator that wants to gate relay access (rather than run an open relay) enforces it the same way any other behaviour is gated in this schema — an ordinary core/management verb checked before honouring subsequent relay frames on that connection, not a constraint this frame's own fields express.

```cddl
relay-offer-frame   = { type: "relay-offer", addresses: [* tstr] }
```

A relay that is gated this way is asked with `relay-use`, carried by a manage-request-frame whose command verb is `relay:use` (registry/core-capabilities.md), whose scope is `{ kind: "node" }` and whose `token` field holds the capability-token being presented. The relay's obligations:

1. The connection MUST authenticate the device at its far end, as mutual TLS does, and the token's bearer MUST be that device. An advert authenticates nobody: it is signed by the device it names, but anyone who has seen it can send it.
2. The token MUST pass every ordinary verifier obligation of tokens.md, its capability MUST be `relay:use`, its scope MUST cover the scope asked for, and its chain MUST start at the relay's own device, as tokens.md requires of a `node` scope. A token the relay issued itself is a grant, and one delegated from a grant is a ticket. `delegations-remaining` says how many tickets in a row may follow: a ticket for a device whose key is not known yet is borne by a key made for the purpose and permits one more, by which that key hands it on to the device ([`invitations.md`](invitations.md)). A stranger can sign a well-formed `relay:use` token for itself, and only this last check refuses it.
3. Until it has admitted a connection, a relay MUST NOT act on a relay frame from it, register its adverts, send it another device's advert or let another device pair with it.
4. A connection is admitted for as long as its token stays valid. When the token expires or is revoked the relay ends the connection, and with it every pairing it held. A newer token presented on the same connection takes the place of the earlier one.
5. A connection admitted for one device speaks for that device alone, so a relay registers no advert from it that names another. A gateway that fronts devices has a token for none of them.

The answer to a token that is accepted gives, in Unix milliseconds, the earliest expiry along its chain. A refusal is a manage-error, after which the relay closes a connection it had not admitted.

```cddl
$manage-command-params /= relay-use
relay-use = { verb: "relay.use" }
relay-use-ok = { result: "ok", expires: uint, * tstr => any }
```

The device that gave a ticket is seldom the relay's owner, and a device that is refused cannot reach it to say so. So when a relay refuses a token it SHOULD send `relay-refused`, in a manage-request-frame whose command verb is `relay:use`, to each device it is serving that signed a link of that token, other than the device that presented it. `code` is the code of the refusal. A relay MUST NOT send one for a token unless every link's signature verifies, each link is signed by the bearer of the one above it and the first is signed by the relay; otherwise anyone could have a member told of a token it never signed. The notice is lost on a member that is not connected. A receiver MUST take one only from the relay itself, never through a pairing.

```cddl
$manage-command-params /= relay-refused
relay-refused = { verb: "relay.refused", device: device-id, code: tstr }
```

Fronting: a connection may speak for more than one device (a gateway carrying the clients behind it over one uplink to an upstream hub, whose adverts it forwarded so the upstream hub registered each to that connection). `source-device` on a relay-connect names which of those devices is the initiator; absent, the initiator is the device the hub attributes to the connection itself, which is what every non-gateway peer sends. A hub honours it only when the device it names is registered to the sending connection, and ignores the frame otherwise, so a connection can never initiate on behalf of a device it does not front.

```cddl
relay-connect-frame = { type: "relay-connect", target-device: device-id, ? source-device: device-id }
```

Multiplexing: a connection may hold more than one relay pairing at once (a peer fanning a message out to several members of a group, all of whom are only reachable through this same hub). `to-device` names which pairing an outbound payload belongs to, and `from-device` names which pairing an inbound one arrived on -- the same demultiplexing `relay-inbound` already does once per pairing, now carried per frame so it stays unambiguous when a connection holds several. Directional obligations, not something CDDL itself can enforce (the same idiom as coordinator-frame's tiebreak rule above): a peer sets `to-device` and MUST NOT set `from-device`, except a connection fronting several devices (see relay-connect-frame), which sets it to the fronted device the payload comes from; a hub drops such a frame unless that device is registered to the sending connection and holds a pairing with the addressed device. Otherwise a hub overwrites `from-device` with the sending peer's own gossiped device-id on every frame it forwards, and echoes `to-device` unmodified so a fronting receiver can tell which of its devices the frame is for. A connection holding exactly one pairing may omit `to-device` entirely, which is what every pre-multiplexing peer does.

```cddl
relay-data-frame    = { type: "relay-data", payload: bstr, ? to-device: device-id, ? from-device: device-id }
```

`target-device` names which of the receiving connection's own devices the pairing is for. A hub sets it on every relay-inbound it sends, so a connection fronting several devices can tell which of them was paired; a receiver that fronts a single device may ignore it.

```cddl
relay-inbound-frame = { type: "relay-inbound", source-device: device-id, ? target-device: device-id }
```

Coordinator election — a lightweight, gossiped claim to the introduction/ rendezvous role among whichever peers are presently reachable (there is no membership list to scope this to: "the mesh" is the live connected component of the transport graph, nothing more, so this frame is simply gossiped the same way peer-advert already is, and reaches exactly the peers that are reachable). `term` is a monotonically increasing epoch a peer raises when claiming the role; a higher term always supersedes a lower one, and two simultaneous claims at equal terms are broken by lowest device-id — a verifier/receiver obligation, not something CDDL itself can enforce, the same way capability-token delegation's narrowing rule is. This gives the rendezvous role the same crash-recovery property a port-race coordinator already has (any live peer can take over) without relying on OS-level port contention to do the electing.

```cddl
coordinator-frame = { type: "coordinator", term: uint, coordinator: device-id, ? capacity-hint: uint }
```
