# secure-channel

core/secure-channel: an end-to-end authenticated, encrypted channel between two devices that can only reach each other through a relay. transport.md describes a relay as an opaque, unreadable byte pipe whose `relay-data` payload is "ciphertext established one layer above the transport"; this is that layer. Without it a hub, and anything able to read its traffic, sees every manage-request and manage-response a pairing carries, can alter them (WebRTC signalling included, DTLS fingerprint and all), and a receiver has only the hub's own `from-device` to say who sent a request, which room.md forbids trusting.

A channel is one TLS 1.3 connection (RFC 8446) between exactly two devices, inside one relay pairing. Its records travel in `channel-tls-frame`s, each the payload of a `relay-data-frame`. Once its handshake is complete it carries every manage-request and manage-response and every core/data (data-have, data-request and data-entries), core/bulk (bulk-data, bulk-ack and bulk-end) and stream (stream-data, stream-ack and stream-end) frame, and the candidates and sync-punch that arrange a direct path (transport.md). Carrying core/data frames is what lets two devices that reach each other only through a relay replicate logs between themselves; a relay's own mailbox (discovery.md) is addressed directly, never through a channel. The relay sees the first message of each side, which hold public keys and random numbers, and everything after as ciphertext. The certificates are among what it cannot read.

TLS profile. A relay can record what it carries and wait for a computer that undoes elliptic curves, so the keys must not rest on those alone:

- The version is TLS 1.3 and the only key exchange is `X25519MLKEM768` (group 0x11EC). Neither side offers or accepts another, so a peer without it is refused and never answered with a weaker one.
- The application protocol (ALPN, RFC 7301) is `wire-mesh-channel/2`. Both sides MUST end a handshake that settled on another one or on none.
- Both sides present a certificate, and each MUST refuse the handshake unless the SHA-256 of the public key in the other's certificate is the device-id it means to have a channel with, the key is one an identity may have (identity.md) and the other side's signature over the handshake verifies under it. Nothing else in a certificate is checked: names, dates and issuer mean nothing here.
- There are no session tickets, no resumption and no early data. Every channel has keys of its own.

Who starts. The device with the lower device-id, in bytewise order, is always the TLS client, so two devices that begin at once make one channel and not two. It chooses 16 random bytes that name the channel, and sends its first message in a `channel-tls-frame` with that name. Every later frame of the channel, from either side, has the same name. The device with the higher device-id asks for a channel with a `channel-invite-frame`, which its peer answers by starting one.

Each `channel-tls-frame` holds the whole records of what TLS has to send at that point, in order. A frame can be lost, since a relay drops what it cannot deliver. A client that has no answer within its window sends the same first message again under the same name, and a server that receives it once more sends its same answer again. A new first message each time would never be answered over a relay slower than the window. The window is the implementation's choice and does not affect interoperation. After the handshake nothing is repeated: a record that is lost, altered or out of place ends the channel, as TLS requires.

Data. Each side counts the frames it sends in a channel, from 0. The TLS plaintext of a frame is that counter as a big-endian uint64, followed by the canonical CBOR encoding of the one frame. The counter is there for direct paths: a path carries frames of the same channel in `path-data-frame`s, with the counter in the open, and it is what tells a receiver whether something sent the other way is still coming. A path has its own TLS (transport.md), and frames on it are not sealed a second time. A sender never repeats a counter.

Ends. A side that gives a channel up says so with the TLS `close_notify` alert. A side whose channel ends, by that or by an error, takes everything in it as over: requests without an answer fail, and streams are cut. The next frame it sends makes a new channel.

Versions. `version` in these frames is that of the channel, and the one described here is 2. Version 1 agreed its keys with P-256 alone, in frames of type `secure-hello` and `secure-data`. A device that receives a frame of another version, those two included, MUST NOT act on it, and answers with a `channel-refusal-frame` that carries the version it does speak, at most once in each window for one peer. It never answers a `channel-refusal-frame`. Whatever waits for a channel with that peer fails, and says which version the peer has. `type` and `version` keep their meaning in every later version, so each can always be told from the others. A device that speaks only version 1 does not know the refusal: it drops it, and its own attempt ends without an answer.

Verifier obligations, none of which the grammar can express:

1. The identity a request is attributed to is the one the channel's TLS authenticated, never the `from-device` a relay stamps on `relay-data`. That field only says which channel to try and which device the other side of a new one has to prove it is.
2. Any frame obligation 3 allows in a channel that arrives as the payload of a `relay-data-frame` without having been in the TLS of a channel MUST be dropped. There is no plaintext fallback, since one would let a relay strip the protection.
3. Only a manage-request, manage-response, data-have, data-request, data-entries, bulk-data, bulk-ack, bulk-end, stream-data, stream-ack, stream-end, candidates or sync-punch frame may be carried in a channel or on a direct path; anything else MUST be dropped. A core/data frame is attributed to the device the channel authenticated, never to the log its `peer` field names, and a bulk or stream frame acts only on a transfer or stream with that device.
4. A frame MUST be dropped when its counter is not greater than every counter already accepted from that peer in that channel, whichever way it came. The plaintext MUST be exactly one frame after the counter, and one that is not is dropped, its counter used.
5. A new channel MUST NOT replace the current one with the same device before its handshake is complete, since a relay can repeat or make up a first message. From then on the replaced channel may open frames that were on their way, never seal them, for at most the receiver's window, and is then discarded.
6. A side answers the first messages and invitations of one peer at most a fixed number of times in each window, since each costs it a key exchange and a relay can send them without end.
7. A channel does not outlive the relay connection it was made on.

What this achieves: nobody but the two devices can read, alter, replay or add a frame, and traffic that somebody recorded stays unreadable to them if they later have a quantum computer that undoes elliptic curves. Availability against the relay is not a goal: it can drop or delay any frame, and can end a channel by altering one.

```cddl
channel-version = uint                  ; 2 for the channel described above
channel-id = bstr .size 16

channel-invite-frame = {
  type: "channel-invite",
  version: channel-version,
}

channel-tls-frame = {
  type: "channel-tls",
  channel: channel-id,
  records: bstr,                        ; whole TLS records
  version: channel-version,
}

channel-refusal-frame = {
  type: "channel-refusal",
  version: channel-version,             ; the one the sender speaks
}

path-data-frame = {
  type: "path-data",
  frame: bstr,                          ; one canonical frame
  channel: channel-id,
  counter: uint,
}

$frame-variant /= channel-invite-frame
$frame-variant /= channel-tls-frame
$frame-variant /= channel-refusal-frame
$frame-variant /= path-data-frame
```
