# secure-channel

core/secure-channel: an end-to-end authenticated, encrypted channel between two devices that can only reach each other through a relay. transport.md describes a relay as an opaque, unreadable byte pipe whose `relay-data` payload is "ciphertext established one layer above the transport"; this is that layer. Without it a hub, and anything able to read its traffic, sees every manage-request and manage-response a pairing carries, can alter them (WebRTC signalling included, DTLS fingerprint and all), and a receiver has only the hub's own `from-device` to say who sent a request, which room.md forbids trusting.

A channel lives between exactly two devices and inside one relay pairing, whose traffic a direct path (transport.md) may carry in the relay's place. It is set up by an exchange of `secure-hello-frame`s and then carries every manage-request and manage-response and every core/data (data-have, data-request and data-entries), core/bulk (bulk-data, bulk-ack and bulk-end) and stream (stream-data, stream-ack and stream-end) frame, and the candidates and sync-punch that arrange a direct path, in `secure-data-frame`s. Both travel as the payload of `relay-data-frame`, except `secure-data-frame`s on a direct path. Carrying core/data frames is what lets two devices that reach each other only through a relay replicate logs between themselves; a relay's own mailbox (discovery.md) is addressed directly, never through a channel. The relay sees the two hellos in the clear (an ephemeral public key, a nonce and an identity key, none of which is secret) and everything after as ciphertext.

Handshake. Each side generates a fresh ECDH P-256 key pair and a random 16-byte nonce for every channel, and sends a hello carrying the public key, the nonce, its own identity-key and a signature made with that identity key over

```text
"wire-mesh/secure-hello/v1" 0x00 || ephemeral-key || nonce ||
sender-device || recipient-device
```

where sender-device is the device-id derived from the hello's own identity-key and recipient-device is the hello's `to-device`. Every part has a fixed length, so the concatenation is unambiguous. Binding both device-ids means a hello cannot be replayed to a different recipient or attributed to a different sender, and a relay that substitutes an ephemeral key invalidates the signature. Either side may send first. A side that receives a hello while it has none outstanding for that peer answers with its own; a side that has one outstanding treats the received hello as the answer. Two sides that open at once therefore agree without either one answering the other.

The signature is made with the identity key's own algorithm. For ES256 (alg -7) it is the fixed-length 64-byte r || s, each a 32-byte big-endian integer, and not the ASN.1 DER form. A verifier MUST accept a signature whether its s is in the low or the high half of the group order, since both verify as ECDSA signatures. For EdDSA (alg -8) it is the 64-byte Ed25519 signature.

The ephemeral key is a SEC1 uncompressed P-256 point of exactly 65 bytes, and the grammar says so. A hello whose key is any other length or encoding (a compressed point, say), or is not a point on the curve, is not usable, and the channel MUST be refused. The signature covers whatever bytes the hello carries, so such a hello still verifies as a hello wherever it is decoded; an implementation that checks the size while decoding the frame refuses it there and never reaches verification, and one that does not refuses it when the channel is established. Which stage refuses is not part of the contract; that the channel is refused is.

Key schedule. Let lo and hi be the two device-ids in bytewise order and nonce-lo and nonce-hi the nonces carried by the hellos of the devices those ids name. The shared secret is the 32-byte ECDH result of the two ephemeral keys. Two 32-byte AES-256-GCM keys, one per direction, come from HKDF-SHA256 with that secret as input keying material, nonce-lo || nonce-hi as salt, and

```text
"wire-mesh/secure-channel/v1" 0x00 || lo || hi || label
```

as info, where label is the ASCII string "lo-to-hi" for the key that seals frames sent by lo, and "hi-to-lo" for the one sealing frames sent by hi.

Data. Each direction keeps a counter that starts at 0 and rises by one per frame. A frame's plaintext is the canonical CBOR encoding of one inner Frame. It is sealed with AES-256-GCM under the sender's directional key, with a 96-bit IV of four zero bytes followed by the counter as a big-endian uint64, and associated data

```text
"wire-mesh/secure-data/v1" 0x00 || sender-device || recipient-device ||
counter (big-endian uint64)
```

The counter is an unsigned 64-bit integer. An implementation whose counter type is narrower MUST refuse a frame whose counter it cannot hold exactly, and MUST NOT truncate it. A sender MUST NOT wrap or repeat a counter: it refuses to seal once its next counter would exceed what it can hold exactly, and the channel then sends no more frames. The counter 2^64 - 1 is the last a full width sender uses.

Order of the checks on a received secure-data-frame, which fixes the reason a frame that fails more than one of them is refused for: first its counter (it must be greater than every counter already accepted, else it is replayed, and this is checked before the frame is decrypted, so an altered frame at a counter already passed is replayed); then its authenticity (it must open under the receive key with its own counter as IV and associated data, else it is unauthentic, which includes a ciphertext shorter than the 16-byte tag); then its plaintext (it must be exactly one canonical frame, else it is undecodable). A frame that is replayed or unauthentic leaves the channel's state unchanged. A frame that authenticates counts as received, and its counter is consumed, whether or not its plaintext decodes: the undecodable refusal is the only refusal that consumes a counter. No window is kept, so a counter that jumps ahead is accepted and everything behind it is then replayed. A sender therefore MUST put its frames on the connection in the order of their counters, however many streams and transfers it is sending at once.

Order of the checks on a received hello. The sender's device-id is derived from the hello's identity-key, so no check can refuse a hello for not matching a device-id. The checks are, in order: the hello's `to-device` must be the receiver's own (else wrong_recipient); the identity-key's algorithm must be supported (else unsupported_identity_alg) and the key must be a usable key for it (else invalid_identity_key, for instance the wrong size or not a curve point); the signature must verify (else bad_signature). Two orders are pinned by vectors: the recipient before the identity-key checks (a hello addressed elsewhere with an unsupported algorithm is wrong_recipient), and key usability before the signature (a hello whose key is unusable and whose signature is another key's is invalid_identity_key). A key's algorithm is supported or not whatever else is wrong with it, so that check has no order against key usability to pin. A usable key is as identity.md defines it, so an Ed25519 key that is not a canonical encoding of a point in the prime-order subgroup is invalid_identity_key.

Verifier obligations, none of which the grammar can express:

1. A hello MUST be refused unless its signature verifies under its identity-key over the input above and its `to-device` is the receiver's own device-id. The sender is the device-id that identity-key hashes to (self-certification, as everywhere else), so it is derived and never claimed.
2. The identity a request is attributed to is the one a hello authenticated, never the `from-device` a relay stamps on `relay-data`. That field only says which channel to try.
3. Any frame obligation 5 allows in a channel that arrives as the payload of a `relay-data-frame` without being sealed in a `secure-data-frame` MUST be dropped. There is no plaintext fallback, since one would let a relay strip the protection.
4. A `secure-data-frame` MUST be dropped unless it opens under the channel for that peer and its counter is greater than every counter already accepted from that peer on that channel.
5. Only a manage-request, manage-response, data-have, data-request, data-entries, bulk-data, bulk-ack, bulk-end, stream-data, stream-ack, stream-end, candidates or sync-punch frame may be sealed inside a `secure-data-frame`; anything else MUST be dropped after opening. A core/data frame is attributed to the device the channel authenticated, never to the log its `peer` field names, and a bulk or stream frame acts only on a transfer or stream with that device.
6. Every hello carries an ephemeral key and nonce generated for it and sent in no other hello. At most one channel built from a given ephemeral key is ever confirmed (obligation 8). A channel does not outlive the relay connection it was set up on.
7. A hello MUST be dropped, changing nothing, when its ephemeral key is one the receiver already holds for that peer: that of the current channel, of a replaced channel still opening frames in flight, or of a candidate.
8. A hello received while a channel with its sender exists MUST NOT replace that channel. It yields a candidate channel held beside it. The candidate replaces the channel only once a secure-data frame from that peer opens under it; until then the receiver seals under the existing channel. Afterwards the replaced channel may open frames, never seal them, for at most the receiver's handshake window, and is then discarded. A side with no channel seals under each of its candidates, and the first under which a frame from the peer opens is kept, the others discarded.
9. A side MUST NOT answer a hello while a handshake of its own with that peer is outstanding: such a hello is completed against the outstanding hello. A handshake is outstanding from the sending of its hello until a channel from it is confirmed or the sender's handshake window has passed. The window is the implementation's choice and does not affect interoperation.
10. A hello MUST be dropped unless the device-id its identity-key hashes to equals the `from-device` of the relay-data that carried it. This does not make `from-device` a source of identity (obligation 2): it only stops a hello arriving on a pairing that is not its sender's.

What this achieves: a hello its sender did not just send never replaces a channel, and a side answers a peer at most once per handshake window unless that peer has confirmed the channel built from the earlier answer. Replacing a channel needs the peer, since only the holder of a candidate's ephemeral secret can seal a frame that opens under it. Availability against the relay is not a goal: it can drop or delay any frame.

```cddl
secure-hello-frame = {
  type: "secure-hello",
  "ephemeral-key": bstr .size 65,   ; SEC1 uncompressed P-256 point: 0x04 || X || Y
  nonce: bstr .size 16,
  "identity-key": identity-key,
  "to-device": device-id,
  signature: bstr,                  ; over the hello signing input above, alg per identity-key
}

secure-data-frame = {
  type: "secure-data",
  counter: uint,
  ciphertext: bstr,                 ; AES-256-GCM output: ciphertext followed by the 16-byte tag
}

$frame-variant /= secure-hello-frame
$frame-variant /= secure-data-frame
```
