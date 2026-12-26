# identity

Identity — a node's identity is the hash of its own public key, never the certificate that carries it. Hashing the certificate DER (which embeds a serial number and a validity window that change on every reissue, even with an identical key) was a bug found independently in both Cascade and agent-comms; this rule exists to make the correct derivation the only one representable.

An identity has no successor and no recovery in this protocol: a key can be kept by a second holder and can retire itself for good ([`key-rotation.md`](key-rotation.md)), but no record moves what was rooted at one key to another, and identity is bare public-key hashing with no CA, so losing every copy of a device's private key permanently orphans everything rooted at it -- no new tokens or revocations can ever be issued under that identity again, though already-signed tokens stay verifiable until their own expiry (see tokens.md). Adding recovery or succession machinery to the wire protocol itself would be real scope and complexity this deliberately minimal identity layer doesn't take on. The mitigation that already exists with no protocol change needed: mint a scoped, long-lived capability token delegating recovery-relevant authority to a separate, offline-stored backup identity ahead of time, before it's ever needed -- ordinary delegation (tokens.md), used as an operational pattern rather than a protocol feature, the same way an offline root-CA backup key is operational practice, not something X.509 itself specifies.

Usable keys. The device-id is the hash of the key's bytes, so a key is accepted only in its one canonical encoding, and a verifier refuses a key that is not usable before it looks at any signature made under it. For ES256 (-7) the bytes are the 65-byte SEC1 uncompressed point (0x04 || X || Y) of a point on P-256; a compressed or compact encoding of the same point, a point not on the curve and the point at infinity are refused. For EdDSA (-8) the bytes are 32 bytes that are the canonical encoding (the y coordinate below 2^255 - 19) of a point on the curve that is in the prime-order subgroup: a point of small order (the eight points of the torsion subgroup, the identity element among them) and a point with a torsion component are refused.

An Ed25519 signature is 64 bytes, R || S. A verifier refuses it when S is not below the group order, when R is not a canonical encoding, or when R is a point of small order, and otherwise accepts it exactly when the cofactorless equation [S]B = R + [k]A holds, with the two sides compared as encodings and k the SHA-512 of R || A || message reduced modulo the group order. These rules are pinned by vectors, so an implementation whose crypto library verifies differently on any of them fails the conformance vectors.

```cddl
identity-key = {
  alg: int,          ; COSE algorithm identifier (RFC 9053), e.g. -7 ES256, -8 EdDSA
  public-key: bstr,   ; raw public-key bytes in alg's own canonical encoding
}

device-id = bstr .size 32   ; SHA-256(identity-key.public-key) — never sha256(certificate DER)

peer-identity = {
  device-id: device-id,
  identity-key: identity-key,
  ? certificate: bstr,   ; optional X.509 DER, present only if the transport binding uses TLS; device-id is always derived from identity-key, regardless of whether a certificate is present
}
```
