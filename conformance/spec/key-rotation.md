# key rotation

Keeping, retiring and replacing a key that mints capability tokens. Nothing here needs a server: a token stays verifiable offline, and the one record added is an ordinary revocation entry that anyone may pass on.

## Two holders

The primary holder is wherever the key is used. The second holds the same key as it is, in a recovery copy that normal running never reads: a password manager, an encrypted volume or paper, readable by the key's owner and by no service or agent account. Losing the primary then loses nothing, since the restored key has the same device-id and verifiers change nothing. The two holders must not share a failure: a copy on the primary's own disk or in an account the primary can sign in to is not a second holder.

The copy is one line of text, `wire-mesh-key:1:<ed25519|es256>:<device-id hex>:<secret hex>`, where the secret is the 32 bytes of the Ed25519 seed or the P-256 scalar. It is not encrypted, so whoever reads it holds the key. A reader refuses a copy whose secret does not give the device-id it names. In Rust it is `NodeIdentity::recovery_copy` and `NodeIdentity::from_recovery_copy`, and `wire-mesh-relay backup-key` and `restore-key` do the same for a relay's key with files only their owner can read. Never print the line or put it in a command's arguments or environment.

## Retirement

A key retires itself with a [revocation entry](management.md) whose `token-id` is its own device-id and whose `issuer` is that device (`mint_key_retirement`). A verifier that holds one refuses every link that key signed, and so every chain through one, whenever it was signed. Only the key's own entry counts: no `manage:revoke` authorisation retires another's key. It cannot be undone, so the worst a stolen key or a stolen copy can do with it is stop the key being used.

Entries travel as any revocation does (`revocation-announce`), in any order, and a verifier keeps them with its other revocations. A verifier that cannot read them refuses to decide. A verifier that has not yet been handed the retirement, or that keeps no revocations, still accepts the old key's tokens until they expire, so keep `expires` as short as the deployment bears. A verifier built before this obligation ignores the entry and has to be updated, or has the old issuer removed from what it trusts.

The fixed-binary tokens of hosts (`kernel-vectors.json`) are verified only against the keys a verifier is given, so retiring a key there is removing its entry.

## Rotation

1. Make the new key, and its recovery copy, and put the copy with the second holder.
2. Have each verifier that accepts the old issuer accept the new device-id, the way it was first told of the old one. There is deliberately no record naming a successor: a thief with the old key could sign one.
3. Issue new tokens under the new key.
4. Sign the retirement with the old key, restoring it from the recovery copy if the primary is gone, and hand it to every verifier.
5. Delete the old key and its copy once the retirement has reached the verifiers. Keep the retirement itself.

For a stolen key do step 4 first. If both holders are lost, no retirement can be signed: remove the old issuer at each verifier, and let its tokens expire.

A resource whose owner is part of its name, such as a room named after its owner or a service of the verifying device, belongs to that key, and moving to a new key makes it a new resource.

The drill is `rust/crates/wire-mesh-kernel/tests/key_rotation_drill.rs`, and `retirement.v1.json` pins the verdicts for other implementations.
