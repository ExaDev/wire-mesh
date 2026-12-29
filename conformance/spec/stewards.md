# stewards

How devices look after a job while whoever submitted it is away: which host has the job, what is kept of its work, and who may open its data.

A job runs on one host at a time, by a **lease** that the host has to renew. Whoever submits the job either grants leases itself or names **stewards**, who do. There are 3f+1 stewards, of whom f may be dishonest or away, and 2f+1 decide. With four that is one and three. The number of them that it takes never changes: a steward that is removed is ignored, and the others still need 2f+1.

## Terms

```cddl
steward-terms = {
  type: "steward-terms",
  job: bstr .size 32,          ; names the job, usually the hash of its signed record
  epoch: uint,                 ; counted from 1
  stewards: [* device-id],     ; in strictly ascending order of their bytes
  lease: uint,                 ; ms
}
steward-terms-hash = bstr .size 32   ; SHA-256 of the steward-terms
```

There are 4 to 64 stewards, and one more than a multiple of three. A lease is at most 30 days. Everything that a steward signs names the terms by their hash, so it counts for no other job, epoch or set of stewards. Terms never change. Other stewards, or other leases, are a new epoch.

## The order

The stewards agree on one order of entries, each at a **height** counted from 0.

```cddl
steward-entry = steward-lease / steward-ended / steward-checkpoint / steward-result / steward-handover
steward-lease = { type: "lease", number: uint, holder: device-id }
steward-ended = { type: "ended", number: uint }
steward-checkpoint = { type: "checkpoint", number: uint, content: bstr .size 32 }
steward-result = { type: "result", number: uint, content: bstr .size 32 }
steward-handover = { type: "handover", authority: bstr .size 32 }
```

- A `lease` says that the host `holder` has the job. Its `number` is one more than that of the lease before it, and the first is 1. The holder is none of the stewards.
- An `ended` ends the last lease before its time, as when its holder is removed from a group or its device revoked.
- A `checkpoint` or a `result` records what the job made, by the name of its content. Its `number` is that of the last lease, which no `ended` has ended. So a host whose lease was replaced can record nothing more, however late its word arrives. One `content` is a checkpoint of one lease once.
- After a `result` there is no entry.
- A `handover` names who decides from then on. It is the last entry.

A steward MUST NOT vote for an entry that cannot come next by these rules, or that it knows to be wrong: a host that may not have the job, or content that is not stored where the job says or did not come from the host with the lease.

## Agreeing

The method is Tendermint, as algorithm 1 of [The latest gossip on BFT consensus](https://arxiv.org/abs/1807.04938) has it, with one instance for each height. The steward whose turn it is in a round of a height is the one at the place `(height + round) mod n` of the terms' list.

```cddl
steward-word = steward-signed / steward-decided / steward-ask
steward-signed = {
  type: "steward-signed",
  payload: bstr,               ; bstr .cbor steward-claims
  key: identity-key,
  signature: bstr,
}
steward-claims = steward-proposal / steward-vote
steward-proposal = {
  type: "steward-proposal",
  terms: steward-terms-hash,
  height: uint,
  round: uint,
  entry: steward-entry,
  ? valid-round: uint,         ; when 2f+1 voted for the entry in that earlier round
}
steward-vote = {
  type: "steward-vote",
  terms: steward-terms-hash,
  height: uint,
  round: uint,
  phase: "prevote" / "precommit" / "agreed",
  ? entry: steward-entry,      ; absent, a vote for none
}
steward-decided = {
  type: "steward-decided",
  height: uint,
  entry: steward-entry,
  votes: [* steward-signed],
}
steward-ask = { type: "steward-ask", from: uint }
```

A signature is by `key` over the UTF-8 bytes of `"wire-mesh job stewards"` followed by the payload, and its signer is the device whose id is the hash of `key` ([`identity.md`](identity.md)). A receiver MUST refuse a word that is longer than 65536 bytes or has an unknown field, and passes over one whose signature does not verify, whose terms are others or whose signer is no steward or was removed. Of two votes by one steward in one phase of one round, only the first that a receiver has counts.

Three things differ from the paper, and none touches what its proof of safety rests on. A vote holds the entry and not its hash, so a steward needs no proposal to know what was voted for. A steward that has nothing to propose lets its turn pass, so nothing is said while nothing is wanted. A steward that would not have what is proposed SHOULD wait as long as it waits for a proposal before it votes for nothing, since it may only be later than others to see what the entry rests on; one that is locked on another entry need not.

A steward MUST store what it signs, with the round, the step and the entry it is locked on, before the signature leaves its device. One that signs from a restored old copy of its store may vote against itself, and counts as dishonest.

**Hearing of it later.** `steward-ask` asks for the entries agreed from a height on. A steward that starts anew SHOULD ask, and so SHOULD one that a host asks for a grant of a lease it does not know, because a job may need its word while another steward is away. The answer is a `steward-decided` for each, with the answerer's own vote in the phase `agreed`, at round 0. A receiver takes an entry as agreed on either of these:

1. 2f+1 stewards that were not removed voted for it in the phase `precommit` of one round, or
2. f+1 stewards that were not removed voted for it in the phase `agreed`, since one of them is honest.

The second is needed when some of the first votes were of a steward removed since.

## Leases

A host has the lease only while it has a grant, for which it asks each steward itself.

```cddl
steward-grant = {
  payload: bstr,               ; bstr .cbor steward-grant-claims
  signatures: [* steward-grant-signature],
}
steward-grant-signature = { key: identity-key, signature: bstr }
steward-grant-claims = {
  type: "steward-grant",
  terms: steward-terms-hash,
  number: uint,
  holder: device-id,
  question: bstr .size 32,     ; the host's own, new each time
  ? carries: bstr .size 32,    ; names what else the grant gives
}
```

The signatures are as above, and in strictly ascending order of the signer. The host MUST take from each steward's answer that steward's own signature alone, since a dishonest one could put worthless signatures under the names of others in it. A grant holds when 2f+1 stewards that were not removed signed just what the host asked. The host counts the lease from the moment before it sent the question, never from when the answers came, on a clock that goes on while it sleeps, and MUST stop the job when it is over. So a signature that somebody held back gives nobody more time.

`carries` is the hash of something that the stewards give along with the lease, such as access to the job's checkpoints. Every steward has to sign the same.

A steward signs a grant only when:

1. the last lease of the order is the one asked for, and nothing has ended it,
2. it has voted at the present height, in any phase, for no `lease` and no `handover`, and
3. the holder may have the job, as far as it knows.

After signing one it MUST wait the lease and a margin before it votes for another `lease`. The margin is a hundredth of the lease and at least ten seconds, for clocks that run at different rates. It waits as long after a `lease` was agreed, and after it starts anew, since it may not know then when it last signed. Any 2f+1 that vote for a new lease and any 2f+1 that signed the last grant share an honest steward, which had waited and signs no more. So no two hosts that keep to their leases have the job at once, whatever f stewards do.

**A change of authority.** Whoever voted for a `handover` signs no more grants. The new authority starts from the agreed order. It MUST NOT grant a lease until the old one's length and margin have passed since it learned of the handover.

## The key

The data of a job is sealed with a key of its own. The submitter makes a random scalar, seals the job's key with it, and splits the scalar among the stewards with the secret sharing of [`threshold.md`](threshold.md), so that 2f+1 parts give it back.

```cddl
steward-sealed-key = {
  terms: steward-terms-hash,
  sealed: bstr,                ; the key by AES-256-GCM, with a nonce of zeros and `terms` as its associated data
  commitment: bstr,            ; Feldman's commitments to the polynomial
}
```

The sealing key is HKDF-SHA-256 of the scalar, with `terms` as the salt and `"wire-mesh job stewards key"` as the info. It seals one thing once, so the nonce can be fixed. The part of a steward is the polynomial's value at the FROST identifier of its device-id.

Everyone may have the sealed key. A steward checks its part against the commitments when it gets it, and tells the submitter that it holds one. It gives the part to the host with the lease, over a channel that only the two can read, under the same three conditions as a grant. The host passes over a part that does not fit the commitments. Fewer than 2f+1 parts tell nothing about the key, but **2f+1 stewards together can open it**, so a job names only stewards that may read its data. A host that had the key is assumed to keep it.
