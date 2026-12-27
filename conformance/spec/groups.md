# groups

Groups of members with no coordinator. Every host works out who is a member from signed records that anyone may pass on.

A group has two kinds of record, kept apart so that everyday changes cannot conflict. The **admin chain** says who the admins are and how many of them each change takes. Each admin also keeps a **log** of their own, of the members they admit and remove. A **member** is a person or an organisation, known by a key as in [`invitations.md`](invitations.md), and so is an admin. An admin is a member only if admitted like anyone else.

This is not the `group` scope of a capability-token ([`tokens.md`](tokens.md)), which stands for one owner's devices, nor the `group:member` capability over it, nor the shared key of a `core/room` ([`room.md`](room.md)). No token makes anyone a member of a group described here.

## Records

```cddl
group-record = {
  payload: bstr,                    ; bstr .cbor group-claims
  signatures: [* group-signature],
}
group-signature = { signer: device-id, signature: bstr }
group-claims = group-admin-claims / group-entry-claims

group-id = bstr .size 32            ; the group-record-hash of the group's founding record
group-record-hash = bstr .size 32   ; SHA-256 of a record's payload
```

A signature is by the signer's key ([`identity.md`](identity.md)) over the UTF-8 bytes of `"wire-mesh group record"` followed by the payload. The hash leaves signatures out, so a record is the same record whichever admins signed it, and a holder adds the valid signatures of another copy to its own.

Every list in a record that stands for a set MUST be in strictly ascending order: `signatures` by signer, `admins` by the hash of the key, `removed` by admin, and the others by their bytes. A set therefore has one encoding, and admins who agree on it sign the same bytes. A receiver MUST refuse a record that is longer than 65536 bytes, has more than 64 signatures, has an unknown field or is out of order.

A record proves itself, so any channel may carry it: a device can put each record it takes in its own `core/data` log ([`data-domain.md`](data-domain.md)) as one entry. A copy of an admin's log MUST NOT be kept as a `core/data` log of that admin, because such a log holds one entry at each number and would lose the other branch of a forked one.

## The admin chain

```cddl
group-admin-claims = {
  type: "group-admin-record",
  ? nonce: bstr .size 16,           ; in the founding record, and only there
  ? group: group-id,                ; in every other
  number: uint,                     ; 0 in the founding record
  ? previous: group-record-hash,    ; in every other
  admins: [* identity-key],
  admin-threshold: uint,            ; M
  member-threshold: uint,           ; K
  freshness-signers: [* device-id],
  grants: [* bstr .size 32],        ; the SHA-256 of each group-grant in force (grants.md)
  ? fair-order: group-fair-order,   ; what waiting requests are ordered by (receipts.md)
  removed: [* removed-admin],
  ? forced-start: [* group-record-hash], ; when it replaces freshness signers who cannot be reached (freshness.md)
}
removed-admin = {
  admin: device-id,
  ? last-entry: group-record-hash,  ; absent when no entry of their log counts
}
```

Each record states in full what holds from then on. A receiver MUST refuse one that breaks a rule here:

1. A group has 1 to 64 admins, with usable keys. With N of them, M is more than half of N and less than N when N is at least 3, and equal to N otherwise. Any two sets of M then share an admin, and with three or more one lost key can be replaced.
2. K is from 1 to N.
3. There is one freshness signer, or 3f+1 of them up to 64. [`freshness.md`](freshness.md) says what they do and when a change of them takes effect. `forced-start` is only in a record that changes them.
4. The founding record is signed by M of its own admins, and any other by M of the admins of the record it follows, with that record's M. Signatures by anyone else, and those that do not verify, are passed over. A proposal that too few have signed is not a record.
5. `number` is one more than that of the record it follows.
6. `removed` names exactly the admins of that record who are not admins any more. The key of a removed admin is never an admin again.

[`grants.md`](grants.md) says what a grant is. It is withdrawn by a record that leaves it out.

**Settled records.** A record is **settled** for a host once the group's freshness signers have signed for it or for one that follows it, in the way that [`freshness.md`](freshness.md) says, and so is every record before it. The founding record is settled from the start. A host MUST NOT follow a rival of a settled record, which is another record that follows the same one, nor anything that follows a rival. It refuses them, names the admins who signed both, and does away with those it held. So a removed admin cannot undo their removal by signing, with the key they had, a rival of what came before it.

**Conflict.** Two records that follow the same one, each with its M signatures and neither of them settled, are a conflict. A host MUST keep following the last record that has no such rival, name the admins who signed both, and take no new member. When one of the two is settled the conflict is over, and the host goes on with that one and whoever is a member by it. Otherwise the group has ended. No record says when a host learned of the conflict, so the host keeps the members it had at that moment, across restarts too, and drops whoever the records it follows no longer make one. The group has to be founded again.

An admin MUST NOT sign two different records with one `number`, and MUST store which one they sign before the signature leaves their device. An admin signs only a record whose `last-entry` values and `forced-start` entries they hold, and whose new grants they have read.

## Admins' logs

```cddl
group-entry-claims = {
  type: "group-member-entry",
  group: group-id,
  admin: device-id,                 ; whose log it is in, who signs it
  number: uint,                     ; 0 for the first
  ? previous: group-record-hash,    ; absent only in the first
  member: device-id,
  action: "admit" / "remove",
  ? removals: [* group-record-hash], ; with "admit" and only then: every removal of the member that the admin has seen
}
```

A receiver MUST refuse an entry that its admin did not sign, whose admin is in no record of the admin chain it holds, or that is not the next after `previous` in the same admin's log. One whose `previous` is not held can be offered again once it is.

Which entries count depends on the record of the admin chain that holds:

1. Every entry of an admin counts, on every branch if the log is forked.
2. Of a removed admin's log, the entry named as `last-entry` counts, with those before it that its `previous` links lead to. Every other entry is void, a removal included. The remaining admins SHOULD therefore remove again, before they sign, whoever such a removal kept out, and a host that receives several records SHOULD take them all before it answers who is a member.
3. A host that does not hold the `last-entry` cannot tell which entries are void. Until it does, that log's removals count and its admissions do not, and it SHOULD ask for the entry.

A void entry can count again only while the record that voids it can still lose to a rival. Once the removal of an admin is settled and the host holds the `last-entry`, if there is one, the host MUST refuse further void entries of that admin and SHOULD NOT pass on those it holds. So the log of a removed admin stops growing. One exception keeps a change of the freshness signers from waiting for ever: while the host lacks something that a `forced-start` names, or a stop for a change of the signers that still waits ([`freshness.md`](freshness.md)), it takes void entries, and it passes on those that such a record or its current statement names, with those before them. Until an admin is removed nothing bounds their log, so an implementation SHOULD show the other admins one that is forked or grows without reason.

An admission counts only if it names every counting removal of its member. A **member** is someone with counting admissions by K different admins, where K is the one that holds now, also for admissions made before it did. So a removal wins over an admission made at the same time, one admin can remove anyone, and someone removed returns only when K admins have each seen every removal of them.

An admin with two entries at one number has cheated or lost the key. A host SHOULD tell its owner, so that the other admins remove that admin. An admin's key therefore signs on one device, which stores each entry before it sends it.

Records do not say that they are all there are. [`freshness.md`](freshness.md) adds that, and no work passes between members without it.

These rules make membership a function of the records held and of which are settled. Hosts for which both are the same agree, whatever order anything arrived in, except about who was admitted around the time of a conflict.

## Joining

An invitation into a group ([`invitations.md`](invitations.md)) has as its `group` the group-id in lowercase hexadecimal. Redeeming it gives a peer grant and no membership. The grant is the request to join: it proves who was invited, by whom and into which group. An admin who is shown it MUST check that it holds, that it names this group, and that its issuer is a member or an admin, and answers it by admitting its bearer or not at all. A grant from before its bearer was removed still asks. An implementation MUST therefore show the admin every removal of the bearer that counts, and MUST NOT name one in an admission that the admin did not confirm.

A device that joins has settled nothing yet. Whoever holds the keys of former admins can show it a rival line of the admin chain, and it settles that one if those admins were the freshness signers too or the line replaces the signers by force. The records do not say which line is the group's. The device therefore SHOULD take the records from whoever invited it before it takes them from anyone else. The same holds for a device that kept the group but has settled nothing since the record that the lines part from. One that settled on the wrong line has to be given the group again.
