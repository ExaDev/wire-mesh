# freshness

How a device knows that it has heard of every removal from a group ([`groups.md`](groups.md)), and how whoever removes a member knows that nobody can go on without hearing of it.

A group's records say who is a member. They cannot say that they are all there are, so a host that is cut off, or that is kept from hearing of a removal, would go on working for someone removed. The group therefore appoints **freshness signers**, by device-id, in its admin chain. There is one, or there are 3f+1 of them, of whom f may be dishonest. They sign short-lived statements that name the last records, and no device does anything on the strength of the group without a current one.

A signer's key signs on one device. The signers and the admins may be the same people.

## What signers sign

```cddl
group-signer-record = {
  payload: bstr,                    ; bstr .cbor group-signer-claims
  signatures: [* group-signer-signature],
}
group-signer-signature = { key: identity-key, signature: bstr }
group-signer-claims = group-statement-claims / group-acknowledgement-claims / group-stop-claims

group-statement-claims = {
  type: "group-freshness-statement",
  group: group-id,
  term: group-record-hash,          ; the record that appointed the signers
  chain: [* group-record-hash],     ; the last record of the admin chain
  entries: [* group-record-hash],   ; the last entry of every admin's log
  issued: uint,                     ; Unix ms
  expires: uint,                    ; Unix ms, after `issued`
}

group-acknowledgement-claims = {
  type: "group-acknowledgement",
  group: group-id,
  term: group-record-hash,
  record: group-record-hash,
}

group-stop-claims = {
  type: "group-signer-stop",
  group: group-id,
  term: group-record-hash,
  replacement: group-record-hash,   ; the record that appoints the new signers
  chain: [* group-record-hash],
  entries: [* group-record-hash],
}
```

A signature is by `key` over the UTF-8 bytes of `"wire-mesh group freshness"` followed by the payload, and its signer is the device whose id is the hash of `key` ([`identity.md`](identity.md)). `signatures` are in strictly ascending order of the signer, and `chain` and `entries` of their bytes. A receiver MUST refuse a record that is longer than 65536 bytes, has more than 64 signatures, has an unknown field or is out of order. Signers who say the same sign the same bytes, so their signatures are gathered in one record.

`term` is the record of the admin chain that appointed the signers: the founding record, or a later one whose `freshness-signers` differ from those of the record before it. A signature counts only among the signers of its `term`. Someone who is a signer both before and after a change is counted separately in each.

## Naming the last records

`chain` names the last record of the admin chain, and both records, or what follows each of them, when two conflict. `entries` names the last entry on every branch of every admin's log, and for a removed admin the `last-entry` that the chain names. What is named stands for every record that its `previous` links lead back to.

A set of heads **covers** a record when it leads back to it, or when the chain it names voids it. That is judged by the chain it names, because a device that holds no later record cannot know of a later voiding. The entries of a removed admin that still count are covered by the chain itself.

Of a log with more than 8 branches a statement names other entries instead, so that no admin can make statements too long to sign: the last of those that its proposer promised, that the statement before named, that the signers started from, or that a signer in office acknowledged. A signer acknowledges entries on at most 8 branches of such a log, and nobody counts more than 8 of one signer. It names no other entry of the log, because the others would not know that it is then bound to it. What it promised while the log had fewer branches, by a statement that others may never have seen, it MUST acknowledge before it proposes. So every signer learns what each of them has to name, and they can still sign the same statement.

A removal on a branch that too few acknowledge stays incomplete, and what ends that is the removal of the admin whose log it is. A receiver does not count the branches: what it refuses would depend on what the signers had seen.

## Statements

A receiver accepts a statement when all of these hold, and otherwise it changes nothing:

1. Its `term` is that of the signers in office, below.
2. 2f+1 of the 3f+1 signers of that term signed it. With one signer, that one did. Signatures by anyone else, and those that do not verify, are passed over. This is checked before anything the statement names is looked for.
3. It has not expired.
4. The receiver holds every record it names, and the `last-entry` of every admin that its chain removes. A receiver that lacks some asks for them, and may be offered the statement again. A statement that names records which do not exist therefore changes nothing.
5. It covers its `term` and every record that a statement accepted before it named. A receiver stores what it accepted, so that a restart does not let an older one in.

A device has a **current** statement while the last to expire of those it accepted has not expired. Without one it MUST take no new work on the strength of the group, renew no lease, and send no work, data, key or key share to a peer it knows through the group. The group's own records are not such data. The same rule binds both sides. When its statement has expired for as long as the grace it gives running jobs, it stops those of the group. What rests on several groups, as under a grant of one to another, needs a current statement of each.

A current statement says nothing of what a member may do, which is the owner's own rule. A grant that an owner made outside any group does not depend on one.

## Settling the admin chain

A record of the admin chain is settled ([`groups.md`](groups.md)) for a receiver that has any of these for it, or for a record that follows it:

- an accepted statement whose `chain` leads back to it and to no rival of it or of a record before it,
- acknowledgements and stops by 2f+1 of the signers in office, counted together, where a stop stands for its `replacement`, or
- a change of the signers in turn that has taken effect with it.

While the receiver holds rivals, the signers in office are those at the record that the rivals follow, so signers that one of the rivals appoints do not decide for it.

A receiver MUST store what is settled. It MUST refuse a statement that does not cover what is settled for it, or that names a rival of that. What named only a record it has done away with, or an entry that a settled record voids, binds nobody any more.

No signer signs for two rivals, below, so while no more than f are dishonest no two receivers settle on different ones by the word of the same signers.

## Signing

A signer MUST sign a statement only when:

1. it is a signer in office and has not stopped,
2. it holds every record the statement names,
3. `issued` is not after the present by its own clock, and `expires` is within the group's freshness window of `issued`,
4. the statement covers every record that the signer ever signed for or acknowledged, and all it started from, below, and
5. it names no rival of a record of the admin chain that the signer signed for or acknowledged, unless the signer then named that rival too.

The last holds for an acknowledgement as well, and there without the exception. A signer that holds two rivals and has signed for neither names both. One that has signed for one of them goes on naming that one alone, until the other is settled for it. If the signers are split so that 2f+1 sign for no side, no statement follows, and the group stops within the window until it is founded again.

The window is a decision of the group, a day unless it chooses otherwise. The signers enforce it, since every accepted statement has an honest one among its signatures. Several signers sign one statement at different moments, so `issued` may be past, which only shortens how long the statement lasts.

A signer that holds a record is not bound to name it until it has signed for it or acknowledged it. One that has heard of an entry before the others can therefore still sign with them.

A signer MUST store what it promises before the signature leaves its device. One that signs from a restored old copy of its store may break a promise, and counts as dishonest.

## Completing a removal

An acknowledgement says that its signer holds the record, and binds the signer as signing a statement that names it would. It brings along the records that `previous` links lead back to.

A removal is an entry that removes a member, or a record of the admin chain that removes an admin or withdraws a grant ([`grants.md`](grants.md)). It is **complete** once 2f+1 signers of one term have acknowledged it. Any 2f+1 that sign a later statement include an honest one of those, so no later statement leaves it out. A host that is cut off from then on takes no new work once the window has passed. Until a removal is complete the window does not bound it, and an implementation MUST show whoever made the removal that it is not. Any other record is completed in the same way.

Both limits stretch by twice the largest error of any signer's or host's clock.

While no more than f of 3f+1 signers are dishonest, none of this fails. With a single signer it holds only if that one is honest. Two or three signers would promise more than they give, so no group can have them.

## Changing the signers

A record of the admin chain that changes `freshness-signers` takes effect for the signers later than for everything else. Until then the signers before it stay in office.

**In turn.** It takes effect once 2f+1 signers in office have stopped for it. A signer that stops signs a `group-stop-claims` that names the last records it holds, everything it promised among them, and after that MUST neither sign statements nor acknowledge anything under that `term`. It stops once in a term. A receiver counts a stop once it holds every record the stop names. Two different stops by one signer for one `term` prove it dishonest. A receiver keeps two and refuses any more, counts that signer as stopped for whichever change waits, and passes over what its stops name. So receivers that hold the same two agree, whichever came first. When the admins change the signers again before a change has taken effect, the later one waits for the earlier.

The new signers are in office for a device once it holds the 2f+1 stops and what they name, but for what is passed over. They MUST start from those: a statement of theirs covers every record that those stops name. A completed removal is in at least one of them, so it stays complete.

**By force.** When the old signers cannot be reached, the record carries `forced-start`: the last entries of the admins' logs that the admins hold, from which the new signers start. It takes effect at once, also over changes that still wait. A device that holds it MUST go by no statement of the signers before it. A device cut off from it can go by the old signers for longer than the window, so an implementation MUST report the change as not holding the window. A removal that the old signers completed stays complete only if `forced-start` leads back to it.

The stops settle the record that changes the signers, so a rival of it that comes later counts for nothing. One that comes before 2f+1 have stopped is a conflict from before the change, which the old signers settle or do not as above.

## Passing it on

Records and what signers sign prove themselves, so any channel may carry them. Two devices that are connected use these commands, in a manage-request-frame ([`management.md`](management.md)) whose command verb is `group:records` and whose scope is `{ kind: "group" }` with the group-id in lowercase hexadecimal as its `path`. The connection MUST authenticate both devices.

```cddl
$manage-command-params /= group-exchange / group-state

group-exchange = {
  verb: "group.exchange",
  group: group-id,
  group-held,
}
group-exchange-ok = {
  result: "ok",
  group-held,
  * tstr => any,
}
group-held = (
  held: [* group-record-hash],      ; which records the sender holds, below
  held-signed: [* bstr .size 32],   ; the SHA-256 of each encoded group-signer-record held, signatures included
  records: [* bstr],                ; each a group-record
  signer-records: [* bstr],         ; each a group-signer-record
  ? certificate: bstr,              ; the sender's device certificate (invitations.md)
  ? grant: bstr,                    ; bstr .cbor grant-credential: by which the sender may see the records of a group it is not in (grants.md)
)

group-state = {
  verb: "group.state",
  group: group-id,
  statement: bstr,                  ; a group-signer-record that holds a statement
  ? certificate: bstr,
}
group-state-ok = { result: "ok", statement: bstr, * tstr => any }
```

**Exchange.** Each message says what its sender holds and carries what the other is then known to lack. `held` stands for every record that `previous` links lead back to from those it names. It names every record held that no other held one follows, the last entries of voided branches too unless they are void for good ([`groups.md`](groups.md)), and SHOULD name some before each, such as those 1, 3, 7 and 15 back and so on, so that a device which lacks the last still finds how far it has the rest. The device that asks SHOULD also name the records that the other sent it in this exchange and that hold. `held` and `held-signed` are in strictly ascending order of their bytes. A device sends the records in an order in which each follows the one it needs, and the entries of an admin before the next record of the admin chain, so that a removal made again arrives before the record that voids the first. It sends signer records once the other lacks no record. A message MUST hold no more than 327680 bytes of records, those of signers included, and no more than 2560 of them, and what is left over goes in the next. A receiver MUST refuse one that holds more without taking any of it.

The device that asks sends no records at first, and goes on until neither side has anything the other lacks and an answer brings no record that holds and did not come before. A record that does not hold MUST NOT keep it going, for anybody can make those without end. A receiver takes what holds and passes over the rest, before it answers. Anybody can send it messages, so it SHOULD look at who is a member, and at what its signer has to do, only when something it holds has changed.

A device that takes something new exchanges at once with every device it is connected to. A removal therefore reaches every device that is connected to it through others.

**Who is shown what.** Passing on records and what signers sign takes no current statement, for a device gets one this way. It is the one exception to the rule under Statements that nothing is sent without. A device MUST show the records only to a device that is, or whose certificate names, a member, an admin or a freshness signer of the group by the records it holds, after it has taken those in the message, or whose `grant` lets it see them ([`grants.md`](grants.md)). To any other it answers with nothing held, and MAY show its own certificate and grant. The device that asks is bound the same way. Until it knows that the other may see the records, by its key or by what it showed before, `held` names only what the other sent in this exchange, and `held-signed` nothing. Someone newly admitted then sends the records that admit them. A device that does not keep the group refuses with `unknown_group`.

**Signers.** A signer that learns of a removal acknowledges it, and one that learns of a change of the signers stops for it, before it answers. It signs a statement only for a device that the group itself names, and not for one that a grant lets see the records. `group-state` asks a signer to sign the statement it carries. The answer is the same statement with that signer's signature, or a refusal with `not_signed`. Whoever gathers signatures MUST check each before it counts it.

## What a removal ends

A removed member's device certificates ([`invitations.md`](invitations.md)) no longer make their devices a member's. With a current statement, a device refuses them as soon as it holds the removal.

What rested on the membership ends with it, by the same records and with nothing further to send:

- A capability-token ([`tokens.md`](tokens.md)) that is honoured on the strength of the group holds only while its bearer, and everyone who passed it on, are members. Who issued the first token of the chain is the receiver's own rule to judge.
- What a grant of another group gave the members of this one ends for the removed member, with all they passed on ([`grants.md`](grants.md)).
- A peer grant that names the group holds only while its issuer is a member or an admin, and while its bearer has not been removed. An invitee whom no admin has answered was never removed, so the grant lets them connect and ask to join. A device without a current statement can still let such a peer connect, since that is how it gets one, but only to pass on the group's records.

None of them says when it was issued, so one that has not expired holds again if whoever was removed is admitted again, or if the removal is voided. A revocation-entry ends a token for good.
