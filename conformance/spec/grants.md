# grants

How a group ([`groups.md`](groups.md)) lets another group, or someone who is in none, do something at its members' hosts. One mechanism serves a friend, another site and another organisation. A grant never decides alone: the owner of each host has the last word.

## A grant

```cddl
group-grant = {
  type: "group-grant",
  group: group-id,                 ; who grants it
  nonce: bstr .size 16,
  bearer: device-id / group-id,    ; the member or the group it is granted to
  capability: capability-verb,
  scope: capability-scope,         ; the ceiling
  delegations-remaining: uint,     ; the depth
  expires: uint,                   ; Unix ms
  ? parent: bstr,                  ; bstr .cbor grant-credential: what the group passes on
}

grant-credential = group-grant / capability-token
```

A grant carries no signature. It is made by a record of the admin chain whose `grants` name the SHA-256 of its encoding, which takes the signatures of M admins, and it is **in force** while the record that holds names it. A record that leaves it out withdraws it. When two records conflict, a grant is in force only if every record held after the last one without a rival names it too, so that a rival cannot bring back what was withdrawn.

`scope` is the widest in which anyone may use the grant, and `delegations-remaining` is how many times it may be passed on. What one bearer may use in a period is a rule of the host's owner and not part of a grant. A grant is renewed by another one with a later expiry. The two can be in force together, so that what was passed on under the first goes on until it ends. `nonce` is random, so that granting again what was withdrawn does not bring back what was passed on under it.

An admin MUST NOT sign a record that names a grant which the record before does not, unless it has the grant and has checked that the grant is of this group and, when it has a `parent`, that it narrows that and that the group bears it. The hash alone tells an admin nothing.

A receiver MUST refuse a grant that is longer than 32768 bytes with all it holds, or has an unknown field.

## Passing it on

A member who bears a grant, or belongs to a group that bears it, passes it on with a capability-token ([`tokens.md`](tokens.md)) whose `parent` is the grant. The token's `bearer` is a member or a group, whose group-id stands where a device-id would. Whoever bears that token passes it on in the same way. A group passes on what it bears with a grant of its own that has a `parent`.

A token can also be the first of a chain, by which one person grants something of their own to a group.

A verifier that keeps no groups refuses all of these, because the `parent` is no token, or its bearer is not the issuer of the next. So a token that a member made to pass on a grant is never taken for that member's own word on what is theirs.

## Judging it

A host is shown a credential by a member whose device its connection authenticated ([`invitations.md`](invitations.md)). It allows what is asked for only when all of these hold:

1. Each token in the chain holds by itself: its signature, its times, its conditions and its revocation, by the rules of [`tokens.md`](tokens.md). None has `authorised-by`.
2. Each grant in the chain is in force and has not expired.
3. Each link narrows its `parent`: the same `capability`, a `scope` within the parent's, an `expires` no later, and fewer `delegations-remaining` when the parent has a number of them.
4. Whoever shows the credential, and whoever made each link that has a `parent`, had it to use or pass on: they are the `bearer`, or a member of the group that is. An admin is a member only if admitted.
5. The host has a current statement ([`freshness.md`](freshness.md)) of every group that made a grant in the chain or that somebody acted as a member of. One of them is not enough.
6. What is asked for has the `capability` and is within the `scope` of the last link.
7. The owner's own rules allow it on the word of whoever made the first link, and block neither the member who shows it, nor the device they show it from, nor any who passed it on. By default they allow nothing.

A removal from any of those groups therefore ends what the removed member held and what they passed on, at every host that hears of it, and at one that is cut off when the window has passed. So does a withdrawal, which is completed as a removal is.

The answer is good until the first of the statements, grants and tokens ends. The host asks again for each new piece of work and each renewal. A requester sends nothing to a host that it reaches through a group without a current statement of that group.

## Seeing another group's records

A host that is to judge another group's members needs that group's records and statements, and a requester needs those of the host's group. A group lets another see its own with a grant of the capability `group:records` whose scope is `{ kind: "group" }` with its own group-id as the `path`. [`freshness.md`](freshness.md) says how a device shows such a grant. Each group makes its own, so being granted something by a group opens nobody's records to it.

For this alone, the members, admins and signers of the bearing group all count as its members in rule 4, and rule 5 does not apply, because a device without a statement gets one this way. The founding record names admins, so once two groups have given each other their founding records and grants, their admins' devices can bring each other the rest.

A group that withdraws such a grant stops showing its records, so the other group's hosts stop relying on it when their statement of it ends.
