# introductions

How a host learns a peer it has had no invitation from or to. It marks a peer, or a group's admins, as an **introducer**: those the introducer vouches for become known, with no more rights than the host set for that introducer. A member and a device are as in [`invitations.md`](invitations.md), a group as in [`groups.md`](groups.md).

## Introductions

A marked peer vouches with an introduction: a capability-token ([`tokens.md`](tokens.md)) whose issuer is the vouching member, whose bearer is the member vouched for, whose capability is `peer:introduce` and whose scope is `{ kind: "peer" }` with no `path`. A verifier MUST refuse one that carries `parent` or `authorised-by`, and an issuer sets `delegations-remaining` to 0. It expires, and revoking its token-id withdraws it: a renewal keeps the id, and an introduction after a withdrawal takes a new one.

A marked group vouches by membership: the members of a group are those [`groups.md`](groups.md) says they are, and no token from one of its admins adds to them.

## Passing on a peer

```cddl
passed-peer = {
  ? vouch: bstr,        ; the introduction, a capability-token; a group's member needs none
  certificate: bstr,    ; the member's device certificate, a capability-token
  advert: bstr,         ; bstr .cbor peer-advert, the device's advert of itself
}
```

Any channel may carry it. A receiver MUST refuse one longer than 32768 bytes or with an unknown field, and MUST check each part against the key it names and never against the sender: the advert is signed by the device it names ([`transport.md`](transport.md)), the certificate is valid for that device, and the introduction is of the certificate's issuer. What else the sender says about a peer counts for nothing, and offers are not passed on: a host hears them from the peer itself.

## What a host keeps

Anyone can make records that prove themselves, so a host MUST bound what it keeps, and MUST NOT let records that count for nothing keep out ones that do. This implementation keeps at most 1024 devices and 1024 introductions, 4 devices of one member and 128 introductions by one, so what one introducer vouches for itself takes at most half the room. A record beyond what one member or introducer may have is refused, unless one of its own has expired or been revoked, and costs nobody else theirs. When a new record finds no room at all, the host drops the expired and revoked ones and then those that count for nothing under its rules: devices of members they do not reach, and introductions by a member who is neither a marked introducer nor reached with a hop to spare. What it holds proved itself when it was taken, so making room checks no signature again, except of a record that someone other than its issuer claims to have revoked. An introducer whose depth a host raises can take more, through those it reaches.

## What a host allows

These are each host's own rules, and nothing a peer sends changes them. They MUST be applied to the records, revocations and groups as they are when the question is asked.

- Being introduced gives only what the host set for introductions by that introducer, and by default nothing: a member or group not marked introduces nobody.
- It never gives more than the introducer holds now: for a peer, the rights the host set for it by name, so one with none introduces with none; for a group, the rights the host set for the group.
- An introduction goes one hop. A host may raise the depth for an introducer, and then a peer reached through another gets no more than that one holds.
- A withdrawn, expired or removed introduction lapses, with everything reached only through it. Rights the host has set for the peer by name stay.
- Rights set by name are the peer's rights, whatever any introducer says.
- A block of a member or a device wins over every record and every other rule. What is blocked is not taken again, and a blocked member introduces nobody.
- Each direction is accepted separately: that one host takes a peer from an introducer says nothing about whether that peer takes the host.

A group introduces nobody while the host does not know its records to be current, which [`freshness.md`](freshness.md) decides. What the host holds about its members stays meanwhile.
