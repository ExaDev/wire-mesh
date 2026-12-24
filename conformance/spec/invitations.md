# invitations

A private invitation by which one device makes another a peer, with no directory and no service that both already know.

A **member** is a person or an organisation, known by a key they hold. A member is named by the hash of that key, exactly as a device is ([`identity.md`](identity.md)). Each of a member's devices has a key of its own, so the member's key needs to be on few of them.

## Device certificates

A device certificate says that a device is a member's. It is a capability-token ([`tokens.md`](tokens.md)) whose issuer is the member, whose bearer is the device, whose capability is `member:device` and whose scope is `{ kind: "member" }`. A verifier MUST refuse one that carries `parent` or `authorised-by`, and an issuer sets `delegations-remaining` to 0, so only the member's own key certifies.

A certificate is short-lived, a day unless the member chooses otherwise, and is renewed by issuing another. Every certificate a member issues for one device has the same token-id: the first 16 bytes of the SHA-256 of `"wire-mesh device certificate"`, the member's device-id and the device's device-id, joined without separators. A revocation-entry for that id therefore ends the certificate in use and every one that could follow it, so a revoked device needs a new key to be the member's again. That a certificate holds says whose device it is and nothing about what the device may do.

## Peer grants

A peer grant is one member's word that another may connect. It is a capability-token whose issuer is the member granting, whose bearer is the other member (not one of their devices), whose capability is `peer:connect` and whose scope is `{ kind: "peer" }`, with the group as its `path` when the invitation it came from was for one. It cannot be delegated, by the same two rules as a certificate. Its token-id is the id of the invitation, below, and a renewed grant keeps it.

A device accepts a peer when the connection authenticates the peer's device, that device's certificate holds, and the certificate's issuer bears a grant that this device's own member issued, or is a member this host's rules reach by an introduction ([`introductions.md`](introductions.md)). A grant that names a group gives no membership of it.

## Invitations

```cddl
invitation = {
  version: 1,
  member: device-id,          ; who invites
  device: device-id,          ; the device that redeems the secret
  secret: bstr .size 32,
  expires: uint,              ; Unix ms, by the inviter's clock
  ? group: tstr,              ; the group it is for
  ? own-device: true,         ; it is for a device of the inviter's own
  routes: [+ invitation-route],
}

invitation-route = direct-route / relay-route
direct-route = { address: tstr }
relay-route = { address: tstr, relay: device-id, ticket: bstr }
```

It is sent as the unpadded base64url text of its canonical encoding, over any channel the two people trust with a secret. A reader MUST refuse an unknown field, an unknown version, an invitation with no route and one with both `group` and `own-device`. Its id is the first 16 bytes of the SHA-256 of `"wire-mesh invitation id"` followed by the secret, so it can be stored, shown and put in a grant.

`ticket` is a capability-token for the relay at `address` ([`transport.md`](transport.md)). The device that will use it is not known when it is made, so its bearer is an Ed25519 key anyone holding the secret can derive: the seed is the SHA-256 of `"wire-mesh invitation ticket key"` followed by the secret. The invitee hands the ticket on from that key to its own device, and joins the relay as itself. The relay's grant to the inviter MUST therefore permit two delegations. The ticket SHOULD outlast the secret by a little, so that a secret presented late is refused by the inviter, who learns of it, and not by the relay on the way.

Every ticket that one invitation gives, its own and those in the answers below, SHOULD have the same token-id: the first 16 bytes of the SHA-256 of `"wire-mesh invitation relay ticket"` followed by the invitation's id. One revocation-entry for that id, signed by the inviter's device because that key issued them, then ends them all.

## Redeeming

The invitee connects to `device` by one of the routes and sends `invitation-redeem` in a manage-request-frame whose command verb is `peer:invitation` and whose scope is `{ kind: "peer" }`. The connection MUST authenticate both devices: mutual TLS does when it is direct, and the secure channel ([`secure-channel.md`](secure-channel.md)) does through a relay, which it also keeps from reading the secret. `certificate` is the invitee's device certificate from its own member, and is absent when the invitation is for a device of the inviter's own. The secret is not a permission. What the invitee gets is what the inviter issues in answer.

```cddl
$manage-command-params /= invitation-redeem / invitation-renew
invitation-redeem = { verb: "invitation.redeem", secret: bstr .size 32, ? certificate: bstr }
invitation-renew = { verb: "invitation.renew", ? certificate: bstr }

invitation-ok = {
  result: "ok",
  inviter-certificate: bstr,
  ? grant: bstr,
  ? certificate: bstr,
  routes: [* invitation-route],
  * tstr => any,
}
```

The inviter's obligations:

1. It MUST redeem a secret once. It records which device redeemed it before it issues anything, so that no failure in between lets a second device redeem it.
2. It MUST refuse a secret that no invitation has (`unknown_invitation`), one that expired unredeemed (`invitation_expired`), one another device redeemed (`already_redeemed`) and one it has withdrawn or that is for a group the certificate's member was removed from (`withdrawn`). A refusal for a removal leaves the invitation open. Someone the group has not admitted yet was not removed.
3. It MUST check the certificate against the device the connection authenticated before it redeems the secret, and refuse one that is missing, does not hold or names its own member. A refusal for that reason leaves the invitation open.
4. It SHOULD answer the device that redeemed a secret again if that device asks again, since the first answer may have been lost.
5. It SHOULD show its owner every redemption and every refusal. An invitation that was intercepted is redeemed by whoever has it first, and this is how the owner finds out.

`inviter-certificate` says which member the inviter's device belongs to, and the invitee MUST check that it is the invitation's `member`. `grant` is the peer grant, to the member of the invitee's certificate. `certificate` is the invitee's own, for a device of the inviter's. `routes` are the ways to reach the inviter from then on, with tickets borne by the invitee's device.

## Renewing

A device that was given a grant or a certificate asks for it again with `invitation-renew`, over the same kind of connection, and gets the same answer with later expiries. A grant is renewed for any device certified by the member that bears it. A certificate is renewed for the device it names, which needs only its own key, so a device that was switched off past the end of its certificate is not lost. The inviter refuses a device it gave nothing (`not_invited`) and one whose grant or certificate it has since revoked, or whose member was removed from the group the invitation was for (`withdrawn`).

## Withdrawing

Withdrawing an invitation revokes what it gave: the grant or the certificate, by an entry the inviting member signs, and the relay tickets, by one the inviter's device signs. Withdrawing one that nobody redeemed revokes its own ticket too, which otherwise admits whoever has the secret to the relay until it ends.

A relay refuses a revoked ticket once it holds the entry, and until then admits its bearer for as long as the ticket lasts. A relay of the inviter's own can be told at once. A relay of somebody else's is told by whatever channel the two have. A removal from a group stops new tickets and revokes none: the inviter withdraws the invitation to end those already given.
