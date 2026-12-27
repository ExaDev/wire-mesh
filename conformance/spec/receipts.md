# receipts

How two members keep account of what each used of the other's devices, with nobody between them. A balance is a record of what was borrowed and lent. It is no money, and nothing here buys, spends or transfers anything.

A device that asks for work signs a **request**, which says the most the work may use. The device that did the work, the **host**, signs a **receipt** of the raw facts, and the requester signs the same receipt. A member and a device certificate are as in [`invitations.md`](invitations.md).

## What was used

```cddl
usage = model-usage / hardware-usage / storage-usage
model-usage = {
  kind: "model",
  model: usage-name,        ; tells the model from every other one, its precision included
  input-tokens: uint,       ; read, and not taken from a cache
  cached-tokens: uint,      ; taken from a cache
  output-tokens: uint,
}
hardware-usage = {
  kind: "hardware",
  hardware: usage-name,     ; tells this kind of hardware from every other one
  milliseconds: uint,       ; how long it was held; two pieces held at once count twice
}
storage-usage = {
  kind: "storage",
  bytes: uint,
  milliseconds: uint,       ; for how long they were kept
}
usage-name = tstr            ; 1 to 256 bytes
```

These are what a host measured, and never a price, a weight or a score. Each is counted in **units** of its own: the input, cached and output tokens of one model, the milliseconds of one kind of hardware, and byte-milliseconds, which are the product of the two numbers of `storage-usage`. Amounts in two units are never added together.

A list of usage holds 1 to 16 of them, in strictly ascending order of `kind` and then of the name, each compared by its bytes, so no two are about one thing. A name has no control character. A receiver MUST refuse any other list, and any number above 2^53 - 1.

## Requests and receipts

```cddl
usage-request = {
  payload: bstr,                    ; bstr .cbor usage-request-claims
  signature: bstr,
}
usage-request-claims = {
  type: "usage-request",
  nonce: bstr .size 16,             ; random, so that asking for the same again is another request
  requester: identity-key,          ; of the device that asks, which signs
  ? requester-certificate: bstr,    ; a capability-token: whose device that is
  host: device-id,                  ; the one device that is asked
  limits: [* usage],                ; the most the work may use
  issued: uint,                     ; Unix ms
  expires: uint,                    ; Unix ms, after `issued`: the work may not start later
}

usage-receipt = {
  payload: bstr,                    ; bstr .cbor usage-receipt-claims
  host-signature: bstr,
  ? requester-signature: bstr,      ; absent while the receipt is disputed
}
usage-receipt-claims = {
  type: "usage-receipt",
  request: bstr,                    ; bstr .cbor usage-request, as it was signed
  host: identity-key,               ; of the device that did the work
  ? host-certificate: bstr,         ; a capability-token: whose device that is
  started: uint,                    ; Unix ms, no later than the request's `expires`
  ended: uint,                      ; Unix ms, no earlier than `started`
  used: [* usage],                  ; as measured, whatever the request allows
  ? evidence-only: true,            ; the host lends nothing by it
}
```

A signature on a request covers the bytes `wire-mesh usage request` and then the payload. Both signatures on a receipt cover the bytes `wire-mesh usage receipt` and then its payload. A request or a receipt is named by the SHA-256 of its payload, which leaves the signatures out, so a receipt is the same one before and after the requester signs. A receiver MUST refuse a request longer than 16384 bytes and a receipt longer than 32768.

A receipt **holds** when all of these do. None depends on who checks it, when, or what else they know.

1. The request in it is signed by its `requester`, and asks the device whose key is the receipt's `host`.
2. `host-signature` is by `host`, and `requester-signature`, if it is there, by the `requester` of the request.
3. The work did not start after the request expired.
4. A certificate in the request is valid for the requester at the request's `expires`, and one in the receipt for the host at its `ended`. The requester chooses what `issued` says, so by that time a device whose certificate has lapsed could still ask in its member's name.

It is then between two members: those whom the certificates name, and for a device without one the device itself. Revocations are not looked up for a receipt. They are not dated, and two holders of one receipt may know of different ones.

## Before the work

A host MUST refuse a request that asks another device, that has expired by its own clock, whose signature or certificate does not hold, whose certificate has been revoked, or for which it has already started work. Whether it works for that member, and how far ahead it lets them get, is its owner's own rule. The host SHOULD stop the work at the limits, because it gets no credit for more.

## Balances

A balance is between two members, in each unit by itself: what the devices of each did for the other, and how much of that is disputed.

1. At most one receipt counts for a request. One that is `evidence-only` counts before any that is not, then one that both signed before one that only the host did, and then the one with the lower hash.
2. Every number in it counts up to the one in the request's `limits`, and what `limits` does not name counts for nothing. For storage each of the two numbers is limited, and then they are multiplied. This holds for a receipt both signed as well.
3. A receipt that only the host signed counts, and what it counts for is **disputed**.
4. A receipt between two devices of one member counts for nothing.
5. An `evidence-only` receipt counts for nothing, so it also keeps every other receipt for its request from counting.

A host marks its receipts `evidence-only` when it may lend nothing, as one whose hardware was paid for on terms that forbid it to earn by it. The mark is under the host's signature, so nobody can add it or take it off, and rule 1 keeps the host from claiming the work after all. The receipt still says what was used and is settled like any other. What the host's member uses of others is not marked and counts.

A balance therefore follows from the set of receipts held and from nothing else. It does not fade with time, and no limit on what a member may owe keeps a receipt out of it: a rule of that kind would leave two members with different balances. A host that lost a receipt, or a member whose devices do not all hold the same ones, gets the same balance by taking the receipts that it lacks from anyone.

## Serving the least served first

Members of a group ([`groups.md`](groups.md)) can choose to show each other their receipts, so that each host serves first whoever the group has served least. No unit can be compared with another without saying what each is worth, so the group agrees on that in a record of its admin chain. A host goes by the record that holds. Without a `fair-order` in it the group has no such order.

```cddl
group-fair-order = {
  window: uint,             ; milliseconds: for how long work counts after it ended
  rates: [* unit-rate],
}
unit-rate = {
  unit: "input-tokens" / "cached-tokens" / "output-tokens" / "hardware-milliseconds" / "byte-milliseconds",
  ? of: usage-name,         ; the model or the hardware; absent for byte-milliseconds, and only then
  points: uint,             ; what every `per` of the unit makes
  per: uint,
}
```

There are 1 to 256 rates, in strictly ascending order of `unit` and then of `of`, each compared by its bytes. No number is 0. A receiver MUST refuse a record that breaks this.

A host adds up the **points** of what each member used. An amount in one unit makes `amount * points / per`, rounded down, for the sum of that unit in one receipt, and a unit without a rate makes none. These receipts count, whoever they are between:

1. The receipt holds, and its two members are not the same one.
2. The member whose device did the work is a member of the group. Someone outside it cannot say what a member used.
3. The work ended no longer ago than `window`.
4. It is the one that counts for its request, by the rules of a balance.

Points order the requests that wait at a host and are nothing else. No balance is kept in them, nobody owes them, and what a member did for others takes none away. Hosts hold different receipts for as long as these take to spread, so two hosts can order the same requests differently. Members who sign receipts for work that was never done can move each other's place, which a group that keeps this order accepts.

A receipt proves itself, so a host takes one from anyone. It shows which member used what and when, so a host MUST NOT show it to any but members of the group, and only when its owner chose to. It SHOULD forget the receipts of work that ended longer ago than `window`.

## Settling a receipt

The host puts the receipt it signed into its own balance, and offers it to the requester in a manage-request-frame ([`management.md`](management.md)) whose command verb is `usage:receipt` and whose scope is `{ kind: "node" }`. The connection MUST authenticate both devices.

```cddl
$manage-command-params /= usage-receipt-offer
usage-receipt-offer = {
  verb: "usage.receipt",
  receipt: bstr,            ; bstr .cbor usage-receipt
}
usage-receipt-ok = {
  result: "ok",
  receipt: bstr,            ; the one that now counts for the request
  * tstr => any,
}
```

The requester MUST refuse an offer from any other device than the receipt's host (`not_the_host`), of a receipt for a request it did not make (`not_the_requester`), and of one that does not hold (`refused`). It answers bytes that are no receipt with `malformed`, and with `failed` when it could not keep what it was offered.

It then keeps the receipt, also when it does not agree with it, for otherwise the two balances would differ. It signs the receipt when it holds none for that request that it signed before, everything in `used` is within the limits, and it agrees with what is stated by what it measured itself. It MUST store the receipt with its signature before the signature leaves the device, and MUST NOT sign two receipts for one request. Its answer is the receipt that counts for the request now, with both signatures or with the host's alone.

The host takes that receipt into its own balance as it would any other. When another receipt of the host's goes on counting for the request, the host offers that one too, so that both hold it. An offer can be made again at any time: when the requester could not be reached, when its answer was lost, or, with another receipt for the same request, when the host finds that it had measured wrongly.
