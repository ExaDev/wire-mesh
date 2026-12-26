# tokens

Capability verbs, scopes, and signed capability tokens.

Authority is a verb over a scope, carried between nodes as a token signed by the issuing node's own key. A bearer presents a token; the verifier checks the signature, expiry, and revocation before authorising the carried grant. Delegation forms a chain where each hop can only narrow authority, never widen it, and a token's expiry is clamped to its parent's — that narrowing rule is a verifier obligation, not something CDDL itself can enforce.

```cddl
capability-verb = core-capability / namespaced-capability / private-use-capability
```

Bare "subsystem:action", spec-owned registry — see registry/core-capabilities.md.

```cddl
core-capability = tstr .regexp "[a-z][a-z0-9-]*:[a-z][a-z0-9-]*"
```

"\<registrant>/\<local-name>:\<action>", same registrant-owned namespace as namespaced-domain-id.

```cddl
namespaced-capability = tstr .regexp "[a-z0-9.-]+/[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+"

private-use-capability = tstr .regexp "x-[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+"
```

A hierarchical scope string. "kind" is open on purpose: "node" and "folder" are Cascade's own scopes; "room" and "org" are agent-comms'; "group" is a person's, team's, or organisation's own set of owned devices — ownership is not a separate wire concept, it is capability-token delegation targeting this one more scope kind, the same mechanism as every other grant. What would colloquially be called "a mesh" is not a distinct kind either: it is simply the largest, root-level "group" a set of devices happens to share — there is no wire-level membership list or identifier for it (see README's discussion of why mesh membership is an emergent property of live connectivity, not an asserted one). "handle-registry" is discovery.md's token-gated handle-resolution alternative to DNS. A future application mints its own kind rather than needing this schema to change.

```cddl
capability-scope = {
  kind: tstr,
  ? path: tstr,   ; absent means the kind's own whole-scope root
}

cose-header-alg = 1   ; RFC 9052 common header label: algorithm
cose-header-kid = 4   ; RFC 9052 common header label: key identifier

cose-header-label = int / tstr

cose-token-headers = {
  ? cose-header-alg => int,
  ? cose-header-kid => bstr,   ; issuer device-id, a fast lookup hint before full verification, not itself trusted
  * cose-header-label => any,
}
```

The literal COSE_Sign1 array (RFC 9052 §4.2) rather than a bespoke named structure, so every implementation can verify and sign using an off-the- shelf COSE library instead of hand-rolling the Sig_structure construction.

```cddl
cose-sign1 = [
  protected: bstr,             ; bstr .cbor cose-token-headers
  unprotected: cose-token-headers,
  payload: bstr / nil,          ; bstr .cbor token-claims, present (not nil) for a capability token
  signature: bstr,
]

capability-token = cose-sign1
```

The signed payload. issuer-key travels inside the signed content, not as a sibling of the COSE envelope, specifically so the token is self-certifying: a verifier checks that sha256(issuer-key.public-key) equals the claimed issuer device-id, and that the signature verifies against that same embedded key — no shared secret or prior contact with the issuer is needed to verify a token, only the token itself. `delegations-remaining` bounds how many further hops a chain may narrow through, closing a real gap the narrowing rule alone leaves open: narrowing preserves the capability verb, so without a separate bound, any bearer can mint a child token carrying the identical verb, and every member of an invite-only room could transitively admit anyone, to any depth, with nothing in the delegation model able to stop it -- the same latent problem applies to any capability re-grantable by its own bearer, exec:pty included, not just room membership.

A verifier obligation, the same register as the narrowing rule itself: a child's own value MUST be strictly less than its parent's. Absent means unbounded, so every token minted before this claim existed keeps its exact current meaning -- no migration, no shim. `0` means the bearer may not delegate further at all; an owner wanting a controlled-admission room sets `0` on every grant it issues directly, so every member's token was issued by the owner and is therefore directly revocable with zero collateral, rather than only revocable by tearing down an entire invited subtree. The right to delegate is itself a capability (wire-mesh#323): `manage:grant`. A grant-capability token authorises its bearer to mint other capability tokens; the minted token cites the grant-capability that authorised it via `authorised-by`, whose verifier obligations (below) include evaluating the authoriser's `conditions` against the MINTED child's own claims. That child-binding evaluation is what makes "may grant but may not grant to itself" expressible: the pre-#323 argument ("a delegator can always name itself as bearer, so delegating includes using") held only while conditions could not see the child, and subject-mode evaluation closes exactly that gap. `delegations-remaining` remains as the hard depth cap, counting hops across BOTH link kinds: a child's value MUST be strictly less than the value on the token above it, whichever link joins them.

A verifier also refuses every link whose issuer has retired its own key ([`key-rotation.md`](key-rotation.md)), whatever its token-id and whenever it was signed. A token-id MUST NOT be its issuer's device-id, since revoking that token would retire the key.

Delegation chains terminate at the resource's owner. For a scope kind whose path encodes an owner (room's owner-named paths, room.md) the acceptable root is that owner. For a scope kind with no owner in the path (node, folder, group) the acceptable root is the verifying device itself, mirroring the DM rule: the verifier's own acceptance of the root is what makes a grant over a verifier-local resource meaningful. A domain needing a broader root for its own kind defines its own rule, the way core/room did; nothing here requires every kind to have one before the rule applies where it can.

```cddl
token-claims = {
  token-id: bstr,
  issuer: device-id,
  issuer-key: identity-key,
  bearer: device-id,
  capability: capability-verb,
  scope: capability-scope,
  expires: uint,               ; Unix ms
  ? not-before: uint,
  ? parent: bstr,               ; bstr .cbor capability-token, or a group-grant that a member of the group bearing it passes on (grants.md), which a verifier that keeps no groups MUST refuse — a fully self-contained, nested COSE_Sign1 of the parent token; the recursive delegation chain. A verifier walking this chain MUST also check every ancestor's own token-id against the revocation view (management.md's revocation-entry) -- revoking one ancestor revokes everything delegated beneath it, not just a leaf's own token-id.
  ? "authorised-by": bstr,      ; bstr .cbor capability-token -- the grant-capability that authorised this token's MINT (wire-mesh#323), a different link from `parent`: parent means "this token narrows that one" (same verb, narrower authority), authorised-by means "that token permitted this one to exist". Verifier obligations: decode and independently verify the authorising token as an ordinary capability-token -- signature, self-certification, expiry/not-before/valid-until, and the revocation sweep of its WHOLE chain, so revoking a grant-capability revokes every grant minted under it -- then all of: the authoriser's bearer MUST equal this token's issuer (the holder minted it, the authorised-by analogue of parent's bearer rule); the authoriser's capability MUST be manage:grant; the authoriser's grants-capability, when present, MUST equal this token's capability; this token's scope MUST narrow the authoriser's; this token's expires MUST NOT exceed the authoriser's; delegations-remaining consumes one hop (when the authoriser carries it, this token's own value MUST be present and strictly less). The authoriser's conditions are evaluated against THIS token's claims (subject mode), the one place conditions bind a token other than their carrier. A token MUST NOT carry both parent and authorised-by; a token whose capability is manage:grant MUST NOT carry parent at all -- conditions bind only across the authorised-by link, so a parent-mint of a grant-capability would sidestep the issuer's bars.
  ? "delegations-remaining": uint,
  ? "valid-until": uint,        ; Unix ms; bounds the lifetime of the authorised CONTENT/ACTION, distinct from `expires` (authorisation to present the token itself). A verifier MUST additionally reject when now > valid-until, independent of expires/revocation. Absent means unbounded, matching delegations-remaining's own absent-means-unbounded precedent -- no migration needed for existing tokens.
  ? conditions: bstr,           ; bstr .cbor of a trilean predicate-node array (see https://github.com/ExaDev/trilean), opaque at this CDDL layer the same way `parent` nests another capability-token opaquely -- trilean's own Zod schemas are the shape's source of truth, not a parallel CDDL redefinition of an evolving node-kind vocabulary. A verifier obligation, not a CDDL constraint: every entry MUST evaluate to a definite `true` via trilean's evaluatePredicate, with a registered resolver for the mandatory `bearer-is`/`expires-at`/`scope-narrows`/`capability-is`/`depth-remaining` delegate systems; an indeterminate or false result for ANY entry refuses the whole token, the same "can't resolve it, refuse it" fail-closed convention already applied to an unrecognised discriminator elsewhere in this spec. This field is strictly additive: those five narrowing checks are evaluated structurally from a delegated token's own claims and its parent's, regardless of this field's contents, and no entry here can disable, relax, or override them -- `conditions` only ever adds further, issuer-chosen restrictions on top. Absent means no further restrictions beyond narrowing, exactly today's behaviour -- no migration needed for existing tokens.
  ? "grants-capability": capability-verb,  ; on a manage:grant token: the single verb it authorises its bearer to mint. Absent means any capability verb within the token's own scope (the absent-means-unbounded convention). Combined with subject-mode conditions this is the spelling of "an admin who may hand out room:member but hold none themselves": grant manage:grant scoped to the room, grants-capability room:member, and a grantee-is condition barring the bearer itself.
  ? "requests-capability": capability-verb,  ; on a manage:request token (wire-mesh#324): the single verb it authorises its bearer to request. Absent means any capability verb within the token's own scope. Presented in manage-request-frame's own token field; a receiver that has opted into gating checks the verb here against the capability the request asks for, the scope against the request's scope, and the bearer against the authenticated requester.
  * tstr => any,                ; forward-compatible extension claims
}
```

Subject-mode condition evaluation and the grant-capability's registered delegate systems (wire-mesh#323). Ordinarily a token's conditions are evaluated against that token's own claims (the rule on the conditions field above). When a verifier walks an authorised-by link, the AUTHORISER's conditions are instead evaluated exactly once, against the MINTED child's claims; the recursive verification of the authoriser never re-evaluates them in ordinary mode, or no child could ever verify past a child-named entry. Two delegate systems are registered whenever a subject is present, and are indeterminate (fail-closed) whenever one is not:

```text
grantee-is               payload: 64-char lowercase hex device-id;
                         true iff the subject's bearer is that device
granted-capability-is    payload: capability-verb;
                         true iff the subject's capability is that verb
```

With trilean's not/and (strict Kleene: not of an indeterminate stays indeterminate, and any indeterminate refuses) these express the two named bars, each one entry in the grant-capability's conditions array:

```text
no self-perpetuation:  not(and(granted-capability-is "manage:grant",
                               grantee-is <bearer-hex>))
delegate-without-use:  the identical node with the underlying verb
```

Recipient restrictions generally ("only to these principals") live here too, in the issuer's conditions, rather than in new structural fields.

Signing convention (a verifier obligation, not expressible as a CDDL constraint): `signature` is computed per RFC 9052 §4.4's Sig_structure, the array ["Signature1", protected, external_aad, payload], where external_aad is the empty bstr and payload is the canonical DAG-CBOR encoding of token-claims. Canonical encoding is a codec-level guarantee this schema cannot itself enforce — every implementation's CBOR codec must produce the DAG-CBOR canonical form for token-claims specifically, or signatures will not verify across implementations even when both are individually correct.
