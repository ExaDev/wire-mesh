# signed-http

How a service that speaks HTTP outside a mesh session knows which device makes a request. The caller adds the header `wire-mesh-request`, whose value is the unpadded base64url text of a capability-token ([`tokens.md`](tokens.md)). The token's issuer is the caller, its bearer the device that serves, its capability `http:request` and its scope `{ kind: "http" }`. It carries neither `parent` nor `authorised-by`, its token-id is 16 random bytes, it expires a minute after it is made, and it has three more claims:

```cddl
http-request-claims = (
  "http-method": tstr,
  "http-target": tstr,          ; the path and the query, exactly as sent
  "http-body": bstr .size 32,   ; the SHA-256 of the body, which may be empty
)
```

The token names no authority. It proves who asks, and the service decides what that device may do.

The service's obligations:

1. It MUST check the token as [`tokens.md`](tokens.md) requires, with itself as the bearer, so that a request made to one service cannot be made to another.
2. It MUST compare the method, the target and the body with the claims, before it acts on any of them.
3. It MUST refuse a token that expires more than two minutes from now, and one whose issuer and token-id it has already taken, which it remembers until the token expires.
4. It MUST remove the header before it passes a request on.

The signature hides nothing and does not cover the answer or the other headers. Over a network that others can read or change, use TLS or a mesh session.
