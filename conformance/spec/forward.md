# forward

Carries a connection to a service on another peer, such as a web server or an SSH server, on a stream ([`streaming.md`](streaming.md)). One stream is one connection. The peer that has the service is the owner.

The capability is `forward:connect` and its scope kind is `service`. The path says which service, and each part is a whole segment, so a token narrows from every port of a host to one port:

- `tcp/<host>/<port>`: a TCP port as the owner reaches it. `<host>` is a DNS name or an IP address, an IPv6 one without brackets, and `localhost` is the owner's own machine. `<port>` is decimal, with no sign and no leading zero.
- `named/<name>`: a service the owner knows by name.

A host or a name is 1 to 253 printable ASCII characters other than a space and `/`, and is neither `.` nor `..`.

The peer that wants the service sends `forward-open` in a manage-request-frame whose command verb is `forward:connect` and whose scope names one service. The manage-ok that answers it carries `session: stream-session`.

```cddl
$manage-command-params /= forward-open
forward-open = { verb: "forward.open" }
```

These commands belong to `core/management`. They are not a domain of their own, because a peer that does not know a `core/*` domain refuses the whole handshake of one that advertises it.

Both sides send the connection's bytes on the channel `data`. An empty stream-data on it says that side of the connection has ended, and the other side may go on.

Obligations:

1. The owner MUST decide whether the caller may have the service before it looks up a name, connects to anything or says whether the service exists. The caller is the device the connection or the secure channel authenticated, never one the request names.
2. An owner that decides by token MUST check it as [`tokens.md`](tokens.md) requires, that its bearer is the caller, that its capability is `forward:connect`, that its scope covers the scope asked for, and that its chain starts at the owner's own device. Without that last check a token the caller signed for itself would pass. An owner MAY decide by a rule of its own instead, and then a token gives nothing.
3. The owner connects to the service the checked scope names, and to nothing else the caller or the service says.
4. When either end of the connection breaks before both sides have ended, its peer gives the stream up, and the other end is then closed. The owner sends the stream-end with `exit-code` 0 after both sides have ended.
5. The owner MUST bound how many forwards one caller holds, over all of its sessions.

An owner refuses with `malformed` (the scope does not name one service), `not_authorised` (the caller may not have it, or there is no such service), `unreachable` (the service did not answer) or `too_many`.

The forward protects the bytes between the two peers and not beyond them. The owner reads whatever the service's own protocol does not encrypt.
