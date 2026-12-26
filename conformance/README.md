# conformance/

The protocol specification ([`spec/`](spec/README.md)) and the golden test vectors that hold implementations to it. Every implementation's CI must decode each vector's `wire_hex` to its `message` and re-encode `message` back to exactly `wire_hex`. This is the actual forcing function against drift between implementations -- a schema alone never proves interop, only shared vectors do, the same lesson Cascade's own `docs/conformance/*.v1.json` was built to enforce for its XDR-based protocol.

`mint.v1.json` covers the minting of capability tokens, revocation entries and room notices (see below). `handshake.v1.json` covers `handshake-frame`. `tokens.v1.json` covers `capability-token` (including a delegation chain, one token's `parent` pointing at another) and `handle-record`. `frames.v1.json` covers every other `$frame-variant` in `conformance/spec/frame.md`, among them the frames that carry a channel between two devices (`conformance/spec/secure-channel.md`). What is inside those is TLS 1.3, whose random keys no vector can hold: the tests of `wire-mesh-tokio` check which peers and which key exchange it accepts. `adverts.v1.json` covers `peer-advert` on its own. `invalid-frames.v1.json` covers frames a decoder must refuse. `coordinator-election.v1.json` covers the gossiped coordinator claims and the outcome of sequences of them. `data-sync.v1.json` covers the core/data have, request and entries exchange over a key-value store. `file-storage.v1.json` covers the on-disk layout of the file-backed key-value store. `gossip-directory.v1.json` covers what a session does with the gossip it receives and sends. `room-params.v1.json` covers the typed core/room and capability verbs and the room-path and hex helpers. `introspection.v1.json` covers core/management's `path:trace` and `topology.get` and the topology they report. `device-proof.v1.json` covers `device-challenge-frame` and `device-proof-frame` and how a hub judges a proof.

`invalid-frames.v1.json` holds values outside the grammar of the spec's `.regexp` patterns, which match the whole string: a capability verb with two colons, a trailing space or newline or a leading hyphen, a domain with trailing text, a trailing newline or an embedded separator, and the three verb fields of token claims (`capability`, `grants-capability`, `requests-capability`). Each vector is well-formed CBOR in the shape of a valid frame (`kind: "frame"`) or token-claims map (`kind: "token-claims"`) with exactly one such value, so a conformant decoder refuses it at decoding or at validation. It carries `refused: true`, the rule it breaks in `pattern`, and `valid_control_wire_hex`, the same bytes with a value inside the grammar, which every consumer must accept, so a vector cannot be refused for any other reason than its pattern. `message` and `wire_hex` follow the shared round-trip contract, so the round-trip suites read it like any other file. The TypeScript core's conformance test and `rust/crates/wire-mesh-conformance` both check the refusal and the control. The room-path and device-id-hex patterns occur only in room-notice claims; the implementations' own schema and parser tests pin them, edge by edge.

`adverts.v1.json` is the one file built on real cryptographic material rather than structural filler, and the one whose vectors carry more than a round trip. A peer-advert's signature is the only thing binding a gossiped device-id to the device that owns it (`conformance/spec/transport.md`), so each vector also records `signing_input_hex`, the exact bytes that signature covers, and `verifies`, the verdict a conformant verifier must reach. Two implementations that reconstruct the signing input even one byte differently reject each other's every advert while each passes its own tests, which is precisely the failure a frozen byte string turns into a failing vector. Ed25519 rather than ES256, from a fixed seed, because its signatures are deterministic (RFC 8032), so anyone can reproduce them from the seed. It also holds adverts whose identity key or signature a verifier must refuse though a lax one would accept it (`peer_advert_v1_signature_*`, `peer_advert_v1_identity_key_*` and `peer_advert_v1_es256_*`).

Every `conformance/*.v1.json` is accounted for by listing the directory, never by a hand-written list a new file could be missing from: `rust/crates/wire-mesh-conformance` fails on a file that it does not check and does not list, with the issue that tracks it, as not yet consumed.

## retirement.v1.json

`retirement.v1.json` pins key retirement (`conformance/spec/key-rotation.md`). Its top-level `vectors` are tokens and revocation entries signed with made-up Ed25519 keys. Its `retirement` section gives the entry each key's own retirement must be minted as, and the verdict a verifier reaches on a token when it holds the named entries: a retired key's tokens and chains are refused, and an entry signed by anyone else retires nothing. `rust/crates/wire-mesh-conformance` runs them.

## coordinator-election.v1.json

`coordinator-election.v1.json` pins the rules of the gossiped, term-based election (`coordinator-frame` in `conformance/spec/transport.md`). Its top-level `vectors` are every claim a scenario gossips, round-tripped like any other file. Its `coordinator_election` section carries its own `layout_version` and holds:

- `scenarios`: each starts a side (`own_device_hex`) that has made and heard no claim, then runs `steps`. A step is `evaluate` (a frame heard, by vector name; the expected `outcome` is `accepted`, `retained` or `rejected`, with the incumbent returned), `claim` (the side makes its own claim at a capacity hint; it expects the frame to gossip, or a refusal when no term is left) or `announce_current` (the incumbent's frame, or none). Every step also records the `state` after it: the incumbent (`current`) and whether it is the side's own device.
- `refused_claims`: a claim made with a capacity hint above 2^53 - 1, which both implementations refuse and make no claim for, since a peer running the TypeScript cannot hold the value. A hint of exactly 2^53 - 1 is an ordinary scenario both create.
- `rust_only_frames`: a coordinator frame, given as wire bytes, whose capacity hint is above 2^53 - 1, so the TypeScript decoder cannot hold it and it never reaches a TypeScript election. An election must drop it unevaluated (`rejected`) with no state change, so that a node does not adopt and re-gossip a claim its TypeScript neighbours cannot read. The TypeScript runner reads and counts the list and does not run it.
- `supersedable_terms`: which terms a later claim can supersede. A term of 2^53 - 1 or over cannot, so that an implementation with a double-sized integer and one with a 64-bit integer accept the same claims.
- `device_orders`: the order of two device-ids, `-1`, `0` or `1`, the first differing byte deciding.
- `counts`: the number of entries in each list, which both runners check.

The outcomes are written by hand from the spec, never produced by an implementation, and the device-ids are structural bytes. `rust/crates/wire-mesh-conformance` runs every scenario against the real election.

## data-sync.v1.json

`data-sync.v1.json` pins the core/data sync primitive (`conformance/spec/data-domain.md`). Its top-level `vectors` are the `data-have`, `data-request` and `data-entries` frames the scenarios use, round-tripped like any other file. Its `data_sync` section carries its own `layout_version` and holds:

- `scenarios`: each starts a store (`store`: every key with its value in hex, in key order) and runs `steps`. A step names an `op` (`head_seq_for`, `append_own_entry`, `handle_data_have`, `handle_data_request` with its `limit`, `handle_data_entries`, `read_entries`), its input, what it `returns` (a number, the vector name of a frame or `null`, `applied` or `gap`, or the entries read, in hex) and the whole `store` after it, so a stray write fails the scenario. An append also records the `have_frame` it announces.
- `refused_appends`: an append to a log already at the largest sequence a peer holding integers as doubles can hold exactly (2^53 - 1), which both implementations refuse, writing nothing.
- `refused_heads`: a store whose head text is not the plain decimal digits of an integer of at most 2^53 - 1 (empty, not a number, hexadecimal, an exponent, a sign, a fraction, leading zeros, a space, or above the safe integers). Every operation of both implementations (`head_seq_for`, `handle_data_have`, `handle_data_request`, `handle_data_entries`, `read_entries` and `append_own_entry`) refuses it, and the store is unchanged afterwards, so a corrupt head neither reads as an empty log nor is overwritten as one.
- `rust_only_cases`: a frame (as wire bytes) or a stored head carrying an integer above 2^53 - 1, which the TypeScript decoder cannot hold, so the case never reaches its sync functions; the TypeScript runner reads and counts the list and does not run it. A `data-have` or `data-request` carrying such an integer gets no answer (`none`), a `data-entries` frame that starts above it or would reach above it is `rejected` (not a `gap`) and writes nothing. The store is unchanged after every case.
- `counts`: the number of entries in each list, which both runners check.

The log layout is part of the contract: `data/<device-id-hex>/head` holds the head sequence as decimal text and `data/<device-id-hex>/entry/<seq>` one entry, so a store written by either implementation is read by the other. The outcomes are written by hand from the spec, never produced by an implementation, and the device-ids are structural bytes. `rust/crates/wire-mesh-conformance` runs every scenario against their data-sync functions.

## file-storage.v1.json

`file-storage.v1.json` pins the layout of the file-backed key-value store both implementations share (the TypeScript `createNodeFsStorage` and the Rust `FsStorage`). It has no wire vectors. Its `file_storage` section carries its own `layout_version` and holds:

- `key_layout`: for each key, the `path` of the file that holds it (relative to the store's directory, `/`-separated) or the `refusal` the layout gives: `empty`, `nul`, `backslash`, `absolute` (a leading slash), `empty_segment` (a doubled or trailing slash), `dot_segment`, `parent_segment` or `drive_prefix` (a segment that starts with an ASCII letter and a colon, which Windows reads as a drive). A key `path.join` would rewrite or that leaves the directory is refused, so it is never stored under another name, and the rules are the same on every host. When a key breaks several rules the first is named, in the order listed here with the segments read from the left. Both implementations' pure layout functions are checked against this list without a filesystem.
- `scenarios`: each starts from a `start` directory (every file under it as a `/`-joined path with its content in hex), runs `steps` on a storage over a copy of it, and records what each returns (`get`: the value in hex, `null` when absent, `refused` for a refused key or `error` for an operating system error such as a key under a file; `set` and `delete`: `ok`, `refused` or `error`; `keys`: the keys under the prefix, sorted, never a file whose name the layout refuses) and the whole `directory` after it, so a stray file or a missing one fails the scenario. A value is the whole content of its file.
- `counts`: the number of entries in each list, which both runners check.

The outcomes are written by hand from the layout, never produced by an implementation. `rust/crates/wire-mesh-conformance` runs them: it materialises a `start` directory with plain file operations, so the storage reads what the other implementation writes, and compares the directory back with plain file operations, so what it writes is what the other reads.

## room-params.v1.json

`room-params.v1.json` pins the typed forms of the core/room and capability verbs (`conformance/spec/room.md`, `conformance/spec/management.md`) and the helpers their paths are built with. Its top-level `vectors` are manage-request and manage-response frames, round-tripped like any other file. Its `room_params` section carries its own `layout_version` and holds:

- `typed`: for each frame, the `shape` a typed decoder must read it as (`room.send`, `room.read`, `room.leave`, `room.invite`, `capability.request`, or the outcomes `room-join-ok`, `room-members-ok`, `capability-grant-ok`) and every field of it in the form the file records (byte strings as hex, an absent optional as `null`), with the keys of the open tail `* tstr => any` under `extra_keys`. A key the rule names is read as that field and never lands in the tail, and the open tail survives a decode followed by an encode byte for byte.
- `refused`: frames each breaking one rule of a shape (a missing or mistyped field, a negative integer, an integer above 2^53 - 1 in `sent-at`, `at` or `valid-until` (the TypeScript cannot hold it, so the Rust decoder refuses it too; the largest exact value is a `typed` vector), a device-id of the wrong length, a token that is not a COSE_Sign1), which a typed decoder must refuse, each naming the valid `control` vector it varies. A `refused` entry with `rust_only: true` is a frame the Rust decoder refuses and the TypeScript schema accepts (a `message-ref` is a closed map in the CDDL and `messageRefSchema` strips an unknown key), so the TypeScript runner skips it. A request is refused as a whole by the Rust decoder; the TypeScript runner reads the params or outcome through the shape's schema. That `room.read` has at least one message is a verifier obligation of the domain and is not in this list.
- `room_path`: the cases of the room-path and hex helpers. `bytes` and `bytes_refused` are the hex codec, `owner_named` and `dm` build a path (a DM is the sorted pair, and naming one device twice is refused), `parse` takes a path apart (a DM out of order is read as given), and `slug` sanitises a name (a run of characters outside `[A-Za-z0-9_-]` becomes one hyphen and hyphens at either end are trimmed). A refusal carries the name of its reason; the TypeScript helpers throw a message, so its runner checks that they refuse and the Rust binary checks the reason, and fails when a reason has no case.
- `counts`: the number of entries in each list, which both runners check.

The outcomes are written by hand from the spec, never produced by an implementation, and device-ids and tokens are structural bytes. `rust/crates/wire-mesh-conformance` runs them.

## introspection.v1.json

`introspection.v1.json` pins core/management's `path.trace` and `topology.get` (`conformance/spec/management.md`) and the `topology-peers` value they and a peer-advert's `topology/peers` gossip extension carry. Its top-level `vectors` are the manage-request and manage-response frames the cases use and gossip frames each holding one peer-advert, round-tripped like any other file. Its `introspection` section carries its own `layout_version` and holds:

- `typed`: for each frame, the `shape` a typed decoder must read it as (`path.trace`, `topology.get`, and the outcomes `path-trace-ok` and `topology-get-ok`) and every field of it, with the keys of the open tail under `extra_keys`.
- `refused`: frames each breaking one rule of a shape (a missing or mistyped field, a device-id of the wrong length, a `peers` that is not a map), which a typed decoder must refuse, each naming the valid `control` vector it varies. A key beyond a closed map is not in this list: the generated TypeScript schemas strip such a key instead of refusing it, so only the Rust decoder's own tests hold it to the rule. A `refused` entry with `rust_only: true` is a frame with a key beyond a closed map (`path.trace` and `topology.get` params, the `peers` map, a relayed entry) that the Rust decoder refuses and the TypeScript schema strips, so the TypeScript runner skips it.
- `path_trace_responses`: the answer built for a `path.trace` that arrived relayed or not, given the hub address the receiver knows. The address is reported only when relayed.
- `trace_cases`: a trace run against a scripted peer and clock (`clock_ms` are the two readings, `reply` the response frame or a closed connection), with the round trip, this side's own relay knowledge, the receiver's reported knowledge, or the failure (`malformed`: an `ok` that is not a `path-trace-ok`; `send`: the connection ended). A round trip is never negative.
- `topology_reads`: the topology read from the `topology/peers` extension of an advert, or `null` for an advert with none or with one that is not a `topology-peers`.
- `topology_graphs`: a directory of adverts and the graph assembled from it: every device is a node, and each device's report gives direct edges and then relay edges, in the order of the directory. Two devices reporting one connection give two edges.
- `topology_get_cases`: `topology.get` run against a scripted peer: the peers, a refusal with its code, a malformed answer, or a send failure.
- `counts`: the number of entries in each list, which both runners check.

The outcomes are written by hand from the spec, never produced by an implementation. Device-ids, keys and signatures are structural bytes and the adverts are not verified. `rust/crates/wire-mesh-conformance` runs them.

## gossip-directory.v1.json

`gossip-directory.v1.json` pins what a session does with the gossip it receives and sends. Its top-level `vectors` are the gossip frames the scenarios deliver. The adverts are really signed, with the Ed25519 keys under `identities` (fixed secrets, so every run writes the same bytes). The `gossip_directory` section holds:

- `identities`: the keys the adverts are signed with, each with its secret, public key and device id; `me` is the node the scenarios run as.
- `extension_validation`: key bags a gossip update may carry, each accepted or refused for one named reason (`reserved_field`, `session_managed`, `reserved_version`, `not_domain_qualified`), naming the first key refused.
- `directory_scenarios`: gossip frames delivered in order. Each step gives what became of every advert in it (`admitted`, `older`, or the reason it was refused: `wrong_device`, `bad_signature`) and the directory held afterwards, as the device and snapshot time of each entry in first-heard order. A scenario with `rust_only` pins a bound only the Rust session applies (the advert size cap): the TypeScript runner skips it. The TypeScript session reports no per-advert outcome, so its runner compares the directory only.
- `self_adverts`: the advert a session builds for a given clock and extension bag: its device, addresses, `snapshot-seconds`, the sorted keys of its open tail (the extensions, `topology/peers` and `wire-mesh/version`) and its topology. Each is signed by `me` and verifies. The version's value is not pinned, since it is each implementation's own.
- `counts`: the number of entries in each list, which both runners check.

The outcomes are written by hand from the rules of the session, never produced by an implementation. `rust/crates/wire-mesh-conformance` runs them.

## device-proof.v1.json

`device-proof.v1.json` pins how a connection proves which device it speaks for (`conformance/spec/transport.md`). Its top-level `vectors` are the challenges and the proofs, signed with fixed keys by a program that shares no code with an implementation. The `device_proof` section holds:

- `hub_names`: the name a hub goes by for an address a client dialled, or `null` when the address names no host.
- `verdicts`: a challenge and a proof, by the names of their vectors, with the names the hub goes by, the exact bytes the signature must cover, the device the proof's key belongs to and the outcome: `proven`, `other-hub` or `bad-signature`.

## groups.v1.json

`groups.v1.json` pins the records of a group and who is a member by them (`conformance/spec/groups.md`). Its top-level `vectors` are records of both kinds, signed with fixed keys by a program that shares no code with an implementation. The `groups` section holds:

- `founding`: the name of the vector that founds the group every scenario runs in.
- `claims`: for each vector, its payload written out and the hash of the payload.
- `scenarios`: the names of the records a host is offered after the founding one, in one or more `orders` that must all have the same result: the records it refuses, the members, the admins whose logs are forked, the hashes of the entries it lacks, and the conflict if there is one, with those who signed both records.

The outcomes are written by hand from the rules, never produced by an implementation.

## freshness.v1.json

`freshness.v1.json` pins what the freshness signers of a group sign and when a host goes by it (`conformance/spec/freshness.md`). Its top-level `vectors` are records of a group and of its signers, signed with fixed keys by a program that shares no code with an implementation. The `freshness` section holds:

- `founding`: the name of the vector that founds the group every scenario runs in.
- `claims`: for each vector, its payload written out and the hash of the payload.
- `scenarios`: the names of the records a host is `offered` after the founding one, in order, with its clock at `now`. Then come the records it refuses, each with the reason, when its current statement ends (`null` when it has none), the vector that appointed the signers in office and whether that change held the window, and for each removal that counts, of a member or an admin, how many signers in office have acknowledged it, or `complete`.

The outcomes are written by hand from the rules, never produced by an implementation.

## grants.v1.json

`grants.v1.json` pins what one group grants another, how members pass it on and when a host goes by it (`conformance/spec/grants.md`). Its top-level `vectors` are the records and statements of two groups, their grants and the tokens that pass them on, signed with fixed keys by a program that shares no code with an implementation. The `grants` section holds:

- `founding`: the names of the vectors that found the groups the host keeps.
- `claims`: for each record, statement and grant, its payload written out and the SHA-256 of the payload. A grant is its own payload.
- `cases`: the names of the records and statements a host is `offered` after the founding ones, in order, with its clock at `now`. Then come the `credential` it is shown, the `member` who shows it, what is `wanted`, what the host's owner `honours` and on whose word, and the `outcome`: until when it holds, or the reason it is refused, the other being `null`.

The outcomes are written by hand from the rules, never produced by an implementation.

## receipts.v1.json

`receipts.v1.json` pins the receipts of what one member used of another's and the balance they make (`conformance/spec/receipts.md`). Its top-level `vectors` are receipts, each holding the request it is for, signed with fixed keys by a program that shares no code with an implementation. Some do not hold. The `receipts` section holds:

- `claims`: for each receipt, its payload written out and the hash of the payload.
- `cases`: the names of the `receipts` that a `member` and an `other` hold, those the member refuses, each with the reason, and what the member `lent` to the other and `borrowed` from it. An amount has its `unit`, the model or hardware it is `of` (`null` for storage), the `total` and the part that is `disputed`, both as decimal text because a product of two numbers can be larger than JSON readers hold exactly. The other has the same balance with the two sides swapped, and the order of the receipts changes neither.

The outcomes are written by hand from the rules, never produced by an implementation.

The Rust binary checks every file: the round trip of each, `adverts.v1.json`'s extra fields, and each section named above, which it runs against `wire-mesh-kernel`, `wire-mesh-tokio`, `wire-mesh-group` and `wire-mesh-receipt`. It fails on any section it does not read.

## Changing the specification or the vectors

The vector files are the source of truth. The programs that first wrote them were TypeScript and are kept, with the TypeScript implementation, at the last release that carried them ([`wire-mesh@3.6.37`](https://github.com/ExaDev/wire-mesh/tree/wire-mesh%403.6.37/conformance)). To add a vector, write its `message` and its `wire_hex`, then run the check from `rust/`:

```
cargo run --bin conformance-check
```

It re-encodes every `message` and compares the bytes with `wire_hex`, decodes `wire_hex` through the typed codec and back, and matches it against the grammar in [`spec/`](spec/README.md), so a mistake in any one of the three fails. A change to a rule in `spec/` that the vectors contradict fails the same way, and so does a frame kind with no vector.

Since JSON has no byte-string type, a CDDL `bstr` is written in a `message` as `{ "hex": "<lowercase hex>" }`. Signature and public-key bytes are synthetic filler (`aa`, `bb`, `ee` or `ff` repeated) except where a file is described above as carrying real key material: those vectors freeze the envelope's shape, not a working signature.

`kernel-vectors.json` is different. It pins the fixed-binary frames of `wire-mesh-kernel`, a separate format that the specification here does not describe, and is written by `cargo run -p xtask -- emit-vectors`. A test in `xtask` fails when the committed file is not what that command writes.

## mint.v1.json

`mint.v1.json` pins what a conformant minter produces and refuses (`conformance/spec/tokens.md`, `conformance/spec/management.md`). Its top-level `vectors` are every minted token and revocation entry, and every `fixture_*` token (a token someone holds, signed as written, which a mint would never produce and which a case cites as a parent or an authoriser), round-tripped like any other file. Its `mint` section holds the inputs of each case and the expected outcome, with its own `layout_version`:

- `identities`: Ed25519 identities (`secret_hex`, public key and device-id, each marked `synthetic: true`), whose signatures are deterministic, so a minter given the same inputs produces the same bytes.
- `token_mints`: each case lists every input of a mint (issuer, clock, token-id, bearer, verb, scope, expiry, optional not-before, delegations-remaining, conditions, the whole COSE_Sign1 of a parent or an authorising grant-capability, grants-capability and requests-capability, with `null` for an absent optional) and expects either `minted` (the vector holding the exact token, and `verifies`, whether it verifies on its own at the file's clock) or `refused` with one reason. `rust_only` marks the cases that expect `value_not_representable`, the refusal of an integer above 2^53 - 1 that only an implementation with a Rust-sized integer can give: the TypeScript runner skips them, and a case at 2^53 - 1 mints in both.
- `revocation_mints`: the exact entry minted from an identity, a token-id and a revoked-at.
- `notice_mints`: the exact room notice created by a poster from a room, the vector of the poster's own `room:member` token (embedded in full), a notice-id, a content-type and content, optional references, expiry and key epoch, at a clock whose reading becomes `posted-at`. The expected `verdict` is what the room's owner (identity `a`, the root of both posters' tokens) gives it: `valid`, or the refusal. A notice whose key epoch does not pair with its content-type is created all the same and refused by the reader (`key_epoch_mismatch`), because creation checks nothing.
- `can_grant` and `can_grant_via`: the verdict of the two pure queries for a held token, a device and a candidate (and a bearer, for the authorised-by form).
- `counts`: how many cases each list holds. Both runners fail when a list holds another number, so a case that vanishes from the file cannot go unnoticed.

The conditions of an authorising grant-capability give two different refusals, as trilean's schema decides: a node the schema rejects (`exists` without its operand, an unknown kind, a field of the wrong type) is `authorisation_malformed`, and a node the schema accepts that an implementation cannot evaluate (a comparison against a `reference`) is indeterminate, so `authorisation_conditions_not_satisfied`. trilean's node schemas strip a key they do not name (only the two complex literals are strict), so a node with an extra key is read as the node without it, in a token's own conditions and in an authoriser's. The Rust decoder keeps the two apart; for a kind it does not evaluate it checks only that every required field is present, so a node of such a kind with the right fields of the wrong type reads there as unevaluable where the TypeScript rejects it. A number that is not an integer cannot be represented by the Rust wire value, so a list holding one fails to decode there and is `authorisation_malformed`, where the TypeScript evaluates it.

How the refusals are pinned. The refusals of a mint run in a fixed order, and each case breaks the rules it names and no others, except the order cases. The generator lists every condition that can produce a refusal (each disjunct of each rule) with the one case that breaks it, and throws when a named case does not exist. It builds one case per neighbouring pair of rules in each chain of rules (the checks that run before the links, the parent link, the authorised-by link), each breaking both rules and expecting the earlier reason, and throws when a pair is neither generated nor listed as one whose rules cannot both be broken in one token (a parent that does not decode has no bearer, an authoriser that does not decode has no parent, conditions that do not decode cannot be evaluated). Both runners also fail when a refusal reason has no case.

The scope rule is the TypeScript core's: a parent path that ends in `/` already names a segment boundary, so everything under it narrows it (the root `/` included), and a path with a `.` or `..` segment never narrows anything.

A token's protected header carries its `alg` and `kid` under the text keys `"1"` and `"4"`, which is what the frozen vectors and the TypeScript core write and every verifier reads (RFC 9052 names the integer labels; moving both implementations to them is a change of the signed bytes). Each token was built from the spec text with node:crypto alone, and the expected refusal of each case is written by hand, so the vectors check an implementation against the spec and not against itself. `rust/crates/wire-mesh-conformance` checks them.
