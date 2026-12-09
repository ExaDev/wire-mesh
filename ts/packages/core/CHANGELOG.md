## [4.4.2](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.4.1...wire-mesh-core%404.4.2) (2026-12-09)

### Miscellaneous Chores

* **deps:** update npm dependencies from Dependabot [#461](https://github.com/ExaDev/wire-mesh/issues/461) ([3f19bad](https://github.com/ExaDev/wire-mesh/commit/3f19badb984d931c37c46efc7242aba8f5a1edd1))

## [4.4.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.4.0...wire-mesh-core%404.4.1) (2026-12-09)

### Bug Fixes

* **core:** keep peer-qualified snapshot keys distinct in zod lockfile test ([98ff678](https://github.com/ExaDev/wire-mesh/commit/98ff678f712a4ae3586b9b95e0fa2fd9c959a9fa))

## [4.4.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.3.0...wire-mesh-core%404.4.0) (2026-12-06)

### Features

* **core:** route relayed core/bulk frames through MeshSession ([2aaf60e](https://github.com/ExaDev/wire-mesh/commit/2aaf60efb7c6e15f5b68e3bca48e498f35ed1eda))

### Styles

* format hub queue and relayed bulk files ([4f6a571](https://github.com/ExaDev/wire-mesh/commit/4f6a57197b8c4f78d8813db66c1257c0fe703e06))

## [4.3.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.14...wire-mesh-core%404.3.0) (2026-12-04)

### Features

* **rust:** implement core/bulk and cross-language bulk.v1.json conformance ([2e30dae](https://github.com/ExaDev/wire-mesh/commit/2e30dae0cf092d2146c9531712cdecf75c3075c0))

## [4.2.14](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.13...wire-mesh-core%404.2.14) (2026-11-26)

### Tests

* **conformance:** share the gossip directory rules between both implementations ([2decac9](https://github.com/ExaDev/wire-mesh/commit/2decac9458bfc23aec085f0c35c7c1b63a01c19b))
* **core:** stop the relay peer and close the hub when an interop case fails to start ([339cda7](https://github.com/ExaDev/wire-mesh/commit/339cda7f830150cd9cf274a30e76134a0aa0e562))

## [4.2.13](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.12...wire-mesh-core%404.2.13) (2026-11-16)

### Tests

* **core:** run the Rust relay client against the TypeScript hub ([82ce548](https://github.com/ExaDev/wire-mesh/commit/82ce548e2a378b01723ef493aa700fe18413d716))

## [4.2.12](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.11...wire-mesh-core%404.2.12) (2026-11-15)

### Tests

* **conformance:** pin the relay handshake scenarios in secure-channel.v1.json ([cecf874](https://github.com/ExaDev/wire-mesh/commit/cecf8745bfbdfff6e1589544572ebdd3373049d7))

## [4.2.11](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.10...wire-mesh-core%404.2.11) (2026-11-15)

### Bug Fixes

* **core:** never report a negative round trip from tracePath ([765c274](https://github.com/ExaDev/wire-mesh/commit/765c27439d3a3fb19fb76c229cf3b1f6be73506d))

### Code Refactoring

* **core:** take the narrow session shape in the topology helpers ([2a1f8bf](https://github.com/ExaDev/wire-mesh/commit/2a1f8bf24f186eb4695a0c4799907253dc534fd4))

### Tests

* **conformance:** pin path trace and topology introspection in introspection.v1.json ([da4c0bb](https://github.com/ExaDev/wire-mesh/commit/da4c0bb1857b1c1a0ebae46b62b488db730f7b7c))

## [4.2.10](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.9...wire-mesh-core%404.2.10) (2026-11-15)

### Tests

* **core:** compare the store's own directory in the node-fs refusal tests ([06f44c5](https://github.com/ExaDev/wire-mesh/commit/06f44c5533e44b303c2ab2c74a9c9860bb9f282a))

## [4.2.9](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.8...wire-mesh-core%404.2.9) (2026-11-15)

### Tests

* **conformance:** pin the typed room and capability verbs in room-params.v1.json ([9b386fd](https://github.com/ExaDev/wire-mesh/commit/9b386fdbf7f6e627db3df6ecd3c55e3ba5eb216b))

## [4.2.8](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.7...wire-mesh-core%404.2.8) (2026-11-15)

### Bug Fixes

* **core:** refuse storage keys with a segment that starts like a Windows drive ([94c4767](https://github.com/ExaDev/wire-mesh/commit/94c4767d38dda6ea71be713ad24ff190e9f05783))

### Tests

* **conformance:** pin the file storage layout in file-storage.v1.json ([45440c9](https://github.com/ExaDev/wire-mesh/commit/45440c9d3dc68f0760fb729f3a5a263d9a8435e4))

## [4.2.7](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.6...wire-mesh-core%404.2.7) (2026-11-15)

### Bug Fixes

* **core:** refuse storage keys that createNodeFsStorage would rewrite or that leave its directory ([3e9682f](https://github.com/ExaDev/wire-mesh/commit/3e9682f243dfaa914fee1303f78669d85b14691f))

## [4.2.6](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.5...wire-mesh-core%404.2.6) (2026-11-15)

### Tests

* **core:** pin a condition node with a key beyond its fields in the token verifiers ([8f7eddc](https://github.com/ExaDev/wire-mesh/commit/8f7eddcdf57e1ca90734711ec29d9308969811d6))

## [4.2.5](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.4...wire-mesh-core%404.2.5) (2026-11-15)

### Bug Fixes

* **core:** refuse a stored log head that is not a decimal integer ([04f1cb1](https://github.com/ExaDev/wire-mesh/commit/04f1cb1aba1210a098578602db4766b5a23302c8))
* **core:** refuse an append whose sequence a peer could not hold exactly ([8a13521](https://github.com/ExaDev/wire-mesh/commit/8a1352115ebcb2eef299c1e42c7520676d613edd))

### Tests

* **conformance:** pin the core/data log sync in data-sync.v1.json ([4a7a0c5](https://github.com/ExaDev/wire-mesh/commit/4a7a0c591dbf391bced05383951e4139824d973d))

## [4.2.4](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.3...wire-mesh-core%404.2.4) (2026-11-15)

### Bug Fixes

* **core:** refuse a capacity hint the wire cannot carry when claiming the coordinator role ([3f2f905](https://github.com/ExaDev/wire-mesh/commit/3f2f905882b0eed5999bb251a35f64e13c260331))

### Tests

* **conformance:** pin the coordinator election in coordinator-election.v1.json ([9bf02d4](https://github.com/ExaDev/wire-mesh/commit/9bf02d4b4745bf63a9ec2b35fca821b36b2e5093))

## [4.2.3](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.2...wire-mesh-core%404.2.3) (2026-11-15)

### Tests

* **conformance:** pin created room notices byte for byte in mint.v1.json ([94f9f6c](https://github.com/ExaDev/wire-mesh/commit/94f9f6c55835cf37c99ff14a726e7f22576180e0))

## [4.2.2](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.1...wire-mesh-core%404.2.2) (2026-11-15)

### Tests

* **conformance:** cover every condition and every adjacent order pair in the mint vectors ([7871ef9](https://github.com/ExaDev/wire-mesh/commit/7871ef9716f0249e06f7d1ba15df86db20936887))
* **conformance:** pin token and revocation-entry minting in mint.v1.json ([c3fa759](https://github.com/ExaDev/wire-mesh/commit/c3fa75924384dd10e90ba805903f0c4e18a4b725))

## [4.2.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.2.0...wire-mesh-core%404.2.1) (2026-11-15)

### Bug Fixes

* **core:** confirm a candidate channel before it replaces the current one ([36cdd7b](https://github.com/ExaDev/wire-mesh/commit/36cdd7b7648762ff10c2c1c2aa6b1b8251cf66e9))

## [4.2.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.1.5...wire-mesh-core%404.2.0) (2026-11-14)

### Features

* **core:** bound and contain the fault reports of a consumer loop, and let one be stopped ([603bc11](https://github.com/ExaDev/wire-mesh/commit/603bc11adabf629d76f6f4dd72f1b692ca240c07))
* **core:** contain a failed request to itself in the threshold consumers ([8aac57e](https://github.com/ExaDev/wire-mesh/commit/8aac57e55004fd522daebec8913fb35c8a1f18c5))

### Bug Fixes

* **core:** arm the fault reporter's timers where the runtime has no unref ([e18620e](https://github.com/ExaDev/wire-mesh/commit/e18620e85c3f2ace890037247a74b88fa11f9342))
* **core:** drop a ping's registration when its send fails and clear its timer once settled ([1576d9a](https://github.com/ExaDev/wire-mesh/commit/1576d9a772ba408d3dbce47060e17cca2bd97d65))
* **core:** handle a round trip's promise from its creation, so a close cannot leave it unhandled ([f4b31fa](https://github.com/ExaDev/wire-mesh/commit/f4b31fa2ea8c224d64253149c42f9cc9e076eec7))
* **core:** handle the rejection of the ack pump and of an unidentified connection, and guard loops ([1ba69cb](https://github.com/ExaDev/wire-mesh/commit/1ba69cbd8fc3a1ec28600192981469f64c73c930))
* **core:** never drop an item a stopped loop has taken, and report what the interval suppressed ([af1d02d](https://github.com/ExaDev/wire-mesh/commit/af1d02d8741ad78aade3c9c406d1170f53066b14))
* **core:** settle a request made during pairing setup, and close a link that ends unanswered ([22e93f4](https://github.com/ExaDev/wire-mesh/commit/22e93f4427f91b80cfd4e3b08a90ba005c27189a))
* **core:** settle every waiter on close, loop end and silence, and remove its registration ([b19e2f3](https://github.com/ExaDev/wire-mesh/commit/b19e2f3079ad121f1f0cd909467a5fa92383a304))
* **sfu:** contain a failed request to itself in each participant's loop, and guard the rule ([c361e71](https://github.com/ExaDev/wire-mesh/commit/c361e71610ef5c7979e44d34b4684401fc74f9da))
* **web-console:** handle every started promise, close a failed negotiation, queue a peer late ([5f92ae4](https://github.com/ExaDev/wire-mesh/commit/5f92ae4eb674570756a4a0f8e9e682acc1303180))

### Styles

* **core:** keep the fault reporter's leading comment above its import ([e522e04](https://github.com/ExaDev/wire-mesh/commit/e522e040838f42b9b998641e6970303355ac2eac))

### Miscellaneous Chores

* **lint:** refuse Node-only APIs in the source of packages that run outside Node ([d662f65](https://github.com/ExaDev/wire-mesh/commit/d662f650b9c0f4338ef8e1038208963f8ee97db2))

## [4.1.5](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.1.4...wire-mesh-core%404.1.5) (2026-11-14)

### Code Refactoring

* **conformance:** let a hello verdict have exactly one answer ([f5a0f14](https://github.com/ExaDev/wire-mesh/commit/f5a0f14b99727631bd1d4a02f0f1a03ae3b15a48))

### Tests

* **conformance:** refuse a layout-1 file through the section schema ([6d2db6f](https://github.com/ExaDev/wire-mesh/commit/6d2db6f7f933d885ffd8f053199c4c1b38172b81))

## [4.1.4](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.1.3...wire-mesh-core%404.1.4) (2026-11-14)

### Styles

* **core:** format the lockfile zod test as the linter does ([252103f](https://github.com/ExaDev/wire-mesh/commit/252103f60eb5b5ee4d1c205c134a2c0eaca5e33b))

### Build System

* **core:** generate the schemas with cddl.js 1.0.11 and drop the repository's own anchoring ([8a15b24](https://github.com/ExaDev/wire-mesh/commit/8a15b24decebfa00945ed634b0cf1ff9ce442ff0))
* **core:** keep one zod copy on the runtime path ([4b40a3c](https://github.com/ExaDev/wire-mesh/commit/4b40a3cc7a3becf665828272000a5c6edd5dd252))
* **core:** move to cddl.js 2.0.0, which takes zod as a peer dependency ([4d9c786](https://github.com/ExaDev/wire-mesh/commit/4d9c78618d7d682c84f7602f6ba00f25ad452a88))

## [4.1.3](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.1.2...wire-mesh-core%404.1.3) (2026-11-14)

### Bug Fixes

* **core:** give a verdict for a refused key and refuse keys with a torsion component ([be4001f](https://github.com/ExaDev/wire-mesh/commit/be4001f26879511e456f73896246c0900864f9a9))
* **core:** refuse small-order and non-canonical Ed25519 identity keys ([73365de](https://github.com/ExaDev/wire-mesh/commit/73365def1b0608aae9f4b55d891040e559c7a68d))

### Styles

* **core:** apply the lint formatting that the build step rewrites ([be099d6](https://github.com/ExaDev/wire-mesh/commit/be099d64079ad6569e1d889e4dd4a795e2131656))
* **core:** format the port stubs of the passthrough test as the linter does ([09eeca2](https://github.com/ExaDev/wire-mesh/commit/09eeca2d14f36e14fe88025eb1f7b09779749856))

### Tests

* **core:** pin the cached key verdict, the non-canonical R rule and the error passthrough ([a1cb88a](https://github.com/ExaDev/wire-mesh/commit/a1cb88aacd8bbd5497ab10936a0da9a51b215bb8))

## [4.1.2](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.1.1...wire-mesh-core%404.1.2) (2026-11-14)

### Bug Fixes

* **core:** drop a hello whose handling fails without ending the session or losing a channel ([c23bf9b](https://github.com/ExaDev/wire-mesh/commit/c23bf9b57a7311316364b6555ff3133e1818d47f))

## [4.1.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.1.0...wire-mesh-core%404.1.1) (2026-11-14)

### Bug Fixes

* **core:** anchor the generated string patterns and refuse malformed verbs at minting ([912ca14](https://github.com/ExaDev/wire-mesh/commit/912ca1413d9837d405d531f09d750261c3c1318c))

### Tests

* **conformance:** pin the whole-string patterns with values outside the grammar ([e2fdd16](https://github.com/ExaDev/wire-mesh/commit/e2fdd16600e87d6789ac276d5be4c293978e3247))

## [4.1.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.8...wire-mesh-core%404.1.0) (2026-11-14)

### Features

* **conformance:** make the secure-channel vectors uniformly typed, fully checked and registered ([4c571c4](https://github.com/ExaDev/wire-mesh/commit/4c571c4aef6e8cf76f47a7f30ade3cbe48980a1f))
* **conformance:** pin counter width, refusal reasons and malformed input in the vectors ([d8b73fb](https://github.com/ExaDev/wire-mesh/commit/d8b73fb44158ad44a85a66c4fccb6a67d968aae0))
* **core:** drop a channel whose counter is spent and refuse hellos only for key faults ([0b2c703](https://github.com/ExaDev/wire-mesh/commit/0b2c703cc4412fefcce523891bc0901c29ba8b16))
* **core:** never let a hello take the session down, and wrap key faults in every identity adapter ([014f81c](https://github.com/ExaDev/wire-mesh/commit/014f81c2c1527619607e65f6a269255e11ab6c86))
* **core:** report why a hello or a sealed frame was refused ([844cec5](https://github.com/ExaDev/wire-mesh/commit/844cec5f9eec20af0d89548ec720ffff34ad0232))

### Bug Fixes

* **core:** refuse to seal past the largest counter held exactly ([de932d3](https://github.com/ExaDev/wire-mesh/commit/de932d37c0b4abf155969b2cd1231e5828a435bf))
* **core:** validate the first send counter when the relay channels are built ([03d80fc](https://github.com/ExaDev/wire-mesh/commit/03d80fc7bb1244fe0fbc2cd03d47d43dd5a266b1))

### Documentation

* **conformance:** say only what the registrations and the vector description check ([8cc52d8](https://github.com/ExaDev/wire-mesh/commit/8cc52d8cd98495f4feba47923a1e99d0e56934db))

### Styles

* **core:** format the new identity and channel tests as the linter does ([39dd69c](https://github.com/ExaDev/wire-mesh/commit/39dd69ca2ca58225f7871a9764f395185e85f281))
* **core:** format the secure-channel conformance test as the linter does ([e265553](https://github.com/ExaDev/wire-mesh/commit/e26555350a6a51f75e4448d9a10eca1c423f561c))

### Tests

* **core:** check every secure-channel vector against the real channel ([9bdf0d0](https://github.com/ExaDev/wire-mesh/commit/9bdf0d02a59ba8fe7e590f4a9a37a7f18975f069))

## [4.0.8](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.7...wire-mesh-core%404.0.8) (2026-11-04)

### Bug Fixes

* **core:** clear settled manage-request timers ([6aae0a0](https://github.com/ExaDev/wire-mesh/commit/6aae0a0efee9a44b94612df6dd384c707d47f106))

## [4.0.7](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.6...wire-mesh-core%404.0.7) (2026-10-21)

### Bug Fixes

* **core:** answer a room.rekey only once its keys are stored ([70831f5](https://github.com/ExaDev/wire-mesh/commit/70831f5e26a48c52489b5724fbe83664b350284c)), references [#338](https://github.com/ExaDev/wire-mesh/issues/338)

## [4.0.6](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.5...wire-mesh-core%404.0.6) (2026-10-21)

### Bug Fixes

* **core:** check a public key's size before encoding its import cache id ([3f5aaea](https://github.com/ExaDev/wire-mesh/commit/3f5aaea0a4bb7a67ddf6bc65c8233322ae370f99))
* **core:** count keys still waiting on a verdict against the cache budget ([d9d0b8a](https://github.com/ExaDev/wire-mesh/commit/d9d0b8adc7381cb4ebeb66bc24df3b20eb2b05c0))
* **core:** refuse an oversized advert before building its cache key ([168f87b](https://github.com/ExaDev/wire-mesh/commit/168f87b4afb83669355f41f94f532ce673ae9ea1))

### Performance Improvements

* **core:** remember peer-advert verdicts and imported verification keys ([fb270eb](https://github.com/ExaDev/wire-mesh/commit/fb270eb7e12fc2b6be32cf7c73fb833665e3a1c2))

### Build System

* **core:** regenerate the exports map for the verdict cache module ([786ec68](https://github.com/ExaDev/wire-mesh/commit/786ec685fcdd431aa4db8f4c02b6260316383723))

## [4.0.5](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.4...wire-mesh-core%404.0.5) (2026-10-19)

### Bug Fixes

* **core:** keep a device's newest advert when an older one arrives later ([e0b0a98](https://github.com/ExaDev/wire-mesh/commit/e0b0a987677ad426b0e824b5d70e1daffa303d28))

## [4.0.4](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.3...wire-mesh-core%404.0.4) (2026-10-10)

### Code Refactoring

* **core:** satisfy the eslint-config 3 rules ([83288a6](https://github.com/ExaDev/wire-mesh/commit/83288a69751a3eebe7a69e76b006cedffdb3499a))

### Build System

* **deps:** bump @exadev/eslint-config to 3.0.0 ([65c0503](https://github.com/ExaDev/wire-mesh/commit/65c050346059bafab4531921422d54fadc0eaf8a))

## [4.0.3](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.2...wire-mesh-core%404.0.3) (2026-10-04)

### Documentation

* describe implemented domains and remaining gaps in the core and Rust readmes ([c97846c](https://github.com/ExaDev/wire-mesh/commit/c97846c5fd46cbf1dc7a20436b04d30798f3ea04))

## [4.0.2](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.1...wire-mesh-core%404.0.2) (2026-10-02)

### Miscellaneous Chores

* licence the repository and every package MIT ([ace8ac3](https://github.com/ExaDev/wire-mesh/commit/ace8ac3719c8b038baf94e1900fae16989ea556b))
* place each package's licence field where tsdown writes it ([992feab](https://github.com/ExaDev/wire-mesh/commit/992feab5f588369bac479b7a6e2bbaa0074d8599))
* place the licence field immediately before packageManager, as tsdown writes it ([fdbe61f](https://github.com/ExaDev/wire-mesh/commit/fdbe61f64e0e217e58039730be71dbb9839720fb))

## [4.0.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%404.0.0...wire-mesh-core%404.0.1) (2026-10-02)

### Bug Fixes

* **core:** bound a session's frame log to a recent-activity window ([16a6799](https://github.com/ExaDev/wire-mesh/commit/16a679906c03f7e533b967180ac02b8e75bb9455))

### Tests

* **core:** name the frames-past-window count the frame log test uses ([5377bfd](https://github.com/ExaDev/wire-mesh/commit/5377bfd1e878b4b042e5f4a05c40696b131f131f))

## [4.0.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.11.0...wire-mesh-core%404.0.0) (2026-10-02)

### ⚠ BREAKING CHANGES

* **core:** EvaluationOutcome gains a "rejected" variant that
  carries no incumbent, so a caller reading result.incumbent must narrow
  on result.outcome first.

### Bug Fixes

* **core:** reject a coordinator term a later claim cannot supersede ([c1ae4d7](https://github.com/ExaDev/wire-mesh/commit/c1ae4d74683151144f2e566d18b0cae75f7f61ff))

## [3.11.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.10.0...wire-mesh-core%403.11.0) (2026-10-02)

### Features

* **core:** carry core/data frames between devices over a relay pairing ([bab75e5](https://github.com/ExaDev/wire-mesh/commit/bab75e5d94b1370205292cc3b36e37a461629e06))

## [3.10.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.9.0...wire-mesh-core%403.10.0) (2026-10-02)

### Features

* **core:** front a relay hub's clients over an uplink ([b4e5d43](https://github.com/ExaDev/wire-mesh/commit/b4e5d433b21bb5da6a893861697644cf5f761d3d))
* **spec:** let a relay connection front several devices ([0962ba8](https://github.com/ExaDev/wire-mesh/commit/0962ba8d66c978c8e9ff4a0391c0b1d129d25b33))

## [3.9.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.8.0...wire-mesh-core%403.9.0) (2026-10-01)

### Features

* **core:** carry a request's refusal code on a typed error ([0df61aa](https://github.com/ExaDev/wire-mesh/commit/0df61aa95cf38136314e9b2c4f6efa1260722033))
* **core:** publish token-scope as a subpath ([531a28b](https://github.com/ExaDev/wire-mesh/commit/531a28b2f4545bc78c19665246ada1a4c1bc8c4e))

## [3.8.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.7.2...wire-mesh-core%403.8.0) (2026-10-01)

### Features

* **core:** gate a capability request on a presented manage:request token ([c87cb09](https://github.com/ExaDev/wire-mesh/commit/c87cb099ed3e262468af3214e3e6ce3954bf1ca1))
* **core:** verify and mint tokens under a grant-capability ([5f57466](https://github.com/ExaDev/wire-mesh/commit/5f57466de2950ea82df606c3e9f4054c6820f5a4))
* **spec:** define the grant permission and subject-mode conditions ([d6ea599](https://github.com/ExaDev/wire-mesh/commit/d6ea5993e2ccdd02ccdf7d2bf3a102a1cf965a3e))
* **spec:** define the request permission as manage:request ([e41b4da](https://github.com/ExaDev/wire-mesh/commit/e41b4da25bacad26912c37722ca92684537c4f1e))

## [3.7.2](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.7.1...wire-mesh-core%403.7.2) (2026-10-01)

### Documentation

* **spec:** record the grant and request permissions as open design again ([46a3955](https://github.com/ExaDev/wire-mesh/commit/46a3955eea070a4d734caa2b709e72563ebccee1))

## [3.7.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.7.0...wire-mesh-core%403.7.1) (2026-10-01)

### Tests

* pin that a delegator may name itself as its delegation's bearer ([02f9684](https://github.com/ExaDev/wire-mesh/commit/02f9684e6a6455cf4beaf5c7410e921203c46dbb))

## [3.7.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.6.1...wire-mesh-core%403.7.0) (2026-10-01)

### Features

* **core:** let a dialled session report the frames it receives ([874dfb6](https://github.com/ExaDev/wire-mesh/commit/874dfb6c41edfd7d5d18765671c8acf49a66cdf8))

### Bug Fixes

* **core:** verify a device's own notices in a DM under the either-participant root policy ([6d2822a](https://github.com/ExaDev/wire-mesh/commit/6d2822a3df374aad3ab26b4453206ff863c4eb5d))

## [3.6.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.6.0...wire-mesh-core%403.6.1) (2026-10-01)

### Bug Fixes

* **core:** reject an unanswered ping with a typed PingTimeoutError ([9e9323b](https://github.com/ExaDev/wire-mesh/commit/9e9323bb136880eaa887fd1a8e54e3fc1e18b544))

### Documentation

* **core:** split the sendPingMeasureRtt contract into paragraphs without dash separators ([c3ae016](https://github.com/ExaDev/wire-mesh/commit/c3ae016a389e8fa16c4a3d7d59275662543b78b3))

## [3.6.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.5.1...wire-mesh-core%403.6.0) (2026-10-01)

### Features

* **core:** let a room key store and the rekey callback be asynchronous ([6136900](https://github.com/ExaDev/wire-mesh/commit/6136900ea9dda357b0cb822f27906ce81d2863b8))

## [3.5.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.5.0...wire-mesh-core%403.5.1) (2026-10-01)

### Bug Fixes

* **core:** report a first connect that fails instead of staying connecting ([3d94922](https://github.com/ExaDev/wire-mesh/commit/3d949225bcbd32e28f96733bd647714e5a30a671))

## [3.5.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.4.0...wire-mesh-core%403.5.0) (2026-09-30)

### Features

* **core:** carry relay offers in peer-advert's extension tail ([2e64322](https://github.com/ExaDev/wire-mesh/commit/2e643223fb0186cabca86ef9fa4c9a7900f8261f)), closes [#292](https://github.com/ExaDev/wire-mesh/issues/292)
* **core:** implement the gossiped coordinator election over coordinator-frame ([efdb099](https://github.com/ExaDev/wire-mesh/commit/efdb0996d880367f32074d839a2bc24a1e6e13d5)), closes [#291](https://github.com/ExaDev/wire-mesh/issues/291)

### Bug Fixes

* **core:** generate the exports map from globbed entries and fail CI on a dirty build ([87ee5fa](https://github.com/ExaDev/wire-mesh/commit/87ee5fabc97c686ec9998af3acb187f4917d434f))
* **core:** narrow the exports map with a type predicate, not an object check ([e07f375](https://github.com/ExaDev/wire-mesh/commit/e07f3751e9024b8a6b7864177aebd85755148094))

### Code Refactoring

* **core:** derive tsdown build entries from the package exports map ([dd0b4e7](https://github.com/ExaDev/wire-mesh/commit/dd0b4e7ad911358f48c652eca437420ce26f8bee))

### Build System

* **core:** build coordinator-election as its own package entry ([ecd2057](https://github.com/ExaDev/wire-mesh/commit/ecd2057b68e98ce88839f0a80f96e2abddb8db4f))
* **core:** build relay-advert as its own package entry ([ac51782](https://github.com/ExaDev/wire-mesh/commit/ac5178252bdede8bdc0eaa8ff2e54e433f5e79da))

## [3.4.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.3.1...wire-mesh-core%403.4.0) (2026-09-30)

### Features

* **core:** encode, decode and merge the certificate hashes a node announces ([20f6f50](https://github.com/ExaDev/wire-mesh/commit/20f6f5097ba6e2fbccb95286eb3715dfa8fb3a4e))
* **core:** let a connection say which address reaches its peer now, and redial with it ([6a7afec](https://github.com/ExaDev/wire-mesh/commit/6a7afecf211cc3c27fbbaabfbef3dea1fb6f6a93))

### Bug Fixes

* **core:** count a session's reconnect attempts afresh once the peer answers ([d4dfc2d](https://github.com/ExaDev/wire-mesh/commit/d4dfc2dd5aed6d7ca3d3563f42173223501794eb))

## [3.3.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.3.0...wire-mesh-core%403.3.1) (2026-09-29)

### Bug Fixes

* **core:** cancel the reader when closing a byte stream whose session has ended ([59e0407](https://github.com/ExaDev/wire-mesh/commit/59e040718277d3cf303764e27bff7dd01a1692eb))
* **core:** forget relay pairings when a session gets a new connection ([dace59d](https://github.com/ExaDev/wire-mesh/commit/dace59d382c10d02e47d66c8557e0dc256eaebfe))

## [3.3.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.2.0...wire-mesh-core%403.3.0) (2026-09-29)

### Features

* **core:** let a pinned address list several certificate hashes ([432b45d](https://github.com/ExaDev/wire-mesh/commit/432b45dcaff5e8f104c702949ed60cb3feeb8ca2))

## [3.2.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.1.0...wire-mesh-core%403.2.0) (2026-09-29)

### Features

* **core:** carry frames over a byte stream and address a node by a pinned certificate hash ([846f8cc](https://github.com/ExaDev/wire-mesh/commit/846f8cc92963d145ed86e1cd59115d22961615a4))
* **core:** let the side that opens a byte stream make it visible to its peer ([4d5d07f](https://github.com/ExaDev/wire-mesh/commit/4d5d07f44787454f1c1a30ff1a9bf6781db1b1e4))

## [3.1.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.0.1...wire-mesh-core%403.1.0) (2026-09-29)

### Features

* **core:** let a relay hub hold other devices' logs while they are offline ([0100500](https://github.com/ExaDev/wire-mesh/commit/01005001f0b0f7adac7acdf27b9d2d10458657c5))

## [3.0.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%403.0.0...wire-mesh-core%403.0.1) (2026-09-29)

### Code Refactoring

* **core:** take only the send half of a session in the capability primitives ([bed7719](https://github.com/ExaDev/wire-mesh/commit/bed7719d45b3a0cd8910f650712d2193ea793972))

## [3.0.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%402.1.0...wire-mesh-core%403.0.0) (2026-09-29)

### ⚠ BREAKING CHANGES

* **core:** manage frames sent through a relay are sealed in the
  secure channel of spec/secure-channel.cddl. A peer on an older core
  cannot exchange them with this one.

### Features

* **core:** carry everything sent through a relay in a secure channel ([e0928e0](https://github.com/ExaDev/wire-mesh/commit/e0928e057aa2b3278b0ecff8e8da27c26f3439dc))
* **core:** the handshake and sealed frames of the secure channel ([e45ac55](https://github.com/ExaDev/wire-mesh/commit/e45ac550ad2c2c40035b1de015b7ccf2b611be48))
* **spec:** define an end-to-end secure channel inside relay-data ([80a993b](https://github.com/ExaDev/wire-mesh/commit/80a993bb4859f092743836b8d71ef7e8e019fbd3))

### Documentation

* point the relay description at the secure channel that defines its ciphertext ([7968b75](https://github.com/ExaDev/wire-mesh/commit/7968b75c08d8cf1fe401188003b2edda88deb4b1))

## [2.1.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%402.0.2...wire-mesh-core%402.1.0) (2026-09-29)

### Features

* **core:** let a relay hub restrict which advert extensions it carries ([0bfe487](https://github.com/ExaDev/wire-mesh/commit/0bfe487996827602709b8f145bc6627a0f2d330a))

## [2.0.2](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%402.0.1...wire-mesh-core%402.0.2) (2026-09-29)

### Bug Fixes

* **core:** do not call unref on a timer handle that has none ([5216d23](https://github.com/ExaDev/wire-mesh/commit/5216d23aafd6a69ede7e38cce7840d58f3246976))

## [2.0.1](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%402.0.0...wire-mesh-core%402.0.1) (2026-09-20)

### Bug Fixes

* **core:** forget a relay pairing when a request through it times out ([4d6dc9e](https://github.com/ExaDev/wire-mesh/commit/4d6dc9e1305ef2ebe5cd6598ca9221831fd62ffe))

## [2.0.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%401.59.0...wire-mesh-core%402.0.0) (2026-09-20)

### ⚠ BREAKING CHANGES

* **core:** createRelayHub now requires an `identity` option carrying
  verify/deriveDeviceId, and a peer-advert built without `identity-key` and
  `signature` is refused by every receiver.
* **spec:** peer-advert now has two mandatory fields, so an advert built
  without them no longer decodes and every advert must be signed by the device
  it names.
* **rust,conformance:** PeerAdvert has two new mandatory fields in Rust as well, so
  an advert decoded or constructed without them is rejected.

### Features

* **core:** sign every self-advert and verify every gossiped one ([fac52c1](https://github.com/ExaDev/wire-mesh/commit/fac52c18ea37adfa544a1eb130a1de967d72b3c3))
* **rust,conformance:** carry the advert's key and signature through the wire crate ([535ac92](https://github.com/ExaDev/wire-mesh/commit/535ac929cec83980701edfc180b67e149454b132))
* **spec:** require every peer-advert to carry its device's key and signature ([aa278fb](https://github.com/ExaDev/wire-mesh/commit/aa278fbaa9c016dfd24eb88022f950743de5ef8e))

### Documentation

* describe authenticated peer discovery and where an advert is checked ([a57bc06](https://github.com/ExaDev/wire-mesh/commit/a57bc06c7ce48b9bf367f85ee07a9e4897bb23d0))

### Styles

* drop the double-hyphen dash from newly written comments and prose ([f754ff6](https://github.com/ExaDev/wire-mesh/commit/f754ff6abba5aa9e5a72e603fa857a193feb4024))

### Tests

* cover what an advert has to prove, and move every fixture onto real keys ([9304015](https://github.com/ExaDev/wire-mesh/commit/9304015c1b7502e58f539025f9efd47f70a6eed8))

## [1.59.0](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%401.58.7...wire-mesh-core%401.59.0) (2026-09-20)

### Features

* **core:** export and restore a relay connection's registry and pairing state ([861f7cf](https://github.com/ExaDev/wire-mesh/commit/861f7cf600c69857667bf2077827de2233420d1a))

### Documentation

* point the eviction comments at the issue that reports the dropped response ([37b80ca](https://github.com/ExaDev/wire-mesh/commit/37b80cad261e0a8928417ca31bf86c26127394dc))

## [1.58.7](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%401.58.6...wire-mesh-core%401.58.7) (2026-09-19)

### Bug Fixes

* **core:** match only the wasm-bindgen glue module in tsdown neverBundle ([24cfe8b](https://github.com/ExaDev/wire-mesh/commit/24cfe8bb46356450ea957ce5e4da73e3af1b9faa))

## [1.58.6](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%401.58.5...wire-mesh-core%401.58.6) (2026-09-19)

### Documentation

* state the Rust toolchain prerequisites for working in ts/ ([e705063](https://github.com/ExaDev/wire-mesh/commit/e70506316d9e0eb2a417d94579f0b4101413f07b))

### Build System

* **core:** build wasm-dist through a turbo task its consumers depend on ([1209f6a](https://github.com/ExaDev/wire-mesh/commit/1209f6abf42e5c4a5b6f890077622e9c187bafee))
* **core:** name the exact wasm-bindgen-cli version when it is missing or mismatched ([9b40068](https://github.com/ExaDev/wire-mesh/commit/9b4006869223d9f2754923bf8239f54662b93955))

## [1.58.5](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%401.58.4...wire-mesh-core%401.58.5) (2026-09-19)

### Build System

* **core:** move the tsdown external option to deps.neverBundle ([4273e63](https://github.com/ExaDev/wire-mesh/commit/4273e63e649f629dae85551a2fbd8f559d99ff96))

## [1.58.4](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%401.58.3...wire-mesh-core%401.58.4) (2026-09-19)

### Bug Fixes

* **core:** refuse to pack without the wasm-bindgen output ([554f12c](https://github.com/ExaDev/wire-mesh/commit/554f12cc0709150cf90332f48783edaa040244a1))

## [1.58.3](https://github.com/ExaDev/wire-mesh/compare/wire-mesh-core%401.58.2...wire-mesh-core%401.58.3) (2026-09-19)

### Bug Fixes

* **core:** take trilean 1.6.2, whose published manifest resolves outside its own monorepo ([ed1f21f](https://github.com/ExaDev/wire-mesh/commit/ed1f21ffbd26ddb048af770012105e3808136ab7))

### Build System

* **ts:** release the workspace through @exadev/semantic-release-workspace ([650a0f5](https://github.com/ExaDev/wire-mesh/commit/650a0f560b620f35716548c77120ef970d535dd9))
