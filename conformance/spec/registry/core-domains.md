# Core domain registry

Append-only. A `core/*` domain name is spec-owned and defined in `handshake.md`'s `core-domain-name` rule. An entry is never renumbered or reused; a domain no longer in active use is marked retired here, not removed.

| Domain | Defined in | Status |
|---|---|---|
| `core/management` | `management.md` | active |
| `core/exec` | `exec.md` | active |
| `core/data` | `data-domain.md` | active |
| `core/federation` | `federation.md` | retired — no frames defined; cross-scope sharing now uses ordinary capability tokens (`tokens.md`) and discovery (`discovery.md`) instead |
| `core/webrtc` | `webrtc.md` | active |
| `core/room` | `room.md` | active |
| `core/bulk` | `bulk.md` | active |
| `core/version` | `version.md` | active |

Third parties do not add entries here — see `namespaced-domain-id` in `handshake.md` for the registrant-owned namespace anyone else uses instead.
