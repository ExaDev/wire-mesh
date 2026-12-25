//! The generic, capability-agnostic `capability.grant` primitive (`conformance/spec/management.md`), mirrored from the TypeScript core's `domain/capability-grant.ts`.
//!
//! Pushes an already-minted capability token unprompted to a peer (`send_capability_grant`) and validates incoming pushes against all four `conformance/spec/management.md` verifier obligations (`CapabilityGrantHandler`) before delivering [`CapabilityGrantEvent`] to domain code.

use core::time::Duration;
use std::sync::Arc;

use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageError, ManageOk, ManageOutcome, ManageParams,
};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};

use wire_mesh_kernel::domain::path_trace::ManageRequestSender;
use wire_mesh_kernel::domain::revocation::RevocationCheck;
use wire_mesh_kernel::domain::tokens::{verify_capability_token, TokenVerdict};
use wire_mesh_kernel::ports::{Clock, CoreError, Identity};

/// Inner command verb for an unsolicited `capability.grant` push (`conformance/spec/management.md`).
pub const CAPABILITY_GRANT_VERB: &str = "capability.grant";

/// Builds a `capability.grant` manage command per `conformance/spec/management.md`. The outer `ManageCommand.verb` is the granted capability string itself so per-capability handlers can route pushes alongside `capability.request`.
#[must_use]
pub fn build_capability_grant_command(
    capability: &str,
    granted_token: &CoseSign1,
) -> ManageCommand {
    let token_bytes = wire_mesh_kernel::wire::to_vec(granted_token);
    let token_value: CborValue = wire_mesh_kernel::wire::decode_exact(&token_bytes)
        .unwrap_or_else(|_| unreachable!("an encoded CoseSign1 always decodes as a CborValue"));
    let mut params = CanonicalMap::new();
    let _ = params.insert(
        "verb".to_owned(),
        CborValue::Text(CAPABILITY_GRANT_VERB.to_owned()),
    );
    let _ = params.insert("granted-token".to_owned(), token_value);
    ManageCommand {
        verb: CapabilityVerb(capability.to_owned()),
        params: ManageParams::Json(params),
    }
}

/// Extracts and strictly decodes `granted-token` from a `capability.grant` params map, tolerating open-tail extensions (`* tstr => any`).
#[must_use]
pub fn parse_capability_grant(params: &ManageParams) -> Option<CoseSign1> {
    let ManageParams::Json(map) = params else {
        return None;
    };
    let verb = match map.get(&"verb".to_owned()) {
        Some(CborValue::Text(s)) => s.as_str(),
        _ => return None,
    };
    if verb != CAPABILITY_GRANT_VERB {
        return None;
    }
    let token_val = map.get(&"granted-token".to_owned())?;
    let bytes = wire_mesh_kernel::wire::to_vec(token_val);
    wire_mesh_kernel::wire::decode_exact::<CoseSign1>(&bytes).ok()
}

/// Pushes an already-minted `granted_token` over `sender`, returning the peer's raw `ManageOutcome` (`Ok` on validation success, or a `manage-error` carrying the validation failure code).
///
/// # Errors
///
/// Propagates transport or session errors from `sender`.
pub async fn send_capability_grant(
    sender: &dyn ManageRequestSender,
    capability: &str,
    granted_token: &CoseSign1,
    scope: CapabilityScope,
    timeout: Option<Duration>,
) -> Result<ManageOutcome, CoreError> {
    sender
        .send_manage_request(
            build_capability_grant_command(capability, granted_token),
            scope,
            None,
            timeout,
        )
        .await
}

/// Pushes an already-minted `granted_token` to `target` through a relay pairing on `session`.
///
/// # Errors
///
/// Propagates transport, relay, or session errors from `session`.
pub async fn send_capability_grant_via(
    session: &crate::domain::session::Session,
    target: DeviceId,
    capability: &str,
    granted_token: &CoseSign1,
    scope: CapabilityScope,
    timeout: Option<Duration>,
) -> Result<ManageOutcome, CoreError> {
    session
        .send_manage_request_via(
            target,
            build_capability_grant_command(capability, granted_token),
            scope,
            None,
            timeout,
        )
        .await
}

/// One incoming, fully-verified `capability.grant` surfaced to domain code after all four `conformance/spec/management.md` verifier obligations have passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityGrantEvent {
    pub capability: String,
    pub granted_token: CoseSign1,
    pub scope: CapabilityScope,
    pub granter_device: DeviceId,
}

/// Notification callback invoked once for each validated incoming grant.
pub type CapabilityGrantCallback = Arc<dyn Fn(CapabilityGrantEvent) + Send + Sync>;

/// Construction options for [`CapabilityGrantHandler`].
pub struct CapabilityGrantHandlerOptions {
    /// Capability verb this handler accepts pushed grants for.
    pub capability: String,
    /// Local identity of the recipient: obligation 1 pins `granted-token.bearer` to `identity.device_id()`.
    pub identity: Arc<dyn Identity>,
    pub clock: Arc<dyn Clock>,
    pub revocation: Arc<dyn RevocationCheck>,
    /// Peer device-id authenticated on direct connections when no relayed `from_device` is attached to the incoming request.
    pub granter_device: DeviceId,
    pub on_grant: CapabilityGrantCallback,
}

/// Reusable handler for one capability's incoming `capability.grant` pushes, mirroring `createCapabilityGrantHandler` in TypeScript.
pub struct CapabilityGrantHandler {
    capability: String,
    identity: Arc<dyn Identity>,
    clock: Arc<dyn Clock>,
    revocation: Arc<dyn RevocationCheck>,
    granter_device: DeviceId,
    on_grant: CapabilityGrantCallback,
}

fn error_outcome(code: &str) -> ManageOutcome {
    ManageOutcome::Error(ManageError {
        code: code.to_owned(),
        message: None,
    })
}

impl CapabilityGrantHandler {
    /// Builds a handler from `options`.
    #[must_use]
    pub fn new(options: CapabilityGrantHandlerOptions) -> Self {
        Self {
            capability: options.capability,
            identity: options.identity,
            clock: options.clock,
            revocation: options.revocation,
            granter_device: options.granter_device,
            on_grant: options.on_grant,
        }
    }

    /// Fallback granter device identifier used when a transport session does not supply an authenticated `from_device`.
    #[must_use]
    pub const fn granter_device(&self) -> &DeviceId {
        &self.granter_device
    }

    /// Validates an incoming `capability.grant` command against all four `conformance/spec/management.md` verifier obligations and delivers [`CapabilityGrantEvent`] on success.
    pub async fn handle_grant(
        &self,
        command: &ManageCommand,
        scope: &CapabilityScope,
        granter_device: DeviceId,
    ) -> ManageOutcome {
        if command.verb.0 != self.capability {
            return error_outcome("malformed");
        }
        let Some(granted_token) = parse_capability_grant(&command.params) else {
            return error_outcome("malformed");
        };

        // Obligations 1 and 3: verify signature, expiry, revocation, chain, and bearer == recipient.
        let verdict = verify_capability_token(
            &*self.identity,
            &*self.clock,
            &*self.revocation,
            &granted_token,
            Some(*self.identity.device_id()),
        )
        .await;
        let claims = match verdict {
            TokenVerdict::Valid { claims, .. } => claims,
            TokenVerdict::Invalid(rejection) => return error_outcome(rejection.reason_code()),
        };

        // Obligation 2: token capability matches outer manage-command verb.
        if claims.capability.0 != self.capability {
            return error_outcome("capability_mismatch");
        }

        // Obligation 4: token scope equals or roots the enclosing request scope.
        if !scope.is_within(&claims.scope) {
            return error_outcome("scope_mismatch");
        }

        (self.on_grant)(CapabilityGrantEvent {
            capability: self.capability.clone(),
            granted_token,
            scope: scope.clone(),
            granter_device,
        });
        ManageOutcome::Ok(ManageOk::default())
    }
}

#[async_trait::async_trait]
impl crate::domain::session::ManageRequestHandler for CapabilityGrantHandler {
    async fn handle(
        &self,
        request: crate::domain::session::IncomingManageRequest,
    ) -> ManageOutcome {
        let granter = request.from_device.unwrap_or(self.granter_device);
        self.handle_grant(&request.command, &request.scope, granter)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use wire_mesh_kernel::adapters::NodeIdentity;
    use wire_mesh_kernel::domain::cose::sign_cose_sign1;
    use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken};
    use wire_mesh_kernel::domain::revocation::RevocationView;
    use wire_mesh_kernel::wire::management::{RevocationClaims, RevocationEntry};
    use wire_mesh_kernel::wire::tokens::TokenClaims;

    const NOW_MS: u64 = 1_893_456_000_000;
    const HOUR_MS: u64 = 3_600_000;
    const TEST_CAPABILITY: &str = "room:member";

    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now_unix_ms(&self) -> u64 {
            self.0
        }
    }

    fn test_scope() -> CapabilityScope {
        CapabilityScope {
            kind: "room".to_owned(),
            path: Some("some-room".to_owned()),
        }
    }

    async fn mint_valid(
        granter: &NodeIdentity,
        bearer: DeviceId,
        capability: &str,
        scope: CapabilityScope,
    ) -> CoseSign1 {
        mint_capability_token(MintCapabilityToken {
            identity: granter,
            clock: &FixedClock(NOW_MS),
            token_id: vec![1, 2, 3, 4],
            bearer,
            capability: CapabilityVerb(capability.to_owned()),
            scope,
            expires: NOW_MS + HOUR_MS,
            not_before: None,
            delegations_remaining: None,
            parent: None,
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await
        .expect("mint")
    }

    fn make_handler(
        recipient: Arc<NodeIdentity>,
        granter: DeviceId,
        capability: &str,
        revocation: Arc<dyn RevocationCheck>,
        on_grant: CapabilityGrantCallback,
    ) -> CapabilityGrantHandler {
        CapabilityGrantHandler::new(CapabilityGrantHandlerOptions {
            capability: capability.to_owned(),
            identity: recipient,
            clock: Arc::new(FixedClock(NOW_MS)),
            revocation,
            granter_device: granter,
            on_grant,
        })
    }

    #[tokio::test]
    async fn build_and_parse_capability_grant_command_round_trip() {
        let granter = NodeIdentity::generate_es256();
        let recipient = NodeIdentity::generate_es256();
        let token = mint_valid(
            &granter,
            *recipient.device_id(),
            TEST_CAPABILITY,
            test_scope(),
        )
        .await;
        let cmd = build_capability_grant_command(TEST_CAPABILITY, &token);
        assert_eq!(cmd.verb.0, TEST_CAPABILITY);
        assert_eq!(cmd.params.command_verb(), CAPABILITY_GRANT_VERB);
        assert_eq!(parse_capability_grant(&cmd.params), Some(token.clone()));

        let wire = wire_mesh_kernel::wire::to_vec(&cmd);
        let back: ManageCommand =
            wire_mesh_kernel::wire::decode_exact(&wire).expect("decode command");
        assert_eq!(parse_capability_grant(&back.params), Some(token));
    }

    #[tokio::test]
    async fn rejects_malformed_and_outer_verb_mismatches() {
        let granter = NodeIdentity::generate_es256();
        let recipient = Arc::new(NodeIdentity::generate_es256());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_ref = Arc::clone(&seen);
        let handler = make_handler(
            Arc::clone(&recipient),
            *granter.device_id(),
            "exec:pty",
            Arc::new(RevocationView::new()),
            Arc::new(move |ev| seen_ref.lock().expect("lock").push(ev)),
        );
        let token = mint_valid(
            &granter,
            *recipient.device_id(),
            TEST_CAPABILITY,
            test_scope(),
        )
        .await;

        let mismatch = handler
            .handle_grant(
                &build_capability_grant_command(TEST_CAPABILITY, &token),
                &test_scope(),
                *granter.device_id(),
            )
            .await;
        assert_eq!(mismatch, error_outcome("malformed"));

        let mut missing_token = CanonicalMap::new();
        missing_token
            .insert(
                "verb".to_owned(),
                CborValue::Text(CAPABILITY_GRANT_VERB.to_owned()),
            )
            .expect("unique");
        let malformed = handler
            .handle_grant(
                &ManageCommand {
                    verb: CapabilityVerb("exec:pty".to_owned()),
                    params: ManageParams::Json(missing_token),
                },
                &test_scope(),
                *granter.device_id(),
            )
            .await;
        assert_eq!(malformed, error_outcome("malformed"));
        assert!(seen.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn enforces_all_four_management_obligations() {
        let granter = NodeIdentity::generate_es256();
        let recipient = Arc::new(NodeIdentity::generate_es256());
        let someone_else = NodeIdentity::generate_es256();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_ref = Arc::clone(&seen);
        let handler = make_handler(
            Arc::clone(&recipient),
            *granter.device_id(),
            TEST_CAPABILITY,
            Arc::new(RevocationView::new()),
            Arc::new(move |ev| seen_ref.lock().expect("lock").push(ev)),
        );

        // Obligation 1: bearer mismatch.
        let wrong_bearer = mint_valid(
            &granter,
            *someone_else.device_id(),
            TEST_CAPABILITY,
            test_scope(),
        )
        .await;
        assert_eq!(
            handler
                .handle_grant(
                    &build_capability_grant_command(TEST_CAPABILITY, &wrong_bearer),
                    &test_scope(),
                    *granter.device_id(),
                )
                .await,
            error_outcome("bearer_mismatch")
        );

        // Obligation 2: inner capability mismatch.
        let wrong_cap =
            mint_valid(&granter, *recipient.device_id(), "exec:pty", test_scope()).await;
        assert_eq!(
            handler
                .handle_grant(
                    &build_capability_grant_command(TEST_CAPABILITY, &wrong_cap),
                    &test_scope(),
                    *granter.device_id(),
                )
                .await,
            error_outcome("capability_mismatch")
        );

        // Obligation 3: tampered signature and expired token.
        let mut tampered = mint_valid(
            &granter,
            *recipient.device_id(),
            TEST_CAPABILITY,
            test_scope(),
        )
        .await;
        // Fill with non-zero bytes so ES256 scalar parsing succeeds and cryptographic verification fails with bad_signature rather than malformed syntax.
        tampered.signature.fill(1);
        assert_eq!(
            handler
                .handle_grant(
                    &build_capability_grant_command(TEST_CAPABILITY, &tampered),
                    &test_scope(),
                    *granter.device_id(),
                )
                .await,
            error_outcome("bad_signature")
        );

        let expired_claims = TokenClaims {
            token_id: vec![5; 16],
            issuer: *granter.device_id(),
            issuer_key: granter.identity_key().clone(),
            bearer: *recipient.device_id(),
            capability: CapabilityVerb(TEST_CAPABILITY.to_owned()),
            scope: test_scope(),
            expires: NOW_MS - 1,
            not_before: None,
            valid_until: None,
            conditions: None,
            parent: None,
            delegations_remaining: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
            extra: CanonicalMap::new(),
        };
        let expired = sign_cose_sign1(&granter, &expired_claims.encode_to_vec())
            .await
            .expect("sign");
        assert_eq!(
            handler
                .handle_grant(
                    &build_capability_grant_command(TEST_CAPABILITY, &expired),
                    &test_scope(),
                    *granter.device_id(),
                )
                .await,
            error_outcome("expired")
        );

        // Obligation 3: revoked token.
        let revoked_token = mint_valid(
            &granter,
            *recipient.device_id(),
            TEST_CAPABILITY,
            test_scope(),
        )
        .await;
        let rev_claims = RevocationClaims {
            token_id: vec![1, 2, 3, 4],
            issuer: *granter.device_id(),
            issuer_key: granter.identity_key().clone(),
            revoked_at: NOW_MS,
            authorization: None,
        };
        let rev_entry = RevocationEntry(
            sign_cose_sign1(&granter, &rev_claims.encode_to_vec())
                .await
                .expect("sign rev"),
        );
        let mut rev_view = RevocationView::new();
        rev_view
            .verify_and_insert(&rev_entry, &granter)
            .await
            .expect("insert");
        let rev_handler = make_handler(
            Arc::clone(&recipient),
            *granter.device_id(),
            TEST_CAPABILITY,
            Arc::new(rev_view),
            Arc::new(|_| {}),
        );
        assert_eq!(
            rev_handler
                .handle_grant(
                    &build_capability_grant_command(TEST_CAPABILITY, &revoked_token),
                    &test_scope(),
                    *granter.device_id(),
                )
                .await,
            error_outcome("revoked")
        );

        // Obligation 4: scope mismatch vs broader root scope.
        let wrong_scope = mint_valid(
            &granter,
            *recipient.device_id(),
            TEST_CAPABILITY,
            CapabilityScope {
                kind: "room".to_owned(),
                path: Some("other-room".to_owned()),
            },
        )
        .await;
        assert_eq!(
            handler
                .handle_grant(
                    &build_capability_grant_command(TEST_CAPABILITY, &wrong_scope),
                    &test_scope(),
                    *granter.device_id(),
                )
                .await,
            error_outcome("scope_mismatch")
        );
        assert!(seen.lock().expect("lock").is_empty());

        let root_scope = mint_valid(
            &granter,
            *recipient.device_id(),
            TEST_CAPABILITY,
            CapabilityScope {
                kind: "room".to_owned(),
                path: None,
            },
        )
        .await;
        assert_eq!(
            handler
                .handle_grant(
                    &build_capability_grant_command(TEST_CAPABILITY, &root_scope),
                    &test_scope(),
                    *granter.device_id(),
                )
                .await,
            ManageOutcome::Ok(ManageOk::default())
        );
        let recorded = seen.lock().expect("lock");
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].capability, TEST_CAPABILITY);
        assert_eq!(recorded[0].granted_token, root_scope);
        assert_eq!(recorded[0].scope, test_scope());
        assert_eq!(recorded[0].granter_device, *granter.device_id());
    }

    #[tokio::test]
    async fn round_trip_over_live_session() {
        use crate::adapters::TcpTransport;
        use crate::domain::session::{HandlerRegistry, Session};
        use std::net::SocketAddr;
        use tokio::sync::mpsc;
        use wire_mesh_kernel::ports::{Connection, OnConnection, Transport};

        let transport = TcpTransport::new();
        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let on_conn: OnConnection = Arc::new(move |conn| {
            let _ = tx.send(conn);
        });
        let guard = transport
            .listen("127.0.0.1:0", on_conn)
            .await
            .expect("listen");
        let addr: SocketAddr = guard.address().parse().expect("addr");
        let dialled = transport
            .connect(&format!("127.0.0.1:{}", addr.port()))
            .await
            .expect("connect");
        let accepted = rx.recv().await.expect("accepted");

        let granter = NodeIdentity::generate_es256();
        let recipient = Arc::new(NodeIdentity::generate_es256());
        let token = mint_valid(
            &granter,
            *recipient.device_id(),
            TEST_CAPABILITY,
            test_scope(),
        )
        .await;

        let (delivered_tx, mut delivered_rx) = mpsc::unbounded_channel::<CapabilityGrantEvent>();
        let handler = Arc::new(make_handler(
            Arc::clone(&recipient),
            *granter.device_id(),
            TEST_CAPABILITY,
            Arc::new(RevocationView::new()),
            Arc::new(move |event| {
                let _ = delivered_tx.send(event);
            }),
        ));

        let registry = HandlerRegistry::new().register(TEST_CAPABILITY, handler);
        let (sender_session, _) = Session::accept(dialled, [], HandlerRegistry::new())
            .await
            .expect("sender session");
        let (receiver_session, _) = Session::accept(accepted, [], registry)
            .await
            .expect("receiver session");

        let outcome = send_capability_grant(
            &sender_session,
            TEST_CAPABILITY,
            &token,
            test_scope(),
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("send grant");
        assert_eq!(outcome, ManageOutcome::Ok(ManageOk::default()));

        let event = delivered_rx.recv().await.expect("delivered grant");
        assert_eq!(event.granted_token, token);
        assert_eq!(event.granter_device, *granter.device_id());

        sender_session.close().await.expect("close sender");
        receiver_session.close().await.expect("close receiver");
    }
}
