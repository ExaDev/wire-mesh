//! The generic, capability-agnostic `capability.request` / `capability-grant-ok` primitive (`spec/management.cddl`), mirrored from `ts/packages/core/src/domain/capability-request.ts`.
//!
//! Splits into two halves: [`request_capability`] on the asking side (sending an ungated or `manage:request`-gated ask via [`ManageRequestSender`] and parsing `capability-grant-ok`), and [`CapabilityRequestHandler`] on the receiving side (validating the incoming ask, checking an optional `manage:request` permission gate, refusing stale asks by `valid-until`, bounding unanswered requests with a receiver-side timeout, and minting the granted token on approval).

use core::time::Duration;
#[cfg(feature = "session")]
use std::sync::{Arc, Mutex as StdMutex};

#[cfg(feature = "session")]
use rand::RngCore;
#[cfg(feature = "session")]
use tokio::sync::oneshot;
#[cfg(feature = "session")]
use wire_mesh_wire::identity::DeviceId;
#[cfg(feature = "session")]
use wire_mesh_wire::management::ManageError;
use wire_mesh_wire::management::{ManageCommand, ManageOutcome, ManageParams};
use wire_mesh_wire::room_params::{CapabilityGrantOk, CapabilityRequest};
use wire_mesh_wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_wire::Extra;

#[cfg(feature = "session")]
use crate::domain::mint::{mint_capability_token, MintCapabilityToken};
use crate::domain::path_trace::ManageRequestSender;
#[cfg(feature = "session")]
use crate::domain::revocation::RevocationCheck;
#[cfg(feature = "session")]
use crate::domain::tokens::{verify_capability_token, TokenVerdict};
use crate::ports::CoreError;
#[cfg(feature = "session")]
use crate::ports::{Clock, Identity};

#[cfg(feature = "session")]
const TOKEN_ID_BYTE_LENGTH: usize = 16;

/// The capability verb of a request-permission (`spec/management.cddl`): the right to ask for a capability, grantable and delegable like any other.
pub const MANAGE_REQUEST_CAPABILITY: &str = "manage:request";

#[cfg(feature = "session")]
fn random_token_id() -> Vec<u8> {
    let mut bytes = vec![0u8; TOKEN_ID_BYTE_LENGTH];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

/// Builds a `capability.request` manage command per `spec/management.cddl`. The outer `ManageCommand.verb` is the capability string itself (matching `params.capability`) so per-capability handlers can route requests by outer verb.
#[must_use]
pub fn build_capability_request_command(
    capability: &str,
    valid_until: Option<u64>,
) -> ManageCommand {
    ManageCommand {
        verb: CapabilityVerb(capability.to_owned()),
        params: ManageParams::CapabilityRequest(CapabilityRequest {
            capability: capability.to_owned(),
            valid_until,
            extra: Extra::new(),
        }),
    }
}

/// Why [`request_capability`] did not obtain a granted token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityRequestError {
    /// Sending the manage-request failed or the connection closed before a reply arrived.
    Send(CoreError),
    /// The receiver answered with a `manage-error` refusal (such as `"denied"`, `"timeout"`, `"expired"`, `"token_required"`, `"capability_mismatch"`, `"scope_mismatch"`, or a token verification reason).
    Refused {
        capability: String,
        code: String,
        message: Option<String>,
    },
    /// The receiver answered `"ok"`, but the payload did not match `capability-grant-ok`.
    Malformed { capability: String, detail: String },
}

impl core::fmt::Display for CapabilityRequestError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CapabilityRequestError::Send(error) => {
                write!(f, "capability request transport failed: {error}")
            }
            CapabilityRequestError::Refused {
                capability, code, ..
            } => write!(
                f,
                "capability request for \"{capability}\" was refused ({code})"
            ),
            CapabilityRequestError::Malformed { capability, detail } => write!(
                f,
                "capability request for \"{capability}\" response was malformed: {detail}"
            ),
        }
    }
}

impl std::error::Error for CapabilityRequestError {}

/// Sends a capability-request over `sender` and parses the `capability-grant-ok` response carrying the freshly minted token (and any domain-specific extension fields on its open tail).
///
/// # Errors
///
/// Returns [`CapabilityRequestError::Send`] on transport or session failure, [`CapabilityRequestError::Refused`] when the peer answers with a `manage-error`, and [`CapabilityRequestError::Malformed`] when an `"ok"` response lacks a valid `granted-token`.
pub async fn request_capability(
    sender: &dyn ManageRequestSender,
    capability: &str,
    scope: CapabilityScope,
    timeout: Option<Duration>,
    valid_until: Option<u64>,
    request_token: Option<CoseSign1>,
) -> Result<CapabilityGrantOk, CapabilityRequestError> {
    let command = build_capability_request_command(capability, valid_until);
    let outcome = sender
        .send_manage_request(command, scope, request_token, timeout)
        .await
        .map_err(CapabilityRequestError::Send)?;
    match outcome {
        ManageOutcome::Error(err) => Err(CapabilityRequestError::Refused {
            capability: capability.to_owned(),
            code: err.code,
            message: err.message,
        }),
        ManageOutcome::Ok(ok) => {
            CapabilityGrantOk::from_ok(&ok).map_err(|error| CapabilityRequestError::Malformed {
                capability: capability.to_owned(),
                detail: error.to_string(),
            })
        }
    }
}

/// Sends a capability-request to `target` through a relay pairing on `session`.
///
/// # Errors
///
/// As [`request_capability`].
#[cfg(feature = "session")]
pub async fn request_capability_via(
    session: &crate::domain::session::Session,
    target: DeviceId,
    capability: &str,
    scope: CapabilityScope,
    timeout: Option<Duration>,
    valid_until: Option<u64>,
    request_token: Option<CoseSign1>,
) -> Result<CapabilityGrantOk, CapabilityRequestError> {
    let command = build_capability_request_command(capability, valid_until);
    let outcome = session
        .send_manage_request_via(target, command, scope, request_token, timeout)
        .await
        .map_err(CapabilityRequestError::Send)?;
    match outcome {
        ManageOutcome::Error(err) => Err(CapabilityRequestError::Refused {
            capability: capability.to_owned(),
            code: err.code,
            message: err.message,
        }),
        ManageOutcome::Ok(ok) => {
            CapabilityGrantOk::from_ok(&ok).map_err(|error| CapabilityRequestError::Malformed {
                capability: capability.to_owned(),
                detail: error.to_string(),
            })
        }
    }
}

/// A receiver's decision on one incoming `capability.request`: `Accept` mints and returns a fresh token (with optional extension tail fields), and `Reject` answers with a `"denied"` `manage-error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityGrantDecision {
    Accept {
        capability: String,
        expires: u64,
        delegations_remaining: Option<u64>,
        extra: Extra,
    },
    Reject {
        reason: Option<String>,
    },
}

#[cfg(feature = "session")]
mod handler {
    use super::*;

    /// One incoming, not-yet-expired capability-request surfaced to domain code for approval or refusal via [`Self::decide`].
    #[derive(Clone)]
    pub struct CapabilityGrantRequestEvent {
        pub scope: CapabilityScope,
        pub requester_device: DeviceId,
        responder: Arc<StdMutex<Option<oneshot::Sender<CapabilityGrantDecision>>>>,
    }

    impl core::fmt::Debug for CapabilityGrantRequestEvent {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("CapabilityGrantRequestEvent")
                .field("scope", &self.scope)
                .field("requester_device", &self.requester_device)
                .finish()
        }
    }

    impl CapabilityGrantRequestEvent {
        /// Settles this request with `decision`. Only the first `decide` call before the timeout takes effect (returning `true`); subsequent calls or calls after timeout are no-ops and return `false`.
        pub fn decide(&self, decision: CapabilityGrantDecision) -> bool {
            let sender = self
                .responder
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            match sender {
                Some(tx) => tx.send(decision).is_ok(),
                None => false,
            }
        }
    }

    /// Callback invoked once for each incoming, valid, non-expired capability request.
    pub type CapabilityRequestCallback = Arc<dyn Fn(CapabilityGrantRequestEvent) + Send + Sync>;

    /// Construction options for [`CapabilityRequestHandler`].
    pub struct CapabilityRequestHandlerOptions {
        /// The capability this handler grants (checked against both `command.verb` and `params.capability`).
        pub capability: String,
        pub identity: Arc<dyn Identity>,
        pub clock: Arc<dyn Clock>,
        /// Revocation view used when `require_request_token` is enabled.
        pub revocation: Option<Arc<dyn RevocationCheck>>,
        /// When `true`, incoming asks must carry a valid `manage:request` token naming the requester as bearer and covering the requested capability and scope.
        pub require_request_token: bool,
        /// Authenticated peer device-id for direct sessions when no relayed `from_device` is present on the incoming manage-request.
        pub bearer_device: DeviceId,
        /// Receiver-side auto-reject timeout so unanswered asks never hang the requester forever.
        pub timeout: Duration,
        pub on_request: CapabilityRequestCallback,
    }

    /// Reusable handler for one capability's incoming `capability.request` commands, mirroring `createCapabilityRequestHandler` in TypeScript.
    pub struct CapabilityRequestHandler {
        capability: String,
        identity: Arc<dyn Identity>,
        clock: Arc<dyn Clock>,
        revocation: Option<Arc<dyn RevocationCheck>>,
        require_request_token: bool,
        bearer_device: DeviceId,
        timeout: Duration,
        on_request: CapabilityRequestCallback,
    }

    fn parse_capability_request(params: &ManageParams) -> Option<CapabilityRequest> {
        match params {
            ManageParams::CapabilityRequest(req) => Some(req.clone()),
            ManageParams::Json(_) if params.command_verb() == CapabilityRequest::VERB => {
                let bytes = wire_mesh_wire::to_vec(params);
                wire_mesh_wire::decode_exact(&bytes).ok()
            }
            _ => None,
        }
    }

    fn error_outcome(code: &str, message: Option<String>) -> ManageOutcome {
        ManageOutcome::Error(ManageError {
            code: code.to_owned(),
            message,
        })
    }

    impl CapabilityRequestHandler {
        /// Builds a handler from `options`.
        ///
        /// # Errors
        ///
        /// Returns [`CoreError::Crypto`] when `require_request_token` is `true` without a `revocation` check.
        pub fn new(options: CapabilityRequestHandlerOptions) -> Result<Self, CoreError> {
            if options.require_request_token && options.revocation.is_none() {
                return Err(CoreError::Crypto(
                    "require_request_token needs a revocation view on the handler options"
                        .to_owned(),
                ));
            }
            Ok(Self {
                capability: options.capability,
                identity: options.identity,
                clock: options.clock,
                revocation: options.revocation,
                require_request_token: options.require_request_token,
                bearer_device: options.bearer_device,
                timeout: options.timeout,
                on_request: options.on_request,
            })
        }

        /// Fallback bearer device identifier used when a transport session does not supply an authenticated `from_device`.
        #[must_use]
        pub const fn bearer_device(&self) -> &DeviceId {
            &self.bearer_device
        }

        async fn check_request_permission(
            &self,
            scope: &CapabilityScope,
            token: Option<&CoseSign1>,
            requester_device: DeviceId,
        ) -> Result<(), &'static str> {
            let Some(token) = token else {
                return Err("token_required");
            };
            let Some(revocation) = self.revocation.as_ref() else {
                return Err("internal");
            };
            let verdict = verify_capability_token(
                &*self.identity,
                &*self.clock,
                &**revocation,
                token,
                Some(requester_device),
            )
            .await;
            let claims = match verdict {
                TokenVerdict::Valid { claims, .. } => claims,
                TokenVerdict::Invalid(rejection) => return Err(rejection.reason_code()),
            };
            if claims.capability.0 != MANAGE_REQUEST_CAPABILITY {
                return Err("capability_mismatch");
            }
            if let Some(requests_cap) = &claims.requests_capability {
                if requests_cap.0 != self.capability {
                    return Err("capability_mismatch");
                }
            }
            if !scope.is_within(&claims.scope) {
                return Err("scope_mismatch");
            }
            Ok(())
        }

        /// Processes one incoming `capability.request` using `requester_device` as the authenticated bearer for the permission gate and any minted token.
        pub async fn handle_request(
            &self,
            command: &ManageCommand,
            scope: &CapabilityScope,
            token: Option<&CoseSign1>,
            requester_device: DeviceId,
        ) -> ManageOutcome {
            if command.verb.0 != self.capability {
                return error_outcome("malformed", None);
            }
            let Some(parsed) = parse_capability_request(&command.params) else {
                return error_outcome("malformed", None);
            };
            if parsed.capability != self.capability {
                return error_outcome("malformed", None);
            }
            if self.require_request_token {
                if let Err(code) = self
                    .check_request_permission(scope, token, requester_device)
                    .await
                {
                    return error_outcome(code, None);
                }
            }
            if let Some(valid_until) = parsed.valid_until {
                if valid_until <= self.clock.now_unix_ms() {
                    return error_outcome("expired", None);
                }
            }

            let (tx, rx) = oneshot::channel::<CapabilityGrantDecision>();
            let event = CapabilityGrantRequestEvent {
                scope: scope.clone(),
                requester_device,
                responder: Arc::new(StdMutex::new(Some(tx))),
            };
            (self.on_request)(event);

            let decision = tokio::time::timeout(self.timeout, async {
                match rx.await {
                    Ok(decision) => decision,
                    Err(_) => std::future::pending().await,
                }
            })
            .await
            .ok();

            let Some(decision) = decision else {
                return error_outcome(
                    "timeout",
                    Some("no decision within the capability-request timeout".to_owned()),
                );
            };

            match decision {
                CapabilityGrantDecision::Reject { reason } => error_outcome("denied", reason),
                CapabilityGrantDecision::Accept {
                    capability,
                    expires,
                    delegations_remaining,
                    extra,
                } => {
                    let mint_result = mint_capability_token(MintCapabilityToken {
                        identity: &*self.identity,
                        clock: &*self.clock,
                        token_id: random_token_id(),
                        bearer: requester_device,
                        capability: CapabilityVerb(capability),
                        scope: scope.clone(),
                        expires,
                        not_before: None,
                        delegations_remaining,
                        parent: None,
                        conditions: None,
                        authorised_by: None,
                        grants_capability: None,
                        requests_capability: None,
                    })
                    .await;
                    match mint_result {
                        Ok(granted_token) => ManageOutcome::Ok(
                            CapabilityGrantOk {
                                granted_token,
                                extra,
                            }
                            .into_ok(),
                        ),
                        Err(_) => error_outcome("mint_failed", None),
                    }
                }
            }
        }
    }

    #[async_trait::async_trait]
    impl crate::domain::session::ManageRequestHandler for CapabilityRequestHandler {
        async fn handle(
            &self,
            request: crate::domain::session::IncomingManageRequest,
        ) -> ManageOutcome {
            let requester = request.from_device.unwrap_or(self.bearer_device);
            self.handle_request(
                &request.command,
                &request.scope,
                request.token.as_ref(),
                requester,
            )
            .await
        }
    }
}

#[cfg(feature = "session")]
pub use handler::{
    CapabilityGrantRequestEvent, CapabilityRequestCallback, CapabilityRequestHandler,
    CapabilityRequestHandlerOptions,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::NodeIdentity;
    use std::sync::Mutex;
    use wire_mesh_wire::management::ManageError;

    const TEST_CAPABILITY: &str = "room:member";

    fn test_scope() -> CapabilityScope {
        CapabilityScope {
            kind: "room".to_owned(),
            path: Some("some-room".to_owned()),
        }
    }

    type CapturedManageCall = (
        ManageCommand,
        CapabilityScope,
        Option<CoseSign1>,
        Option<Duration>,
    );

    struct ScriptedSender {
        outcome: Result<ManageOutcome, CoreError>,
        captured: Mutex<Option<CapturedManageCall>>,
    }

    impl ScriptedSender {
        fn ok(outcome: ManageOutcome) -> Self {
            Self {
                outcome: Ok(outcome),
                captured: Mutex::new(None),
            }
        }
    }

    #[async_trait::async_trait]
    impl ManageRequestSender for ScriptedSender {
        async fn send_manage_request(
            &self,
            command: ManageCommand,
            scope: CapabilityScope,
            token: Option<CoseSign1>,
            timeout: Option<Duration>,
        ) -> Result<ManageOutcome, CoreError> {
            *self.captured.lock().expect("lock") = Some((command, scope, token, timeout));
            self.outcome.clone()
        }
    }

    #[test]
    fn build_capability_request_command_sets_outer_verb_and_optional_valid_until() {
        let without = build_capability_request_command(TEST_CAPABILITY, None);
        assert_eq!(without.verb.0, TEST_CAPABILITY);
        assert_eq!(
            without.params,
            ManageParams::CapabilityRequest(CapabilityRequest {
                capability: TEST_CAPABILITY.to_owned(),
                valid_until: None,
                extra: Extra::new(),
            })
        );

        let with = build_capability_request_command(TEST_CAPABILITY, Some(1_893_456_000_000));
        assert_eq!(
            with.params,
            ManageParams::CapabilityRequest(CapabilityRequest {
                capability: TEST_CAPABILITY.to_owned(),
                valid_until: Some(1_893_456_000_000),
                extra: Extra::new(),
            })
        );
    }

    #[tokio::test]
    async fn request_capability_sends_ungated_request_and_forwards_timeout() {
        let issuer = NodeIdentity::generate_es256();
        let token = issuer.mint_cose_sign1(b"stub").await.expect("token");
        let sender = ScriptedSender::ok(ManageOutcome::Ok(
            CapabilityGrantOk {
                granted_token: token.clone(),
                extra: Extra::new(),
            }
            .into_ok(),
        ));
        let timeout = Duration::from_secs(5);
        let result = request_capability(
            &sender,
            TEST_CAPABILITY,
            test_scope(),
            Some(timeout),
            None,
            None,
        )
        .await
        .expect("grant ok");
        assert_eq!(result.granted_token, token);
        let (cmd, scope, sent_token, sent_timeout) = sender
            .captured
            .lock()
            .expect("lock")
            .take()
            .expect("captured");
        assert_eq!(cmd, build_capability_request_command(TEST_CAPABILITY, None));
        assert_eq!(scope, test_scope());
        assert_eq!(sent_token, None);
        assert_eq!(sent_timeout, Some(timeout));
    }

    #[tokio::test]
    async fn request_capability_surfaces_refusal_code_and_malformed_response() {
        let refused_sender = ScriptedSender::ok(ManageOutcome::Error(ManageError {
            code: "token_required".to_owned(),
            message: None,
        }));
        let err = request_capability(
            &refused_sender,
            TEST_CAPABILITY,
            test_scope(),
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err,
            CapabilityRequestError::Refused {
                capability: TEST_CAPABILITY.to_owned(),
                code: "token_required".to_owned(),
                message: None,
            }
        );

        let malformed_sender = ScriptedSender::ok(ManageOutcome::Ok(
            wire_mesh_wire::management::ManageOk::default(),
        ));
        let err = request_capability(
            &malformed_sender,
            TEST_CAPABILITY,
            test_scope(),
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, CapabilityRequestError::Malformed { .. }));
    }
}

#[cfg(all(test, feature = "session"))]
mod handler_tests {
    use super::*;
    use crate::adapters::NodeIdentity;
    use crate::domain::cose::sign_cose_sign1;
    use crate::domain::revocation::RevocationView;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use wire_mesh_wire::tokens::TokenClaims;
    use wire_mesh_wire::value::{CanonicalMap, CborValue};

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

    async fn mint_request_token(
        identity: &NodeIdentity,
        bearer: DeviceId,
        requests_capability: Option<&str>,
        scope: CapabilityScope,
        expires: u64,
    ) -> CoseSign1 {
        mint_capability_token(MintCapabilityToken {
            identity,
            clock: &FixedClock(NOW_MS),
            token_id: vec![1, 2, 3, 4],
            bearer,
            capability: CapabilityVerb(MANAGE_REQUEST_CAPABILITY.to_owned()),
            scope,
            expires,
            not_before: None,
            delegations_remaining: None,
            parent: None,
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: requests_capability.map(|s| CapabilityVerb(s.to_owned())),
        })
        .await
        .expect("mint request token")
    }

    fn make_handler(
        identity: Arc<NodeIdentity>,
        bearer: DeviceId,
        capability: &str,
        require_request_token: bool,
        timeout: Duration,
        on_request: CapabilityRequestCallback,
    ) -> CapabilityRequestHandler {
        CapabilityRequestHandler::new(CapabilityRequestHandlerOptions {
            capability: capability.to_owned(),
            identity,
            clock: Arc::new(FixedClock(NOW_MS)),
            revocation: if require_request_token {
                Some(Arc::new(RevocationView::new()))
            } else {
                None
            },
            require_request_token,
            bearer_device: bearer,
            timeout,
            on_request,
        })
        .expect("valid handler options")
    }

    #[test]
    fn require_request_token_without_revocation_is_rejected_at_construction() {
        let identity = Arc::new(NodeIdentity::generate_es256());
        let res = CapabilityRequestHandler::new(CapabilityRequestHandlerOptions {
            capability: TEST_CAPABILITY.to_owned(),
            identity,
            clock: Arc::new(FixedClock(NOW_MS)),
            revocation: None,
            require_request_token: true,
            bearer_device: DeviceId([1; 32]),
            timeout: Duration::from_secs(60),
            on_request: Arc::new(|_| {}),
        });
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn handler_refuses_wrong_capability_and_expired_requests_without_invoking_on_request() {
        let owner = Arc::new(NodeIdentity::generate_es256());
        let bearer = NodeIdentity::generate_es256();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let handler = make_handler(
            owner,
            *bearer.device_id(),
            "exec:pty",
            false,
            Duration::from_secs(60),
            Arc::new(move |_| {
                calls_ref.fetch_add(1, Ordering::Relaxed);
            }),
        );

        let wrong = handler
            .handle_request(
                &build_capability_request_command(TEST_CAPABILITY, None),
                &test_scope(),
                None,
                *bearer.device_id(),
            )
            .await;
        assert_eq!(
            wrong,
            ManageOutcome::Error(ManageError {
                code: "malformed".to_owned(),
                message: None,
            })
        );

        let expired = handler
            .handle_request(
                &build_capability_request_command("exec:pty", Some(NOW_MS - 1)),
                &test_scope(),
                None,
                *bearer.device_id(),
            )
            .await;
        assert_eq!(
            expired,
            ManageOutcome::Error(ManageError {
                code: "expired".to_owned(),
                message: None,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn handler_mints_verifiable_token_with_extensions_on_accept_and_denies_on_reject() {
        let owner = Arc::new(NodeIdentity::generate_es256());
        let requester = NodeIdentity::generate_es256();
        let requester_id = *requester.device_id();
        let mut extra = Extra::new();
        extra
            .insert("members".to_owned(), CborValue::Array(vec![]))
            .expect("unique");
        let extra_clone = extra.clone();
        let handler = make_handler(
            Arc::clone(&owner),
            requester_id,
            TEST_CAPABILITY,
            false,
            Duration::from_secs(60),
            Arc::new(move |event| {
                assert_eq!(event.requester_device, requester_id);
                assert_eq!(event.scope, test_scope());
                let accepted = event.decide(CapabilityGrantDecision::Accept {
                    capability: TEST_CAPABILITY.to_owned(),
                    expires: NOW_MS + HOUR_MS,
                    delegations_remaining: None,
                    extra: extra_clone.clone(),
                });
                assert!(accepted);
                assert!(!event.decide(CapabilityGrantDecision::Reject { reason: None }));
            }),
        );

        let outcome = handler
            .handle_request(
                &build_capability_request_command(TEST_CAPABILITY, Some(NOW_MS + 1)),
                &test_scope(),
                None,
                requester_id,
            )
            .await;
        let ManageOutcome::Ok(ok) = outcome else {
            panic!("expected ok, got {outcome:?}");
        };
        let grant_ok = CapabilityGrantOk::from_ok(&ok).expect("capability-grant-ok");
        assert_eq!(grant_ok.extra, extra);
        let verdict = verify_capability_token(
            &*owner,
            &FixedClock(NOW_MS),
            &RevocationView::new(),
            &grant_ok.granted_token,
            Some(requester_id),
        )
        .await;
        assert!(verdict.is_valid());

        let reject_handler = make_handler(
            owner,
            requester_id,
            TEST_CAPABILITY,
            false,
            Duration::from_secs(60),
            Arc::new(|event| {
                event.decide(CapabilityGrantDecision::Reject {
                    reason: Some("not now".to_owned()),
                });
            }),
        );
        let rejected = reject_handler
            .handle_request(
                &build_capability_request_command(TEST_CAPABILITY, None),
                &test_scope(),
                None,
                requester_id,
            )
            .await;
        assert_eq!(
            rejected,
            ManageOutcome::Error(ManageError {
                code: "denied".to_owned(),
                message: Some("not now".to_owned()),
            })
        );
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn handler_times_out_when_no_decision_arrives_and_ignores_late_decide() {
        let owner = Arc::new(NodeIdentity::generate_es256());
        let requester = NodeIdentity::generate_es256();
        let saved: Arc<Mutex<Option<CapabilityGrantRequestEvent>>> = Arc::new(Mutex::new(None));
        let saved_ref = Arc::clone(&saved);
        let handler = make_handler(
            owner,
            *requester.device_id(),
            TEST_CAPABILITY,
            false,
            Duration::from_millis(25),
            Arc::new(move |event| {
                *saved_ref.lock().expect("lock") = Some(event);
            }),
        );

        let outcome = handler
            .handle_request(
                &build_capability_request_command(TEST_CAPABILITY, None),
                &test_scope(),
                None,
                *requester.device_id(),
            )
            .await;
        assert_eq!(
            outcome,
            ManageOutcome::Error(ManageError {
                code: "timeout".to_owned(),
                message: Some("no decision within the capability-request timeout".to_owned()),
            })
        );
        let event = saved.lock().expect("lock").take().expect("event recorded");
        assert!(!event.decide(CapabilityGrantDecision::Accept {
            capability: TEST_CAPABILITY.to_owned(),
            expires: NOW_MS + HOUR_MS,
            delegations_remaining: None,
            extra: Extra::new(),
        }));
    }

    #[tokio::test]
    async fn gated_handler_enforces_manage_request_token() {
        let owner = Arc::new(NodeIdentity::generate_es256());
        let requester = NodeIdentity::generate_es256();
        let requester_id = *requester.device_id();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let handler = make_handler(
            Arc::clone(&owner),
            requester_id,
            TEST_CAPABILITY,
            true,
            Duration::from_secs(60),
            Arc::new(move |event| {
                calls_ref.fetch_add(1, Ordering::Relaxed);
                event.decide(CapabilityGrantDecision::Accept {
                    capability: TEST_CAPABILITY.to_owned(),
                    expires: NOW_MS + HOUR_MS,
                    delegations_remaining: None,
                    extra: Extra::new(),
                });
            }),
        );

        let cmd = build_capability_request_command(TEST_CAPABILITY, None);
        let missing = handler
            .handle_request(&cmd, &test_scope(), None, requester_id)
            .await;
        assert_eq!(
            missing,
            ManageOutcome::Error(ManageError {
                code: "token_required".to_owned(),
                message: None,
            })
        );

        let wrong_cap = mint_request_token(
            &owner,
            requester_id,
            Some("exec:pty"),
            CapabilityScope {
                kind: "room".to_owned(),
                path: None,
            },
            NOW_MS + HOUR_MS,
        )
        .await;
        let cap_err = handler
            .handle_request(&cmd, &test_scope(), Some(&wrong_cap), requester_id)
            .await;
        assert_eq!(
            cap_err,
            ManageOutcome::Error(ManageError {
                code: "capability_mismatch".to_owned(),
                message: None,
            })
        );

        let wrong_scope = mint_request_token(
            &owner,
            requester_id,
            None,
            CapabilityScope {
                kind: "room".to_owned(),
                path: Some("other-room".to_owned()),
            },
            NOW_MS + HOUR_MS,
        )
        .await;
        let scope_err = handler
            .handle_request(&cmd, &test_scope(), Some(&wrong_scope), requester_id)
            .await;
        assert_eq!(
            scope_err,
            ManageOutcome::Error(ManageError {
                code: "scope_mismatch".to_owned(),
                message: None,
            })
        );

        let expired_claims = TokenClaims {
            token_id: vec![9; 16],
            issuer: *owner.device_id(),
            issuer_key: owner.identity_key().clone(),
            bearer: requester_id,
            capability: CapabilityVerb(MANAGE_REQUEST_CAPABILITY.to_owned()),
            scope: CapabilityScope {
                kind: "room".to_owned(),
                path: None,
            },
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
        let expired_tok = sign_cose_sign1(&*owner, &expired_claims.encode_to_vec())
            .await
            .expect("sign");
        let exp_err = handler
            .handle_request(&cmd, &test_scope(), Some(&expired_tok), requester_id)
            .await;
        assert_eq!(
            exp_err,
            ManageOutcome::Error(ManageError {
                code: "expired".to_owned(),
                message: None,
            })
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let valid_tok = mint_request_token(
            &owner,
            requester_id,
            Some(TEST_CAPABILITY),
            CapabilityScope {
                kind: "room".to_owned(),
                path: None,
            },
            NOW_MS + HOUR_MS,
        )
        .await;
        let ok = handler
            .handle_request(&cmd, &test_scope(), Some(&valid_tok), requester_id)
            .await;
        assert!(matches!(ok, ManageOutcome::Ok(_)));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn round_trip_over_live_session() {
        use crate::adapters::TcpTransport;
        use crate::domain::session::{HandlerRegistry, Session};
        use crate::ports::{Connection, OnConnection, Transport};
        use std::net::SocketAddr;
        use tokio::sync::mpsc;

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

        let owner = Arc::new(NodeIdentity::generate_es256());
        let requester = Arc::new(NodeIdentity::generate_es256());
        let handler = Arc::new(make_handler(
            Arc::clone(&owner),
            *requester.device_id(),
            TEST_CAPABILITY,
            false,
            Duration::from_secs(5),
            Arc::new(|event| {
                event.decide(CapabilityGrantDecision::Accept {
                    capability: TEST_CAPABILITY.to_owned(),
                    expires: NOW_MS + HOUR_MS,
                    delegations_remaining: None,
                    extra: Extra::new(),
                });
            }),
        ));

        let registry = HandlerRegistry::new().register(TEST_CAPABILITY, handler);
        let (client_session, _) = Session::accept(dialled, [], HandlerRegistry::new())
            .await
            .expect("client session");
        let (server_session, _) = Session::accept(accepted, [], registry)
            .await
            .expect("server session");

        let grant = request_capability(
            &client_session,
            TEST_CAPABILITY,
            test_scope(),
            Some(Duration::from_secs(5)),
            None,
            None,
        )
        .await
        .expect("request capability");

        let verdict = verify_capability_token(
            &*requester,
            &FixedClock(NOW_MS),
            &RevocationView::new(),
            &grant.granted_token,
            Some(*requester.device_id()),
        )
        .await;
        assert!(verdict.is_valid());

        client_session.close().await.expect("close client");
        server_session.close().await.expect("close server");
    }
}
