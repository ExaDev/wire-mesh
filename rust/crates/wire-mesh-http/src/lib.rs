//! Signed HTTP requests (`conformance/spec/signed-http.md`): how a service that speaks plain HTTP, outside a mesh session, knows which device asks.
//!
//! The caller makes the [`REQUEST_HEADER`] of each request with [`sign_request`], for the one device it is meant for. The service checks it with a [`RequestVerifier`], which also says which device asked, and decides from that what the device may do.
//!
//! A signature says who asks and that nobody changed the request. It hides nothing, and the answer is not signed: over a network others can read or change, use TLS or a mesh session.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use wire_mesh_kernel::domain::cose::sign_cose_sign1;
use wire_mesh_kernel::domain::{
    verify_capability_token, RevocationCheck, TokenRejection, TokenVerdict,
};
use wire_mesh_kernel::ports::{Clock, CoreError, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1, TokenClaims};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};

/// The header that carries the signature, in lower case.
pub const REQUEST_HEADER: &str = "wire-mesh-request";

/// The capability of the token in the header. It names no authority: what the caller may do is the service's to say.
pub const HTTP_REQUEST_CAPABILITY: &str = "http:request";

const SCOPE_KIND: &str = "http";
const METHOD: &str = "http-method";
const TARGET: &str = "http-target";
const BODY: &str = "http-body";

/// How long a signature lasts, by the caller's clock.
pub const LIFETIME: Duration = Duration::from_secs(60);

/// How far ahead of the service's clock a caller's may be.
pub const CLOCK_SKEW: Duration = Duration::from_secs(60);

/// The length of a token-id, in bytes. It is also what tells one request from the next.
const TOKEN_ID_LENGTH: usize = 16;

/// The longest header value read. A method, a target of the usual 8 KiB and the token's fixed parts fit in it.
const MAX_HEADER_LENGTH: usize = 16 * 1024;

/// The most requests remembered at once. At the longest a signature can be good for, it allows over a thousand requests a second.
const MAX_REMEMBERED: usize = 1 << 17;

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The value of [`REQUEST_HEADER`] for one request to `service`. `target` is the path and the query exactly as they are sent. It is good for one use within [`LIFETIME`].
///
/// # Errors
///
/// A [`CoreError`] when `caller` cannot sign.
pub async fn sign_request(
    caller: &dyn Identity,
    clock: &dyn Clock,
    service: DeviceId,
    method: &str,
    target: &str,
    body: &[u8],
) -> Result<String, CoreError> {
    let mut token_id = vec![0; TOKEN_ID_LENGTH];
    rand::rngs::OsRng.fill_bytes(&mut token_id);
    let extra: CanonicalMap<String, CborValue> = [
        (METHOD, CborValue::Text(method.to_owned())),
        (TARGET, CborValue::Text(target.to_owned())),
        (BODY, CborValue::Bytes(Sha256::digest(body).to_vec())),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    let claims = TokenClaims {
        token_id,
        issuer: *caller.device_id(),
        issuer_key: caller.identity_key().clone(),
        bearer: service,
        capability: CapabilityVerb(HTTP_REQUEST_CAPABILITY.to_owned()),
        scope: CapabilityScope {
            kind: SCOPE_KIND.to_owned(),
            path: None,
        },
        expires: clock.now_unix_ms().saturating_add(millis(LIFETIME)),
        not_before: None,
        parent: None,
        authorised_by: None,
        delegations_remaining: Some(0),
        valid_until: None,
        conditions: None,
        grants_capability: None,
        requests_capability: None,
        extra,
    };
    let token = sign_cose_sign1(caller, &wire_mesh_kernel::wire::to_vec(&claims)).await?;
    Ok(URL_SAFE_NO_PAD.encode(token.encode_to_vec()))
}

/// Why a request is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestRefusal {
    /// The header is not a signature of a request.
    Malformed,
    /// The signature does not hold, has expired, or is for another device.
    Token(TokenRejection),
    /// The signature lasts longer than one may, or the caller's clock is too far ahead.
    TooFarAhead,
    /// The method, the path or the query is not the one signed.
    OtherRequest,
    /// The body is not the one signed.
    OtherBody,
    /// The service does not know the device that signed.
    UnknownCaller(DeviceId),
    /// The request was made before.
    Replayed,
    /// More requests were made in a short time than can be remembered.
    TooMany,
}

impl std::fmt::Display for RequestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RequestRefusal::Token(rejection) => return write!(f, "{rejection}"),
            RequestRefusal::Malformed => "the signature cannot be read",
            RequestRefusal::TooFarAhead => {
                "the signature lasts too long, or the caller's clock is ahead"
            }
            RequestRefusal::OtherRequest => "the signature is for another request",
            RequestRefusal::OtherBody => "the signature is for another body",
            RequestRefusal::UnknownCaller(_) => "the device that signed is not known here",
            RequestRefusal::Replayed => "the request was made before",
            RequestRefusal::TooMany => "too many requests at once",
        })
    }
}

impl std::error::Error for RequestRefusal {}

/// A request whose signature holds for everything but the body, which is still to be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the body is not checked until `check_body` is called"]
pub struct SignedHead {
    caller: DeviceId,
    body: [u8; 32],
}

impl SignedHead {
    /// Checks the body and returns the device that made the request.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal::OtherBody`].
    pub fn check_body(self, body: &[u8]) -> Result<DeviceId, RequestRefusal> {
        if <[u8; 32]>::from(Sha256::digest(body)) != self.body {
            return Err(RequestRefusal::OtherBody);
        }
        Ok(self.caller)
    }
}

/// Checks the requests made to one device. Everything that serves under the device's key has to share one, since it is what remembers the requests already made. What it remembers is lost when it is dropped, so a request can be made again to a service that has restarted within the signature's life.
pub struct RequestVerifier {
    identity: Arc<dyn Identity>,
    clock: Arc<dyn Clock>,
    revocations: Arc<dyn RevocationCheck>,
    /// The requests made, by caller and token-id, with when each signature ends.
    seen: Mutex<HashMap<(DeviceId, Vec<u8>), u64>>,
}

impl RequestVerifier {
    /// A verifier for requests made to `identity`'s device, which refuses a request whose token `revocations` says no longer counts, a caller's retired key among them.
    #[must_use]
    pub fn new(
        identity: Arc<dyn Identity>,
        clock: Arc<dyn Clock>,
        revocations: Arc<dyn RevocationCheck>,
    ) -> Self {
        Self {
            identity,
            clock,
            revocations,
            seen: Mutex::default(),
        }
    }

    /// Checks `header`, the value of [`REQUEST_HEADER`], for a request of `method` to `target`, the path and query as they arrived. `known` says whether the service knows a device. The body is not needed yet, so it need not be read for a caller that is refused.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal`].
    pub async fn verify(
        &self,
        header: &str,
        method: &str,
        target: &str,
        known: impl FnOnce(&DeviceId) -> bool,
    ) -> Result<SignedHead, RequestRefusal> {
        if header.len() > MAX_HEADER_LENGTH {
            return Err(RequestRefusal::Malformed);
        }
        let token = URL_SAFE_NO_PAD
            .decode(header)
            .ok()
            .and_then(|bytes| CoseSign1::decode_bytes(&bytes).ok())
            .ok_or(RequestRefusal::Malformed)?;
        let own = *self.identity.device_id();
        let claims = match verify_capability_token(
            &*self.identity,
            &*self.clock,
            &*self.revocations,
            &token,
            Some(own),
        )
        .await
        {
            TokenVerdict::Valid { claims, .. } => *claims,
            TokenVerdict::Invalid(rejection) => return Err(RequestRefusal::Token(rejection)),
        };
        if claims.capability.0 != HTTP_REQUEST_CAPABILITY
            || claims.scope.kind != SCOPE_KIND
            || claims.parent.is_some()
            || claims.authorised_by.is_some()
            || claims.token_id.len() != TOKEN_ID_LENGTH
        {
            return Err(RequestRefusal::Malformed);
        }
        let field = |key: &str| claims.extra.get(&key.to_owned());
        let (Some(CborValue::Text(signed_method)), Some(CborValue::Text(signed_target))) =
            (field(METHOD), field(TARGET))
        else {
            return Err(RequestRefusal::Malformed);
        };
        let Some(CborValue::Bytes(body)) = field(BODY) else {
            return Err(RequestRefusal::Malformed);
        };
        let body = <[u8; 32]>::try_from(body.as_slice()).map_err(|_| RequestRefusal::Malformed)?;
        if signed_method != method || signed_target != target {
            return Err(RequestRefusal::OtherRequest);
        }
        let now = self.clock.now_unix_ms();
        if claims.expires > now.saturating_add(millis(LIFETIME + CLOCK_SKEW)) {
            return Err(RequestRefusal::TooFarAhead);
        }
        // Before it is remembered, so that a stranger cannot fill the memory.
        if !known(&claims.issuer) {
            return Err(RequestRefusal::UnknownCaller(claims.issuer));
        }
        self.remember(claims.issuer, claims.token_id, claims.expires, now)?;
        Ok(SignedHead {
            caller: claims.issuer,
            body,
        })
    }

    fn remember(
        &self,
        caller: DeviceId,
        token_id: Vec<u8>,
        expires: u64,
        now: u64,
    ) -> Result<(), RequestRefusal> {
        // Each change is one insert or one sweep, so a panic elsewhere has not torn it.
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.len() >= MAX_REMEMBERED {
            seen.retain(|_, ends| *ends >= now);
            if seen.len() >= MAX_REMEMBERED {
                return Err(RequestRefusal::TooMany);
            }
        }
        match seen.insert((caller, token_id), expires) {
            Some(_) => Err(RequestRefusal::Replayed),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use wire_mesh_kernel::adapters::NodeIdentity;
    use wire_mesh_kernel::domain::mint::mint_key_retirement;
    use wire_mesh_kernel::domain::RevocationView;

    const NOW: u64 = 1_900_000_000_000;
    const PATH: &str = "/v1/things?of=me";

    struct At(AtomicU64);

    impl Clock for At {
        fn now_unix_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct Service {
        id: DeviceId,
        clock: Arc<At>,
        verifier: RequestVerifier,
    }

    fn service() -> Service {
        let identity = Arc::new(NodeIdentity::generate_ed25519());
        let clock = Arc::new(At(AtomicU64::new(NOW)));
        Service {
            id: *identity.device_id(),
            clock: Arc::clone(&clock),
            verifier: RequestVerifier::new(identity, clock, Arc::new(RevocationView::new())),
        }
    }

    impl Service {
        async fn ask(
            &self,
            header: &str,
            method: &str,
            target: &str,
            body: &[u8],
        ) -> Result<DeviceId, RequestRefusal> {
            self.verifier
                .verify(header, method, target, |_| true)
                .await?
                .check_body(body)
        }
    }

    async fn signed(caller: &NodeIdentity, now: u64, to: DeviceId) -> String {
        sign_request(caller, &At(AtomicU64::new(now)), to, "POST", PATH, b"hello")
            .await
            .expect("signed")
    }

    #[tokio::test]
    async fn a_signed_request_is_taken_once_and_names_its_caller() {
        let (service, caller) = (service(), NodeIdentity::generate_ed25519());
        let header = signed(&caller, NOW, service.id).await;
        assert_eq!(
            service.ask(&header, "POST", PATH, b"hello").await,
            Ok(*caller.device_id())
        );
        assert_eq!(
            service.ask(&header, "POST", PATH, b"hello").await,
            Err(RequestRefusal::Replayed)
        );
        let again = signed(&caller, NOW, service.id).await;
        assert!(service.ask(&again, "POST", PATH, b"hello").await.is_ok());
    }

    #[tokio::test]
    async fn a_signature_holds_for_the_request_it_was_made_for_and_no_other() {
        let (service, caller) = (service(), NodeIdentity::generate_ed25519());
        for (method, target, body, refusal) in [
            ("GET", PATH, &b"hello"[..], RequestRefusal::OtherRequest),
            ("POST", "/v1/things", b"hello", RequestRefusal::OtherRequest),
            ("POST", PATH, b"hullo", RequestRefusal::OtherBody),
        ] {
            let header = signed(&caller, NOW, service.id).await;
            assert_eq!(
                service.ask(&header, method, target, body).await,
                Err(refusal)
            );
        }
        let other = NodeIdentity::generate_ed25519();
        let elsewhere = signed(&caller, NOW, *other.device_id()).await;
        assert_eq!(
            service.ask(&elsewhere, "POST", PATH, b"hello").await,
            Err(RequestRefusal::Token(TokenRejection::BearerMismatch))
        );
    }

    #[tokio::test]
    async fn an_old_signature_and_one_from_too_far_ahead_are_refused() {
        let (service, caller) = (service(), NodeIdentity::generate_ed25519());
        let old = signed(&caller, NOW - millis(LIFETIME) - 1, service.id).await;
        assert!(matches!(
            service.ask(&old, "POST", PATH, b"hello").await,
            Err(RequestRefusal::Token(TokenRejection::Expired { .. }))
        ));
        let ahead = NOW + millis(CLOCK_SKEW);
        let early = signed(&caller, ahead + 1, service.id).await;
        assert_eq!(
            service.ask(&early, "POST", PATH, b"hello").await,
            Err(RequestRefusal::TooFarAhead)
        );
        let tolerated = signed(&caller, ahead, service.id).await;
        assert!(service
            .ask(&tolerated, "POST", PATH, b"hello")
            .await
            .is_ok());
        // Still remembered at the last moment it is good for.
        service
            .clock
            .0
            .store(ahead + millis(LIFETIME) - 1, Ordering::SeqCst);
        assert_eq!(
            service.ask(&tolerated, "POST", PATH, b"hello").await,
            Err(RequestRefusal::Replayed)
        );
    }

    #[tokio::test]
    async fn a_caller_whose_key_is_retired_is_refused() {
        let identity = Arc::new(NodeIdentity::generate_ed25519());
        let caller = NodeIdentity::generate_ed25519();
        let to = *identity.device_id();
        let mut revocations = RevocationView::new();
        let retirement = mint_key_retirement(&caller, NOW).await.expect("retire");
        revocations
            .verify_and_insert(&retirement, &caller)
            .await
            .expect("admitted");
        let clock = Arc::new(At(AtomicU64::new(NOW)));
        let verifier = RequestVerifier::new(identity, clock, Arc::new(revocations));
        let header = signed(&caller, NOW, to).await;
        assert!(matches!(
            verifier.verify(&header, "POST", PATH, |_| true).await,
            Err(RequestRefusal::Token(TokenRejection::Revoked { .. }))
        ));
    }

    #[tokio::test]
    async fn a_stranger_is_named_and_not_remembered() {
        let (service, caller) = (service(), NodeIdentity::generate_ed25519());
        let header = signed(&caller, NOW, service.id).await;
        assert_eq!(
            service
                .verifier
                .verify(&header, "POST", PATH, |_| false)
                .await,
            Err(RequestRefusal::UnknownCaller(*caller.device_id()))
        );
        assert!(service.verifier.seen.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn what_is_not_a_request_signature_is_malformed() {
        let (service, caller) = (service(), NodeIdentity::generate_ed25519());
        let long = "A".repeat(MAX_HEADER_LENGTH + 1);
        for header in ["", "not base64!", "AAAA", long.as_str()] {
            assert_eq!(
                service.ask(header, "POST", PATH, b"hello").await,
                Err(RequestRefusal::Malformed)
            );
        }
        // A token the caller signed for another purpose.
        let token = wire_mesh_kernel::domain::mint::mint_capability_token(
            wire_mesh_kernel::domain::mint::MintCapabilityToken {
                identity: &caller,
                clock: &At(AtomicU64::new(NOW)),
                token_id: vec![1; TOKEN_ID_LENGTH],
                bearer: service.id,
                capability: CapabilityVerb("peer:connect".to_owned()),
                scope: CapabilityScope {
                    kind: "peer".to_owned(),
                    path: None,
                },
                expires: NOW + 1000,
                not_before: None,
                delegations_remaining: None,
                parent: None,
                conditions: None,
                authorised_by: None,
                grants_capability: None,
                requests_capability: None,
            },
        )
        .await
        .expect("token");
        let header = URL_SAFE_NO_PAD.encode(token.encode_to_vec());
        assert_eq!(
            service.ask(&header, "POST", PATH, b"hello").await,
            Err(RequestRefusal::Malformed)
        );
    }
}
