//! What a host signs after the work, and the requester with it: what was used.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use wire_mesh_kernel::domain::{CredentialRefusal, RevocationView};
use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::fields::{bytes, key_value, map, Fields};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::value::CborValue;

use crate::request::{
    certificate_value, device_of, member_at, read_certificate, signed_by, RequestHash,
    RequestRefusal, UsageRequest, MAX_REQUEST_BYTES,
};
use crate::usage::{malformed, FormError, Unit, Usages};

/// The longest encoding of a receipt that is read. It holds a request.
pub const MAX_RECEIPT_BYTES: usize = 2 * MAX_REQUEST_BYTES;

/// What both signatures cover before the payload, so that neither is taken for one on a request or on anything else.
const SIGNING_DOMAIN: &[u8] = b"wire-mesh usage receipt";

const USAGE_RECEIPT: &str = "usage-receipt";

/// Why nothing was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// What was to be signed breaks a rule of its form.
    Form(FormError),
    /// The key is not that of the device that has to sign.
    OtherKey,
    /// The key failed to sign.
    Key(CoreError),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::Form(error) => write!(f, "{error}"),
            SignError::OtherKey => f.write_str("another device has to sign it"),
            SignError::Key(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SignError {}

/// What a receipt says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptClaims {
    /// The request the work was done for, as the requester signed it.
    pub request: UsageRequest,
    /// The key of the device that did the work, which is the one the request asks.
    pub host: IdentityKey,
    /// Whose device that is. Without one the device speaks for itself.
    pub host_certificate: Option<CoseSign1>,
    /// When the work started, in milliseconds since the Unix epoch.
    pub started: u64,
    /// When it ended, in milliseconds since the Unix epoch.
    pub ended: u64,
    /// What it used, as it was measured and whatever the request allows.
    pub used: Usages,
    /// Whether the host lends nothing by it: the receipt shows what was used and counts for nothing.
    pub evidence_only: bool,
}

/// Why a receipt counts for nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptRefusal {
    /// The request in it does not hold.
    Request(RequestRefusal),
    /// The host's signature is not that of the key it names.
    HostSignature,
    /// The requester's signature is there and is not that of the key the request names.
    RequesterSignature,
    /// The host's certificate did not hold when the work ended.
    HostCertificate(CredentialRefusal),
}

impl ReceiptRefusal {
    /// The name of this refusal.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            ReceiptRefusal::Request(refusal) => refusal.code(),
            ReceiptRefusal::HostSignature => "host_signature",
            ReceiptRefusal::RequesterSignature => "requester_signature",
            ReceiptRefusal::HostCertificate(_) => "host_certificate",
        }
    }
}

impl std::fmt::Display for ReceiptRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReceiptRefusal::Request(refusal) => write!(f, "{refusal}"),
            ReceiptRefusal::HostSignature => {
                f.write_str("the receipt is not signed by the host it names")
            }
            ReceiptRefusal::RequesterSignature => {
                f.write_str("the receipt's second signature is not the requester's")
            }
            ReceiptRefusal::HostCertificate(refusal) => {
                write!(f, "the host's certificate: {refusal}")
            }
        }
    }
}

impl std::error::Error for ReceiptRefusal {}

/// The two members a receipt is between, each by the hash of their key, or of the device's when it showed no certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parties {
    /// Whose device did the work.
    pub host: DeviceId,
    /// Whose device asked for it.
    pub requester: DeviceId,
}

/// A receipt and its signatures. Reading one checks its form and no signature, which [`Receipt::verify`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    claims: ReceiptClaims,
    payload: Vec<u8>,
    host_signature: Vec<u8>,
    requester_signature: Option<Vec<u8>>,
}

impl ReceiptClaims {
    fn check(&self) -> Result<(), FormError> {
        let request = self.request.claims();
        if device_of(&self.host) != request.host {
            return Err(malformed("the request asks another host"));
        }
        if self.ended < self.started {
            return Err(malformed("the work ended before it started"));
        }
        if self.started > request.expires {
            return Err(malformed("the work started after the request had expired"));
        }
        Ok(())
    }

    fn value(&self) -> CborValue {
        map([
            ("type", Some(CborValue::Text(USAGE_RECEIPT.to_owned()))),
            ("request", Some(CborValue::Bytes(self.request.encode()))),
            ("host", Some(key_value(&self.host))),
            (
                "host-certificate",
                certificate_value(self.host_certificate.as_ref()),
            ),
            ("started", Some(CborValue::UInt(self.started))),
            ("ended", Some(CborValue::UInt(self.ended))),
            ("used", Some(self.used.value())),
            (
                "evidence-only",
                self.evidence_only.then_some(CborValue::Bool(true)),
            ),
        ])
    }

    fn read(payload: &[u8]) -> Result<Self, FormError> {
        let mut fields = Fields::read(payload)?;
        if fields.text("type")? != USAGE_RECEIPT {
            return Err(malformed("it is no usage receipt"));
        }
        let claims = ReceiptClaims {
            request: UsageRequest::decode(&fields.bytes("request")?)?,
            host: fields.map("host")?.identity_key()?,
            host_certificate: read_certificate(&mut fields, "host-certificate")?,
            started: fields.uint("started")?,
            ended: fields.uint("ended")?,
            used: Usages::read(fields.array("used")?)?,
            evidence_only: fields.flag("evidence-only")?,
        };
        fields.finish()?;
        claims.check()?;
        Ok(claims)
    }
}

impl Receipt {
    /// Signs, as the device `host`, what the work for `request` used. `certificate` says whose device the host is. The receipt is disputed until the requester has signed it too.
    ///
    /// # Errors
    ///
    /// [`SignError`], as when the request asks another host or had expired when the work started.
    pub async fn sign(
        host: &dyn Identity,
        certificate: Option<CoseSign1>,
        request: UsageRequest,
        started: u64,
        ended: u64,
        used: Usages,
    ) -> Result<Self, SignError> {
        let claims = ReceiptClaims {
            request,
            host: host.identity_key().clone(),
            host_certificate: certificate,
            started,
            ended,
            used,
            evidence_only: false,
        };
        Self::sign_claims(host, claims).await
    }

    /// The same for a host that lends nothing by its work, as when the terms it holds its hardware under forbid that. The receipt says what was used and counts for nothing: neither in a balance nor in the order that a group serves its members in.
    ///
    /// # Errors
    ///
    /// Those of [`Receipt::sign`].
    pub async fn sign_as_evidence(
        host: &dyn Identity,
        certificate: Option<CoseSign1>,
        request: UsageRequest,
        started: u64,
        ended: u64,
        used: Usages,
    ) -> Result<Self, SignError> {
        let claims = ReceiptClaims {
            request,
            host: host.identity_key().clone(),
            host_certificate: certificate,
            started,
            ended,
            used,
            evidence_only: true,
        };
        Self::sign_claims(host, claims).await
    }

    async fn sign_claims(host: &dyn Identity, claims: ReceiptClaims) -> Result<Self, SignError> {
        claims.check().map_err(SignError::Form)?;
        let payload = to_vec(&claims.value());
        let host_signature = host
            .sign(&signing_input(&payload))
            .await
            .map_err(SignError::Key)?;
        let receipt = Receipt {
            claims,
            payload,
            host_signature,
            requester_signature: None,
        };
        // One that nobody could read is refused here, where its signer sees it.
        Self::decode(&receipt.encode()).map_err(SignError::Form)
    }

    /// Signs it as the device that asked for the work, which says that what it states was used.
    ///
    /// # Errors
    ///
    /// [`SignError`].
    pub async fn countersign(&self, requester: &dyn Identity) -> Result<Self, SignError> {
        if *requester.device_id() != self.claims.request.requester() {
            return Err(SignError::OtherKey);
        }
        let signature = requester
            .sign(&signing_input(&self.payload))
            .await
            .map_err(SignError::Key)?;
        Ok(Receipt {
            requester_signature: Some(signature),
            ..self.clone()
        })
    }

    /// What it says.
    #[must_use]
    pub fn claims(&self) -> &ReceiptClaims {
        &self.claims
    }

    /// The bytes its hash and both signatures cover.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The SHA-256 of its payload. Signatures are outside it, so a receipt is the same one before and after the requester signs.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(&self.payload).into()
    }

    /// The request it is for.
    #[must_use]
    pub fn request_hash(&self) -> RequestHash {
        self.claims.request.hash()
    }

    /// Whether the requester has not signed it.
    #[must_use]
    pub fn is_disputed(&self) -> bool {
        self.requester_signature.is_none()
    }

    /// Whether everything it states is within what the request allows.
    #[must_use]
    pub fn is_within_limits(&self) -> bool {
        self.claims
            .used
            .within(&self.claims.request.claims().limits)
    }

    /// Whether it shows what was used and counts for nothing.
    #[must_use]
    pub fn is_evidence_only(&self) -> bool {
        self.claims.evidence_only
    }

    /// What it counts for in each unit, which is no more than the request allows, and nothing when it is evidence only. What was used is in [`Receipt::claims`].
    #[must_use]
    pub fn counted(&self) -> BTreeMap<Unit, u128> {
        if self.claims.evidence_only {
            return BTreeMap::new();
        }
        self.claims
            .used
            .counted(&self.claims.request.claims().limits)
    }

    /// Checks every signature and certificate in it, and says between whom it is. The answer is the same whoever asks and whenever, so it takes no clock and no revocations.
    ///
    /// `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`ReceiptRefusal`], naming the first check that failed.
    pub async fn verify(&self, verifier: &dyn Identity) -> Result<Parties, ReceiptRefusal> {
        let claims = &self.claims;
        let requester = claims
            .request
            .verify_recorded(verifier)
            .await
            .map_err(ReceiptRefusal::Request)?;
        let payload = &self.payload;
        let host = &claims.host;
        if !signed_by(
            verifier,
            host,
            SIGNING_DOMAIN,
            payload,
            &self.host_signature,
        )
        .await
        {
            return Err(ReceiptRefusal::HostSignature);
        }
        if let Some(signature) = &self.requester_signature {
            let key = &claims.request.claims().requester;
            if !signed_by(verifier, key, SIGNING_DOMAIN, payload, signature).await {
                return Err(ReceiptRefusal::RequesterSignature);
            }
        }
        let certificate = claims.host_certificate.as_ref();
        let host = member_at(
            verifier,
            &RevocationView::new(),
            certificate,
            device_of(host),
            claims.ended,
        )
        .await
        .map_err(ReceiptRefusal::HostCertificate)?;
        Ok(Parties { host, requester })
    }

    /// The receipt as bytes, to be kept or passed on.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        to_vec(&map([
            ("payload", Some(bytes(&self.payload))),
            ("host-signature", Some(bytes(&self.host_signature))),
            (
                "requester-signature",
                self.requester_signature.as_deref().map(bytes),
            ),
        ]))
    }

    /// Reads what [`Receipt::encode`] wrote.
    ///
    /// # Errors
    ///
    /// [`FormError`], also for a receipt of work that the request in it does not cover.
    pub fn decode(encoded: &[u8]) -> Result<Self, FormError> {
        if encoded.len() > MAX_RECEIPT_BYTES {
            return Err(FormError::TooLong);
        }
        let mut fields = Fields::read(encoded)?;
        let payload = fields.bytes("payload")?;
        let host_signature = fields.bytes("host-signature")?;
        let requester_signature = fields
            .has("requester-signature")
            .then(|| fields.bytes("requester-signature"))
            .transpose()?;
        fields.finish()?;
        Ok(Receipt {
            claims: ReceiptClaims::read(&payload)?,
            payload,
            host_signature,
            requester_signature,
        })
    }
}

fn signing_input(payload: &[u8]) -> Vec<u8> {
    [SIGNING_DOMAIN, payload].concat()
}
