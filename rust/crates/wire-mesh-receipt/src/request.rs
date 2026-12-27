//! What a requester signs before the work: the most it may use.

use rand::RngCore;
use sha2::{Digest, Sha256};
use wire_mesh_kernel::adapters::node_identity::derive_device_id_from_public_key;
use wire_mesh_kernel::domain::{
    bytes_to_hex, verify_device_certificate, CredentialRefusal, RevocationCheck, RevocationView,
};
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::fields::{bytes, key_value, map, Fields};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::value::CborValue;

use crate::receipt::SignError;
use crate::usage::{malformed, FormError, Usages};

/// The longest encoding of a request that is read.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;

/// The length of a request's nonce.
pub const NONCE_BYTES: usize = 16;

/// What the signature covers before the payload, so that it is never taken for one on anything else.
const SIGNING_DOMAIN: &[u8] = b"wire-mesh usage request";

const USAGE_REQUEST: &str = "usage-request";

/// Names a request: the SHA-256 of its payload. At most one receipt counts for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestHash(pub [u8; 32]);

impl std::fmt::Display for RequestHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&bytes_to_hex(&self.0))
    }
}

/// What a request says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestClaims {
    /// Random, so that asking for the same again is another request.
    pub nonce: [u8; NONCE_BYTES],
    /// The key of the device that asks.
    pub requester: IdentityKey,
    /// Whose device that is. Without one the device speaks for itself.
    pub requester_certificate: Option<CoseSign1>,
    /// The device that is asked, which no other can take the place of.
    pub host: DeviceId,
    /// The most the work may use.
    pub limits: Usages,
    /// When it was signed, in milliseconds since the Unix epoch.
    pub issued: u64,
    /// After which the work may not start, in milliseconds since the Unix epoch.
    pub expires: u64,
}

/// Why a host does not go by a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestRefusal {
    /// It asks another device.
    OtherHost,
    /// It has expired.
    Expired,
    /// Its signature is not that of the key it names.
    BadSignature,
    /// Its certificate does not hold until the request expires, or was revoked.
    Certificate(CredentialRefusal),
}

impl RequestRefusal {
    /// The name of this refusal.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            RequestRefusal::OtherHost => "other_host",
            RequestRefusal::Expired => "expired",
            RequestRefusal::BadSignature => "request_signature",
            RequestRefusal::Certificate(_) => "requester_certificate",
        }
    }
}

impl std::fmt::Display for RequestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestRefusal::OtherHost => f.write_str("the request asks another device"),
            RequestRefusal::Expired => f.write_str("the request has expired"),
            RequestRefusal::BadSignature => {
                f.write_str("the request is not signed by the key it names")
            }
            RequestRefusal::Certificate(refusal) => {
                write!(f, "the requester's certificate: {refusal}")
            }
        }
    }
}

impl std::error::Error for RequestRefusal {}

/// A clock that stopped at the moment a record speaks of, by which a certificate in it is judged.
pub(crate) struct At(pub(crate) u64);

impl Clock for At {
    fn now_unix_ms(&self) -> u64 {
        self.0
    }
}

pub(crate) fn device_of(key: &IdentityKey) -> DeviceId {
    derive_device_id_from_public_key(&key.public_key)
}

/// Whose `device` was at the time `at` by `certificate`, or the device itself without one.
pub(crate) async fn member_at(
    verifier: &dyn Identity,
    revocations: &dyn RevocationCheck,
    certificate: Option<&CoseSign1>,
    device: DeviceId,
    at: u64,
) -> Result<DeviceId, CredentialRefusal> {
    let Some(certificate) = certificate else {
        return Ok(device);
    };
    verify_device_certificate(verifier, &At(at), revocations, certificate, device)
        .await
        .map(|certified| certified.member)
}

pub(crate) async fn signed_by(
    verifier: &dyn Identity,
    key: &IdentityKey,
    domain: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> bool {
    let input = [domain, payload].concat();
    matches!(verifier.verify(key, &input, signature).await, Ok(true))
}

pub(crate) fn certificate_value(certificate: Option<&CoseSign1>) -> Option<CborValue> {
    certificate.map(|certificate| CborValue::Bytes(certificate.encode_to_vec()))
}

pub(crate) fn read_certificate(
    fields: &mut Fields,
    key: &str,
) -> Result<Option<CoseSign1>, FormError> {
    if !fields.has(key) {
        return Ok(None);
    }
    CoseSign1::decode_bytes(&fields.bytes(key)?)
        .map(Some)
        .map_err(|error| malformed(format!("{key}: {error}")))
}

impl RequestClaims {
    fn value(&self) -> CborValue {
        map([
            ("type", Some(CborValue::Text(USAGE_REQUEST.to_owned()))),
            ("nonce", Some(bytes(&self.nonce))),
            ("requester", Some(key_value(&self.requester))),
            (
                "requester-certificate",
                certificate_value(self.requester_certificate.as_ref()),
            ),
            ("host", Some(bytes(&self.host.0))),
            ("limits", Some(self.limits.value())),
            ("issued", Some(CborValue::UInt(self.issued))),
            ("expires", Some(CborValue::UInt(self.expires))),
        ])
    }

    fn read(payload: &[u8]) -> Result<Self, FormError> {
        let mut fields = Fields::read(payload)?;
        if fields.text("type")? != USAGE_REQUEST {
            return Err(malformed("it is no usage request"));
        }
        let claims = RequestClaims {
            nonce: fields
                .bytes("nonce")?
                .try_into()
                .map_err(|_| malformed(format!("nonce does not hold {NONCE_BYTES} bytes")))?,
            requester: fields.map("requester")?.identity_key()?,
            requester_certificate: read_certificate(&mut fields, "requester-certificate")?,
            host: DeviceId(fields.hash("host")?),
            limits: Usages::read(fields.array("limits")?)?,
            issued: fields.uint("issued")?,
            expires: fields.uint("expires")?,
        };
        fields.finish()?;
        if claims.expires <= claims.issued {
            return Err(malformed("it ends before it is issued"));
        }
        Ok(claims)
    }
}

/// A request and its signature. Reading one checks its form and not the signature, which [`UsageRequest::verify`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRequest {
    claims: RequestClaims,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl UsageRequest {
    /// Asks `host`, as the device `requester`, for work that uses no more than `limits` and starts by `expires`. `certificate` says whose device the requester is.
    ///
    /// # Errors
    ///
    /// [`SignError`], as when `expires` is not after `issued`.
    pub async fn sign(
        requester: &dyn Identity,
        certificate: Option<CoseSign1>,
        host: DeviceId,
        limits: Usages,
        issued: u64,
        expires: u64,
    ) -> Result<Self, SignError> {
        let mut nonce = [0; NONCE_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let claims = RequestClaims {
            nonce,
            requester: requester.identity_key().clone(),
            requester_certificate: certificate,
            host,
            limits,
            issued,
            expires,
        };
        let payload = to_vec(&claims.value());
        let signature = requester
            .sign(&[SIGNING_DOMAIN, &payload].concat())
            .await
            .map_err(SignError::Key)?;
        let request = UsageRequest {
            claims,
            payload,
            signature,
        };
        // One that nobody could read is refused here, where its signer sees it.
        Self::decode(&request.encode()).map_err(SignError::Form)
    }

    /// What it says.
    #[must_use]
    pub fn claims(&self) -> &RequestClaims {
        &self.claims
    }

    /// The bytes its hash and its signature cover.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Its hash, by which a host knows that it has done the work already.
    #[must_use]
    pub fn hash(&self) -> RequestHash {
        RequestHash(Sha256::digest(&self.payload).into())
    }

    /// The device that asks.
    #[must_use]
    pub fn requester(&self) -> DeviceId {
        device_of(&self.claims.requester)
    }

    /// Checks that the device `host` may start the work at `now`, and says which member asks. A certificate that `revocations` ends makes no member. Whether the owner lets that member, and whether the work was done before, is for the caller to know.
    ///
    /// `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal`], naming the first check that failed.
    pub async fn verify(
        &self,
        verifier: &dyn Identity,
        revocations: &dyn RevocationCheck,
        host: DeviceId,
        now: u64,
    ) -> Result<DeviceId, RequestRefusal> {
        if self.claims.host != host {
            return Err(RequestRefusal::OtherHost);
        }
        if now > self.claims.expires {
            return Err(RequestRefusal::Expired);
        }
        self.verify_signed(verifier, revocations).await
    }

    /// The same for a receipt, whenever it is read. A revocation is not looked up: it is not dated, and two holders of one receipt can know of different ones, so they would disagree on whose it is.
    pub(crate) async fn verify_recorded(
        &self,
        verifier: &dyn Identity,
    ) -> Result<DeviceId, RequestRefusal> {
        self.verify_signed(verifier, &RevocationView::new()).await
    }

    /// Checks the signature and the certificate, and says which member asks.
    ///
    /// The certificate has to hold until the request expires. The requester chooses what `issued` says, so by that time a device whose certificate has lapsed could still ask in its member's name.
    async fn verify_signed(
        &self,
        verifier: &dyn Identity,
        revocations: &dyn RevocationCheck,
    ) -> Result<DeviceId, RequestRefusal> {
        let claims = &self.claims;
        let signed = signed_by(
            verifier,
            &claims.requester,
            SIGNING_DOMAIN,
            &self.payload,
            &self.signature,
        );
        if !signed.await {
            return Err(RequestRefusal::BadSignature);
        }
        let certificate = claims.requester_certificate.as_ref();
        member_at(
            verifier,
            revocations,
            certificate,
            self.requester(),
            claims.expires,
        )
        .await
        .map_err(RequestRefusal::Certificate)
    }

    /// The request as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        to_vec(&map([
            ("payload", Some(bytes(&self.payload))),
            ("signature", Some(bytes(&self.signature))),
        ]))
    }

    /// Reads what [`UsageRequest::encode`] wrote.
    ///
    /// # Errors
    ///
    /// [`FormError`].
    pub fn decode(encoded: &[u8]) -> Result<Self, FormError> {
        if encoded.len() > MAX_REQUEST_BYTES {
            return Err(FormError::TooLong);
        }
        let mut fields = Fields::read(encoded)?;
        let payload = fields.bytes("payload")?;
        let signature = fields.bytes("signature")?;
        fields.finish()?;
        Ok(UsageRequest {
            claims: RequestClaims::read(&payload)?,
            payload,
            signature,
        })
    }
}
