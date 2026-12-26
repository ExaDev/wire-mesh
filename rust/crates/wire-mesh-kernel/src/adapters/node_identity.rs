//! The node-identity adapter: local key material for Ed25519 (COSE alg
//! -8) and ES256 P-256 (COSE alg -7), signing and verification against
//! arbitrary issuer keys, and the raw-public-key device-id derivation.
//!
//! `public_key` bytes follow each algorithm's own canonical encoding:
//! 32 raw bytes for Ed25519, 65-byte uncompressed SEC1 (`0x04 || X || Y`)
//! for ES256 — the same encodings COSE keys use.

use crate::wire::identity::{DeviceId, IdentityKey};
use crate::wire::tokens::CoseSign1;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey};
use p256::ecdsa::signature::{DigestSigner, DigestVerifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::domain::identity_key::{ed25519_public_key, es256_public_key};
use crate::ports::{CoreError, Identity};

/// A fresh P-256 secret scalar from the operating system's randomness, by rejection sampling. The curve crate's own generator takes a `rand_core` 0.10 generator, and `rand` 0.8's `OsRng` is a 0.6 one.
fn random_p256_secret() -> p256::SecretKey {
    let mut bytes = [0u8; 32];
    loop {
        OsRng.fill_bytes(&mut bytes);
        let key = p256::SecretKey::from_slice(&bytes);
        bytes.zeroize();
        if let Ok(key) = key {
            return key;
        }
    }
}

enum SigningMaterial {
    Ed25519(SigningKey),
    Es256(P256SigningKey),
}

const RECOVERY_PREFIX: &str = "wire-mesh-key:1:";
const RECOVERY_ED25519: &str = "ed25519";
const RECOVERY_ES256: &str = "es256";
/// Room for the longest recovery copy: the prefix, an algorithm, two 64-digit fields and their separators.
const RECOVERY_CAPACITY: usize = RECOVERY_PREFIX.len() + RECOVERY_ED25519.len() + 2 * 64 + 2;

/// A secret key as text, from [`NodeIdentity::recovery_copy`]. It has no `Debug` or `Display`, so it reaches a log or a terminal only through [`RecoveryCopy::expose_secret`], and its memory is zeroed when dropped.
pub struct RecoveryCopy(Zeroizing<String>);

impl RecoveryCopy {
    /// The line to hand to the holder. It is the secret key: never print or log it.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
}

/// Fills `out` from exactly twice as many hexadecimal digits, decoding in place so that no second copy of a secret is allocated.
fn read_hex(text: &str, out: &mut [u8]) -> Option<()> {
    let digits = text.as_bytes();
    if digits.len() != out.len() * 2 {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = u8::try_from(high * 16 + low).ok()?;
    }
    Some(())
}

pub struct NodeIdentity {
    device_id: DeviceId,
    identity_key: IdentityKey,
    signing: SigningMaterial,
}

impl NodeIdentity {
    /// Generate a fresh Ed25519 identity (COSE alg -8, EdDSA).
    pub fn generate_ed25519() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let public_key = signing.verifying_key().as_bytes().to_vec();
        NodeIdentity::from_signing(
            SigningMaterial::Ed25519(signing),
            public_key,
            IdentityKey::ALG_ED25519,
        )
    }

    /// Generate a fresh ES256 identity (COSE alg -7, P-256 + SHA-256).
    pub fn generate_es256() -> Self {
        let signing = P256SigningKey::from(&random_p256_secret());
        let public_key = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        NodeIdentity::from_signing(
            SigningMaterial::Es256(signing),
            public_key,
            IdentityKey::ALG_ES256,
        )
    }

    /// Restores the Ed25519 identity whose secret is `secret` (the bytes [`NodeIdentity::export_secret`] gave), so a node that restarts keeps its key and with it its device id. Exactly 32 bytes; any other length is an error.
    pub fn from_ed25519_secret(secret: &[u8]) -> Result<Self, CoreError> {
        let bytes: [u8; 32] = secret.try_into().map_err(|_| {
            CoreError::Crypto(format!(
                "an Ed25519 secret is 32 bytes, not {}",
                secret.len()
            ))
        })?;
        let bytes = Zeroizing::new(bytes);
        let signing = SigningKey::from_bytes(&bytes);
        let public_key = signing.verifying_key().as_bytes().to_vec();
        Ok(NodeIdentity::from_signing(
            SigningMaterial::Ed25519(signing),
            public_key,
            IdentityKey::ALG_ED25519,
        ))
    }

    /// Restores the ES256 (P-256) identity whose secret scalar is `secret` (the bytes [`NodeIdentity::export_secret`] gave). Exactly 32 bytes that are a valid P-256 scalar (nonzero and below the group order); anything else is an error.
    pub fn from_es256_secret(secret: &[u8]) -> Result<Self, CoreError> {
        // p256 accepts a short slice and pads it, so the length is checked here: a stored secret that lost bytes must not restore as another key.
        if secret.len() != 32 {
            return Err(CoreError::Crypto(format!(
                "a P-256 secret is 32 bytes, not {}",
                secret.len()
            )));
        }
        let key = p256::SecretKey::from_slice(secret)
            .map_err(|e| CoreError::Crypto(format!("not a valid P-256 secret: {e}")))?;
        let signing = P256SigningKey::from(&key);
        let public_key = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        Ok(NodeIdentity::from_signing(
            SigningMaterial::Es256(signing),
            public_key,
            IdentityKey::ALG_ES256,
        ))
    }

    /// The 32-byte secret behind this identity, which [`NodeIdentity::from_ed25519_secret`] or [`NodeIdentity::from_es256_secret`] (by `identity_key().alg`) takes back. The buffer is zeroed when dropped. This type has no `Debug`, so the secret cannot reach a log through one; where the bytes are kept is the caller's to decide.
    pub fn export_secret(&self) -> Zeroizing<[u8; 32]> {
        match &self.signing {
            SigningMaterial::Ed25519(key) => Zeroizing::new(key.to_bytes()),
            SigningMaterial::Es256(key) => {
                let mut bytes = Zeroizing::new([0u8; 32]);
                bytes.copy_from_slice(&key.to_bytes()[..]);
                bytes
            }
        }
    }

    /// This identity's secret as one line of text, for a second holder to keep (a password manager, a printed card): `wire-mesh-key:1:<ed25519|es256>:<device-id hex>:<secret hex>`. It is the key itself with no wrapping, so whoever reads it holds the key. [`NodeIdentity::from_recovery_copy`] takes it back. See `conformance/spec/key-rotation.md`.
    pub fn recovery_copy(&self) -> RecoveryCopy {
        let algorithm = match self.signing {
            SigningMaterial::Ed25519(_) => RECOVERY_ED25519,
            SigningMaterial::Es256(_) => RECOVERY_ES256,
        };
        let secret = self.export_secret();
        // Reserved up front, so that growing never leaves a copy of the secret behind in freed memory.
        let mut text = Zeroizing::new(String::with_capacity(RECOVERY_CAPACITY));
        for part in [RECOVERY_PREFIX, algorithm, ":"] {
            text.push_str(part);
        }
        push_hex(&mut text, self.device_id.as_bytes());
        text.push(':');
        push_hex(&mut text, &secret[..]);
        RecoveryCopy(text)
    }

    /// Restores the identity a [`NodeIdentity::recovery_copy`] holds. White space around it is ignored.
    ///
    /// # Errors
    ///
    /// The text is not a recovery copy, or the key it holds is not the one of the device-id it names (a mistyped or truncated copy). The error never repeats the text.
    pub fn from_recovery_copy(text: &str) -> Result<Self, CoreError> {
        let malformed = || CoreError::Crypto("this is not a key recovery copy".to_owned());
        let rest = text
            .trim()
            .strip_prefix(RECOVERY_PREFIX)
            .ok_or_else(malformed)?;
        let mut parts = rest.split(':');
        let (Some(algorithm), Some(device_id), Some(secret_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(malformed());
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        read_hex(secret_hex, &mut secret[..]).ok_or_else(malformed)?;
        let restored = match algorithm {
            RECOVERY_ED25519 => NodeIdentity::from_ed25519_secret(&secret[..])?,
            RECOVERY_ES256 => NodeIdentity::from_es256_secret(&secret[..])?,
            _ => return Err(malformed()),
        };
        let mut expected = [0u8; 32];
        read_hex(device_id, &mut expected).ok_or_else(malformed)?;
        if restored.device_id.as_bytes() != expected.as_slice() {
            return Err(CoreError::Crypto(
                "the key in this recovery copy is not the one of the device-id it names".to_owned(),
            ));
        }
        Ok(restored)
    }

    fn from_signing(signing: SigningMaterial, public_key: Vec<u8>, alg: i64) -> Self {
        let device_id = derive_device_id_from_public_key(&public_key);
        NodeIdentity {
            device_id,
            identity_key: IdentityKey { alg, public_key },
            signing,
        }
    }

    /// Mint a COSE_Sign1 over `payload` (already-encoded claims bytes) with
    /// this node's key: the protected header [`crate::domain::cose::sign_cose_sign1`]
    /// writes (`alg` and `kid`, under the text keys "1" and "4"), an empty
    /// unprotected header, and a signature over the RFC 9052 Sig_structure.
    /// The same construction every verifier checks, and the same bytes as
    /// that function and as the TypeScript core.
    ///
    /// Before the minters existed this wrote the labels as integers, so a
    /// signature made then differs from one made now over the same payload.
    /// Both forms verify: the verifiers read either label form.
    pub async fn mint_cose_sign1(&self, payload: &[u8]) -> Result<CoseSign1, CoreError> {
        crate::domain::cose::sign_cose_sign1(self, payload).await
    }
}

/// The `device-id = SHA-256(identity-key.public-key)` derivation rule,
/// exported standalone (not merely reachable through a `NodeIdentity`
/// instance) precisely because it is a pure property of a given key, not
/// of the local node holding one -- the same reason the TS adapter
/// (`node-identity.ts`) already exports its own `deriveDeviceId` this way.
/// A caller checking a token's self-certifying `issuer-key` against its
/// claimed `issuer` needs this for an ARBITRARY key, not just the local
/// identity's own.
pub fn derive_device_id_from_public_key(public_key: &[u8]) -> DeviceId {
    let digest = Sha256::digest(public_key);
    DeviceId(digest.into())
}

/// Verifies `signature` over `message` against an arbitrary `identity-key`
/// -- exported standalone for the identical reason
/// [`derive_device_id_from_public_key`] is: verification is a pure function
/// of the given key, never of the local node's own private material, so a
/// caller verifying a token's embedded issuer-key (or, once `core/threshold`
/// lands, a group's aggregate FROST signature -- an ordinary Ed25519
/// signature indistinguishable from this same ALG_ED25519 path) has no need
/// to construct a whole `NodeIdentity` just to call it.
pub fn verify_with_identity_key(
    key: &IdentityKey,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, CoreError> {
    match key.alg {
        IdentityKey::ALG_ED25519 => {
            let verifying = ed25519_public_key(&key.public_key)?;
            let sig: Ed25519Signature = Ed25519Signature::from_slice(signature)
                .map_err(|e| CoreError::Crypto(format!("Ed25519 signature: {e}")))?;
            // Strict verification: a signature whose R is of small order, or whose S is not reduced, does not verify.
            Ok(verifying.verify_strict(message, &sig).is_ok())
        }
        IdentityKey::ALG_ES256 => {
            let public_key = es256_public_key(&key.public_key)
                .map_err(|e| CoreError::Crypto(format!("invalid ES256 public key: {e}")))?;
            let verifying = P256VerifyingKey::from(&public_key);
            let sig = P256Signature::from_slice(signature)
                .map_err(|e| CoreError::Crypto(format!("ES256 signature: {e}")))?;
            Ok(verifying
                .verify_digest(
                    |digest: &mut Sha256| {
                        digest.update(message);
                        Ok(())
                    },
                    &sig,
                )
                .is_ok())
        }
        other => Err(CoreError::Crypto(format!(
            "unsupported COSE algorithm {other}"
        ))),
    }
}

#[async_trait::async_trait]
impl Identity for NodeIdentity {
    fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    fn identity_key(&self) -> &IdentityKey {
        &self.identity_key
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        match &self.signing {
            SigningMaterial::Ed25519(key) => Ok(key.sign(message).to_bytes().to_vec()),
            SigningMaterial::Es256(key) => {
                let signature: P256Signature = key
                    .try_sign_digest(|digest: &mut Sha256| {
                        digest.update(message);
                        Ok(())
                    })
                    .map_err(|e| CoreError::Crypto(format!("ES256 signing failed: {e}")))?;
                Ok(signature.to_bytes().to_vec())
            }
        }
    }

    async fn verify(
        &self,
        key: &IdentityKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CoreError> {
        verify_with_identity_key(key, message, signature)
    }

    fn derive_device_id(&self, public_key: &[u8]) -> DeviceId {
        derive_device_id_from_public_key(public_key)
    }

    fn derive_shared_secret(&self, peer_key: &IdentityKey) -> Result<Vec<u8>, CoreError> {
        if self.identity_key.alg != IdentityKey::ALG_ES256 {
            return Err(CoreError::Crypto(
                "ECDH requires an ES256 (P-256) local identity-key".to_owned(),
            ));
        }
        if peer_key.alg != IdentityKey::ALG_ES256 {
            return Err(CoreError::Crypto(
                "ECDH requires an ES256 (P-256) peer identity-key".to_owned(),
            ));
        }
        // Unlike Web Crypto (which permanently binds a CryptoKey to the one
        // algorithm it was imported for, forcing the TS side's caller-supplied
        // dual-import dance), p256's SecretKey works for both ECDSA signing and
        // ECDH directly -- the same scalar, no second import needed.
        let SigningMaterial::Es256(signing) = &self.signing else {
            return Err(CoreError::Crypto(
                "ECDH requires an ES256 (P-256) local identity-key".to_owned(),
            ));
        };
        let peer_public = es256_public_key(&peer_key.public_key).map_err(|e| {
            CoreError::Crypto(format!("peer identity-key is not a valid P-256 point: {e}"))
        })?;
        let shared =
            p256::ecdh::diffie_hellman(signing.as_nonzero_scalar(), peer_public.as_affine());
        Ok(shared.raw_secret_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn es256_identities_derive_the_same_ecdh_shared_secret_both_directions() {
        let a = NodeIdentity::generate_es256();
        let b = NodeIdentity::generate_es256();

        let from_a = a.derive_shared_secret(b.identity_key()).expect("ECDH");
        let from_b = b.derive_shared_secret(a.identity_key()).expect("ECDH");

        assert_eq!(from_a, from_b);
    }

    #[tokio::test]
    async fn a_different_peer_derives_a_different_shared_secret() {
        let a = NodeIdentity::generate_es256();
        let b = NodeIdentity::generate_es256();
        let c = NodeIdentity::generate_es256();

        let with_b = a.derive_shared_secret(b.identity_key()).expect("ECDH");
        let with_c = a.derive_shared_secret(c.identity_key()).expect("ECDH");

        assert_ne!(with_b, with_c);
    }

    #[tokio::test]
    async fn a_small_order_ed25519_key_is_refused_even_with_a_signature_that_verifies_under_it() {
        let verifier = NodeIdentity::generate_ed25519();
        // R = the identity element and S = 0 verifies under the identity element for any message.
        let mut signature = vec![0u8; 64];
        signature[0] = 1;
        let mut identity_element = vec![0u8; 32];
        identity_element[0] = 1;
        let key = IdentityKey {
            alg: IdentityKey::ALG_ED25519,
            public_key: identity_element,
        };
        assert!(verifier.verify(&key, b"message", &signature).await.is_err());
    }

    #[tokio::test]
    async fn an_ed25519_signature_with_a_small_order_r_does_not_verify() {
        let verifier = NodeIdentity::generate_ed25519();
        let signer = NodeIdentity::generate_ed25519();
        let mut signature = signer.sign(b"message").await.unwrap();
        assert!(verifier
            .verify(signer.identity_key(), b"message", &signature)
            .await
            .unwrap());
        // Replace R with the identity element: the equation no longer holds, and a strict verifier refuses it before checking.
        signature[..32].fill(0);
        signature[0] = 1;
        assert!(!verifier
            .verify(signer.identity_key(), b"message", &signature)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn an_es256_key_in_another_encoding_of_the_same_point_is_refused() {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let a = NodeIdentity::generate_es256();
        let b = NodeIdentity::generate_es256();
        let signature = b.sign(b"message").await.unwrap();
        let uncompressed = b.identity_key().public_key.clone();
        let compressed = p256::PublicKey::from_sec1_bytes(&uncompressed)
            .unwrap()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let mut compact = vec![0x05];
        compact.extend_from_slice(&uncompressed[1..33]);
        assert!(a
            .verify(b.identity_key(), b"message", &signature)
            .await
            .unwrap());
        for encoding in [compressed, compact] {
            let key = IdentityKey {
                alg: IdentityKey::ALG_ES256,
                public_key: encoding,
            };
            assert!(a.verify(&key, b"message", &signature).await.is_err());
            assert!(a.derive_shared_secret(&key).is_err());
        }
    }

    #[tokio::test]
    async fn deriving_against_a_non_es256_peer_key_fails_closed() {
        let a = NodeIdentity::generate_es256();
        let ed25519 = NodeIdentity::generate_ed25519();

        assert!(a.derive_shared_secret(ed25519.identity_key()).is_err());
    }

    #[tokio::test]
    async fn an_ed25519_identity_cannot_derive_at_all() {
        let ed25519 = NodeIdentity::generate_ed25519();
        let es256 = NodeIdentity::generate_es256();
        assert!(ed25519.derive_shared_secret(es256.identity_key()).is_err());
    }
    #[tokio::test]
    async fn mint_cose_sign1_and_the_shared_signer_give_the_same_bytes_and_pin_the_header() {
        let identity = NodeIdentity::from_ed25519_secret(&[7u8; 32]).unwrap();
        let from_method = identity.mint_cose_sign1(b"payload").await.unwrap();
        let from_function = crate::domain::cose::sign_cose_sign1(&identity, b"payload")
            .await
            .unwrap();
        assert_eq!(from_method.encode_to_vec(), from_function.encode_to_vec());
        // `{"1": -8, "4": h'<device-id>'}` in canonical form: a two-entry map of text keys.
        let mut expected = vec![0xa2, 0x61, b'1', 0x27, 0x61, b'4', 0x58, 0x20];
        expected.extend_from_slice(identity.device_id().as_bytes());
        assert_eq!(from_method.protected, expected);
        let headers = from_method.decode_protected().unwrap();
        assert_eq!(headers.alg(), Some(-8));
        assert_eq!(
            headers.kid(),
            Some(identity.device_id().as_bytes().as_slice())
        );
    }

    #[tokio::test]
    async fn an_ed25519_identity_restored_from_its_secret_is_the_same_identity() {
        let original = NodeIdentity::generate_ed25519();
        let restored =
            NodeIdentity::from_ed25519_secret(original.export_secret().as_slice()).unwrap();
        assert_eq!(restored.device_id(), original.device_id());
        assert_eq!(restored.identity_key(), original.identity_key());
        // What one signs the other verifies, and the reverse.
        let signature = original.sign(b"message").await.unwrap();
        assert!(restored
            .verify(original.identity_key(), b"message", &signature)
            .await
            .unwrap());
        let signature = restored.sign(b"message").await.unwrap();
        assert!(original
            .verify(restored.identity_key(), b"message", &signature)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn an_es256_identity_restored_from_its_secret_is_the_same_identity() {
        let original = NodeIdentity::generate_es256();
        let restored =
            NodeIdentity::from_es256_secret(original.export_secret().as_slice()).unwrap();
        assert_eq!(restored.device_id(), original.device_id());
        assert_eq!(restored.identity_key(), original.identity_key());
        let signature = original.sign(b"message").await.unwrap();
        assert!(restored
            .verify(original.identity_key(), b"message", &signature)
            .await
            .unwrap());
    }

    #[test]
    fn a_secret_of_the_wrong_length_is_an_error() {
        assert!(NodeIdentity::from_ed25519_secret(&[1u8; 31]).is_err());
        assert!(NodeIdentity::from_ed25519_secret(&[1u8; 33]).is_err());
        assert!(NodeIdentity::from_es256_secret(&[1u8; 31]).is_err());
    }

    #[test]
    fn a_p256_secret_that_is_not_a_valid_scalar_is_an_error() {
        // Zero is no scalar, and neither is a value at or above the group order.
        assert!(NodeIdentity::from_es256_secret(&[0u8; 32]).is_err());
        assert!(NodeIdentity::from_es256_secret(&[0xffu8; 32]).is_err());
    }

    #[test]
    fn two_secrets_make_two_identities() {
        let a = NodeIdentity::from_ed25519_secret(&[1u8; 32]).unwrap();
        let b = NodeIdentity::from_ed25519_secret(&[2u8; 32]).unwrap();
        assert_ne!(a.device_id(), b.device_id());
    }
}
