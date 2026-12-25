//! The identity a hub gives core: one that checks other devices' signatures and has no key of its own. An advert carries the key it is checked against, and a hub signs nothing, so holding a key would only be something to lose.

use wire_mesh_kernel::adapters::node_identity::{
    derive_device_id_from_public_key, verify_with_identity_key,
};
use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};

/// Verifies signatures and refuses to make any.
pub struct Verifier {
    device_id: DeviceId,
    identity_key: IdentityKey,
}

impl Verifier {
    /// A verifier, whose own key is empty and whose algorithm is the one COSE reserves, so nothing can be made to verify under it.
    #[must_use]
    pub fn new() -> Self {
        let identity_key = IdentityKey {
            alg: 0,
            public_key: Vec::new(),
        };
        Self {
            device_id: derive_device_id_from_public_key(&identity_key.public_key),
            identity_key,
        }
    }
}

impl Default for Verifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Identity for Verifier {
    fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    fn identity_key(&self) -> &IdentityKey {
        &self.identity_key
    }

    async fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, CoreError> {
        Err(CoreError::Crypto("a hub holds no signing key".to_owned()))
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
}
