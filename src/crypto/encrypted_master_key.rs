use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_with::{formats::Uppercase, hex::Hex, serde_as};

use crate::crypto::{CryptoError, SymmetricAuthTag, SymmetricKey, SymmetricNonce};
#[serde_as]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(utoipa::ToSchema),
    schema(
        value_type = String,
        content_encoding = "base16",
        max_length = 128,
        min_length = 128,
        example = example_encrypted_master_key,
    )
)]
/// An encrypted master key, represented as a 128-character hexadecimal string.
/// The first 12 bytes represent the nonce, the next 32 bytes represent the
/// ciphertext, and the last 16 bytes represent the authentication tag.
pub struct EncryptedMasterKey(#[serde_as(as = "Hex<Uppercase>")] [u8; 64]);

fn example_encrypted_master_key() -> EncryptedMasterKey {
    let master_key = SymmetricKey::from([1u8; 32]);
    let nonce = SymmetricNonce::from([2u8; 12]);
    let key = SymmetricKey::from([3u8; 32]);
    EncryptedMasterKey::new(&master_key, &nonce, &key).expect("Failed to create EncryptedMasterKey")
}

impl EncryptedMasterKey {
    fn encode(nonce: &SymmetricNonce, ciphertext: [u8; 32], auth_tag: &SymmetricAuthTag) -> Self {
        let mut data = [0u8; 64];
        let nonce = *nonce;
        let nonce: [u8; 12] = nonce.into();
        let auth_tag = *auth_tag;
        let auth_tag: [u8; 16] = auth_tag.into();
        data[4..16].copy_from_slice(&nonce);
        data[16..48].copy_from_slice(&ciphertext);
        data[48..64].copy_from_slice(&auth_tag);
        Self(data)
    }

    fn decode(&self) -> (SymmetricNonce, [u8; 32], SymmetricAuthTag) {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&self.0[4..16]);
        let nonce = nonce_bytes.into();

        let mut ciphertext = [0u8; 32];
        ciphertext.copy_from_slice(&self.0[16..48]);

        let mut auth_tag_bytes = [0u8; 16];
        auth_tag_bytes.copy_from_slice(&self.0[48..64]);
        let auth_tag = SymmetricAuthTag::from(auth_tag_bytes);

        (nonce, ciphertext, auth_tag)
    }

    pub fn new(
        master_key: &SymmetricKey,
        nonce: &SymmetricNonce,
        key: &SymmetricKey,
    ) -> Result<Self, CryptoError> {
        let master_key = master_key.clone();
        let master_key: [u8; 32] = master_key.into();
        let ciphertext_with_auth_tag = key.encrypt(nonce, master_key)?;
        let ciphertext = &ciphertext_with_auth_tag[0..32];
        let auth_tag = &ciphertext_with_auth_tag[32..48];
        let mut ciphertext_array = [0u8; 32];
        ciphertext_array.copy_from_slice(ciphertext);
        let mut auth_tag_array = [0u8; 16];
        auth_tag_array.copy_from_slice(auth_tag);
        Ok(Self::encode(
            nonce,
            ciphertext_array,
            &auth_tag_array.into(),
        ))
    }

    pub fn decrypt(&self, key: &SymmetricKey) -> Option<SymmetricKey> {
        let (nounce, ciphertext, auth_tag) = self.decode();
        let auth_tag: [u8; 16] = auth_tag.into();
        let mut ciphertext_with_auth_tag = Vec::with_capacity(48);
        ciphertext_with_auth_tag.extend_from_slice(&ciphertext);
        ciphertext_with_auth_tag.extend_from_slice(&auth_tag);
        let decrypted_bytes = key.decrypt(&nounce, &ciphertext_with_auth_tag).ok()?;
        let mut decrypted_array = [0u8; 32];
        decrypted_array.copy_from_slice(&decrypted_bytes);
        Some(SymmetricKey::from(decrypted_array))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypted_master_key() {
        let master_key = SymmetricKey::from([1u8; 32]);
        let nonce = [2u8; 12].into();
        let key = SymmetricKey::from([3u8; 32]);

        let encrypted_master_key = EncryptedMasterKey::new(&master_key, &nonce, &key).unwrap();
        let decrypted_master_key = encrypted_master_key.decrypt(&key).unwrap();
        let master_key: [u8; 32] = master_key.into();
        let decrypted_master_key: [u8; 32] = decrypted_master_key.into();
        assert_eq!(master_key, decrypted_master_key);
    }
}
