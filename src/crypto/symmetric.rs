/// The size of a plaintext chunk is 16 KiB.
const PLAIN_TEXT_CHUNK_SIZE: usize = 1024 * 16;
/// The size of the authentication tag for AES-GCM is 16 bytes.
const AUTH_TAG_SIZE: usize = 16;
/// The size of a ciphertext chunk is the size of the plaintext chunk plus the size of the authentication tag.
const CIPHER_TEXT_CHUNK_SIZE: usize = PLAIN_TEXT_CHUNK_SIZE + AUTH_TAG_SIZE;

use crate::{
    Error,
    crypto::CryptoError,
    utils::{BoxedStream, StreamError},
};
use aes_gcm::aead::Aead;
use alloc::vec::Vec;
use bytes::Bytes;
use core::ops::Add;
use dont_panic::dont_panic;
use futures::StreamExt;
use ml_dsa::KeyInit;
use no_panic::no_panic;
use rand_core::CryptoRng;
use sensitive_fmt::SensitiveDebug;
use serde::{Deserialize, Serialize};
use serde_with::{formats::Uppercase, hex::Hex, serde_as};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Default)]
pub struct SymmetricAAD {
    bytes: [u8; 8],
}

impl From<usize> for SymmetricAAD {
    fn from(value: usize) -> Self {
        Self {
            bytes: (value as u64).to_be_bytes(),
        }
    }
}

/// Implements addition for SymmetricNonce, allowing you to add a u64 value to the nonce.
impl Add<usize> for SymmetricNonce {
    type Output = Self;

    /// Adds a usize value to the nonce
    #[no_panic]
    fn add(mut self, rhs: usize) -> Self {
        let mut carry = rhs;
        for byte in self.0.iter_mut().rev() {
            let sum = (*byte as usize) + (carry & 0xff);
            *byte = sum as u8;
            carry = (carry >> 8) + (sum >> 8);

            if carry == 0 {
                break;
            }
        }

        self
    }
}

/// A nonce for AES-256-GCM encryption and decryption.
/// The nonce is 12 bytes long, as required by the AES-GCM specification
/// The nonce is used to ensure that the same plaintext encrypted multiple times with the same key will produce different ciphertexts.
#[derive(Clone, Copy)]
pub struct SymmetricNonce([u8; 12]);

impl SymmetricNonce {
    #[cfg(test)]
    pub const DEMO_VALUE: Self = Self([0u8; 12]);
}

impl From<[u8; 12]> for SymmetricNonce {
    fn from(value: [u8; 12]) -> Self {
        SymmetricNonce(value)
    }
}

impl From<SymmetricNonce> for [u8; 12] {
    fn from(value: SymmetricNonce) -> Self {
        value.0
    }
}

#[derive(Clone, Copy)]
pub struct SymmetricAuthTag([u8; 16]);

impl From<SymmetricAuthTag> for [u8; 16] {
    fn from(value: SymmetricAuthTag) -> Self {
        value.0
    }
}

impl From<[u8; 16]> for SymmetricAuthTag {
    fn from(bytes: [u8; 16]) -> Self {
        SymmetricAuthTag(bytes)
    }
}

/// A symmetric key for AES-256-GCM encryption and decryption.
/// The key is 32 bytes long
#[serde_as]
#[derive(Clone, SensitiveDebug, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SymmetricKey {
    #[serde_as(as = "Hex<Uppercase>")]
    #[sensitive(redact)]
    bytes: [u8; 32],
}

impl From<[u8; 32]> for SymmetricKey {
    fn from(bytes: [u8; 32]) -> Self {
        SymmetricKey { bytes }
    }
}

impl From<SymmetricKey> for [u8; 32] {
    fn from(value: SymmetricKey) -> Self {
        value.bytes
    }
}

impl AsRef<[u8]> for SymmetricKey {
    #[no_panic]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl SymmetricKey {
    #[cfg(test)]
    pub const DEMO_VALUE: Self = Self { bytes: [0u8; 32] };

    /// Encrypts the given plaintext using the provided nonce and returns the ciphertext.
    /// The encryption is performed using AES-256-GCM, which provides both confidentiality and integrity for the data.
    /// The nonce must be unique for each encryption operation with the same key to ensure security.
    pub fn encrypt(
        &self,
        nonce: &SymmetricNonce,
        plaintext: impl AsRef<[u8]>,
    ) -> Result<Bytes, CryptoError> {
        self.encrypt_with_aad(nonce, plaintext, &SymmetricAAD::default())
    }
    /// Encrypts the given plaintext using the provided nonce and additional authenticated data (AAD), returning the ciphertext.
    pub fn encrypt_with_aad(
        &self,
        nonce: &SymmetricNonce,
        plaintext: impl AsRef<[u8]>,
        aad: &SymmetricAAD,
    ) -> Result<Bytes, CryptoError> {
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.bytes)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        cipher
            .encrypt(
                &nonce.0.into(),
                aes_gcm::aead::Payload {
                    msg: plaintext.as_ref(),
                    aad: &aad.bytes,
                },
            )
            .map(Bytes::from)
            .map_err(|_| CryptoError::EncryptionFailed)
    }

    /// Encrypts a stream of plaintext data using the provided nonce and returns a stream of ciphertext data.
    pub async fn encrypt_stream(
        &self,
        nonce: &SymmetricNonce,
        plaintext_stream: BoxedStream<crate::Error>,
    ) -> BoxedStream<crate::Error> {
        const VERSION: u8 = 0;

        let nonce_bytes = nonce.0;

        let mut header = Vec::with_capacity(1 + nonce_bytes.len());
        header.push(VERSION);
        header.extend_from_slice(&nonce_bytes);

        let header_stream = BoxedStream::once(Bytes::from(header));

        let nonce = *nonce;
        let key = self.clone();

        BoxedStream::new(
            header_stream.chain(
                plaintext_stream
                    .chunk::<PLAIN_TEXT_CHUNK_SIZE>()
                    .enumerate()
                    .map(move |(i, chunk)| match chunk {
                        Ok(chunk) => {
                            // Unique nonce for each chunk is derived by adding the chunk index to the base nonce.
                            let chunk_nonce = nonce + i;
                            // Encrypt the chunk with the derived nonce and the chunk index as AAD.
                            key.encrypt_with_aad(&chunk_nonce, &chunk, &i.into())
                                .map_err(|e| StreamError::SourceError(e.into()))
                        }
                        Err(e) => Err(e),
                    }),
            ),
        )
    }

    /// Decrypts the given ciphertext using the provided nonce and returns the plaintext.
    pub fn decrypt(
        &self,
        nonce: &SymmetricNonce,
        ciphertext: impl AsRef<[u8]>,
    ) -> Result<Bytes, CryptoError> {
        self.decrypt_with_aad(nonce, ciphertext, &SymmetricAAD::default())
    }

    /// Decrypts the given ciphertext using the provided nonce and additional authenticated data (AAD), returning the plaintext.
    pub fn decrypt_with_aad(
        &self,
        nonce: &SymmetricNonce,
        ciphertext: impl AsRef<[u8]>,
        aad: &SymmetricAAD,
    ) -> Result<Bytes, CryptoError> {
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.bytes).map_err(|_| dont_panic!())?;

        let plaintext = cipher
            .decrypt(
                &nonce.0.into(),
                aes_gcm::aead::Payload {
                    msg: ciphertext.as_ref(),
                    aad: &aad.bytes,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(Bytes::from(plaintext))
    }

    /// Decrypts a stream of ciphertext data using the provided nonce and returns a stream of plaintext data.
    fn decrypt_chunk_with_aad(
        &self,
        nonce: &SymmetricNonce,
        ciphertext: impl AsRef<[u8]>,
        aad: &SymmetricAAD,
    ) -> Result<Bytes, CryptoError> {
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.bytes)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let plaintext = cipher
            .decrypt(
                &nonce.0.into(),
                aes_gcm::aead::Payload {
                    msg: ciphertext.as_ref(),
                    aad: &aad.bytes,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(Bytes::from(plaintext))
    }

    pub async fn decrypt_stream(&self, stream: BoxedStream<Error>) -> BoxedStream<Error> {
        const VERSION: u8 = 0;

        // Read version.
        let (version_bytes, stream) = match stream.head::<1>().await {
            Ok((version_bytes, stream)) => (version_bytes, stream),
            Err(_) => return BoxedStream::err(CryptoError::DecryptionFailed.into()),
        };

        if version_bytes[0] != VERSION {
            return BoxedStream::err(CryptoError::DecryptionFailed.into());
        }

        // Read base nonce.
        let (nonce_bytes, stream) = match stream.head::<12>().await {
            Ok((nonce_bytes, stream)) => (nonce_bytes, stream),
            Err(_) => {
                return BoxedStream::err(CryptoError::DecryptionFailed.into());
            }
        };

        let nonce = SymmetricNonce(nonce_bytes);
        let key = self.clone();

        BoxedStream::new(stream.chunk::<CIPHER_TEXT_CHUNK_SIZE>().enumerate().map(
            move |(i, chunk)| match chunk {
                Ok(chunk) => {
                    // Unique nonce for each chunk is derived by adding the chunk index to the base nonce.
                    let chunk_nonce = nonce + i;
                    // Decrypt the chunk with the derived nonce and the chunk index as AAD.
                    key.decrypt_chunk_with_aad(&chunk_nonce, &chunk, &i.into())
                        .map_err(|e| StreamError::SourceError(e.into()))
                }

                Err(e) => Err(e),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String};

    use super::*;

    #[test]
    fn test_symmetric_key_debug_value() {
        assert_eq!(
            format!("{:?}", SymmetricKey::DEMO_VALUE),
            String::from("SymmetricKey { bytes: REDACTED }"),
        )
    }

    #[test]
    fn test_symmetric_nonce_addition() {
        let nonce = SymmetricNonce([0u8; 12]);
        let new_nonce = nonce + 1;
        assert_eq!(new_nonce.0, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn test_symmetric_nonce_addition_with_carry() {
        let nonce = SymmetricNonce([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255]);
        let new_nonce = nonce + 1;
        assert_eq!(new_nonce.0, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);
    }

    #[test]
    fn test_symmetric_encrypt_decrypt() {
        let plaintext = "Hello, World!".as_bytes();
        let ciphertext = SymmetricKey::DEMO_VALUE
            .encrypt(&SymmetricNonce::DEMO_VALUE, plaintext)
            .unwrap();
        let decrypted = SymmetricKey::DEMO_VALUE
            .decrypt(&SymmetricNonce::DEMO_VALUE, &ciphertext)
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_symmetric_encrypt_decrypt_with_aad() {
        let nonce = SymmetricNonce([0u8; 12]);
        let plaintext = [1u8; 32].as_slice();
        let ciphertext = SymmetricKey::DEMO_VALUE
            .encrypt_with_aad(&nonce, plaintext, &SymmetricAAD::default())
            .unwrap();
        let decrypted = SymmetricKey::DEMO_VALUE
            .decrypt_with_aad(&nonce, &ciphertext, &SymmetricAAD::default())
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_symmetric_encrypt_decrypt_long_with_aad() {
        let nonce = SymmetricNonce([0u8; 12]);
        let plaintext = [1u8; PLAIN_TEXT_CHUNK_SIZE].as_slice();
        let ciphertext = SymmetricKey::DEMO_VALUE
            .encrypt_with_aad(&nonce, plaintext, &SymmetricAAD::default())
            .unwrap();
        let decrypted = SymmetricKey::DEMO_VALUE
            .decrypt_with_aad(&nonce, &ciphertext, &SymmetricAAD::default())
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }
    /*
    #[tokio::test]
    async fn test_encrypt_decrypt_stream() {
        let key = SymmetricKey([0u8; 32]);
        let nonce = SymmetricNonce([0u8; 12]);
        let plaintext = [1u8; PLAIN_TEXT_CHUNK_SIZE * 3].as_slice();
        let plaintext_stream = BoxedStream::once(Bytes::from(plaintext));
        let encrypted_stream = key.encrypt_stream(&nonce, plaintext_stream).await;
        let mut decrypted_stream = key.decrypt_stream(encrypted_stream).await;
        let decrypted_data = decrypted_stream.collect_to_bytes().await.unwrap();
        assert_eq!(decrypted_data, plaintext);
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_not_full_chunk_stream() {
        let key = SymmetricKey([0u8; 32]);
        let nonce = SymmetricNonce([0u8; 12]);
        let plaintext = [1u8; PLAIN_TEXT_CHUNK_SIZE * 2 + 10].as_slice();
        let plaintext_stream = BoxedStream::once(Bytes::from(plaintext));
        let encrypted_stream = key.encrypt_stream(&nonce, plaintext_stream).await;
        let mut decrypted_stream = key.decrypt_stream(encrypted_stream).await;
        let decrypted_data = decrypted_stream.collect_to_bytes().await.unwrap();
        assert_eq!(decrypted_data, plaintext);
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_stream_with_nonce_overflow() {
        let key = SymmetricKey([0u8; 32]);
        let nonce = SymmetricNonce([u8::MAX; 12]);
        let plaintext = [1u8; PLAIN_TEXT_CHUNK_SIZE * 2].as_slice();
        let plaintext_stream = BoxedStream::once(Bytes::from(plaintext));
        let encrypted_stream = key.encrypt_stream(&nonce, plaintext_stream).await;
        let mut decrypted_stream = key.decrypt_stream(encrypted_stream).await;
        let decrypted_data = decrypted_stream.collect_to_bytes().await.unwrap();
        assert_eq!(decrypted_data, plaintext);
    }
     */
}
