#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("header parsing failed")]
    HeaderParsingFailed,
    #[error("unknown version")]
    UnknownVersion,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decapsulation failed")]
    DecapsulationFailed,
    #[error("encapsulation failed")]
    EncapsulationFailed,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("randomness generation failed")]
    RandomnessGenerationFailed,
    #[error("key generation failed")]
    KeyGenerationFailed,
    #[error("derivation failed")]
    DerivationFailed,
    #[error("parse cose key failed")]
    ParseCoseKeyFailed,
    #[error("invalid data")]
    InvalidData,
}
