use core::fmt::Display;

use crate::{UserHandle, crypto::CryptoError};
use base64::Engine;
use no_panic::no_panic;
const PASSKEY_USER_HANDLE_STRING: &str = "synxit-passkey-";
const PASSKEY_MAX_VERSION: u8 = 0;

const PASSKEY_CHALLENGE_PREFIX: &str = "synxit-passkey-challenge";
const PASSKEY_CHALLENGE_TIMEOUT: u64 = 60;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PasskeyUserHandle([u8; 64]);

impl PasskeyUserHandle {
    pub const fn new(user_handle: UserHandle) -> Self {
        Self::from(user_handle)
    }

    const fn from(user_handle: UserHandle) -> Self {
        let mut array = [0u8; 64];
        let prefix = PASSKEY_USER_HANDLE_STRING.as_bytes();
        let bytes = user_handle.into_bytes();
        let mut i = 0;

        // Copy the prefix.
        while i < prefix.len() {
            array[i] = prefix[i];
            i += 1;
        }

        // Write the version.
        array[i] = PASSKEY_MAX_VERSION;

        // Copy the user handle to the end of the array.
        let offset = 64 - bytes.len();
        i = 0;

        while i < bytes.len() {
            array[offset + i] = bytes[i];
            i += 1;
        }

        PasskeyUserHandle(array)
    }
}

impl Display for PasskeyUserHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}",
            base64::engine::general_purpose::URL_SAFE.encode(self.0)
        )
    }
}

impl From<UserHandle> for PasskeyUserHandle {
    #[no_panic]
    fn from(user_handle: UserHandle) -> Self {
        Self::from(user_handle)
    }
}

impl TryFrom<PasskeyUserHandle> for UserHandle {
    type Error = CryptoError;

    fn try_from(passkey_user_handle: PasskeyUserHandle) -> Result<Self, Self::Error> {
        let bytes = passkey_user_handle.0;
        // Extract the first 16 bytes for the prefix and version
        let prefix_bytes = &bytes[..PASSKEY_USER_HANDLE_STRING.len() + 1];
        let prefix = core::str::from_utf8(prefix_bytes).map_err(|_| CryptoError::InvalidData)?;
        // Check if the prefix matches the expected format
        if !prefix.starts_with(PASSKEY_USER_HANDLE_STRING) {
            return Err(CryptoError::InvalidData);
        }
        let version = prefix_bytes[PASSKEY_USER_HANDLE_STRING.len()];
        if version > PASSKEY_MAX_VERSION {
            return Err(CryptoError::UnknownVersion);
        }
        let user_handle_bytes = &bytes[64 - 48..];
        user_handle_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidData)
    }
}

/// Represents a passkey challenge, which is a 32-byte array containing a prefix and a timestamp.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PasskeyChallenge([u8; 32]);

impl PasskeyChallenge {
    /// Creates a new [`PasskeyChallenge`] with the given timestamp.
    pub const fn new(timestamp: u64) -> Self {
        let mut array = [0u8; 32];
        let prefix = PASSKEY_CHALLENGE_PREFIX.as_bytes();
        let prefix_len = prefix.len();

        assert!(prefix_len <= 24);

        let mut i = 0;
        while i < prefix_len {
            array[i] = prefix[i];
            i += 1;
        }

        let timestamp_bytes = timestamp.to_be_bytes();
        let mut i = 0;
        while i < 8 {
            array[24 + i] = timestamp_bytes[i];
            i += 1;
        }

        PasskeyChallenge(array)
    }

    pub const fn timestamp(&self) -> u64 {
        u64::from_be_bytes([
            self.0[24], self.0[25], self.0[26], self.0[27], self.0[28], self.0[29], self.0[30],
            self.0[31],
        ])
    }

    /// Verifies if the given timestamp is within the valid range of the challenge.
    pub const fn verify(&self, timestamp: u64) -> bool {
        let challenge_timestamp = self.timestamp();

        let lower_bound = challenge_timestamp.saturating_sub(PASSKEY_CHALLENGE_TIMEOUT);
        let upper_bound = challenge_timestamp.saturating_add(10);

        timestamp >= lower_bound && timestamp <= upper_bound
    }
}

impl Display for PasskeyChallenge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}",
            base64::engine::general_purpose::URL_SAFE.encode(self.0)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_passkey_user_handle_conversion() {
        let passkey_user_handle = PasskeyUserHandle::new(UserHandle::DEMO_VALUE);
        let converted_back: UserHandle = passkey_user_handle
            .try_into()
            .expect("Failed to convert back to UserHandle");
        assert_eq!(UserHandle::DEMO_VALUE, converted_back);
    }

    #[test]
    fn test_passkey_challenge_creation() {
        let timestamp = 1234567890;
        let challenge = PasskeyChallenge::new(timestamp);
        assert_eq!(challenge.timestamp(), timestamp);
    }

    #[test]
    fn test_passkey_challenge_verification() {
        let timestamp = 1234567890;
        let challenge = PasskeyChallenge::new(timestamp);
        assert!(challenge.verify(timestamp));
        assert!(challenge.verify(timestamp - PASSKEY_CHALLENGE_TIMEOUT));
        assert!(!challenge.verify(timestamp - PASSKEY_CHALLENGE_TIMEOUT - 1));
        assert!(challenge.verify(timestamp + 10));
        assert!(!challenge.verify(timestamp + 11));
    }
}
