use crate::{
    AuthMethod, MasterKeyWithDerivation, StoredMethod, UserHandle,
    default::SYNXIT_MAX_TIMESTAMP_DIFF,
};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthRequest {
    user_handle: UserHandle,
    timestamp: u64,
    #[serde(flatten)]
    method: AuthMethod,
}

impl AuthRequest {
    pub(super) fn new(user_handle: &UserHandle, timestamp: u64, method: AuthMethod) -> Self {
        Self {
            user_handle: *user_handle,
            timestamp,
            method,
        }
    }

    /// Verifies the authenticity of the AuthRequest.
    /// checks if the timestamp is within a reasonable range and not in the forbidden timestamps.
    pub fn verify(
        &self,
        current_timestamp: u64,
        forbidden_timestamps: &[u64],
        stored_methods: &[StoredMethod],
    ) -> Option<(Vec<StoredMethod>, MasterKeyWithDerivation)> {
        if self.timestamp > current_timestamp.saturating_add(SYNXIT_MAX_TIMESTAMP_DIFF)
            || self.timestamp < current_timestamp.saturating_sub(SYNXIT_MAX_TIMESTAMP_DIFF)
        {
            return None;
        }

        if forbidden_timestamps.contains(&self.timestamp) {
            return None;
        }

        self.method.verify(self.timestamp, stored_methods)
    }

    pub fn get_user_handle(&self) -> UserHandle {
        self.user_handle
    }

    pub fn get_timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn get_method(&self) -> &AuthMethod {
        &self.method
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        crypto::{Salt, SymmetricKey, SymmetricNonce},
        default::SYNXIT_MAX_TIMESTAMP_DIFF,
    };

    use super::*;

    #[test]
    // Test the AuthRequest verification logic with various scenarios.
    fn test_auth_request() {
        const PASSWORD: &str = "P4SSW0RD";
        const TIMESTAMP: u64 = 1234567890;
        let stored_methods = &[StoredMethod::new_password(
            &UserHandle::DEMO_VALUE,
            "test",
            &SymmetricKey::DEMO_VALUE,
            PASSWORD,
            Salt::DEMO_VALUE,
            SymmetricNonce::DEMO_VALUE,
        )
        .unwrap()];

        let auth_request = AuthRequest::password(&UserHandle::DEMO_VALUE, PASSWORD, TIMESTAMP);

        // Timestamp is within the allowed range and not in the forbidden list
        let result = auth_request.verify(TIMESTAMP, &[1, 2, 3], stored_methods);
        assert!(result.is_some());

        // Timestamp is within the allowed range and not in the forbidden list
        let result = auth_request.verify(
            TIMESTAMP - SYNXIT_MAX_TIMESTAMP_DIFF,
            &[1, 2, 3],
            stored_methods,
        );
        assert!(result.is_some());

        // Timestamp is within the allowed range and not in the forbidden list
        let result = auth_request.verify(
            TIMESTAMP + SYNXIT_MAX_TIMESTAMP_DIFF,
            &[1, 2, 3],
            stored_methods,
        );
        assert!(result.is_some());

        // Timestamp is in the forbidden list
        let result = auth_request.verify(TIMESTAMP, &[1, 2, 3, TIMESTAMP], stored_methods);
        assert!(result.is_none());

        // Timestamp is too old
        let result = auth_request.verify(
            TIMESTAMP - SYNXIT_MAX_TIMESTAMP_DIFF - 1,
            &[],
            stored_methods,
        );
        assert!(result.is_none());

        // Timestamp is too new
        let result = auth_request.verify(
            TIMESTAMP + SYNXIT_MAX_TIMESTAMP_DIFF + 1,
            &[],
            stored_methods,
        );
        assert!(result.is_none());
    }
}
