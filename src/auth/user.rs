use alloc::string::{String, ToString};
use core::{fmt::Display, str::FromStr};
use serde_with::{DeserializeFromStr, SerializeDisplay};

use crate::{
    SessionId, UserHandle,
    auth::secret::{AuthSecret, AuthSecretKind, ToAuthSecret},
};

#[derive(Clone, DeserializeFromStr, SerializeDisplay)]
#[cfg_attr(
    feature = "openapi",
    derive(utoipa::ToSchema),
    schema(
        value_type = String,
        content_encoding = "base16",
        min_length = 128,
        max_length = 128,
        description = "An authenticated user, represented as a 128-character hexadecimal string. The first 96 characters represent the UserHandle, and the last 32 characters represent the AuthSecret.",
        example = example_synxit_auth_user,
    )
)]
/// Represents a authenticated user, containing a [`UserHandle`] and an [`AuthSecret`].
pub struct SynxitAuthUser((UserHandle, AuthSecret));

fn example_synxit_auth_user() -> String {
    let user_handle = UserHandle::new("@alice:example.com").expect("Failed to create user handle");
    let auth_secret = SessionId::new([17u8; 16]);
    SynxitAuthUser::new(user_handle, &auth_secret).to_string()
}

impl Display for SynxitAuthUser {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut array = [0u8; 64];
        array[0..48].copy_from_slice(&self.0.0.into_bytes());
        array[48..64].copy_from_slice(&self.0.1.into_bytes());
        // upper hex encoding for better readability and to avoid issues with lowercase letters in URLs
        write!(f, "{}", hex::encode_upper(array))
    }
}

impl FromStr for SynxitAuthUser {
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s).map_err(|_| "Failed to decode hex string")?;
        if bytes.len() != 64 {
            return Err("Invalid length for SynxitAuthUser".into());
        }
        let user_handle_bytes: [u8; 48] = bytes[0..48]
            .try_into()
            .map_err(|_| "Failed to convert to UserHandle")?;
        let user_handle =
            UserHandle::try_from(user_handle_bytes).map_err(|_| "Failed to create UserHandle")?;
        let auth_secret = AuthSecret::new(bytes[48..64].try_into().unwrap());
        Ok(SynxitAuthUser((user_handle, auth_secret)))
    }

    type Err = String;
}

impl SynxitAuthUser {
    #[allow(private_bounds)]
    /// Create a new SynxitAuthUser from a [`UserHandle`] and a [`SessionID`] or [`ShareID`].
    pub fn new<T>(user_handle: UserHandle, token: &T) -> Self
    where
        T: ToAuthSecret,
    {
        Self((user_handle, token.to_auth_secret()))
    }

    pub fn user_handle(&self) -> &UserHandle {
        &self.0.0
    }

    pub fn is_anonymous(&self) -> bool {
        self.0.1.is_anonymous()
    }

    pub fn get_secret(&self) -> AuthSecretKind {
        self.0.1.get_secret()
    }
}

impl From<SynxitAuthUser> for (UserHandle, AuthSecret) {
    fn from(auth_user: SynxitAuthUser) -> Self {
        (auth_user.0.0, auth_user.0.1)
    }
}

impl From<(UserHandle, AuthSecret)> for SynxitAuthUser {
    fn from(value: (UserHandle, AuthSecret)) -> Self {
        SynxitAuthUser(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SessionId, UserHandle};

    #[test]
    fn test_synxit_auth_user_serialization() {
        let user_handle = UserHandle::new("@test.local").expect("Failed to create user handle");
        let auth_secret = SessionId::new([8; 16]);
        let auth_user = SynxitAuthUser::new(user_handle, &auth_secret);

        let serialized = serde_json::to_string(&auth_user).expect("Failed to serialize");
        let deserialized: SynxitAuthUser =
            serde_json::from_str(&serialized).expect("Failed to deserialize");

        assert_eq!(auth_user.user_handle(), deserialized.user_handle());
        assert_eq!(auth_user.get_secret(), deserialized.get_secret());
    }
}
