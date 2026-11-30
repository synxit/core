use serde::{Deserialize, Serialize};

use crate::crypto::{EncryptedMasterKey, PasswordDerivation, SymmetricKey};

use super::user::SynxitAuthUser;

#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthResponse {
    auth_user: SynxitAuthUser,
    encrypted_master_key: EncryptedMasterKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_derivation: Option<PasswordDerivation>,
}

impl AuthResponse {
    pub fn new(
        auth_user: SynxitAuthUser,
        encrypted_master_key: EncryptedMasterKey,
        password_derivation: Option<PasswordDerivation>,
    ) -> Self {
        Self {
            auth_user,
            encrypted_master_key,
            password_derivation,
        }
    }

    pub fn with_auth_user(mut self, auth_user: SynxitAuthUser) -> Self {
        self.auth_user = auth_user;
        self
    }

    pub fn auth_user(&self) -> SynxitAuthUser {
        self.auth_user.clone()
    }

    pub fn decrypt_master_key(&self, password: &str) -> Option<SymmetricKey> {
        if let Some(password_derivation) = &self.password_derivation {
            let derived_key = password_derivation.derive_key(password.as_bytes()).ok()?;
            self.encrypted_master_key.decrypt(&derived_key.into())
        } else {
            None
        }
    }
}
