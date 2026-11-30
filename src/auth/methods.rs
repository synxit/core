use crate::crypto::{EncryptedMasterKey, PasswordDerivation, Signature, VerifyingKey};
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_with::{
    base64::{Base64, UrlSafe},
    formats::Padded,
    serde_as,
};

pub type MasterKeyWithDerivation = (EncryptedMasterKey, Option<PasswordDerivation>);

mod passkey;
mod password;

#[derive(Serialize, Deserialize, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "method", content = "data", rename_all = "snake_case")]
/// Represents an authentication method, which can be either a password or a passkey.
///
/// The `Password` variant contains a [`Signature`] for password-based authentication, which is a signature of the timestamp, signed withe the user's password-derived key.
///
/// The `Passkey` variant contains the necessary data for passkey-based authentication, including the passkey ID, authenticator data, signature, and client data JSON.
pub enum AuthMethod {
    Password {
        signature: Signature,
    },
    Passkey {
        id: String,
        authenticator_data: String,
        signature: String,
        client_data_json: String,
    },
}

impl AuthMethod {
    pub(self) fn password(signature: Signature) -> Self {
        Self::Password { signature }
    }

    pub(self) fn passkey(
        id: String,
        authenticator_data: String,
        signature: String,
        client_data_json: String,
    ) -> Self {
        Self::Passkey {
            id,
            authenticator_data,
            signature,
            client_data_json,
        }
    }

    pub(super) fn verify(
        &self,
        timestamp: u64, // timestamp of the challenge, not the current timestamp
        stored_methods: &[StoredMethod],
    ) -> Option<(Vec<StoredMethod>, MasterKeyWithDerivation)> {
        match self {
            AuthMethod::Password { signature } => {
                password::verify_password(timestamp, signature, stored_methods)
            }
            AuthMethod::Passkey {
                id,
                authenticator_data,
                signature,
                client_data_json,
            } => passkey::verify_passkey(
                timestamp,
                id,
                authenticator_data,
                signature,
                client_data_json,
                stored_methods,
            ),
        }
    }
}
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "method", content = "data", rename_all = "snake_case")]
pub enum Method {
    Password {
        one_time: bool,
        verifying_key: VerifyingKey,
    },
    Passkey {
        id: String,
        counter: u32,
        #[serde_as(as = "Base64<UrlSafe, Padded>")]
        public_key_cose: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StoredMethod {
    name: String,
    encrypted_key: EncryptedMasterKey,
    password_derivation: Option<PasswordDerivation>,
    method: Method,
}

impl StoredMethod {
    pub fn new(
        name: String,
        encrypted_key: EncryptedMasterKey,
        password_derivation: Option<PasswordDerivation>,
        method: Method,
    ) -> Self {
        Self {
            name,
            encrypted_key,
            password_derivation,
            method,
        }
    }

    pub fn get_method(&self) -> &Method {
        &self.method
    }

    pub fn with_method(&self, method: Method) -> Self {
        let mut new_self = self.clone();
        new_self.method = method;
        new_self
    }
}
