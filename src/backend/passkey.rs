use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Value, json};

use crate::{
    UserHandle,
    crypto::SymmetricKey,
    crypto::{PasskeyChallenge, PasskeyUserHandle},
    default::SYNXIT_APPLICATION_DOMAIN,
};

pub struct StoredPasskey {
    id: String,
    public_key: Vec<u8>,
    counter: u32,
}

impl StoredPasskey {
    pub fn new(id: String, public_key: Vec<u8>, counter: u32) -> Self {
        Self {
            id,
            public_key,
            counter,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn counter(&self) -> u32 {
        self.counter
    }
}

pub struct PasskeyResponse {
    passkey_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

pub trait PasskeyBackend: Sized + Send + Sync {
    async fn create_passkey(
        &self,
        user_handle: UserHandle,
        timestamp: u64,
    ) -> Result<(SymmetricKey, StoredPasskey), ()>;

    async fn create_passkey_options(user_handle: &UserHandle, timestamp: u64) -> Value {
        let user_handle_str = user_handle.to_string();
        let user_handle_id = PasskeyUserHandle::new(*user_handle).to_string();
        let challenge = PasskeyChallenge::new(timestamp).to_string();
        json!({
          "rp": {
            "name": "synxit",
            "id": SYNXIT_APPLICATION_DOMAIN
          },
          "user": {
            "id": user_handle_id,
            "name": user_handle_str,
            "displayName": user_handle_str
          },
          "challenge": challenge,
          "pubKeyCredParams": [
            {
              "type": "public-key",
              "alg": -7
            }
          ],
          "timeout": 60000,
          "authenticatorSelection": {
            "requireResidentKey": true,
            "residentKey": "required",
            "userVerification": "required"
          },
          "attestation": "none",
          "extensions": {
            "prf": {
              "eval": {
                "first": ""
              }
            }
          }
        })
    }

    async fn get_passkey(
        &self,
        timestamp: u64,
    ) -> Result<(UserHandle, SymmetricKey, PasskeyResponse), ()>;
}
