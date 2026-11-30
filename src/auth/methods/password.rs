use alloc::{string::ToString, vec::Vec};
use bytes::BufMut;

use super::AuthMethod;
use crate::{
    MasterKeyWithDerivation, Method, StoredMethod,
    auth::{UserHandle, request::AuthRequest},
    crypto::{
        CryptoError, EncryptedMasterKey, PasswordDerivation, PasswordDeriveAlgorithm, Salt,
        Signature, SigningKey, SymmetricKey, SymmetricNonce,
    },
    default::{
        SYNXIT_PASSWORD_AUTH_DERIVE_M_COST, SYNXIT_PASSWORD_AUTH_DERIVE_P_COST,
        SYNXIT_PASSWORD_AUTH_DERIVE_T_COST,
    },
};

const PASSWORD_DERIVE: PasswordDerivation = PasswordDerivation::new(
    Salt::new(*b"synxit-auth-sign"),
    SYNXIT_PASSWORD_AUTH_DERIVE_M_COST,
    SYNXIT_PASSWORD_AUTH_DERIVE_T_COST,
    SYNXIT_PASSWORD_AUTH_DERIVE_P_COST,
    PasswordDeriveAlgorithm::Argon2idV13,
);

fn derive_password_to_sign_key(user: &UserHandle, password: impl AsRef<[u8]>) -> SigningKey {
    let mut password_with_user_handle = Vec::with_capacity(48 + password.as_ref().len());
    password_with_user_handle.put(user.as_ref());
    password_with_user_handle.put(password.as_ref());
    PASSWORD_DERIVE
        .derive_key(password_with_user_handle)
        .unwrap_or([0u8; 32])
        .into()
}

pub(super) fn verify_password(
    timestamp: u64,
    signature: &Signature,
    stored_methods: &[StoredMethod],
) -> Option<(Vec<StoredMethod>, MasterKeyWithDerivation)> {
    for (index, method) in stored_methods.iter().enumerate() {
        if let Method::Password {
            one_time,
            verifying_key,
        } = &method.method
            && verifying_key
                .verify(timestamp.to_be_bytes(), signature)
                .is_some()
        {
            return Some((
                if *one_time {
                    stored_methods
                        .iter()
                        .enumerate()
                        .filter_map(|(i, m)| if i != index { Some(m.clone()) } else { None })
                        .collect::<Vec<_>>()
                } else {
                    stored_methods.to_vec()
                },
                (method.encrypted_key, method.password_derivation),
            ));
        }
    }
    None
}

impl AuthRequest {
    pub fn password(user_handle: &UserHandle, password: &str, timestamp: u64) -> Self {
        let sign_key = derive_password_to_sign_key(user_handle, password.as_bytes());
        let to_sign = timestamp.to_be_bytes();
        AuthRequest::new(
            user_handle,
            timestamp,
            AuthMethod::password(sign_key.sign(to_sign)),
        )
    }
}

impl StoredMethod {
    pub fn new_password(
        user_handle: &UserHandle,
        method_name: &str,
        master_key: &SymmetricKey,
        password: &str,
        salt: impl Into<Salt>,
        nonce: impl Into<SymmetricNonce>,
    ) -> Result<Self, CryptoError> {
        Self::new_password_like(
            user_handle,
            method_name,
            master_key,
            password,
            salt,
            nonce,
            false,
        )
    }

    pub fn new_onetime_password(
        user_handle: &UserHandle,
        method_name: &str,
        master_key: &SymmetricKey,
        password: &str,
        salt: impl Into<Salt>,
        nonce: impl Into<SymmetricNonce>,
    ) -> Result<Self, CryptoError> {
        Self::new_password_like(
            user_handle,
            method_name,
            master_key,
            password,
            salt,
            nonce,
            true,
        )
    }
    fn new_password_like(
        user_handle: &UserHandle,
        method_name: &str,
        master_key: &SymmetricKey,
        password: &str,
        salt: impl Into<Salt>,
        nonce: impl Into<SymmetricNonce>,
        one_time: bool,
    ) -> Result<Self, CryptoError> {
        let verifying_key = derive_password_to_sign_key(user_handle, password).verifying_key();
        let password_derivation = PasswordDerivation::new_default(&salt.into());
        let derive_key = password_derivation.derive_key(password)?;
        let encrypted_key = EncryptedMasterKey::new(&derive_key.into(), &nonce.into(), master_key)?;
        Ok(Self {
            name: method_name.to_string(),
            encrypted_key,
            password_derivation: Some(password_derivation),
            method: Method::Password {
                one_time,
                verifying_key,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_password_to_sign_key() {
        let user_handle = UserHandle::DEMO_VALUE;
        let password = "P4SSW0RD";
        let sign_key = derive_password_to_sign_key(&user_handle, password);

        assert_eq!(
            hex::encode_upper(sign_key),
            "7D0615422A2DEFA692F5B217501DFE7E6AF172D895FCA09B47E6403E82A94564",
            "Derived signing key does not match expected value"
        );
    }
}
