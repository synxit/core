use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use serde_with::{formats::Uppercase, hex::Hex, serde_as};

use crate::crypto::CryptoError;

#[derive(Clone, Copy)]
pub struct Salt([u8; 16]);

impl Salt {
    #[cfg(test)]
    pub const DEMO_VALUE: Salt = Salt([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F,
    ]);

    pub const fn new(salt: [u8; 16]) -> Self {
        Self(salt)
    }
}

impl From<[u8; 16]> for Salt {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

#[serde_as]
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema), schema(value_type = String, content_encoding = "base16", min_length = 64, max_length = 64))]
pub struct PasswordDerivation(#[serde_as(as = "Hex<Uppercase>")] [u8; 32]);

#[repr(u32)]
pub enum PasswordDeriveAlgorithm {
    Argon2idV13,
    Argon2iV13,
    Argon2dV13,
}

fn derive_argon2_key<const N: usize>(
    password: &[u8],
    salt: Salt,
    memory_cost: u32,
    time_cost: u32,
    parallelism: u32,
    algorithm: Algorithm,
) -> Result<[u8; N], CryptoError> {
    let params = Params::new(memory_cost, time_cost, parallelism, Some(N))
        .map_err(|_| CryptoError::DerivationFailed)?;
    let argon2 = Argon2::new(algorithm, Version::V0x13, params);
    let mut output = [0u8; N];
    argon2
        .hash_password_into(password, salt.0.as_slice(), &mut output)
        .map_err(|_| CryptoError::DerivationFailed)?;
    Ok(output)
}

impl PasswordDeriveAlgorithm {
    fn derive_key<const N: usize>(
        &self,
        password: &[u8],
        data: &PasswordDerivation,
    ) -> Result<[u8; N], CryptoError> {
        let salt = data.salt();
        let memory_cost = data.memory_cost();
        let time_cost = data.time_cost();
        let parallelism = data.parallelism();

        match self {
            PasswordDeriveAlgorithm::Argon2idV13 => derive_argon2_key(
                password,
                salt,
                memory_cost,
                time_cost,
                parallelism,
                Algorithm::Argon2id,
            ),
            PasswordDeriveAlgorithm::Argon2iV13 => derive_argon2_key(
                password,
                salt,
                memory_cost,
                time_cost,
                parallelism,
                Algorithm::Argon2i,
            ),
            PasswordDeriveAlgorithm::Argon2dV13 => derive_argon2_key(
                password,
                salt,
                memory_cost,
                time_cost,
                parallelism,
                Algorithm::Argon2d,
            ),
        }
    }
}

impl PasswordDerivation {
    const fn salt(&self) -> Salt {
        let mut bytes = [0u8; 16];
        let mut i = 0;

        while i < 16 {
            bytes[i] = self.0[i];
            i += 1;
        }

        Salt(bytes)
    }

    const fn memory_cost(&self) -> u32 {
        u32::from_be_bytes([self.0[16], self.0[17], self.0[18], self.0[19]])
    }

    const fn time_cost(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    const fn parallelism(&self) -> u32 {
        u32::from_be_bytes([self.0[24], self.0[25], self.0[26], self.0[27]])
    }

    pub fn derive_key<const N: usize>(
        &self,
        password: impl AsRef<[u8]>,
    ) -> Result<[u8; N], CryptoError> {
        let algorithm = self.algorithm()?;
        algorithm.derive_key(password.as_ref(), self)
    }

    pub const fn new(
        salt: Salt,
        memory_cost: u32,
        time_cost: u32,
        parallelism: u32,
        algorithm: PasswordDeriveAlgorithm,
    ) -> Self {
        let m = memory_cost.to_be_bytes();
        let t = time_cost.to_be_bytes();
        let p = parallelism.to_be_bytes();
        let a = algorithm as u32;
        let a = a.to_be_bytes();
        let salt = salt.0;
        Self([
            salt[0], salt[1], salt[2], salt[3], salt[4], salt[5], salt[6], salt[7], salt[8],
            salt[9], salt[10], salt[11], salt[12], salt[13], salt[14], salt[15], m[0], m[1], m[2],
            m[3], t[0], t[1], t[2], t[3], p[0], p[1], p[2], p[3], a[0], a[1], a[2], a[3],
        ])
    }

    pub const fn new_default(salt: &Salt) -> Self {
        let memory_cost = Params::DEFAULT_M_COST;
        let time_cost = Params::DEFAULT_T_COST;
        let parallelism = Params::DEFAULT_P_COST;
        let algorithm = PasswordDeriveAlgorithm::Argon2idV13;
        Self::new(*salt, memory_cost, time_cost, parallelism, algorithm)
    }

    const fn algorithm(&self) -> Result<PasswordDeriveAlgorithm, CryptoError> {
        let algorithm_bytes = [self.0[28], self.0[29], self.0[30], self.0[31]];
        match u32::from_le_bytes(algorithm_bytes) {
            0 => Ok(PasswordDeriveAlgorithm::Argon2idV13),
            1 => Ok(PasswordDeriveAlgorithm::Argon2iV13),
            2 => Ok(PasswordDeriveAlgorithm::Argon2dV13),
            _ => Err(CryptoError::DerivationFailed), // Invalid algorithm value
        }
    }
}
