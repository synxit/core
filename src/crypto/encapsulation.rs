use alloc::boxed::Box;
use ml_dsa::KeyExport;
use ml_kem::{Decapsulate, Encapsulate, ml_kem_1024::EncapsulationKey as MlKemEncapsulationKey};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use serde_with::{
    base64::{Base64, UrlSafe},
    formats::{Padded, Uppercase},
    hex::Hex,
    serde_as,
};

use crate::crypto::SymmetricKey;

#[serde_as]
#[derive(Serialize, Deserialize)]
pub struct EncapsulationKey(#[serde_as(as = "Box<Base64<UrlSafe, Padded>>")] Box<[u8; 1568]>);

impl AsRef<[u8]> for EncapsulationKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[serde_as]
#[derive(Serialize, Deserialize)]
pub struct DecapsulationKey(#[serde_as(as = "Hex<Uppercase>")] [u8; 64]);

#[serde_as]
#[derive(Serialize, Deserialize)]
/// A key that has been encapsulated.
///
/// This is the result of encapsulating a symmetric key with an encapsulation key.
pub struct EncapsulatedKey(#[serde_as(as = "Box<Base64<UrlSafe, Padded>>")] Box<[u8; 1568]>);

impl EncapsulationKey {
    fn to_inner(&self) -> Option<MlKemEncapsulationKey> {
        MlKemEncapsulationKey::new(self.0.as_ref().into()).ok()
    }

    pub fn encapsulate(
        &self,
        crypto_rng: &mut impl CryptoRng,
    ) -> Option<(EncapsulatedKey, SymmetricKey)> {
        let inner = self.to_inner()?;
        let (ct, sk) = inner.encapsulate_with_rng(crypto_rng);
        let sk: [u8; 32] = sk.into();
        let ct = EncapsulatedKey(Box::new(ct.0));
        Some((ct, SymmetricKey::from(sk)))
    }
}

impl DecapsulationKey {
    pub fn decapsulate(&self, encapsulated_key: &EncapsulatedKey) -> Option<SymmetricKey> {
        let decapsulation_key = self.to_inner();
        let symmetric_key: [u8; 32] = decapsulation_key
            .decapsulate(encapsulated_key.0.as_ref().into())
            .into();
        Some(SymmetricKey::from(symmetric_key))
    }

    pub fn to_encapsulation_key(&self) -> EncapsulationKey {
        let decapsulation_key = self.to_inner();
        let encapsulation_key = decapsulation_key.encapsulation_key();
        EncapsulationKey(Box::new(encapsulation_key.to_bytes().into()))
    }

    fn to_inner(&self) -> ml_kem::ml_kem_1024::DecapsulationKey {
        ml_kem::ml_kem_1024::DecapsulationKey::from_seed(self.0.into())
    }
}

impl From<[u8; 64]> for DecapsulationKey {
    fn from(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /*
    #[test]
    fn test_key_encapsulation_and_decapsulation() {
        let dk = DecapsulationKey([0; 64]);
        let ek = dk.to_encapsulation_key();
        let sk = SymmetricKey::from_bytes([0; 32]);
        let kk = ek.encapsulate(&sk).expect("Hallu");
        let sk2 = dk.decapsulate(&kk).expect("Hallu");
        assert_eq!(sk.as_bytes(), sk2.as_bytes());
    }
    */
}
