use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    DecapsulationKey, EncapsulatedKey, EncapsulationKey, Fingerprint, Signature, SigningKey,
    SymmetricKey, VerifyingKey,
};

#[derive(Serialize, Deserialize)]
pub struct Keyring {
    signing_key: SigningKey,
    decapsulation_key: [DecapsulationKey; 2],
}

impl Keyring {
    pub fn foreign_keyring(&self) -> ForeignKeyring {
        ForeignKeyring {
            signature: self
                .signing_key
                .sign(self.decapsulation_key[0].to_encapsulation_key()),
            encapsulation_key: self.decapsulation_key[0].to_encapsulation_key(),
            verifying_key: self.signing_key.verifying_key(),
        }
    }

    pub fn decapsulate(&self, encapsulation_key: &EncapsulatedKey) -> Option<SymmetricKey> {
        for decapsulation_key in self.decapsulation_key.iter() {
            if let Some(shared_secret) = decapsulation_key.decapsulate(encapsulation_key) {
                return Some(shared_secret);
            }
        }
        None
    }
}

#[derive(Serialize, Deserialize)]
pub struct ForeignKeyring {
    encapsulation_key: EncapsulationKey,
    verifying_key: VerifyingKey,
    signature: Signature,
}

impl ForeignKeyring {
    pub fn fingerprint(&self) -> Fingerprint {
        self.verifying_key.fingerprint()
    }

    pub fn validate(&self) -> bool {
        self.verifying_key
            .verify(&self.encapsulation_key, &self.signature)
            .is_some()
    }

    pub fn encapsulate(
        &self,
        crypto_rng: &mut impl CryptoRng,
    ) -> Option<(EncapsulatedKey, SymmetricKey)> {
        self.encapsulation_key.encapsulate(crypto_rng)
    }
}
