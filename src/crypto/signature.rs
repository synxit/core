use alloc::boxed::Box;
use ml_dsa::{Keypair, Signer, Verifier};
use no_panic::no_panic;
use sensitive_fmt::SensitiveDebug;
use serde::{Deserialize, Serialize};
use serde_with::{
    base64::{Base64, UrlSafe},
    formats::{Padded, Uppercase},
    hex::Hex,
    serde_as,
};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, ZeroizeOnDrop};

type MlDsaAlgorithm = ml_dsa::MlDsa87;
type MlDsaSignature = ml_dsa::Signature<MlDsaAlgorithm>;
type MlDsaSigningKey = ml_dsa::SigningKey<MlDsaAlgorithm>;
type MlDsaVerifyingKey = ml_dsa::VerifyingKey<MlDsaAlgorithm>;

#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyingKey(#[serde_as(as = "Box<Base64<UrlSafe, Padded>>")] Box<[u8; 2592]>);

#[serde_as]
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    derive(utoipa::ToSchema),
    schema(
        value_type = String,
        content_encoding = "base64",
        min_length = 6172,
        max_length = 6172,
        example = example_signature,
    )
)]
pub struct Signature(#[serde_as(as = "Box<Base64<UrlSafe, Padded>>")] Box<[u8; 4627]>);

fn example_signature() -> Signature {
    let signing_key = MlDsaSigningKey::from_seed(&[0u8; 32].into());
    let signature = signing_key.sign(b"example data");
    Signature(Box::new(signature.encode().into()))
}

#[serde_as]
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop, SensitiveDebug)]
#[serde(transparent)]
pub struct SigningKey {
    #[sensitive(redact)]
    #[serde_as(as = "Hex<Uppercase>")]
    bytes: [u8; 32],
}

impl AsRef<[u8]> for SigningKey {
    #[no_panic]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<[u8; 32]> for SigningKey {
    #[no_panic]
    fn from(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }
}

impl From<&SigningKey> for MlDsaSigningKey {
    fn from(key: &SigningKey) -> Self {
        MlDsaSigningKey::from_seed(&key.bytes.into())
    }
}

impl SigningKey {
    pub fn sign(&self, data: impl AsRef<[u8]>) -> Signature {
        let signing_key: MlDsaSigningKey = self.into();
        Signature(Box::new(signing_key.sign(data.as_ref()).encode().into()))
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        let signing_key: MlDsaSigningKey = self.into();
        let verifying_key: MlDsaVerifyingKey = signing_key.verifying_key();
        VerifyingKey(Box::new(verifying_key.encode().into()))
    }
}

impl From<&VerifyingKey> for MlDsaVerifyingKey {
    fn from(key: &VerifyingKey) -> Self {
        MlDsaVerifyingKey::decode(key.0.as_ref().into())
    }
}

impl TryFrom<&Signature> for MlDsaSignature {
    type Error = ();
    fn try_from(signature: &Signature) -> Result<Self, Self::Error> {
        MlDsaSignature::decode(signature.0.as_ref().into()).ok_or(())
    }
}

impl VerifyingKey {
    pub fn verify(&self, data: impl AsRef<[u8]>, signature: &Signature) -> Option<()> {
        let verifying_key: MlDsaVerifyingKey = self.into();
        let signature: MlDsaSignature = signature.try_into().ok()?;
        verifying_key.verify(data.as_ref(), &signature).ok()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(Sha3_256::digest(self.0.as_ref()).into())
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde_as]
pub struct Fingerprint(#[serde_as(as = "Hex<Uppercase>")] [u8; 32]);
