use serde::{Deserialize, Serialize};
use serde_with::{formats::Uppercase, hex, serde_as};

#[serde_as]
#[derive(Serialize, Deserialize, PartialEq)]
pub struct BlobId(#[serde_as(as = "hex::Hex<Uppercase>")] [u8; 32]);

impl BlobId {
    pub const fn new(id: [u8; 32]) -> Self {
        Self(id)
    }
}

impl From<[u8; 32]> for BlobId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
