mod session;
mod share;

use serde::{Deserialize, Serialize};
pub use session::SessionId;
pub use share::ShareId;
use zeroize::ZeroizeOnDrop;

#[derive(Clone, Default, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct AuthSecret([u8; 16]);

impl AuthSecret {
    pub fn into_bytes(&self) -> [u8; 16] {
        self.0
    }

    pub fn new(value: [u8; 16]) -> Self {
        Self(value)
    }

    pub fn is_anonymous(&self) -> bool {
        self.0[0] & 1 == 0
    }

    pub fn get_secret(&self) -> AuthSecretKind {
        if self.is_anonymous() {
            AuthSecretKind::ShareId(ShareId::new(self.0))
        } else {
            AuthSecretKind::SessionId(SessionId::new(self.0))
        }
    }
}

pub(super) trait ToAuthSecret {
    fn to_auth_secret(&self) -> AuthSecret;
}

#[derive(PartialEq, Debug)]
pub enum AuthSecretKind {
    SessionId(SessionId),
    ShareId(ShareId),
}
