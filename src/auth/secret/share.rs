use super::{AuthSecret, ToAuthSecret};

#[derive(PartialEq, Debug)]
pub struct ShareId([u8; 16]);

impl ShareId {
    /// Creates a new [`ShareId`] from the given 16-byte array, ensuring that the first bit is cleared to indicate that it is a share.
    pub fn new(data: [u8; 16]) -> Self {
        let mut data = data;
        data[0] &= !1; // Clear the first bit to indicate it's a share
        Self(data)
    }
}

impl ToAuthSecret for ShareId {
    fn to_auth_secret(&self) -> AuthSecret {
        AuthSecret(self.0)
    }
}
