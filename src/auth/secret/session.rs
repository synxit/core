use super::{AuthSecret, ToAuthSecret};

#[derive(Clone, PartialEq, Debug)]
pub struct SessionId([u8; 16]);

impl SessionId {
    /// Creates a new [`SessionId`] from the given 16-byte array, ensuring that the first bit is set to indicate that it is a session.
    pub const fn new(data: [u8; 16]) -> Self {
        let mut data = data;
        data[0] |= 1; // Set the first bit to indicate it's a session
        Self(data)
    }
}

impl AsRef<[u8]> for SessionId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl ToAuthSecret for SessionId {
    fn to_auth_secret(&self) -> AuthSecret {
        AuthSecret(self.0)
    }
}
