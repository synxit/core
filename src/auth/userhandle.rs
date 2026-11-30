use alloc::string::{String, ToString};
use core::{
    fmt::{Display, Formatter},
    str::FromStr,
};
use serde_with::{DeserializeFromStr, SerializeDisplay};

const COMPONENT_BYTES: usize = 24;
const COMPONENT_MAX_CHARS: usize = 32;

/// A user handle in the format `@username:servername` or `@servername`
/// for root users.
///
/// * Each component contains between 1 and 32 characters.
/// * Each component is encoded using 6 bits per character.
/// * The representation occupies exactly 48 bytes (characters are packed into 6 bits each).
#[derive(Clone, Copy, Eq, Hash, PartialEq, SerializeDisplay, DeserializeFromStr)]
#[cfg_attr(
    feature = "openapi",
    derive(utoipa::ToSchema),
    schema(value_type = String, example = "@alice:example.com", pattern = r"^@([a-z0-9.-]{1,32})(:([a-z0-9.-]{1,32}))?$", min_length = 2, max_length = 66)
)]
pub struct UserHandle([u8; COMPONENT_BYTES * 2]);

impl AsRef<[u8]> for UserHandle {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for UserHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let display = self.to_string();
        write!(f, "UserHandle(\"{display}\")")
    }
}

impl TryFrom<[u8; COMPONENT_BYTES * 2]> for UserHandle {
    type Error = &'static str;

    fn try_from(bytes: [u8; COMPONENT_BYTES * 2]) -> Result<Self, Self::Error> {
        let handle = UserHandle(bytes);
        if UserHandle::validate_str(&handle.to_string()) {
            Ok(handle)
        } else {
            Err("Invalid UserHandle")
        }
    }
}

impl TryFrom<&[u8]> for UserHandle {
    type Error = &'static str;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != COMPONENT_BYTES * 2 {
            return Err("Invalid length for UserHandle");
        }

        let mut array = [0u8; COMPONENT_BYTES * 2];
        array.copy_from_slice(bytes);
        array.try_into()
    }
}

impl UserHandle {
    #[cfg(test)]
    pub const DEMO_VALUE: Self =
        Self::new("@alice:example.com").expect("Failed to create demo UserHandle");

    /// Creates a handle from `@username:servername` or `@servername`.
    ///
    /// Each component must contain between 1 and 32 characters.
    /// Allowed characters are `a-z`, `0-9`, `.` and `-`.
    ///
    /// Returns `None` if the handle is invalid.
    pub const fn new(handle: &str) -> Option<Self> {
        Self::parse(handle)
    }

    pub const fn into_bytes(self) -> [u8; COMPONENT_BYTES * 2] {
        self.0
    }

    /// Returns whether the supplied handle has a valid format.
    pub const fn validate_str(handle: &str) -> bool {
        Self::parse(handle).is_some()
    }

    /// Checks if the handle is valid and returns a `UserHandle` if it is.
    ///
    /// Returns `None` if the handle is invalid.
    ///
    const fn parse(handle: &str) -> Option<Self> {
        let bytes = handle.as_bytes();
        let len = bytes.len();

        // The shortest valid handle is "@a".
        // The shortest valid non-root handle is "@a:a".
        // The longest is "@" + 32 chars + ":" + 32 chars.
        if len < 2 || len > 66 || bytes[0] != b'@' {
            return None;
        }

        let mut colon = len;
        let mut i = 1usize;

        while i < len {
            if bytes[i] == b':' {
                // Reject multiple colons.
                if colon != len {
                    return None;
                }

                colon = i;
            }

            i += 1;
        }

        let mut username = [0u8; COMPONENT_BYTES];
        let mut servername = [0u8; COMPONENT_BYTES];

        if colon == len {
            // Root handle: @servername.
            // Each component must not exceed 32 characters and must contain at least 1 character.
            if len - 1 < 1 || len - 1 > COMPONENT_MAX_CHARS {
                return None;
            }

            if !encode_range(b"root", 0, 4, &mut username) {
                return None;
            }

            if !encode_range(bytes, 1, len, &mut servername) {
                return None;
            }
        } else {
            // Regular handle: @username:servername.

            // Each component must not exceed 32 characters.
            if colon - 1 > COMPONENT_MAX_CHARS || len - colon - 1 > COMPONENT_MAX_CHARS {
                return None;
            }

            // Each component must contain at least 1 character.
            if colon - 1 < 1 || len - colon - 1 < 1 {
                return None;
            }

            if !encode_range(bytes, 1, colon, &mut username) {
                return None;
            }

            if !encode_range(bytes, colon + 1, len, &mut servername) {
                return None;
            }
        }
        Some(Self(concat(username, servername)))
    }

    /// Returns the decoded username.
    pub fn username(&self) -> String {
        decode_bytes(&self.0[..COMPONENT_BYTES])
    }

    /// Returns the decoded server name.
    pub fn servername(&self) -> String {
        decode_bytes(&self.0[COMPONENT_BYTES..])
    }

    /// Returns the username and server name.
    ///
    /// # Returns
    ///
    /// A tuple containing:
    /// - The first [`String`]: the username.
    /// - The second [`String`]: the server name.
    pub fn parts(&self) -> (String, String) {
        (self.username(), self.servername())
    }

    /// Returns the canonical string representation.
    pub fn handle(&self) -> String {
        self.to_string()
    }
}

const fn concat(
    username: [u8; COMPONENT_BYTES],
    servername: [u8; COMPONENT_BYTES],
) -> [u8; COMPONENT_BYTES * 2] {
    let mut output = [0u8; COMPONENT_BYTES + COMPONENT_BYTES];
    let mut i = 0usize;

    while i < COMPONENT_BYTES {
        output[i] = username[i];
        i += 1;
    }

    i = 0;

    while i < COMPONENT_BYTES {
        output[COMPONENT_BYTES + i] = servername[i];
        i += 1;
    }

    output
}

const fn encode_range<const N: usize>(
    input: &[u8],
    start: usize,
    end: usize,
    output: &mut [u8; N],
) -> bool {
    let len = end - start;

    if len == 0 || len > COMPONENT_MAX_CHARS || len * 6 > N * 8 {
        return false;
    }

    let mut bit_pos = 0usize;
    let mut i = start;

    while i < end {
        let code = encode_byte(input[i]);

        if code == 0 {
            return false;
        }

        let byte_index = bit_pos / 8;
        let bit_offset = bit_pos % 8;

        if byte_index >= N {
            return false;
        }

        output[byte_index] |= code << bit_offset;

        if bit_offset > 2 {
            if byte_index + 1 >= N {
                return false;
            }

            output[byte_index + 1] |= code >> (8 - bit_offset);
        }

        bit_pos += 6;
        i += 1;
    }

    true
}

/// Encodes a valid ASCII character into a nonzero 6-bit value.
const fn encode_byte(c: u8) -> u8 {
    match c {
        b'a'..=b'z' => c - b'a' + 1,
        b'0'..=b'9' => c - b'0' + 27,
        b'.' => 37,
        b'-' => 38,
        _ => 0,
    }
}

/// Decodes a 6-bit value into a valid ASCII character.
const fn decode_char(code: u8) -> char {
    match code {
        1..=26 => (b'a' + code - 1) as char,
        27..=36 => (b'0' + code - 27) as char,
        37 => '.',
        38 => '-',
        _ => '?',
    }
}

/// Decodes a packed sequence of 6-bit characters.
///
/// A zero value terminates the sequence because zero is not a valid
/// encoded character.
fn decode_bytes(input: &[u8]) -> String {
    let mut result = String::new();
    let mut bit_pos = 0usize;
    //
    while bit_pos + 6 <= input.len() * 8 {
        let byte_index = bit_pos / 8;
        let bit_offset = bit_pos % 8;

        let mut value = (input[byte_index] as u16) >> bit_offset;

        if bit_offset > 2 {
            if byte_index + 1 >= input.len() {
                break;
            }

            value |= (input[byte_index + 1] as u16) << (8 - bit_offset);
        }

        let code = (value & 0x3f) as u8;

        if code == 0 {
            break;
        }

        result.push(decode_char(code));
        bit_pos += 6;
    }

    result
}

impl Display for UserHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        let (username, servername) = self.parts();

        if username == "root" {
            write!(f, "@{servername}")
        } else {
            write!(f, "@{username}:{servername}")
        }
    }
}

impl FromStr for UserHandle {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        UserHandle::new(s).ok_or("Invalid UserHandle")
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn normal_handle() {
        let handle = UserHandle::new("@alice:example.com").unwrap();
        assert_eq!(handle.username(), "alice");
        assert_eq!(handle.servername(), "example.com");
        assert_eq!(handle.to_string(), "@alice:example.com");
    }

    #[test]
    fn root_handle() {
        let handle = UserHandle::new("@example.com").unwrap();
        assert_eq!(handle.username(), "root");
        assert_eq!(handle.servername(), "example.com");
        assert_eq!(handle.to_string(), "@example.com");
    }

    #[test]
    fn shortest_handles() {
        let root = UserHandle::new("@a").unwrap();
        assert_eq!(root.username(), "root");
        assert_eq!(root.servername(), "a");
        assert_eq!(root.to_string(), "@a");

        let regular = UserHandle::new("@a:b").unwrap();
        assert_eq!(regular.username(), "a");
        assert_eq!(regular.servername(), "b");
        assert_eq!(regular.to_string(), "@a:b");
    }

    #[test]
    fn maximum_length_components() {
        let username = "abcdefghijklmnopqrstuvwxyz012345";
        let servername = "abcdefghijklmnopqrstuvwxyz012345";

        let handle = alloc::format!("@{username}:{servername}");
        let parsed = UserHandle::new(&handle).unwrap();

        assert_eq!(parsed.username(), username);
        assert_eq!(parsed.servername(), servername);
        assert_eq!(parsed.to_string(), handle);
    }

    #[test]
    fn invalid_handles() {
        let invalid = [
            "",
            "@",
            "alice:example.com",
            "@:example.com",
            "@alice:",
            "@alice:example.com:extra",
            "@alice:example.com:extra:more",
            "@Alice:example.com",
            "@alice:Example.com",
            "@alice_name:example.com",
            "@alice:example_com",
            "@abcdefghijklmnopqrstuvwxyz0123456:server",
            "@user:abcdefghijklmnopqrstuvwxyz0123456",
        ];

        for handle in invalid {
            assert!(
                UserHandle::new(handle).is_none(),
                "Expected {handle:?} to be invalid"
            );
        }
    }

    #[test]
    fn validate_handle() {
        assert!(UserHandle::validate_str("@alice:example.com"));
        assert!(UserHandle::validate_str("@example.com"));
        assert!(UserHandle::validate_str("@a.aa"));
        assert!(UserHandle::validate_str("@bbb:b.bb"));

        assert!(!UserHandle::validate_str("alice:example.com"));
        assert!(!UserHandle::validate_str("@alice:example.com:"));
        assert!(!UserHandle::validate_str("@alice:example.com:extra"));
    }

    #[test]
    fn serde_round_trip() {
        let original = UserHandle::new("@alice:example.com").unwrap();
        let json = serde_json::to_string(&original).unwrap();
        let decoded: UserHandle = serde_json::from_str(&json).unwrap();

        assert_eq!(original, decoded);
    }

    #[test]
    fn packed_size() {
        assert_eq!(
            core::mem::size_of::<UserHandle>(),
            COMPONENT_BYTES + COMPONENT_BYTES
        );
    }

    #[test]
    fn debug() {
        assert_eq!(
            format!("{:?}", UserHandle::DEMO_VALUE),
            "UserHandle(\"@alice:example.com\")"
        );
    }
}
