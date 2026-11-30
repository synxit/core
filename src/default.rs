use const_env::env_item;

use crate::{blob::BlobId, crypto::Salt};

/// Default DNS over HTTPS URL.
///
/// By default, Synxit uses Quad9's DNS over HTTPS service. You can override this URL by setting the `DNS_OVER_HTTPS_URL` environment variable.
///
/// # Example Providers
/// - Google: `https://dns.google/query-dns`
/// - Cloudflare: `https://cloudflare-dns.com/dns-query`
#[env_item]
pub const SYNXIT_DNS_OVER_HTTPS_URL: &str = "https://dns10.quad9.net/dns-query";

#[env_item]
pub const SYNXIT_APPLICATION_DOMAIN: &str = "synxit.com";

/// Base path for the synxit application.
///
/// # Usage
/// Value can be an empty string (for root path) or a path without trailing slash, e.g., `"/synxit"`.
///
#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_BASE_PATH: &str = "/synxit";

/// Use HTTPS for all requests to the Synxit application.
#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_USE_HTTPS: bool = true;

/// DNS label identifying the TXT record used for synxit domain delegation.
///
/// For `example.com`, the TXT record is located at
/// `_synxit.example.com.` and contains
/// `synxit-delegation=delegated-domain`.
///
/// # Compatibility
/// This value is part of the DNS delegation protocol. Changing it
/// requires corresponding changes to all components that read or
/// publish the delegation record.
#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_DELEGATION_DNS_TXT_LABEL: &str = "_synxit";

/// Path for the synxit domain delegation endpoint.
///
/// The endpoint is used to retrieve the delegated domain for a given synxit domain.
///
#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_DELEGATION_WEB_PATH: &str = "/.well-known/synxit";

/// Prefix identifying a synxit domain delegation value in a DNS TXT record.
///
/// The TXT record value consists of this prefix followed by the delegated
/// domain, e.g. `synxit-delegation=delegated-domain`.
///
/// # Compatibility
/// This value is part of the DNS delegation protocol. Changing it
/// requires corresponding changes to all components that read or
/// publish the delegation record.
#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_DELEGATION_DNS_TXT_VALUE_PREFIX: &str = "synxit-delegation=";

#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_PASSWORD_AUTH_DERIVE_M_COST: u32 = 65536; // 64 MiB

#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_PASSWORD_AUTH_DERIVE_T_COST: u32 = 2;

#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_PASSWORD_AUTH_DERIVE_P_COST: u32 = 1;

#[env_item]
/// # DO NOT CHANGE THIS VALUE UNLESS YOU KNOW WHAT YOU ARE DOING. CHANGING THIS VALUE WILL BREAK THE APPLICATION.
pub const SYNXIT_MAX_TIMESTAMP_DIFF: u64 = 5 * 60;

pub const SYNXIT_ENTRY_BLOB_ID: BlobId = BlobId::new([0; 32]);

pub const SYNXIT_PASSWORD_AUTH_DERIVE_SALT: Salt = Salt::new(*b"synxit-auth-sign");
