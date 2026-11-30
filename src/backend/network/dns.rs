use crate::default::{SYNXIT_DELEGATION_DNS_TXT_LABEL, SYNXIT_DELEGATION_DNS_TXT_VALUE_PREFIX};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use hickory_proto::{
    ProtoError,
    rr::{Record, RecordType},
};

#[derive(thiserror::Error, Debug)]
pub enum DnsError {
    #[error("DNS resolution failed for {0}")]
    ResolutionFailed(String),
    #[error("Invalid response format: {0}")]
    InvalidResponseFormat(String),
}

mod doh;
pub use doh::*;

/// A trait for resolving DNS records
pub trait DnsResolver: Sized + Send + Sync {
    /// Resolves DNS records for a given domain and record type
    /// Returns a vector of [`Record`] on success or a [`ProtoError`] on failure
    async fn resolve(
        &self,
        domain: &str,
        record_type: RecordType,
    ) -> Result<Vec<Record>, ProtoError>;
}

/// Resolves the delegation for a given domain by querying the DNS TXT record
pub(super) async fn resolve_dns_txt_delegation(
    resolver: &impl DnsResolver,
    domain: &str,
) -> Option<String> {
    resolver
        .resolve(
            &format!("{}.{}", SYNXIT_DELEGATION_DNS_TXT_LABEL, domain),
            RecordType::TXT,
        )
        .await
        .ok()?
        .iter()
        .find_map(|record| {
            record
                .data
                .to_string()
                .strip_prefix(SYNXIT_DELEGATION_DNS_TXT_VALUE_PREFIX)
                .map(|s| s.to_string())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use hickory_proto::rr::Name;
    use hickory_proto::rr::RData;
    use hickory_proto::rr::rdata::TXT;

    #[tokio::test]
    async fn test_resolve_dns_txt_delegation() {
        const TEST_DELEGATION_DOMAIN: &str = "synxit.com";
        const TEST_DELEGATION_VALUE: &str = "synxit-delegation";
        struct MockResolver;
        impl DnsResolver for MockResolver {
            async fn resolve(
                &self,
                domain: &str,
                record_type: RecordType,
            ) -> Result<Vec<Record>, ProtoError> {
                if domain
                    == format!(
                        "{}.{}",
                        SYNXIT_DELEGATION_DNS_TXT_LABEL, TEST_DELEGATION_DOMAIN
                    )
                    && record_type == RecordType::TXT
                {
                    Ok(vec![Record::from_rdata(
                        Name::from_ascii(domain).expect("Invalid domain name"),
                        1,
                        RData::TXT(TXT::new(vec![format!(
                            "{}{}",
                            SYNXIT_DELEGATION_DNS_TXT_VALUE_PREFIX, TEST_DELEGATION_VALUE
                        )])),
                    )])
                } else {
                    panic!(
                        "Requesting unexpected domain or record type: {} {:?}",
                        domain, record_type
                    );
                }
            }
        }

        let resolver = MockResolver;
        let delegation = resolve_dns_txt_delegation(&resolver, "synxit.com").await;
        assert_eq!(delegation, Some(TEST_DELEGATION_VALUE.to_string()));
    }

    #[tokio::test]
    async fn test_resolve_dns_txt_delegation_with_multiple_dns_entries() {
        const TEST_DELEGATION_DOMAIN: &str = "synxit.com";
        const TEST_DELEGATION_VALUE: &str = "synxit-delegation";
        struct MockResolver;
        impl DnsResolver for MockResolver {
            async fn resolve(
                &self,
                domain: &str,
                record_type: RecordType,
            ) -> Result<Vec<Record>, ProtoError> {
                if domain
                    == format!(
                        "{}.{}",
                        SYNXIT_DELEGATION_DNS_TXT_LABEL, TEST_DELEGATION_DOMAIN
                    )
                    && record_type == RecordType::TXT
                {
                    Ok(vec![
                        Record::from_rdata(
                            Name::from_ascii(domain).expect("Invalid domain name"),
                            1,
                            RData::TXT(TXT::new(vec!["other-value".to_string()])),
                        ),
                        Record::from_rdata(
                            Name::from_ascii(domain).expect("Invalid domain name"),
                            1,
                            RData::TXT(TXT::new(vec![format!(
                                "{}{}",
                                SYNXIT_DELEGATION_DNS_TXT_VALUE_PREFIX, TEST_DELEGATION_VALUE
                            )])),
                        ),
                    ])
                } else {
                    panic!(
                        "Requesting unexpected domain or record type: {} {:?}",
                        domain, record_type
                    );
                }
            }
        }

        let resolver = MockResolver;
        let delegation = resolve_dns_txt_delegation(&resolver, "synxit.com").await;
        assert_eq!(delegation, Some(TEST_DELEGATION_VALUE.to_string()));
    }

    #[tokio::test]
    async fn test_resolve_dns_txt_delegation_with_no_valid() {
        const TEST_DELEGATION_DOMAIN: &str = "synxit.com";
        const TEST_DELEGATION_VALUE: &str = "synxit-delegation";
        struct MockResolver;
        impl DnsResolver for MockResolver {
            async fn resolve(
                &self,
                domain: &str,
                record_type: RecordType,
            ) -> Result<Vec<Record>, ProtoError> {
                if domain
                    == format!(
                        "{}.{}",
                        SYNXIT_DELEGATION_DNS_TXT_LABEL, TEST_DELEGATION_DOMAIN
                    )
                    && record_type == RecordType::TXT
                {
                    Ok(vec![
                        Record::from_rdata(
                            Name::from_ascii(domain).expect("Invalid domain name"),
                            1,
                            RData::TXT(TXT::new(vec!["other-value".to_string()])),
                        ),
                        Record::from_rdata(
                            Name::from_ascii(domain).expect("Invalid domain name"),
                            1,
                            RData::TXT(TXT::new(vec!["another-value".to_string()])),
                        ),
                    ])
                } else {
                    panic!(
                        "Requesting unexpected domain or record type: {} {:?}",
                        domain, record_type
                    );
                }
            }
        }

        let resolver = MockResolver;
        let delegation = resolve_dns_txt_delegation(&resolver, "synxit.com").await;
        assert_eq!(delegation, None);
    }
}
