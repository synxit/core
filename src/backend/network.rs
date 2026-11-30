mod dns;
mod http;
pub use {dns::*, http::*};

use {crate::UserHandle, alloc::string::String};

/// Resolves the synxit instance for a given user handle using DNS TXT records and HTTP requests.
pub async fn resolve_synxit_instance(
    dns_resolver: &impl DnsResolver,
    http_client: &impl HttpClient,
    user_handle: &UserHandle,
) -> String {
    let server = user_handle.servername();

    if let Some(domain) = resolve_dns_txt_delegation(dns_resolver, &server).await {
        domain
    } else if let Some(domain) = resolve_http_synxit_instance(http_client, &server).await {
        domain
    } else {
        server
    }
}

#[derive(thiserror::Error, Debug)]
pub enum NetworkError {
    #[error("DNS error: {0}")]
    DnsError(#[from] dns::DnsError),
    #[error("HTTP error: {0}")]
    HttpError(#[from] http::HttpError),
}
