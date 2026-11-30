use super::super::dns::DnsResolver;
use crate::default::SYNXIT_DNS_OVER_HTTPS_URL;
use alloc::{format, vec::Vec};
use hickory_proto::{
    ProtoError,
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, Record, RecordType},
};

/// Constructs a DNS query message for the given domain and record type.
fn query(domain: &str, record_type: RecordType) -> Result<Message, ProtoError> {
    let name = Name::from_ascii(domain)?;
    let mut query = Message::new(0, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(name, record_type));
    Ok(query)
}

/// Parses a DNS response message and returns the answer records.
fn parse(response: &[u8]) -> Result<Vec<Record>, ProtoError> {
    let message = Message::from_vec(response)?;

    if message.message_type != MessageType::Response {
        return Err(ProtoError::from(
            "Received a DNS message that is not a response",
        ));
    }

    if message.response_code != hickory_proto::op::ResponseCode::NoError {
        return Err(ProtoError::from(alloc::format!(
            "DNS server returned response code: {:?}",
            message.response_code
        )));
    }

    Ok(message.answers.to_vec())
}

#[cfg(feature = "reqwest")]
pub struct ReqwestDoHClient;

#[cfg(feature = "reqwest")]
impl DnsResolver for ReqwestDoHClient {
    async fn resolve(
        &self,
        domain: &str,
        record_type: RecordType,
    ) -> Result<Vec<Record>, ProtoError> {
        let query = query(domain, record_type)?;
        let response = reqwest_send_doh_query(query).await?;
        parse(&response)
    }
}
#[cfg(feature = "reqwest")]
async fn reqwest_send_doh_query(query: Message) -> Result<bytes::Bytes, ProtoError> {
    let body = query.to_vec()?;

    let response = reqwest::Client::new()
        .post(SYNXIT_DNS_OVER_HTTPS_URL)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(body)
        .send()
        .await
        .map_err(|e| ProtoError::from(alloc::format!("HTTP request failed: {e}")))?;

    if !response.status().is_success() {
        return Err(ProtoError::from(alloc::format!(
            "HTTP status: {}",
            response.status()
        )));
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|e| ProtoError::from(format!("HTTP body failed: {e}")))?;

    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use hickory_proto::rr::RecordType;
    #[tokio::test]
    #[cfg(feature = "reqwest")]
    async fn test_doh_client() {
        let client = ReqwestDoHClient;
        let domain = "_synxit.synxit.com";
        let result = client.resolve(domain, RecordType::TXT).await;
        let result = result.expect("Failed to resolve domain");
        let result = result.first().expect("No records found").data.to_string();
    }
}
