use crate::utils::{BoxedStream, StreamError};
use alloc::{
    format,
    string::{String, ToString},
};
use futures::TryStreamExt;
use http::{Response, Uri};
use http_body::Body;
use reqwest::Url;

#[derive(thiserror::Error, Debug)]
pub enum HttpError {
    #[error("HTTP request failed: {0}")]
    RequestFailed(String),
    #[error("Invalid response format: {0}")]
    InvalidResponseFormat(String),
}

pub struct ReqwestHttpClient;

/* */
impl HttpClient for ReqwestHttpClient {
    async fn get_request(&self, uri: &str) -> Result<Response<BoxedStream<()>>, HttpError> {
        let url = Url::parse(uri).map_err(|e| HttpError::RequestFailed(e.to_string()))?;
        let response = reqwest::get(url)
            .await
            .map_err(|e| HttpError::RequestFailed(e.to_string()))?;

        let status = response.status();
        let headers = response.headers().clone();
        let body_stream = BoxedStream::new(
            response
                .bytes_stream()
                .map_err(|_| StreamError::SourceError(())),
        );

        let mut response = Response::builder().status(status);

        let headers_mut = response
            .headers_mut()
            .ok_or_else(|| HttpError::InvalidResponseFormat("Failed to get headers".to_string()))?;

        for (key, value) in headers.iter() {
            headers_mut.insert(key, value.clone());
        }

        response
            .body(body_stream)
            .map_err(|e| HttpError::InvalidResponseFormat(e.to_string()))
    }
}

pub trait HttpClient {
    async fn get_request(&self, uri: &str) -> Result<Response<BoxedStream<()>>, HttpError>;
}

pub(super) async fn resolve_http_synxit_instance(
    http_client: &impl HttpClient,
    servername: &str,
) -> Option<String> {
    let response = http_client
        .get_request(&format!("https://{}/.well-known/synxit", servername))
        .await
        .ok()?;
    let body = response.into_body().collect_to_bytes().await.ok()?;

    let json = serde_json::from_slice::<serde_json::Value>(&body).ok()?;

    json.get("delegation")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_resolve_http_synxit_instance() {
        struct MockHttpClient;

        impl HttpClient for MockHttpClient {
            async fn get_request(&self, uri: &str) -> Result<Response<BoxedStream<()>>, HttpError> {
                if uri != "https://test.synxit.com/.well-known/synxit" {
                    return Err(HttpError::RequestFailed(format!("Unexpected URI: {}", uri)));
                }
                let response_body = r#"{"delegation": "example.com"}"#;
                let response = Response::builder()
                    .status(200)
                    .header("Content-Type", "application/json")
                    .body(BoxedStream::new(futures::stream::once(async {
                        Ok(response_body.into())
                    })))
                    .map_err(|e| HttpError::InvalidResponseFormat(e.to_string()))?;
                Ok(response)
            }
        }

        let http_client = MockHttpClient;

        let servername = "test.synxit.com";
        let result = resolve_http_synxit_instance(&http_client, servername).await;
        assert_eq!(result, Some("example.com".to_string()));
    }
}
