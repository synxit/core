#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),

    //#[error(transparent)]
    //Network(#[from] crate::network::NetworkError),
    #[error("invalid input")]
    InvalidInput,

    #[error("client not authenticated")]
    Unauthenticated,
}
