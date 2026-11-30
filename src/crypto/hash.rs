use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_with::{formats::Uppercase, hex::Hex, serde_as};

use crate::utils::{BoxedStream, StreamError};

#[serde_as]
#[derive(Debug, Clone, PartialEq, Hash, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct DataHash(#[serde_as(as = "Hex<Uppercase>")] [u8; 32]);

pub fn hash_data(data: impl AsRef<[u8]>) -> DataHash {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    let result = hasher.finalize();
    DataHash(result.into())
}

pub async fn hash_data_stream<E: Send + 'static>(
    data: BoxedStream<E>,
) -> Result<DataHash, StreamError<E>> {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    let mut data = data;
    while let Some(chunk_result) = data.next().await {
        let chunk = chunk_result?;
        hasher.update(&chunk);
    }
    let result = hasher.finalize();
    Ok(DataHash(result.into()))
}

#[cfg(test)]
mod test {
    use super::*;
    use alloc::vec;
    use bytes::Bytes;
    use futures::stream;

    #[tokio::test]
    async fn test_stream() {
        let data = vec![1, 2, 3, 4, 5];
        let stream = stream::iter(data.into_iter().map(|x| Ok(Bytes::from(vec![x]))));
        let hash = hash_data_stream(BoxedStream::<()>::new(stream))
            .await
            .expect("Failed to hash data stream");
        let expected_hash = hash_data([1, 2, 3, 4, 5]);
        assert_eq!(hash, expected_hash);
    }
}
