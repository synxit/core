use core::{
    pin::Pin,
    task::{Context, Poll},
};

use alloc::{boxed::Box, vec::Vec};
use bytes::{Bytes, BytesMut};
use futures::{Stream, StreamExt};

#[derive(Debug, PartialEq, Eq, Clone, Hash, thiserror::Error)]
pub enum StreamError<E> {
    #[error("unexpected end of stream: expected {expected} bytes, got {actual} bytes")]
    UnexpectedEof { expected: usize, actual: usize },
    #[error(transparent)]
    SourceError(#[from] E),
}

type Item<E> = Result<Bytes, StreamError<E>>;

pub struct BoxedStream<E> {
    inner: Pin<Box<dyn Stream<Item = Item<E>> + Send + 'static>>,
}

impl<E: Send + 'static> BoxedStream<E> {
    pub fn new<S>(stream: S) -> Self
    where
        S: Stream<Item = Item<E>> + Send + 'static,
    {
        Self {
            inner: Box::pin(stream),
        }
    }

    pub fn empty() -> Self {
        Self::new(futures::stream::empty::<Item<E>>())
    }

    pub fn once(item: Bytes) -> Self {
        Self::new(futures::stream::once(async move { Ok(item) }))
    }

    pub fn err(err: E) -> Self {
        Self::new(futures::stream::once(async move {
            Err(StreamError::SourceError(err))
        }))
    }

    pub fn iter(items: Vec<Item<E>>) -> Self {
        Self::new(futures::stream::iter(items))
    }

    pub fn map_err<N: Send + 'static>(self, f: impl Fn(E) -> N + Send + 'static) -> BoxedStream<N> {
        BoxedStream::new(self.inner.map(move |item| match item {
            Ok(bytes) => Ok(bytes),
            Err(StreamError::UnexpectedEof { expected, actual }) => {
                Err(StreamError::UnexpectedEof { expected, actual })
            }
            Err(StreamError::SourceError(e)) => Err(StreamError::SourceError(f(e))),
        }))
    }

    /// Collects all items from the stream into a single `Bytes` object.
    ///
    /// Errors from the stream are propagated as `StreamError::SourceError`.
    ///
    /// Only use this method if you are sure that the stream will not produce a large amount of data, as it will allocate memory for all items in the stream.
    pub async fn collect_to_bytes(&mut self) -> Result<Bytes, StreamError<E>> {
        let mut collected = BytesMut::new();

        while let Some(item) = self.next().await {
            collected.extend_from_slice(&item?);
        }

        Ok(collected.freeze())
    }

    pub async fn head<const N: usize>(mut self) -> Result<([u8; N], Self), StreamError<E>> {
        let mut buffer = [0; N];
        let mut pos = 0;

        while pos < N {
            match self.next().await {
                Some(Ok(bytes)) => {
                    let len = bytes.len();
                    let remaining = N - pos;
                    let copied = len.min(remaining);

                    buffer[pos..pos + copied].copy_from_slice(&bytes[..copied]);

                    pos += copied;

                    if copied < len {
                        let rest = bytes.slice(copied..);

                        let stream = BoxedStream::<E>::once(rest).chain(self);

                        return Ok((buffer, Self::new(stream)));
                    }
                }
                Some(Err(err)) => {
                    return Err(err);
                }
                None => {
                    return Err(StreamError::UnexpectedEof {
                        expected: N,
                        actual: pos,
                    });
                }
            }
        }

        Ok((buffer, self))
    }

    pub fn chunk<const N: usize>(self) -> Self {
        const {
            assert!(N > 0, "chunk size must be greater than zero");
        }

        Self::new(ChunkStream {
            inner: self,
            buffer: BytesMut::new(),
            chunk_size: N,
            done: false,
        })
    }
}

impl<E: Send + 'static> Stream for BoxedStream<E> {
    type Item = Item<E>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().inner.as_mut().poll_next(cx)
    }
}

struct ChunkStream<E> {
    inner: BoxedStream<E>,
    buffer: BytesMut,
    chunk_size: usize,
    done: bool,
}

impl<E: Send + 'static> Stream for ChunkStream<E> {
    type Item = Item<E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.done {
            return Poll::Ready(None);
        }

        loop {
            if self.buffer.len() >= self.chunk_size {
                let chunk_size = self.chunk_size;
                let chunk = self.buffer.split_to(chunk_size);
                return Poll::Ready(Some(Ok(chunk.freeze())));
            }

            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    self.buffer.extend_from_slice(&bytes);
                }
                Poll::Ready(Some(Err(err))) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    self.done = true;

                    if self.buffer.is_empty() {
                        return Poll::Ready(None);
                    }

                    return Poll::Ready(Some(Ok(self.buffer.split().freeze())));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod async_tests {
    use super::*;
    use alloc::vec;

    #[tokio::test]
    async fn test_chunk_stream() {
        let items = alloc::vec![
            Ok(Bytes::from("Hello")),
            Ok(Bytes::from(" ")),
            Ok(Bytes::from("World")),
        ];

        let stream = BoxedStream::<()>::iter(items).chunk::<5>();
        let collected: Vec<_> = stream.collect().await;

        assert_eq!(
            collected,
            alloc::vec![
                Ok(Bytes::from("Hello")),
                Ok(Bytes::from(" Worl")),
                Ok(Bytes::from("d")),
            ]
        );
    }

    #[tokio::test]
    async fn calls_boxed_stream() {
        let items = vec![
            Ok(Bytes::from("Hello")),
            Ok(Bytes::from(" ")),
            Ok(Bytes::from("World")),
        ];
        let stream = BoxedStream::<()>::iter(items);
        let collected: Vec<_> = stream.collect().await;
        assert_eq!(
            collected,
            vec![
                Ok(Bytes::from("Hello")),
                Ok(Bytes::from(" ")),
                Ok(Bytes::from("World"))
            ]
        );
    }
}
