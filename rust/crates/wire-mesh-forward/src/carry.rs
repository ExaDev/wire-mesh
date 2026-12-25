//! Joins a mesh stream to a connection.

use tokio::io::{split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use wire_mesh_tokio::domain::stream::{
    ByteStream, StreamError, StreamEvent, StreamExit, MAX_STREAM_CHUNK,
};

use crate::request::CHANNEL;

/// Why a forward ended before both sides had finished.
#[derive(Debug)]
pub enum CarryError {
    /// The mesh stream ended, as when the other peer's side of the connection broke.
    Stream(StreamError),
    /// The connection on this side broke.
    Connection(std::io::Error),
    /// The peer sent on a channel a forward does not have, or on one it had ended.
    Unexpected,
}

impl std::fmt::Display for CarryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CarryError::Stream(error) => write!(f, "{error}"),
            CarryError::Connection(error) => write!(f, "the connection broke: {error}"),
            CarryError::Unexpected => f.write_str("the peer sent what a forward does not carry"),
        }
    }
}

impl std::error::Error for CarryError {}

impl From<StreamError> for CarryError {
    fn from(error: StreamError) -> Self {
        CarryError::Stream(error)
    }
}

impl From<std::io::Error> for CarryError {
    fn from(error: std::io::Error) -> Self {
        CarryError::Connection(error)
    }
}

/// Which end of a forward this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// The peer that has the service, which says when the stream has finished.
    Owner,
    /// The peer that asked for it.
    Asker,
}

/// Copies between `stream`, which [`open_forward`](crate::open_forward) returned, and `connection` until each direction has ended, passing on the end of one while the other goes on. A side that breaks breaks the other: on an error, and when the returned future is dropped, the stream is given up and `connection` is closed.
///
/// # Errors
///
/// [`CarryError`].
pub async fn carry<C>(stream: ByteStream, connection: C) -> Result<(), CarryError>
where
    C: AsyncRead + AsyncWrite + Send,
{
    join(stream, connection, End::Asker).await
}

pub(crate) async fn join<C>(stream: ByteStream, connection: C, end: End) -> Result<(), CarryError>
where
    C: AsyncRead + AsyncWrite + Send,
{
    let (mut read, mut write) = split(connection);
    let peer_ended = Notify::new();
    let sending = async {
        let mut buffer = vec![0; MAX_STREAM_CHUNK];
        loop {
            let count = read.read(&mut buffer).await?;
            if count == 0 {
                stream.end_channel(CHANNEL).await?;
                break;
            }
            stream.send(CHANNEL, &buffer[..count]).await?;
        }
        match end {
            End::Owner => {
                peer_ended.notified().await;
                Ok::<_, CarryError>(())
            }
            // The owner's word that the stream has finished is still to come.
            End::Asker => std::future::pending().await,
        }
    };
    // It goes on after the peer's last byte, since the peer can give the stream up while this side is still sending.
    let receiving = async {
        let mut ended = false;
        loop {
            match stream.recv().await? {
                StreamEvent::Data { channel, bytes } if channel == CHANNEL && !ended => {
                    write.write_all(&bytes).await?;
                    write.flush().await?;
                }
                StreamEvent::ChannelEnd { channel } if channel == CHANNEL && !ended => {
                    write.shutdown().await?;
                    ended = true;
                    peer_ended.notify_one();
                }
                StreamEvent::End(_) if ended => return Ok::<_, CarryError>(()),
                // The owner ends the stream only after both directions have.
                StreamEvent::End(_) => return Err(StreamError::Finished.into()),
                StreamEvent::Data { .. } | StreamEvent::ChannelEnd { .. } => {
                    return Err(CarryError::Unexpected)
                }
            }
        }
    };
    tokio::select! {
        sent = sending => sent?,
        received = receiving => received?,
    }
    if end == End::Owner {
        stream.end(StreamExit::Code(0)).await?;
    }
    Ok(())
}
