//! An address on this machine that leads to a service on another peer.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use wire_mesh_tokio::domain::stream::ByteStream;

use crate::carry::carry;

/// How long to wait after a failed accept, which is usually this process being out of file descriptors until a connection ends.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// Opens a forward for each connection made to a [`LocalForward`], over whatever session leads to the peer at the time.
#[async_trait::async_trait]
pub trait ForwardOpener: Send + Sync {
    /// Asks for one forward, as [`open_forward`](crate::open_forward) does. `None` closes the connection it was for.
    async fn open(&self) -> Option<ByteStream>;
}

/// A listening TCP address whose connections each go to a service on another peer. Dropping it closes the address and every connection made to it.
///
/// Whoever can connect to the address uses this device's own right to the service, so it should be one only this machine can reach.
pub struct LocalForward {
    address: SocketAddr,
    accepting: JoinHandle<()>,
}

impl LocalForward {
    /// Listens on `address`, holding at most `most` connections at once; further ones wait to be accepted.
    ///
    /// # Errors
    ///
    /// When the address cannot be listened on.
    pub async fn bind(
        address: SocketAddr,
        opener: Arc<dyn ForwardOpener>,
        most: usize,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(address).await?;
        Ok(Self {
            address: listener.local_addr()?,
            accepting: tokio::spawn(accept(listener, opener, most)),
        })
    }

    /// The address, with the port the operating system chose when it was asked for port 0.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for LocalForward {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

async fn accept(listener: TcpListener, opener: Arc<dyn ForwardOpener>, most: usize) {
    let room = Arc::new(Semaphore::new(most));
    // Dropped with this task, which ends the connections with it.
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let Ok(place) = Arc::clone(&room).acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((connection, _)) => {
                let opener = Arc::clone(&opener);
                connections.spawn(async move {
                    let _place = place;
                    forward(connection, &*opener).await;
                });
            }
            Err(_) => tokio::time::sleep(ACCEPT_RETRY).await,
        }
    }
}

async fn forward(connection: TcpStream, opener: &dyn ForwardOpener) {
    if connection.set_nodelay(true).is_err() {
        return;
    }
    if let Some(stream) = opener.open().await {
        // Either end breaking the connection is ordinary, and closing this side is all there is to do.
        let _ = carry(stream, connection).await;
    }
}
