//! The TLS of the channels between devices that reach each other through a relay: the handshake of [`TlsTransport`], with no connection under it.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use rustls::server::NoServerSessionStorage;
use rustls::{ClientConnection, Connection, ServerConnection};
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::ports::CoreError;
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::adapters::tls_transport::{ClientAuth, TlsIdentity, TlsTransport, PEER_VERSIONS};
use crate::domain::relay_channels::{ChannelSecurity, ChannelSession, RecordKind};

/// Names the protocol inside the TLS, so that a handshake made for another one cannot be passed off as a channel's.
const ALPN: &[u8] = b"wire-mesh-channel/2";

/// The name TLS needs and nothing checks.
const SERVER_NAME: &str = "wire-mesh.invalid";

/// Mutual TLS 1.3 with `X25519MLKEM768`, in which each end proves its device.
#[derive(Debug, Clone)]
pub struct ChannelTls {
    transport: TlsTransport,
    device: DeviceId,
}

fn refused(error: impl std::fmt::Display) -> CoreError {
    CoreError::Crypto(error.to_string())
}

impl ChannelTls {
    /// The channels of the device `identity` proves.
    ///
    /// # Errors
    ///
    /// A [`CoreError::Crypto`] when TLS cannot use the certificate or its key.
    pub fn new(identity: TlsIdentity) -> Result<Self, CoreError> {
        let device = identity.device_id()?;
        let channels = ChannelTls {
            transport: TlsTransport::new(identity),
            device,
        };
        channels.transport.client_config(None, PEER_VERSIONS)?;
        channels
            .transport
            .server_config(ClientAuth::Required, PEER_VERSIONS)?;
        Ok(channels)
    }

    /// The channels of the device `identity` is.
    ///
    /// # Errors
    ///
    /// As [`ChannelTls::new`].
    pub fn of(identity: &NodeIdentity) -> Result<Self, CoreError> {
        Self::new(TlsIdentity::of(identity)?)
    }

    /// A device whose TLS offers only key exchanges a quantum computer could undo.
    #[cfg(test)]
    pub(crate) fn classical() -> Self {
        let transport = TlsTransport::classical();
        let device = transport.device_id().expect("a device");
        ChannelTls { transport, device }
    }
}

impl ChannelSecurity for ChannelTls {
    fn local_device(&self) -> DeviceId {
        self.device
    }

    fn start(&self, peer: DeviceId) -> Result<Box<dyn ChannelSession>, CoreError> {
        let mut config = self.transport.client_config(Some(peer), PEER_VERSIONS)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.resumption = Resumption::disabled();
        let name = ServerName::try_from(SERVER_NAME).map_err(refused)?;
        let connection = ClientConnection::new(Arc::new(config), name).map_err(refused)?;
        Ok(Box::new(TlsSession::new(connection.into())))
    }

    fn answer(&self, peer: DeviceId) -> Result<Box<dyn ChannelSession>, CoreError> {
        let mut config = self
            .transport
            .server_config(ClientAuth::Exactly(peer), PEER_VERSIONS)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        let connection = ServerConnection::new(Arc::new(config)).map_err(refused)?;
        Ok(Box::new(TlsSession::new(connection.into())))
    }

    fn kind(&self, records: &[u8]) -> RecordKind {
        // Only the two hellos travel in handshake records (RFC 8446, section 5.1), whose sixth byte is the type of the first message (section 4).
        match records {
            [22, _, _, _, _, 1, ..] => RecordKind::Opening,
            [22, ..] => RecordKind::Answer,
            _ => RecordKind::Later,
        }
    }
}

struct TlsSession(Connection);

impl TlsSession {
    fn new(mut connection: Connection) -> Self {
        // Whatever is written is taken at once by `outgoing`, so the limit would only cut a large frame short.
        connection.set_buffer_limit(None);
        TlsSession(connection)
    }
}

impl ChannelSession for TlsSession {
    fn is_established(&self) -> bool {
        !self.0.is_handshaking()
    }

    fn receive(&mut self, mut records: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut plaintext = Vec::new();
        while !records.is_empty() {
            self.0.read_tls(&mut records).map_err(refused)?;
            let state = self.0.process_new_packets().map_err(refused)?;
            let start = plaintext.len();
            plaintext.resize(start + state.plaintext_bytes_to_read(), 0);
            self.0
                .reader()
                .read_exact(&mut plaintext[start..])
                .map_err(refused)?;
            if state.peer_has_closed() {
                return Err(CoreError::Transport("the peer closed it".to_owned()));
            }
        }
        if self.is_established() && self.0.alpn_protocol() != Some(ALPN) {
            return Err(CoreError::Crypto(
                "the handshake was made for another protocol".to_owned(),
            ));
        }
        Ok(plaintext)
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<(), CoreError> {
        self.0.writer().write_all(plaintext).map_err(refused)
    }

    fn close(&mut self) {
        self.0.send_close_notify();
    }

    fn outgoing(&mut self) -> Vec<u8> {
        let mut records = Vec::new();
        // Writing to a vector does not fail.
        while self.0.wants_write() && self.0.write_tls(&mut records).is_ok() {}
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> ChannelTls {
        ChannelTls::of(&NodeIdentity::generate_ed25519()).expect("tls")
    }

    /// Passes records between the two ends until neither has any left, and returns the first refusal.
    fn run(
        client: &mut Box<dyn ChannelSession>,
        server: &mut Box<dyn ChannelSession>,
    ) -> Result<(), CoreError> {
        loop {
            let flight = client.outgoing();
            let answered = server.receive(&flight);
            let answer = server.outgoing();
            let taken = client.receive(&answer);
            answered?;
            taken?;
            if flight.is_empty() && answer.is_empty() {
                return Ok(());
            }
        }
    }

    #[test]
    fn two_devices_open_a_channel_that_carries_more_than_a_record_each_way() {
        for (a, b) in [
            (device(), device()),
            (
                ChannelTls::of(&NodeIdentity::generate_es256()).expect("tls"),
                device(),
            ),
        ] {
            let mut client = a.start(b.local_device()).expect("client");
            let mut server = b.answer(a.local_device()).expect("server");
            run(&mut client, &mut server).expect("handshake");
            assert!(client.is_established() && server.is_established());
            let large: Vec<u8> = (0..200_000u32).map(|at| at as u8).collect();
            client.seal(&large).expect("sealed");
            assert_eq!(server.receive(&client.outgoing()).expect("opens"), large);
            server.seal(b"back").expect("sealed");
            assert_eq!(client.receive(&server.outgoing()).expect("opens"), b"back");
        }
    }

    #[test]
    fn a_device_other_than_the_expected_one_is_refused_at_either_end() {
        let (a, b, other) = (device(), device(), device());
        let mut client = a.start(other.local_device()).expect("client");
        let mut server = b.answer(a.local_device()).expect("server");
        assert!(run(&mut client, &mut server).is_err());
        assert!(!server.is_established());

        let mut client = a.start(b.local_device()).expect("client");
        let mut server = b.answer(other.local_device()).expect("server");
        assert!(run(&mut client, &mut server).is_err());
        assert!(!server.is_established());
    }

    #[test]
    fn a_device_that_offers_only_a_classical_key_agreement_is_refused_at_either_end() {
        let classical = ChannelTls::classical;
        for (a, b, both_hybrid) in [
            (device(), device(), true),
            (device(), classical(), false),
            (classical(), device(), false),
        ] {
            let mut client = a.start(b.local_device()).expect("client");
            let mut server = b.answer(a.local_device()).expect("server");
            assert_eq!(run(&mut client, &mut server).is_ok(), both_hybrid);
            assert_eq!(client.is_established(), both_hybrid);
        }
    }

    #[test]
    fn a_handshake_made_for_another_protocol_is_refused() {
        let (a, b) = (device(), device());
        for alpn in [vec![], vec![b"wire-mesh/1".to_vec()]] {
            let mut config = a
                .transport
                .client_config(Some(b.local_device()), PEER_VERSIONS)
                .expect("config");
            config.alpn_protocols = alpn;
            let name = ServerName::try_from(SERVER_NAME).expect("name");
            let connection = ClientConnection::new(Arc::new(config), name).expect("client");
            let mut client: Box<dyn ChannelSession> = Box::new(TlsSession::new(connection.into()));
            let mut server = b.answer(a.local_device()).expect("server");
            assert!(run(&mut client, &mut server).is_err());
        }
    }

    #[test]
    fn each_message_of_a_handshake_is_told_from_the_others() {
        let (a, b) = (device(), device());
        let mut client = a.start(b.local_device()).expect("client");
        let mut server = b.answer(a.local_device()).expect("server");
        let opening = client.outgoing();
        server.receive(&opening).expect("answered");
        let answer = server.outgoing();
        client.receive(&answer).expect("proved");
        let last = client.outgoing();
        client.seal(b"data").expect("sealed");
        assert_eq!(a.kind(&opening), RecordKind::Opening);
        assert_eq!(a.kind(&answer), RecordKind::Answer);
        for later in [last.as_slice(), &client.outgoing(), &[]] {
            assert_eq!(a.kind(later), RecordKind::Later);
        }
    }

    #[test]
    fn a_closed_end_is_an_error_at_the_other() {
        let (a, b) = (device(), device());
        let mut client = a.start(b.local_device()).expect("client");
        let mut server = b.answer(a.local_device()).expect("server");
        run(&mut client, &mut server).expect("handshake");
        client.close();
        assert!(server.receive(&client.outgoing()).is_err());
    }
}
