//! STUN (RFC 8489), as far as hole punching needs it: asking a server what address a UDP socket is seen at from outside, and a responder that answers, so that whoever runs a relay can also run this and no third party is needed.
//!
//! Only the Binding method is spoken, without authentication: the answer is a hint about where to try, and an address that is wrong opens no path.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

use crate::adapters::listener::{accept_until_fatal, ListenerStatus};
use crate::adapters::tcp_transport::parse_host_port;
use wire_mesh_kernel::ports::{CoreError, ListenGuard, OnConnection, Stopped, Transport};

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_LEN: usize = 20;
const TRANSACTION_ID_LEN: usize = 12;
const IPV4: u8 = 1;
const IPV6: u8 = 2;

/// The largest datagram read: above any STUN message of either kind this module speaks.
const MAX_DATAGRAM: usize = 1500;

/// How many port numbers [`StunResponder::beside`] tries when it may choose. Windows reserves blocks of ports for each protocol by itself, so a number free over one is often not free over the other.
const PORT_CHOICES: usize = 64;

pub(crate) type TransactionId = [u8; TRANSACTION_ID_LEN];

fn header(kind: u16, length: u16, id: &TransactionId) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + usize::from(length));
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE);
    out.extend_from_slice(id);
    out
}

/// The type, transaction id and attributes of a well-formed STUN message.
fn parse(datagram: &[u8]) -> Option<(u16, TransactionId, &[u8])> {
    let (head, attributes) = datagram.split_at_checked(HEADER_LEN)?;
    let kind = u16::from_be_bytes([head[0], head[1]]);
    let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if head[4..8] != MAGIC_COOKIE || length != attributes.len() {
        return None;
    }
    Some((kind, head[8..].try_into().ok()?, attributes))
}

/// The bytes an address is combined with in XOR-MAPPED-ADDRESS.
fn mask(id: &TransactionId) -> [u8; 16] {
    let mut mask = [0; 16];
    mask[..4].copy_from_slice(&MAGIC_COOKIE);
    mask[4..].copy_from_slice(id);
    mask
}

fn xored<const N: usize>(mut octets: [u8; N], id: &TransactionId) -> [u8; N] {
    for (octet, mask) in octets.iter_mut().zip(mask(id)) {
        *octet ^= mask;
    }
    octets
}

fn xored_port(port: u16) -> u16 {
    port ^ u16::from_be_bytes([MAGIC_COOKIE[0], MAGIC_COOKIE[1]])
}

/// A Binding request.
pub(crate) fn binding_request(id: &TransactionId) -> Vec<u8> {
    header(BINDING_REQUEST, 0, id)
}

/// The answer to `datagram`, which came from `from`, if it is a Binding request.
fn binding_response(datagram: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let (BINDING_REQUEST, id, _) = parse(datagram)? else {
        return None;
    };
    let (family, address) = match from.ip().to_canonical() {
        IpAddr::V4(ip) => (IPV4, xored(ip.octets(), &id).to_vec()),
        IpAddr::V6(ip) => (IPV6, xored(ip.octets(), &id).to_vec()),
    };
    let value_length = 4 + address.len() as u16;
    let mut out = header(BINDING_SUCCESS, 4 + value_length, &id);
    out.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&value_length.to_be_bytes());
    out.extend_from_slice(&[0, family]);
    out.extend_from_slice(&xored_port(from.port()).to_be_bytes());
    out.extend_from_slice(&address);
    Some(out)
}

/// The address `datagram` says the request `id` was seen to come from, if it is the answer to it.
pub(crate) fn mapped_address(datagram: &[u8], id: &TransactionId) -> Option<SocketAddr> {
    let (BINDING_SUCCESS, answered, mut attributes) = parse(datagram)? else {
        return None;
    };
    if answered != *id {
        return None;
    }
    while let Some((head, rest)) = attributes.split_at_checked(4) {
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let value = rest.get(..length)?;
        if kind == XOR_MAPPED_ADDRESS {
            let port = xored_port(u16::from_be_bytes([*value.get(2)?, *value.get(3)?]));
            let address = value.get(4..)?;
            let ip = match *value.get(1)? {
                IPV4 => Ipv4Addr::from(xored::<4>(address.try_into().ok()?, id)).into(),
                IPV6 => Ipv6Addr::from(xored::<16>(address.try_into().ok()?, id)).into(),
                _ => return None,
            };
            return Some(SocketAddr::new(ip, port));
        }
        // Each attribute is padded to a multiple of four bytes.
        attributes = rest.get(length.next_multiple_of(4)..)?;
    }
    None
}

/// Answers Binding requests until it is dropped.
pub struct StunResponder {
    local: SocketAddr,
    task: AbortHandle,
    status: ListenerStatus,
}

impl StunResponder {
    /// Listens on `address`, where port 0 takes one the operating system chooses.
    ///
    /// # Errors
    ///
    /// A [`CoreError::Transport`] when the address cannot be bound.
    pub async fn bind(address: SocketAddr) -> Result<Self, CoreError> {
        let failed = |e| CoreError::Transport(format!("bind {address} for STUN failed: {e}"));
        let socket = UdpSocket::bind(address).await.map_err(failed)?;
        let local = socket.local_addr().map_err(failed)?;
        let status = ListenerStatus::default();
        let task = status.spawn(async move {
            let socket = &socket;
            accept_until_fatal(
                "STUN",
                || async move {
                    let mut datagram = vec![0; MAX_DATAGRAM];
                    let (length, from) = socket.recv_from(&mut datagram).await?;
                    datagram.truncate(length);
                    Ok((datagram, from))
                },
                |(datagram, from)| {
                    if let Some(answer) = binding_response(&datagram, from) {
                        // An answer that cannot be sent now is lost like any datagram, and the asker asks again.
                        let _ = socket.try_send_to(&answer, from);
                    }
                },
            )
            .await
        });
        Ok(StunResponder {
            local,
            task,
            status,
        })
    }

    /// Listens on `address` over `transport`, which must be a TCP one, and answers STUN on the UDP port of the same number. With port 0 that is a number free for both.
    ///
    /// # Errors
    ///
    /// A [`CoreError::Transport`] when `address`, a `host:port` that the transport may take with its scheme before it, resolves to nothing or cannot be bound over both.
    pub async fn beside(
        transport: &dyn Transport,
        address: &str,
        on_connection: OnConnection,
    ) -> Result<(Box<dyn ListenGuard>, Self), CoreError> {
        let host_port = address.split_once("://").map_or(address, |(_, rest)| rest);
        let wanted = parse_host_port(host_port, "")?;
        let attempts = if wanted.port() == 0 { PORT_CHOICES } else { 1 };
        // The numbers that were not free over TCP stay taken, so that the system chooses others.
        let mut passed_over = Vec::new();
        loop {
            let responder = Self::bind(wanted).await?;
            let listening = transport
                .listen(&responder.address(), Arc::clone(&on_connection))
                .await;
            match listening {
                Ok(listening) => return Ok((listening, responder)),
                Err(error) if passed_over.len() + 1 == attempts => return Err(error),
                Err(_) => passed_over.push(responder),
            }
        }
    }
}

impl ListenGuard for StunResponder {
    fn address(&self) -> String {
        self.local.to_string()
    }

    fn stopped(&self) -> Stopped {
        self.status.stopped()
    }
}

impl Drop for StunResponder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use wire_mesh_kernel::ports::Connection;

    use super::*;
    use crate::adapters::TcpTransport;

    /// The transaction id of the sample messages of RFC 5769.
    const SAMPLE_ID: TransactionId = [
        0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
    ];

    fn sample(attributes: &[u8]) -> Vec<u8> {
        let mut out = header(BINDING_SUCCESS, attributes.len() as u16, &SAMPLE_ID);
        out.extend_from_slice(attributes);
        out
    }

    /// Refuses the first so many addresses it is asked to listen on, as a system does whose TCP port of that number is taken or reserved.
    struct Taken(AtomicUsize);

    #[async_trait]
    impl Transport for Taken {
        async fn connect(&self, _: &str) -> Result<Box<dyn Connection>, CoreError> {
            unreachable!("these tests only listen")
        }

        async fn listen(
            &self,
            address: &str,
            on_connection: OnConnection,
        ) -> Result<Box<dyn ListenGuard>, CoreError> {
            if self.0.load(Ordering::Relaxed) > 0 {
                self.0.fetch_sub(1, Ordering::Relaxed);
                return Err(CoreError::Transport("taken".to_owned()));
            }
            TcpTransport::new().listen(address, on_connection).await
        }
    }

    async fn beside(taken: usize, address: &str) -> Result<(String, String), CoreError> {
        let transport = Taken(AtomicUsize::new(taken));
        let (listening, responder) =
            StunResponder::beside(&transport, address, Arc::new(|_| {})).await?;
        Ok((listening.address(), responder.address()))
    }

    /// Listens on no number it is given, as a system refuses to over TCP when it has reserved all of those.
    struct Reserving;

    #[async_trait]
    impl Transport for Reserving {
        async fn connect(&self, _: &str) -> Result<Box<dyn Connection>, CoreError> {
            unreachable!("these tests only listen")
        }

        async fn listen(
            &self,
            address: &str,
            on_connection: OnConnection,
        ) -> Result<Box<dyn ListenGuard>, CoreError> {
            if !address.ends_with(":0") {
                return Err(CoreError::Transport(format!("{address} is reserved")));
            }
            TcpTransport::new().listen(address, on_connection).await
        }
    }

    #[tokio::test]
    async fn either_protocol_may_have_reserved_every_number_the_other_would_choose() {
        let started = StunResponder::beside(&Reserving, "127.0.0.1:0", Arc::new(|_| {})).await;
        assert!(started.is_ok(), "{:?}", started.err());
    }

    /// Not to be merged: what the system of the runner reserves and chooses.
    #[tokio::test]
    async fn evidence_of_reserved_numbers() {
        #[cfg(windows)]
        for protocol in ["tcp", "udp"] {
            let shown = std::process::Command::new("netsh")
                .args(["int", "ipv4", "show", "excludedportrange", protocol])
                .output()
                .unwrap();
            println!("{}", String::from_utf8_lossy(&shown.stdout));
        }
        let udp: Vec<_> = (0..256)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        for socket in &udp {
            let port = socket.local_addr().unwrap().port();
            let tcp = std::net::TcpListener::bind(("127.0.0.1", port));
            println!("udp chose {port}, tcp {:?}", tcp.err());
        }
        let tcp: Vec<_> = (0..256)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        for listener in &tcp {
            let port = listener.local_addr().unwrap().port();
            let udp = std::net::UdpSocket::bind(("127.0.0.1", port));
            println!("tcp chose {port}, udp {:?}", udp.err());
        }
        panic!("evidence");
    }

    #[tokio::test]
    async fn a_number_that_is_free_for_udp_alone_is_passed_over() {
        let (tcp, udp) = beside(3, "127.0.0.1:0").await.unwrap();
        assert_eq!(tcp, udp);
        assert!(!tcp.ends_with(":0"), "{tcp}");
        assert!(beside(PORT_CHOICES, "127.0.0.1:0").await.is_err());
    }

    #[tokio::test]
    async fn a_host_name_and_a_scheme_are_accepted_as_the_transports_do() {
        for address in ["localhost:0", "tls://127.0.0.1:0"] {
            let (tcp, udp) = beside(0, address).await.unwrap();
            assert_eq!(tcp, udp, "{address}");
        }
    }

    #[tokio::test]
    async fn a_number_that_was_asked_for_is_not_exchanged_for_another() {
        let free = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let refused = beside(1, &free).await.unwrap_err().to_string();
        assert!(refused.contains("taken"), "{refused}");
    }

    #[test]
    fn the_addresses_of_the_rfc_5769_sample_responses_are_read_past_the_attributes_before_them() {
        // SOFTWARE "test vector" with its padding, then XOR-MAPPED-ADDRESS, as sections 2.2 and 2.3 give them.
        let software = b"\x80\x22\x00\x0btest vector ";
        let v4 = b"\x00\x20\x00\x08\x00\x01\xa1\x47\xe1\x12\xa6\x43";
        let v6 = b"\x00\x20\x00\x14\x00\x02\xa1\x47\x01\x13\xa9\xfa\xa5\xd3\xf1\x79\xbc\x25\xf4\xb5\xbe\xd2\xb9\xd9";
        for (address, expected) in [
            (v4.as_slice(), "192.0.2.1:32853"),
            (
                v6.as_slice(),
                "[2001:db8:1234:5678:11:2233:4455:6677]:32853",
            ),
        ] {
            let message = sample(&[software.as_slice(), address].concat());
            assert_eq!(
                mapped_address(&message, &SAMPLE_ID),
                Some(expected.parse().expect("address"))
            );
        }
    }

    #[test]
    fn a_response_says_where_the_request_came_from_and_answers_only_that_request() {
        for from in ["198.51.100.7:4000", "[2001:db8::7]:4000"] {
            let from = from.parse().expect("address");
            let answer = binding_response(&binding_request(&SAMPLE_ID), from).expect("an answer");
            assert_eq!(mapped_address(&answer, &SAMPLE_ID), Some(from));
            assert_eq!(mapped_address(&answer, &[0; 12]), None);
            // A responder that answered an answer could be made to talk to another for ever.
            assert_eq!(binding_response(&answer, from), None);
        }
    }

    #[test]
    fn a_message_cut_short_anywhere_is_refused() {
        let from = "198.51.100.7:4000".parse().expect("address");
        let answer = binding_response(&binding_request(&SAMPLE_ID), from).expect("an answer");
        for length in 0..answer.len() {
            assert_eq!(mapped_address(&answer[..length], &SAMPLE_ID), None);
        }
        // The attribute claims more than there is, in a message whose own length is right.
        assert_eq!(
            mapped_address(&sample(b"\x00\x20\x00\x08\x00\x01"), &SAMPLE_ID),
            None
        );
    }
}
