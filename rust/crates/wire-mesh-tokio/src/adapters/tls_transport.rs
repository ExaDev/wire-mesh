//! Mutual-TLS transport adapter (wire-mesh#386), mirroring TypeScript's
//! `createTlsTransport`: 4-byte length-prefixed CBOR framing over TLS where
//! each side presents its caller-supplied certificate and the peer's
//! `DeviceId` is derived from `SHA-256` of the raw public key bytes inside the
//! certificate's `SubjectPublicKeyInfo`.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{
    aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::NoServerSessionStorage;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError, ServerConfig,
    SignatureScheme, SupportedCipherSuite, SupportedProtocolVersion,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use zeroize::Zeroize;

use crate::adapters::framing::FramedConnection;
use crate::adapters::listener::{accept_until_fatal, ListenerStatus};
use crate::adapters::tcp_transport::parse_host_port;
use wire_mesh_kernel::adapters::node_identity::derive_device_id_from_public_key;
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::identity_key::{
    ed25519_public_key, es256_public_key, ES256_PUBLIC_KEY_SIZE,
};
use wire_mesh_kernel::ports::{
    Connection, CoreError, Identity, ListenGuard, OnConnection, Transport,
};

/// How long an accepted connection may take to complete the TLS handshake before it is closed. A handshake is a few round trips, and a client that never finishes one would otherwise hold a socket and a task for as long as it likes without having authenticated.
const ACCEPT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Caller-supplied TLS certificate and private key in DER format.
/// `TlsTransport` never generates or rotates keys on its own; callers that
/// persist an identity across restarts keep serving the exact same bytes.
#[derive(Clone)]
pub struct TlsIdentity {
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("cert_der_len", &self.cert_der.len())
            .field("key_pkcs8_der", &"<redacted>")
            .finish()
    }
}

impl Drop for TlsIdentity {
    fn drop(&mut self) {
        self.key_pkcs8_der.zeroize();
    }
}

impl TlsIdentity {
    /// Generates a fresh self-signed ECDSA P-256 TLS identity in memory.
    #[must_use]
    pub fn generate_p256() -> Self {
        let mut raw = [0u8; 32];
        loop {
            OsRng.fill_bytes(&mut raw);
            if let Ok(id) = Self::from_p256_secret(&raw) {
                raw.zeroize();
                return id;
            }
        }
    }

    /// Builds a deterministic self-signed ECDSA P-256 TLS identity from a
    /// 32-byte secret scalar so callers can persist the 32-byte key or the
    /// resulting DER bytes across restarts.
    pub fn from_p256_secret(secret: &[u8]) -> Result<Self, CoreError> {
        if secret.len() != 32 {
            return Err(CoreError::Crypto(format!(
                "a P-256 secret is 32 bytes, not {}",
                secret.len()
            )));
        }
        let key = p256::SecretKey::from_slice(secret)
            .map_err(|e| CoreError::Crypto(format!("invalid P-256 secret: {e}")))?;
        let signing = P256SigningKey::from(&key);
        let pubkey_sec1 = signing.verifying_key().to_sec1_point(false);
        let pubkey_bytes = pubkey_sec1.as_bytes();

        let key_pkcs8_der = encode_p256_pkcs8(secret, pubkey_bytes);
        let cert_der = encode_self_signed_p256_cert(&signing, pubkey_bytes);
        Ok(Self {
            cert_der,
            key_pkcs8_der,
        })
    }

    /// Builds a self-signed Ed25519 certificate and PKCS#8 private key from the
    /// 32-byte secret of an Ed25519 node identity, so the device-id TLS
    /// authenticates is that identity's own. The same secret always gives the
    /// same certificate.
    ///
    /// # Errors
    ///
    /// [`CoreError::Crypto`] when `secret` is not 32 bytes.
    pub fn from_ed25519_secret(secret: &[u8]) -> Result<Self, CoreError> {
        let secret: &[u8; 32] = secret.try_into().map_err(|_| {
            CoreError::Crypto(format!(
                "an Ed25519 secret is 32 bytes, not {}",
                secret.len()
            ))
        })?;
        let signing = Ed25519SigningKey::from_bytes(secret);
        let public_key = signing.verifying_key().to_bytes();
        // OID 1.3.101.112 (id-Ed25519, RFC 8410), which names both the key and the signature algorithm and takes no parameters.
        let algorithm = der_seq(&[&[0x06, 0x03, 0x2b, 0x65, 0x70]]);
        let tbs = encode_tbs_certificate(&algorithm, &algorithm, &public_key);
        let signature = ed25519_dalek::Signer::sign(&signing, &tbs).to_bytes();
        let mut wrapped_secret = der_tlv(0x04, secret);
        let key_pkcs8_der = der_seq(&[
            &[0x02, 0x01, 0x00],
            &algorithm,
            &der_tlv(0x04, &wrapped_secret),
        ]);
        wrapped_secret.zeroize();
        Ok(Self {
            cert_der: der_seq(&[&tbs, &algorithm, &der_bit_string(&signature)]),
            key_pkcs8_der,
        })
    }

    /// The certificate of `identity`, so the device-id TLS authenticates is the one its tokens and adverts name.
    ///
    /// # Errors
    ///
    /// A [`CoreError`] when no certificate can be made for the key.
    pub fn of(identity: &NodeIdentity) -> Result<Self, CoreError> {
        let secret = identity.export_secret();
        if identity.identity_key().alg == IdentityKey::ALG_ES256 {
            Self::from_p256_secret(&secret[..])
        } else {
            Self::from_ed25519_secret(&secret[..])
        }
    }

    /// Parses PEM-encoded certificate and PKCS#8 private key blocks (such as
    /// those consumed by TypeScript's `createTlsTransport`).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, CoreError> {
        let cert_der = decode_first_pem_block(cert_pem, "CERTIFICATE")?;
        let key_pkcs8_der = decode_first_pem_block(key_pem, "PRIVATE KEY")?;
        Ok(Self {
            cert_der,
            key_pkcs8_der,
        })
    }

    /// Derives the `DeviceId` (`SHA-256` of the raw SPKI public key) carried
    /// by this identity's certificate.
    pub fn device_id(&self) -> Result<DeviceId, CoreError> {
        let pubkey = extract_spki_public_key_bytes(&self.cert_der)?;
        Ok(derive_device_id_from_public_key(&pubkey))
    }
}

/// Transport adapter establishing mutually-authenticated TLS connections
/// with 4-byte length-prefixed CBOR framing.
#[derive(Clone, Debug)]
pub struct TlsTransport {
    identity: TlsIdentity,
    require_client_cert: bool,
    expected_server_peer: Option<DeviceId>,
    provider: Arc<CryptoProvider>,
    accept_handshake_timeout: std::time::Duration,
}

/// The one key exchange a peer connection uses. A peer that offers no post-quantum hybrid is refused, whichever end it is.
const PEER_KEY_EXCHANGE: &dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;

/// The TLS 1.3 authenticated encryption a peer connection may run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAead {
    ChaCha20Poly1305,
    Aes256Gcm,
}

impl PeerAead {
    /// Every one, the most preferred first.
    pub const ALL: [Self; 2] = [Self::Aes256Gcm, Self::ChaCha20Poly1305];

    fn suite(self) -> SupportedCipherSuite {
        match self {
            Self::ChaCha20Poly1305 => aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            Self::Aes256Gcm => aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        }
    }
}

/// What two peers may negotiate, offering `aeads`.
fn provider_with(aeads: &[PeerAead]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: aeads.iter().map(|aead| aead.suite()).collect(),
        kx_groups: vec![PEER_KEY_EXCHANGE],
        ..aws_lc_rs::default_provider()
    })
}

/// Which clients an accepting end completes a handshake with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientAuth {
    /// Any, whether or not it proves a device.
    Optional,
    /// Any that proves a device.
    Required,
    /// This device.
    Exactly(DeviceId),
}

/// What a peer connection may negotiate.
pub(crate) fn peer_provider() -> Arc<CryptoProvider> {
    provider_with(&PeerAead::ALL)
}

impl TlsTransport {
    /// Creates a `TlsTransport` serving and presenting `identity`. By default
    /// matches `createTlsTransport`: requests a client certificate on `listen`
    /// and authenticates it when present, leaving `peer_device_id()` as
    /// `None` if an unauthenticated client connected without a cert.
    #[must_use]
    pub fn new(identity: TlsIdentity) -> Self {
        Self {
            identity,
            require_client_cert: false,
            expected_server_peer: None,
            provider: peer_provider(),
            accept_handshake_timeout: ACCEPT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Require inbound connections to present a client certificate (failing the
    /// TLS handshake if none is presented).
    #[must_use]
    pub fn require_client_cert(mut self, require: bool) -> Self {
        self.require_client_cert = require;
        self
    }

    /// Pin outbound connections to a specific expected remote `DeviceId`.
    #[must_use]
    pub fn with_expected_server_peer(mut self, peer: Option<DeviceId>) -> Self {
        self.expected_server_peer = peer;
        self
    }

    /// Offers and accepts only `aeads` for authenticated streams.
    #[must_use]
    pub fn with_aeads(mut self, aeads: &[PeerAead]) -> Self {
        self.provider = provider_with(aeads);
        self
    }

    /// Makes configurations for QUIC. It protects its first packets with AES-128-GCM under keys anyone can derive (RFC 9001, section 5.2), so rustls requires that suite to be offered as well. It comes last, so two peers settle on one of the others.
    #[cfg(feature = "quic")]
    #[must_use]
    pub(crate) fn over_quic(mut self) -> Self {
        let mut provider = CryptoProvider::clone(&self.provider);
        provider
            .cipher_suites
            .push(aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256);
        self.provider = Arc::new(provider);
        self
    }

    /// The device this proves it is.
    #[cfg(test)]
    pub(crate) fn device_id(&self) -> Result<DeviceId, CoreError> {
        self.identity.device_id()
    }

    /// The configuration of a client that presents no certificate.
    #[cfg(all(test, feature = "quic"))]
    pub(crate) fn anonymous_client_config(&self) -> ClientConfig {
        let verifier = Arc::new(PinningServerVerifier {
            expected_peer: None,
            provider: Arc::clone(&self.provider),
        });
        ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(PEER_VERSIONS)
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    }

    /// A peer whose TLS offers only key exchanges a quantum computer could undo.
    #[cfg(test)]
    pub(crate) fn classical() -> Self {
        let mut transport = Self::new(TlsIdentity::generate_p256());
        transport.provider = Arc::new(CryptoProvider {
            kx_groups: vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::SECP256R1,
                aws_lc_rs::kx_group::SECP384R1,
            ],
            ..aws_lc_rs::default_provider()
        });
        transport
    }

    pub(crate) fn client_config(
        &self,
        expected_peer: Option<DeviceId>,
    ) -> Result<ClientConfig, CoreError> {
        let cert = CertificateDer::from(self.identity.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.identity.key_pkcs8_der.clone(),
        ));
        let verifier = Arc::new(PinningServerVerifier {
            expected_peer,
            provider: Arc::clone(&self.provider),
        });
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(PEER_VERSIONS)
            .map_err(|e| CoreError::Crypto(format!("tls protocol config failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert], key)
            .map_err(|e| CoreError::Crypto(format!("invalid client TLS identity: {e}")))?;
        config.resumption = Resumption::disabled();
        Ok(config)
    }

    pub(crate) fn server_config(&self, clients: ClientAuth) -> Result<ServerConfig, CoreError> {
        let cert = CertificateDer::from(self.identity.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.identity.key_pkcs8_der.clone(),
        ));
        let verifier = Arc::new(PeerAuthClientVerifier {
            clients,
            provider: Arc::clone(&self.provider),
        });
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_protocol_versions(PEER_VERSIONS)
            .map_err(|e| CoreError::Crypto(format!("tls protocol config failed: {e}")))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert], key)
            .map_err(|e| CoreError::Crypto(format!("invalid server TLS identity: {e}")))?;
        // A resumed connection takes the client's certificate from the one before it without asking the verifier, and rests on the keys of that one.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(config)
    }

    /// Opens a connection to `expected` at `address` for a protocol with framing of its own. Fails unless the far side proves it holds the key `expected` is the id of. TLS 1.3 only.
    pub async fn connect_authenticated(
        &self,
        address: SocketAddr,
        expected: DeviceId,
    ) -> Result<AuthenticatedStream, CoreError> {
        self.handshake_over(dial(address).await?, Some(expected))
            .await
    }

    /// Opens a connection to whichever peer answers at `address`, for a caller that knows whom it expects by something other than a [`DeviceId`], such as the hash of a certificate. As with [`Self::connect_authenticated`], both sides prove the key of the certificate they present, and the connection is TLS 1.3 with the same key exchange and no other.
    ///
    /// Anybody can answer with a certificate of their own, so the caller must check [`AuthenticatedStream::peer_certificate`] before it sends anything on the stream or trusts anything from it.
    pub async fn connect_unpinned(
        &self,
        address: SocketAddr,
    ) -> Result<AuthenticatedStream, CoreError> {
        self.handshake_over(dial(address).await?, None).await
    }

    /// [`Self::connect_authenticated`] over any `stream` of bytes to `expected`, such as one that a relay carries.
    pub async fn connect_over(
        &self,
        stream: impl ByteStream + 'static,
        expected: DeviceId,
    ) -> Result<AuthenticatedStream, CoreError> {
        self.handshake_over(stream, Some(expected)).await
    }

    async fn handshake_over(
        &self,
        stream: impl ByteStream + 'static,
        expected: Option<DeviceId>,
    ) -> Result<AuthenticatedStream, CoreError> {
        let config = self.client_config(expected)?;
        let name = ServerName::try_from("wire-mesh.invalid")
            .map_err(|e| CoreError::Transport(format!("invalid TLS server name: {e}")))?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, Box::new(stream) as Box<dyn ByteStream>)
            .await
            .map_err(|e| CoreError::Transport(format!("TLS handshake failed: {e}")))?;
        AuthenticatedStream::new(stream.into())
    }

    /// The accepting side of [`TlsTransport::connect_authenticated`]. It always requires a client certificate, whatever [`TlsTransport::require_client_cert`] was given.
    pub fn authenticated_acceptor(&self) -> Result<AuthenticatedAcceptor, CoreError> {
        let config = self.server_config(ClientAuth::Required)?;
        Ok(AuthenticatedAcceptor {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            handshake_timeout: self.accept_handshake_timeout,
        })
    }
}

async fn dial(address: SocketAddr) -> Result<TcpStream, CoreError> {
    let socket = TcpStream::connect(address)
        .await
        .map_err(|e| CoreError::Transport(format!("connect to {address} failed: {e}")))?;
    let _ = socket.set_nodelay(true);
    Ok(socket)
}

/// The versions a peer connection uses. The post-quantum key exchange exists only in TLS 1.3, and a key exported from TLS 1.2 is bound to its connection only with an extension the peer may leave out.
pub(crate) const PEER_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Accepts connections from peers that prove an identity.
#[derive(Clone)]
pub struct AuthenticatedAcceptor {
    acceptor: TlsAcceptor,
    handshake_timeout: std::time::Duration,
}

impl AuthenticatedAcceptor {
    /// Completes the handshake on an accepted stream of bytes. Fails when the peer proves no identity, or does not finish in the time an accepted connection is given.
    pub async fn accept(
        &self,
        stream: impl ByteStream + 'static,
    ) -> Result<AuthenticatedStream, CoreError> {
        let handshake = self
            .acceptor
            .accept(Box::new(stream) as Box<dyn ByteStream>);
        let stream = tokio::time::timeout(self.handshake_timeout, handshake)
            .await
            .map_err(|_| CoreError::Transport("TLS handshake timed out".to_owned()))?
            .map_err(|e| CoreError::Transport(format!("TLS handshake failed: {e}")))?;
        AuthenticatedStream::new(stream.into())
    }
}

/// A stream of bytes that a peer connection can run over.
pub trait ByteStream: AsyncRead + AsyncWrite + std::fmt::Debug + Send + Unpin {}

impl<S: AsyncRead + AsyncWrite + std::fmt::Debug + Send + Unpin> ByteStream for S {}

/// An encrypted byte stream between two peers that have each proved the key behind their device-id.
#[derive(Debug)]
pub struct AuthenticatedStream {
    stream: TlsStream<Box<dyn ByteStream>>,
    peer: DeviceId,
    certificate: CertificateDer<'static>,
    aead: PeerAead,
}

impl AuthenticatedStream {
    fn new(stream: TlsStream<Box<dyn ByteStream>>) -> Result<Self, CoreError> {
        let certificate = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .cloned()
            .ok_or_else(|| CoreError::Crypto("the peer presented no certificate".to_owned()))?;
        let peer = derive_peer_device_id(certificate.as_ref())?;
        let negotiated = stream.get_ref().1.negotiated_cipher_suite();
        let aead = PeerAead::ALL
            .into_iter()
            .find(|aead| negotiated == Some(aead.suite()))
            .ok_or_else(|| CoreError::Crypto("no known cipher was negotiated".to_owned()))?;
        Ok(Self {
            stream,
            peer,
            certificate,
            aead,
        })
    }

    /// The device-id the peer proved in the handshake.
    #[must_use]
    pub fn peer_device_id(&self) -> DeviceId {
        self.peer
    }

    /// The certificate whose key the peer proved it holds in the handshake, as DER. Nothing in it was checked but that key: anyone can make one that carries any name or date.
    #[must_use]
    pub fn peer_certificate(&self) -> &[u8] {
        self.certificate.as_ref()
    }

    /// The authenticated encryption the handshake settled on.
    #[must_use]
    pub fn aead(&self) -> PeerAead {
        self.aead
    }

    /// A key only the two ends of this connection can derive (RFC 8446, section 7.5). Both get the same one for the same `label` and `context`, and another connection gives another key.
    pub fn export_key(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], CoreError> {
        match &self.stream {
            TlsStream::Client(stream) => {
                stream
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], label, Some(context))
            }
            TlsStream::Server(stream) => {
                stream
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], label, Some(context))
            }
        }
        .map_err(|e| CoreError::Crypto(format!("TLS key export failed: {e}")))
    }
}

impl AsyncRead for AuthenticatedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for AuthenticatedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[async_trait::async_trait]
impl Transport for TlsTransport {
    async fn connect(&self, address: &str) -> Result<Box<dyn Connection>, CoreError> {
        let addr = parse_host_port(address, "tls://")?;
        let config = Arc::new(self.client_config(self.expected_server_peer)?);
        let connector = TlsConnector::from(config);
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| CoreError::Transport(format!("connect to {addr} failed: {e}")))?;
        let server_name = ServerName::try_from("wire-mesh.invalid")
            .map_err(|e| CoreError::Transport(format!("invalid TLS server name: {e}")))?;
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| CoreError::Transport(format!("TLS handshake with {addr} failed: {e}")))?;
        let peer_device_id = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| derive_peer_device_id(cert.as_ref()))
            .transpose()?;
        let (read_half, write_half) = tokio::io::split(tls_stream);
        Ok(Box::new(
            FramedConnection::from_split(read_half, write_half, peer_device_id, "tls")
                .dialled(address),
        ))
    }

    async fn listen(
        &self,
        address: &str,
        on_connection: OnConnection,
    ) -> Result<Box<dyn ListenGuard>, CoreError> {
        let addr = parse_host_port(address, "tls://")?;
        let clients = if self.require_client_cert {
            ClientAuth::Required
        } else {
            ClientAuth::Optional
        };
        let config = Arc::new(self.server_config(clients)?);
        let acceptor = TlsAcceptor::from(config);
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| CoreError::Transport(format!("bind {addr} failed: {e}")))?;
        let local = listener
            .local_addr()
            .map_err(|e| CoreError::Transport(format!("local_addr failed: {e}")))?;

        let handshake_timeout = self.accept_handshake_timeout;
        let status = ListenerStatus::default();
        let task = status.spawn(async move {
            accept_until_fatal(
                "tls",
                || listener.accept(),
                move |(stream, peer)| {
                    let acceptor = acceptor.clone();
                    let on_connection = Arc::clone(&on_connection);
                    tokio::spawn(async move {
                        let Ok(Ok(tls_stream)) =
                            tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await
                        else {
                            return;
                        };
                        let peer_device_id = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .and_then(|cert| derive_peer_device_id(cert.as_ref()).ok());
                        let (read_half, write_half) = tokio::io::split(tls_stream);
                        on_connection(Box::new(
                            FramedConnection::from_split(
                                read_half,
                                write_half,
                                peer_device_id,
                                "tls",
                            )
                            .accepted_from(peer.ip()),
                        ));
                    });
                },
            )
            .await
        });

        Ok(Box::new(TlsListenGuard {
            local,
            abort: task,
            status,
        }))
    }
}

pub struct TlsListenGuard {
    local: SocketAddr,
    abort: AbortHandle,
    status: ListenerStatus,
}

impl ListenGuard for TlsListenGuard {
    fn stopped(&self) -> wire_mesh_kernel::ports::Stopped {
        self.status.stopped()
    }

    fn address(&self) -> String {
        self.local.to_string()
    }
}

impl Drop for TlsListenGuard {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

/// Accepts a server that proves the key of its certificate when a device may have that key, and only `expected_peer` when there is one.
#[derive(Debug)]
pub(crate) struct PinningServerVerifier {
    pub(crate) expected_peer: Option<DeviceId>,
    pub(crate) provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinningServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = derive_peer_device_id(end_entity.as_ref())
            .map_err(|e| RustlsError::General(e.to_string()))?;
        if let Some(expected) = self.expected_peer {
            if actual != expected {
                return Err(RustlsError::General(
                    "server TLS certificate public key does not match expected device-id"
                        .to_owned(),
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PeerAuthClientVerifier {
    clients: ClientAuth,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PeerAuthClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.clients != ClientAuth::Optional
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let actual = derive_peer_device_id(end_entity.as_ref())
            .map_err(|e| RustlsError::General(e.to_string()))?;
        if matches!(self.clients, ClientAuth::Exactly(expected) if expected != actual) {
            return Err(RustlsError::General(
                "client TLS certificate public key does not match expected device-id".to_owned(),
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The device a certificate's key is the identity of. A key no identity may have (`conformance/spec/identity.md`) is refused, since anyone can sign for some of them and others are second names for one key.
pub(crate) fn derive_peer_device_id(cert_der: &[u8]) -> Result<DeviceId, CoreError> {
    let raw_pubkey = extract_spki_public_key_bytes(cert_der)?;
    // TLS checks the signature with the algorithm the certificate names, which takes no key of the other one's length.
    if raw_pubkey.len() == ES256_PUBLIC_KEY_SIZE {
        es256_public_key(&raw_pubkey)?;
    } else {
        ed25519_public_key(&raw_pubkey)?;
    }
    Ok(derive_device_id_from_public_key(&raw_pubkey))
}

/// Walks an X.509 DER certificate to its `SubjectPublicKeyInfo` BIT STRING
/// and returns the raw public key bytes (e.g. 65-byte SEC1 uncompressed P-256
/// point or 32-byte Ed25519 key), matching Node's `cert.pubkey`.
pub fn extract_spki_public_key_bytes(cert_der: &[u8]) -> Result<Vec<u8>, CoreError> {
    let cert_body = expect_tag(cert_der, 0x30)?.0;
    let (tbs_body, _rest) = expect_tag(cert_body, 0x30)?;
    let mut cursor = tbs_body;

    // Optional explicit [0] version
    if cursor.first() == Some(&0xa0) {
        let (_ver, rest) = read_tlv(cursor)?;
        cursor = rest;
    }
    // serialNumber, signature, issuer, validity, subject (5 mandatory elements)
    for _ in 0..5 {
        let (_elem, rest) = read_tlv(cursor)?;
        cursor = rest;
    }
    // subjectPublicKeyInfo SEQUENCE
    let (spki_body, _rest) = expect_tag(cursor, 0x30)?;
    // algorithm AlgorithmIdentifier
    let (_alg, spki_rest) = read_tlv(spki_body)?;
    // subjectPublicKey BIT STRING
    let (bit_string, _trailing) = expect_tag(spki_rest, 0x03)?;
    if bit_string.is_empty() || bit_string[0] != 0 {
        return Err(CoreError::Crypto(
            "X.509 SubjectPublicKeyInfo BIT STRING has non-zero unused bits".to_owned(),
        ));
    }
    Ok(bit_string[1..].to_vec())
}

fn read_tlv(input: &[u8]) -> Result<(&[u8], &[u8]), CoreError> {
    if input.len() < 2 {
        return Err(CoreError::Crypto("truncated DER TLV".to_owned()));
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(CoreError::Crypto("invalid DER length".to_owned()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| CoreError::Crypto("DER length overflow".to_owned()))?;
    if input.len() < end {
        return Err(CoreError::Crypto("truncated DER value".to_owned()));
    }
    Ok((&input[header_len..end], &input[end..]))
}

fn expect_tag(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), CoreError> {
    let first = input
        .first()
        .copied()
        .ok_or_else(|| CoreError::Crypto("empty DER input".to_owned()))?;
    if first != expected_tag {
        return Err(CoreError::Crypto(format!(
            "unexpected DER tag 0x{first:02x}, expected 0x{expected_tag:02x}"
        )));
    }
    read_tlv(input)
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn encode_p256_pkcs8(secret: &[u8], pubkey_sec1: &[u8]) -> Vec<u8> {
    // OID 1.2.840.10045.2.1 (ecPublicKey) and 1.2.840.10045.3.1.7 (prime256v1)
    let ec_alg = der_seq(&[
        &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    ]);
    let ec_priv_key = der_seq(&[
        &[0x02, 0x01, 0x01],
        &der_tlv(0x04, secret),
        &der_tlv(0xa1, &der_bit_string(pubkey_sec1)),
    ]);
    der_seq(&[&[0x02, 0x01, 0x00], &ec_alg, &der_tlv(0x04, &ec_priv_key)])
}

fn encode_self_signed_p256_cert(signing: &P256SigningKey, pubkey_sec1: &[u8]) -> Vec<u8> {
    // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    let sig_alg = der_seq(&[&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]]);
    let key_alg = der_seq(&[
        &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    ]);
    let tbs = encode_tbs_certificate(&sig_alg, &key_alg, pubkey_sec1);
    let signature: DerSignature = signing.sign(&tbs);
    der_seq(&[&tbs, &sig_alg, &der_bit_string(signature.as_bytes())])
}

/// The to-be-signed part of a self-signed certificate over `public_key`, given the DER `AlgorithmIdentifier`s of its signature and of its key.
fn encode_tbs_certificate(sig_alg: &[u8], key_alg: &[u8], public_key: &[u8]) -> Vec<u8> {
    // CN=wire-mesh
    let cn_attr = der_seq(&[
        &[0x06, 0x03, 0x55, 0x04, 0x03],
        &der_tlv(0x0c, b"wire-mesh"),
    ]);
    let rdn = der_tlv(0x31, &cn_attr);
    let name = der_seq(&[&rdn]);
    // GeneralizedTime 1970-01-01 to 2099-12-31
    let validity = der_seq(&[
        &der_tlv(0x18, b"19700101000000Z"),
        &der_tlv(0x18, b"20991231235959Z"),
    ]);
    let spki = der_seq(&[key_alg, &der_bit_string(public_key)]);
    // Derive a deterministic positive 8-byte serial from the public key bytes.
    let dev = derive_device_id_from_public_key(public_key);
    let mut serial = dev.0[..8].to_vec();
    serial[0] &= 0x7f;
    if serial[0] == 0 {
        serial[0] = 0x01;
    }
    der_seq(&[
        &der_tlv(0xa0, &[0x02, 0x01, 0x02]),
        &der_tlv(0x02, &serial),
        sig_alg,
        &name,
        &validity,
        &name,
        &spki,
    ])
}

fn decode_first_pem_block(pem: &str, label: &str) -> Result<Vec<u8>, CoreError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let Some(start) = pem.find(&begin) else {
        return Err(CoreError::Crypto(format!("missing PEM header {begin}")));
    };
    let rest = &pem[start + begin.len()..];
    let Some(stop) = rest.find(&end) else {
        return Err(CoreError::Crypto(format!("missing PEM footer {end}")));
    };
    let b64: String = rest[..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    decode_base64(&b64)
}

fn decode_base64(input: &str) -> Result<Vec<u8>, CoreError> {
    if !input.len().is_multiple_of(4) {
        return Err(CoreError::Crypto("invalid base64 length".to_owned()));
    }
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let bytes = input.as_bytes();
    let (chunks, _) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 || (i == 2 && chunk[3] != b'=') {
                    return Err(CoreError::Crypto("invalid base64 padding".to_owned()));
                }
                pad += 1;
                vals[i] = 0;
            } else if pad > 0 {
                return Err(CoreError::Crypto("invalid base64 padding".to_owned()));
            } else {
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(CoreError::Crypto("invalid base64 character".to_owned())),
                };
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

/// What presents the certificate of `shown` and signs with the key of `signer`, which the usual constructors refuse unless the two belong together.
#[cfg(test)]
fn presenting(shown: &TlsIdentity, signer: &TlsIdentity) -> Arc<rustls::sign::SingleCertAndKey> {
    let key = PrivatePkcs8KeyDer::from(signer.key_pkcs8_der.clone());
    let key = peer_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key))
        .expect("key");
    let certificate = CertificateDer::from(shown.cert_der.clone());
    let certified = rustls::sign::CertifiedKey::new(vec![certificate], key);
    Arc::new(rustls::sign::SingleCertAndKey::from(certified))
}

/// A client that accepts any server, presents the certificate of `shown` when asked for one and signs with the key of `signer`.
#[cfg(test)]
pub(crate) fn client_presenting(shown: &TlsIdentity, signer: &TlsIdentity) -> ClientConfig {
    let provider = peer_provider();
    ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(PEER_VERSIONS)
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinningServerVerifier {
            expected_peer: None,
            provider,
        }))
        .with_client_cert_resolver(presenting(shown, signer))
}

/// A certificate that carries `public_key` and nothing else of note, as whoever signs it chooses.
#[cfg(test)]
fn certificate_of(public_key: &[u8]) -> Vec<u8> {
    let algorithm = der_seq(&[&[0x06, 0x03, 0x2b, 0x65, 0x70]]);
    let tbs = encode_tbs_certificate(&algorithm, &algorithm, public_key);
    der_seq(&[&tbs, &algorithm, &der_bit_string(&[0; 64])])
}

/// The identity element as an Ed25519 key. One signature is valid under it for every message, so anyone can sign.
#[cfg(test)]
const SMALL_ORDER_KEY: [u8; 32] = {
    let mut key = [0; 32];
    key[0] = 1;
    key
};

/// A server that proves [`SMALL_ORDER_KEY`] without holding any secret, and the device-id that key would have.
#[cfg(test)]
pub(crate) fn small_order_server() -> (ServerConfig, DeviceId) {
    use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};

    #[derive(Debug)]
    struct Anyone;
    impl SigningKey for Anyone {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            if offered.contains(&self.scheme()) {
                Some(Box::new(Anyone))
            } else {
                None
            }
        }

        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            rustls::SignatureAlgorithm::ED25519
        }
    }
    impl Signer for Anyone {
        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, RustlsError> {
            Ok([SMALL_ORDER_KEY, [0; 32]].concat())
        }

        fn scheme(&self) -> SignatureScheme {
            SignatureScheme::ED25519
        }
    }

    let certificate = CertificateDer::from(certificate_of(&SMALL_ORDER_KEY));
    let certified = CertifiedKey::new(vec![certificate], Arc::new(Anyone));
    let config = ServerConfig::builder_with_provider(peer_provider())
        .with_protocol_versions(PEER_VERSIONS)
        .expect("versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    (config, derive_device_id_from_public_key(&SMALL_ORDER_KEY))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{HandlerRegistry, Session, SessionEvent};
    use tokio::sync::mpsc;
    use tokio_stream::StreamExt;
    use wire_mesh_kernel::wire::transport::PingFrame;
    use wire_mesh_kernel::wire::Frame;

    #[test]
    fn self_signed_p256_identity_derives_consistent_device_id() {
        let secret = [0x42u8; 32];
        let id1 = TlsIdentity::from_p256_secret(&secret).expect("id1");
        let id2 = TlsIdentity::from_p256_secret(&secret).expect("id2");
        assert_eq!(id1.cert_der, id2.cert_der);
        let pubkey = extract_spki_public_key_bytes(&id1.cert_der).expect("spki");
        assert_eq!(pubkey.len(), 65);
        assert_eq!(pubkey[0], 0x04);
        assert_eq!(
            id1.device_id().expect("dev"),
            derive_device_id_from_public_key(&pubkey)
        );
    }

    #[test]
    fn a_certificate_whose_key_no_identity_may_have_names_no_device() {
        let ed25519 = Ed25519SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes();
        let p256 = P256SigningKey::from_slice(&[7; 32]).expect("key");
        let point = p256.verifying_key().to_sec1_point(false);
        for usable in [&ed25519[..], point.as_bytes()] {
            assert_eq!(
                derive_peer_device_id(&certificate_of(usable)).expect("device"),
                derive_device_id_from_public_key(usable)
            );
        }

        let mut off_curve = point.as_bytes().to_vec();
        off_curve[64] ^= 1;
        let compressed = p256.verifying_key().to_sec1_point(true);
        for unusable in [
            &SMALL_ORDER_KEY[..],
            &off_curve[..],
            compressed.as_bytes(),
            &ed25519[..31],
            &[],
        ] {
            assert!(
                derive_peer_device_id(&certificate_of(unusable)).is_err(),
                "{unusable:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_ed25519_node_identity_is_the_device_each_side_of_mutual_tls_authenticates() {
        use wire_mesh_kernel::adapters::NodeIdentity;
        use wire_mesh_kernel::ports::Identity;

        let server_node = NodeIdentity::generate_ed25519();
        let client_node = NodeIdentity::generate_ed25519();
        let tls = |node: &NodeIdentity| {
            TlsIdentity::from_ed25519_secret(node.export_secret().as_slice()).expect("tls identity")
        };
        assert_eq!(
            tls(&server_node).device_id().expect("device id"),
            *server_node.device_id()
        );

        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = TlsTransport::new(tls(&server_node))
            .require_client_cert(true)
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");
        let dialled = TlsTransport::new(tls(&client_node))
            .with_expected_server_peer(Some(*server_node.device_id()))
            .connect(&guard.address())
            .await
            .expect("connect");
        let accepted = rx.recv().await.expect("accepted");
        assert_eq!(dialled.peer_device_id(), Some(*server_node.device_id()));
        assert_eq!(accepted.peer_device_id(), Some(*client_node.device_id()));

        let other = NodeIdentity::generate_ed25519();
        assert!(TlsTransport::new(tls(&client_node))
            .with_expected_server_peer(Some(*other.device_id()))
            .connect(&guard.address())
            .await
            .is_err());
    }

    #[test]
    fn an_ed25519_secret_of_another_length_is_refused() {
        for length in [0, 31, 33] {
            assert!(TlsIdentity::from_ed25519_secret(&vec![7; length]).is_err());
        }
    }

    #[tokio::test]
    async fn mutual_tls_authenticates_both_device_ids_and_delivers_frames() {
        let server_id = TlsIdentity::generate_p256();
        let client_id = TlsIdentity::generate_p256();
        let expected_server = server_id.device_id().expect("server id");
        let expected_client = client_id.device_id().expect("client id");

        let server = TlsTransport::new(server_id).require_client_cert(true);
        let client = TlsTransport::new(client_id).with_expected_server_peer(Some(expected_server));

        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = server
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");

        let client_conn = client.connect(&guard.address()).await.expect("connect");
        let mut server_conn = rx.recv().await.expect("accepted");
        assert_eq!(client_conn.peer_device_id(), Some(expected_server));
        assert_eq!(server_conn.peer_device_id(), Some(expected_client));

        client_conn
            .send(Frame::Ping(PingFrame))
            .await
            .expect("send");
        let mut server_stream = server_conn.receive().expect("receive");
        assert_eq!(server_stream.next().await, Some(Frame::Ping(PingFrame)));

        // Verify Session reads peer_device_id() from the mTLS connection.
        let (tx2, mut rx2) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard2 = server
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx2.send(conn);
                }),
            )
            .await
            .expect("listen2");
        let c2 = client.connect(&guard2.address()).await.expect("connect2");
        let s2 = rx2.recv().await.expect("accepted2");
        let (sa, mut ea) =
            Session::accept(c2, ["core/management".to_owned()], HandlerRegistry::new())
                .await
                .expect("session a");
        let (sb, _eb) = Session::accept(s2, ["core/management".to_owned()], HandlerRegistry::new())
            .await
            .expect("session b");
        assert_eq!(sa.peer_device_id(), Some(expected_server));
        assert_eq!(sb.peer_device_id(), Some(expected_client));
        assert!(matches!(
            ea.recv().await,
            Some(SessionEvent::HandshakeNegotiated { .. })
        ));
        sa.close().await.expect("close a");
        sb.close().await.expect("close b");
    }

    #[tokio::test]
    async fn a_client_that_never_finishes_the_handshake_is_disconnected() {
        use tokio::io::AsyncReadExt;

        let mut server = TlsTransport::new(TlsIdentity::generate_p256());
        server.accept_handshake_timeout = std::time::Duration::from_millis(50);
        let guard = server
            .listen("127.0.0.1:0", Arc::new(|_| {}))
            .await
            .expect("listen");
        let mut silent = TcpStream::connect(guard.address()).await.expect("connect");
        let mut buffer = [0u8; 1];
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(10), silent.read(&mut buffer))
                .await
                .expect("the server closes the connection");
        assert!(matches!(read, Ok(0) | Err(_)));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let _silent = TcpStream::connect(listener.local_addr().expect("address"))
            .await
            .expect("connect");
        let (socket, _) = listener.accept().await.expect("accept");
        let acceptor = server.authenticated_acceptor().expect("acceptor");
        assert!(acceptor.accept(socket).await.is_err());
    }

    #[tokio::test]
    async fn an_authenticated_stream_names_its_peer_and_exports_one_key_per_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = TlsTransport::new(TlsIdentity::generate_p256());
        let client = TlsTransport::new(TlsIdentity::generate_p256());
        let server_id = server.identity.device_id().expect("server id");
        let client_id = client.identity.device_id().expect("client id");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let acceptor = server.authenticated_acceptor().expect("acceptor");

        let mut keys = Vec::new();
        for _ in 0..2 {
            let (connected, accepted) =
                tokio::join!(client.connect_authenticated(address, server_id), async {
                    let (socket, _) = listener.accept().await.expect("accept");
                    acceptor.accept(socket).await
                });
            let (mut connected, mut accepted) =
                (connected.expect("connect"), accepted.expect("handshake"));
            assert_eq!(connected.peer_device_id(), server_id);
            assert_eq!(accepted.peer_device_id(), client_id);
            connected.write_all(b"hello").await.expect("write");
            connected.flush().await.expect("flush");
            let mut read = [0; 5];
            accepted.read_exact(&mut read).await.expect("read");
            assert_eq!(&read, b"hello");

            let key = connected.export_key(b"test", b"one").expect("key");
            assert_eq!(key, accepted.export_key(b"test", b"one").expect("key"));
            assert_ne!(key, connected.export_key(b"test", b"two").expect("key"));
            keys.push(key);
        }
        assert_ne!(keys[0], keys[1]);
    }

    #[tokio::test]
    async fn an_authenticated_stream_is_refused_to_a_peer_that_proves_no_identity() {
        let server = TlsTransport::new(TlsIdentity::generate_p256());
        let client = TlsTransport::new(TlsIdentity::generate_p256());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let acceptor = server.authenticated_acceptor().expect("acceptor");

        let (connected, _) = tokio::join!(
            client.connect_authenticated(address, DeviceId([0x99; 32])),
            async {
                let (socket, _) = listener.accept().await.expect("accept");
                acceptor.accept(socket).await
            }
        );
        assert!(connected.is_err(), "another key answered for the device-id");

        let anonymous = ClientConfig::builder_with_provider(Arc::clone(&client.provider))
            .with_protocol_versions(PEER_VERSIONS)
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinningServerVerifier {
                expected_peer: None,
                provider: Arc::clone(&client.provider),
            }))
            .with_no_client_auth();
        let name = ServerName::try_from("wire-mesh.invalid").expect("name");
        let (_connected, accepted) = tokio::join!(
            async {
                let socket = TcpStream::connect(address).await.expect("connect");
                TlsConnector::from(Arc::new(anonymous))
                    .connect(name, socket)
                    .await
            },
            async {
                let (socket, _) = listener.accept().await.expect("accept");
                acceptor.accept(socket).await
            }
        );
        assert!(
            accepted.is_err(),
            "a client without a certificate was accepted"
        );
    }

    /// Both ends of an attempt by `client` to connect to `server`.
    async fn handshake(
        client: &TlsTransport,
        server: &TlsTransport,
    ) -> (
        Result<AuthenticatedStream, CoreError>,
        Result<AuthenticatedStream, CoreError>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let acceptor = server.authenticated_acceptor().expect("acceptor");
        let server_id = server.identity.device_id().expect("server id");
        tokio::join!(client.connect_authenticated(address, server_id), async {
            let (socket, _) = listener.accept().await.expect("accept");
            acceptor.accept(socket).await
        })
    }

    /// Both ends of an attempt by `client` to connect to `server` without saying who that is.
    async fn unpinned_handshake(
        client: &TlsTransport,
        server: &TlsTransport,
    ) -> (
        Result<AuthenticatedStream, CoreError>,
        Result<AuthenticatedStream, CoreError>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let acceptor = server.authenticated_acceptor().expect("acceptor");
        tokio::join!(client.connect_unpinned(address), async {
            let (socket, _) = listener.accept().await.expect("accept");
            acceptor.accept(socket).await
        })
    }

    #[tokio::test]
    async fn no_connection_resumes_an_earlier_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = TlsTransport::new(TlsIdentity::generate_p256());
        let client = TlsTransport::new(TlsIdentity::generate_p256());
        for (server_resumes, client_resumes) in [(true, true), (true, false), (false, true)] {
            let mut accepting = server.server_config(ClientAuth::Required).expect("server");
            if server_resumes {
                accepting.session_storage = rustls::server::ServerSessionMemoryCache::new(8);
                accepting.send_tls13_tickets = 2;
            }
            let mut dialling = client.client_config(None).expect("client");
            if client_resumes {
                dialling.resumption = Resumption::in_memory_sessions(8);
            }
            let acceptor = TlsAcceptor::from(Arc::new(accepting));
            let connector = TlsConnector::from(Arc::new(dialling));
            let mut last = None;
            for _ in 0..2 {
                let (near, far) = tokio::io::duplex(64 * 1024);
                let name = ServerName::try_from("wire-mesh.invalid").expect("name");
                let (dialled, accepted) =
                    tokio::join!(connector.connect(name, near), acceptor.accept(far));
                let (mut dialled, mut accepted) =
                    (dialled.expect("connect"), accepted.expect("accept"));
                // A server sends its tickets ahead of its first data.
                accepted.write_all(b"x").await.expect("write");
                accepted.flush().await.expect("flush");
                dialled.read_u8().await.expect("read");
                last = dialled.get_ref().1.handshake_kind();
            }
            // Only two ends that are both made to resume do, which shows that this would see it.
            let expected = if server_resumes && client_resumes {
                rustls::HandshakeKind::Resumed
            } else {
                rustls::HandshakeKind::Full
            };
            assert_eq!(last, Some(expected));
        }
    }

    #[tokio::test]
    async fn an_unpinned_dial_gives_the_caller_the_certificate_the_peer_proved() {
        let client = TlsTransport::new(TlsIdentity::generate_p256());
        for server in [TlsIdentity::generate_p256(), TlsIdentity::generate_p256()] {
            let server = TlsTransport::new(server);
            let (connected, accepted) = unpinned_handshake(&client, &server).await;
            for (end, peer) in [
                (connected.expect("connect"), &server),
                (accepted.expect("accept"), &client),
            ] {
                assert_eq!(end.peer_certificate(), peer.identity.cert_der);
                assert_eq!(
                    end.peer_device_id(),
                    peer.identity.device_id().expect("device id")
                );
                let group = end.stream.get_ref().1.negotiated_key_exchange_group();
                assert_eq!(
                    group.expect("a key exchange").name(),
                    rustls::NamedGroup::X25519MLKEM768
                );
            }
        }
    }

    #[tokio::test]
    async fn an_unpinned_dial_is_refused_by_and_to_a_peer_with_only_classical_key_exchange() {
        let hybrid = || TlsTransport::new(TlsIdentity::generate_p256());
        // Two classical peers do reach each other, so a refusal below is for the key exchange.
        let (connected, accepted) =
            unpinned_handshake(&TlsTransport::classical(), &TlsTransport::classical()).await;
        assert!(connected.is_ok() && accepted.is_ok());
        for (client, server) in [
            (hybrid(), TlsTransport::classical()),
            (TlsTransport::classical(), hybrid()),
        ] {
            let (connected, accepted) = unpinned_handshake(&client, &server).await;
            assert!(connected.is_err() && accepted.is_err());
        }
    }

    #[tokio::test]
    async fn an_unpinned_dial_refuses_a_certificate_whose_key_the_peer_does_not_hold() {
        let client = TlsTransport::new(TlsIdentity::generate_p256());
        let (holder, other) = (TlsIdentity::generate_p256(), TlsIdentity::generate_p256());
        for (presented, refused) in [(&holder, false), (&other, true)] {
            let provider = peer_provider();
            let config = ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(PEER_VERSIONS)
                .expect("versions")
                .with_client_cert_verifier(Arc::new(PeerAuthClientVerifier {
                    clients: ClientAuth::Required,
                    provider,
                }))
                .with_cert_resolver(presenting(presented, &holder));
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let (connected, _) = tokio::join!(client.connect_unpinned(address), async {
                let (socket, _) = listener.accept().await.expect("accept");
                acceptor.accept(socket).await
            });
            assert_eq!(connected.is_err(), refused);
        }
    }

    #[tokio::test]
    async fn an_authenticated_stream_is_refused_to_a_client_with_the_certificate_of_somebody_else()
    {
        let (client, other) = (TlsIdentity::generate_p256(), TlsIdentity::generate_p256());
        let device = client.device_id().expect("device id");
        for (shown, accepted) in [(&client, true), (&other, false)] {
            let connector = TlsConnector::from(Arc::new(client_presenting(shown, &client)));
            let server = TlsTransport::new(TlsIdentity::generate_p256());
            let acceptor = server.authenticated_acceptor().expect("acceptor");
            let (near, far) = tokio::io::duplex(64 * 1024);
            let name = ServerName::try_from("wire-mesh.invalid").expect("name");
            let (_dialled, stream) =
                tokio::join!(connector.connect(name, near), acceptor.accept(far));
            assert_eq!(
                stream.ok().map(|stream| stream.peer_device_id()),
                accepted.then_some(device)
            );
        }
    }

    #[tokio::test]
    async fn no_listener_accepts_a_client_with_the_certificate_of_somebody_else() {
        use tokio::io::AsyncReadExt;

        let (client, other) = (TlsIdentity::generate_p256(), TlsIdentity::generate_p256());
        let device = client.device_id().expect("device id");
        for (shown, accepted) in [(&client, true), (&other, false)] {
            let connector = TlsConnector::from(Arc::new(client_presenting(shown, &client)));
            for required in [true, false] {
                let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
                let guard = TlsTransport::new(TlsIdentity::generate_p256())
                    .require_client_cert(required)
                    .listen(
                        "127.0.0.1:0",
                        Arc::new(move |connection| {
                            let _ = tx.send(connection);
                        }),
                    )
                    .await
                    .expect("listen");
                let socket = TcpStream::connect(guard.address()).await.expect("dial");
                let name = ServerName::try_from("wire-mesh.invalid").expect("name");
                // A client is done before the server has checked what it presented.
                let mut stream = connector.connect(name, socket).await.expect("connect");
                let named = tokio::select! {
                    connection = rx.recv() => connection.expect("listening").peer_device_id(),
                    ended = stream.read_u8() => {
                        assert!(ended.is_err(), "the listener sent {ended:?}");
                        None
                    }
                };
                assert_eq!(named, accepted.then_some(device), "required: {required}");
                assert!(rx.try_recv().is_err());
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_proves_a_key_anyone_can_sign_with_is_refused() {
        let client = TlsTransport::new(TlsIdentity::generate_p256());
        for pinned in [true, false] {
            let (config, device) = small_order_server();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let (near, far) = tokio::io::duplex(64 * 1024);
            let expected = pinned.then_some(device);
            let (connected, _) =
                tokio::join!(client.handshake_over(near, expected), acceptor.accept(far));
            let refused = connected.expect_err("connected").to_string();
            assert!(refused.contains("small-order"), "{refused}");
        }
    }

    #[tokio::test]
    async fn a_peer_with_only_classical_key_exchange_is_refused_at_either_end() {
        let hybrid = || TlsTransport::new(TlsIdentity::generate_p256());
        // Two classical peers do reach each other, so a refusal below is for the key exchange.
        assert!(
            handshake(&TlsTransport::classical(), &TlsTransport::classical())
                .await
                .0
                .is_ok()
        );

        let (connected, accepted) = handshake(&hybrid(), &hybrid()).await;
        for end in [connected.expect("connect"), accepted.expect("accept")] {
            let group = end.stream.get_ref().1.negotiated_key_exchange_group();
            assert_eq!(
                group.expect("a key exchange").name(),
                rustls::NamedGroup::X25519MLKEM768
            );
        }
        assert!(handshake(&TlsTransport::classical(), &hybrid())
            .await
            .1
            .is_err());
        assert!(handshake(&hybrid(), &TlsTransport::classical())
            .await
            .0
            .is_err());
    }

    #[tokio::test]
    async fn an_authenticated_stream_runs_only_on_an_aead_both_ends_offer() {
        let offering =
            |aeads: &[PeerAead]| TlsTransport::new(TlsIdentity::generate_p256()).with_aeads(aeads);
        for aead in PeerAead::ALL {
            let (connected, accepted) =
                handshake(&offering(&[aead]), &offering(&PeerAead::ALL)).await;
            assert_eq!(connected.expect("connect").aead(), aead);
            assert_eq!(accepted.expect("accept").aead(), aead);
        }
        let [one, other] = PeerAead::ALL;
        let (connected, accepted) = handshake(&offering(&[one]), &offering(&[other])).await;
        assert!(connected.is_err() && accepted.is_err());
    }

    #[tokio::test]
    async fn mismatched_expected_server_peer_is_rejected() {
        let server_id = TlsIdentity::generate_p256();
        let client_id = TlsIdentity::generate_p256();
        let wrong_peer = DeviceId([0x99u8; 32]);

        let server = TlsTransport::new(server_id);
        let client = TlsTransport::new(client_id).with_expected_server_peer(Some(wrong_peer));

        let guard = server
            .listen("127.0.0.1:0", Arc::new(|_| {}))
            .await
            .expect("listen");
        let err = client.connect(&guard.address()).await.err();
        assert!(err.is_some(), "mismatched peer device-id must fail");
    }

    #[tokio::test]
    async fn the_guard_reports_its_listener_stopped_only_once_it_is() {
        let guard =
            TlsTransport::new(TlsIdentity::from_p256_secret(&[0x42u8; 32]).expect("identity"))
                .listen("127.0.0.1:0", std::sync::Arc::new(|_| {}))
                .await
                .expect("listen");
        let mut stopped = guard.stopped();
        let running = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(running, &mut stopped).await.is_err());
        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(10), stopped)
            .await
            .expect("told");
    }
}
