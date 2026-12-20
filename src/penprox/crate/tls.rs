use crate::sdk::*;
use std::{collections::HashMap, io::{ErrorKind, Read, Write}, sync::Arc};
use async_trait::async_trait;
use pyo3::{Borrowed, FromPyObject, PyErr, exceptions::PyValueError, prelude::*, types::PyAny};
use rustls::{ClientConfig, ClientConnection, Connection as TLSConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig, ServerConnection, SignatureScheme, pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime}};
use rustls::client::{WebPkiServerVerifier, danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier}};
use rustls::server::{NoClientAuth, WebPkiClientVerifier, danger::ClientCertVerifier};
use tokio::{sync::{OwnedMutexGuard, mpsc::{Receiver, Sender, channel}}, task::JoinSet};

/// A universally compatible list of public key encryption schemes
pub const CRYPTOGRAPHY_PRIVATE_KEY_CLASSES: [(&str, &str); 3] = [
    ("rsa", "RSAPrivateKey"),
    ("ec", "EllipticCurvePrivateKey"),
    ("ed25519", "Ed25519PrivateKey")
];

/// An X.509 certificate chain
#[derive(Clone, Debug)]
pub struct X509(pub Vec<CertificateDer<'static>>);

impl<'a, 'py> FromPyObject<'a, 'py> for X509 {
    type Error = PyErr;
    fn extract(object: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        let py = object.py();
        let certificate = py.import("cryptography.x509")?.getattr("Certificate")?;
        if object.is_instance(&certificate)? {
            return Ok(Self(vec![extract_certificate(&object)?]));
        }
        let chain = object
            .try_iter()
            .map_err(|_| PyValueError::new_err("Expected a cryptography.x509.Certificate or an iterable of them"))?
            .map(|item| extract_certificate(&item?))
            .collect::<PyResult<Vec<_>>>()?;
        if chain.is_empty() {
            return Err(PyValueError::new_err("Certificate chain is empty"));
        }
        Ok(Self(chain))
    }
}

/// Python `cryptography.x509.Certificate` to rust `CertificateDer`.
fn extract_certificate(object: &Bound<'_, PyAny>) -> PyResult<CertificateDer<'static>> {
    let py = object.py();
    let certificate = py.import("cryptography.x509")?.getattr("Certificate")?;
    if !object.is_instance(&certificate)? {
        return Err(PyValueError::new_err("Expected a cryptography.x509.Certificate"));
    }
    let der_encoding = py.import("cryptography.hazmat.primitives.serialization")?.getattr("Encoding")?.getattr("DER")?;
    let der = object.call_method1("public_bytes", (der_encoding,))?.extract::<Vec<u8>>()?;
    Ok(CertificateDer::from(der))
}

/// A DER private key of type `CRYPTOGRAPHY_PRIVATE_KEY_CLASSES`.
#[derive(Debug)]
pub struct PrivateKey(pub PrivateKeyDer<'static>);

impl<'a, 'py> FromPyObject<'a, 'py> for PrivateKey {
    type Error = PyErr;
    fn extract(object: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        Ok(Self(extract_key(&object)?))
    }
}

/// Python `cryptography.hazmat.primitives.asymmetric` private key to rust PKCS#8 PrivateDer.
fn extract_key(object: &Bound<'_, PyAny>) -> PyResult<PrivateKeyDer<'static>> {
    let py = object.py();
    let mut is_private_key = false;
    for (module, name) in CRYPTOGRAPHY_PRIVATE_KEY_CLASSES {
        let module = format!("cryptography.hazmat.primitives.asymmetric.{module}");
        if object.is_instance(&py.import(&module)?.getattr(name)?)? {
            is_private_key = true;
            break;
        }
    }
    if !is_private_key {
        return Err(PyValueError::new_err(
            "Expected a cryptography private key (RSA, ECDSA or Ed25519)"
        ));
    }
    let serialization = py.import("cryptography.hazmat.primitives.serialization")?;
    let encoding = serialization.getattr("Encoding")?.getattr("DER")?;
    let format = serialization.getattr("PrivateFormat")?.getattr("PKCS8")?;
    let no_encryption = serialization.getattr("NoEncryption")?.call0()?;
    let der = object
        .call_method1("private_bytes", (encoding, format, no_encryption))?
        .extract::<Vec<u8>>()?;
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
}

/// `From` for foreign type
fn root_store(certificates: Vec<CertificateDer<'static>>) -> Result<RootCertStore, webpki::Error> {
    let mut roots = Vec::with_capacity(certificates.len());
    // Do not use iterator (deep dark lifetime problems)
    for certificate in certificates {
        roots.push(webpki::anchor_from_trusted_cert(&certificate)?.to_owned());
    }
    Ok(RootCertStore { roots })
}

/// `Default` for foreign type
fn default_root_store() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec()
    }
}

/// Custom `ServerCertVerifier` that wraps `WebPkiServerVerifier` with static SAN check
#[derive(Debug)]
struct StaticServerNameVerifier {
    inner: Arc<WebPkiServerVerifier>,
    server_name: ServerName<'static>
}

impl ServerCertVerifier for StaticServerNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime
    ) -> Result<ServerCertVerified, RustlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.server_name,
            ocsp_response,
            now
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// TLS server node with one cipher upstream and one plaintext downstream.
#[derive(Debug)]
pub struct TLSServerNode {
    cipher: NodeUpstreamEndToken,
    clear: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    config: Arc<ServerConfig>
}

impl TLSServerNode {
    #[allow(clippy::new_ret_no_self)]
    /// Build a TLS server with given identity.
    /// 
    /// When `trusted` is given, builds a mTLS server that verifies client certs against the provided root certs.
    pub fn new(identity: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), trusted: Option<Vec<CertificateDer<'static>>>) -> Result<NodeToken, String> {
        let client_verifier: Arc<dyn ClientCertVerifier> = match trusted {
            Some(trusted) => WebPkiClientVerifier::builder(Arc::new(
                root_store(trusted).map_err(|error| format!("Invalid trusted certificate: {error}"))?
            ))
                .build()
                .map_err(|error| format!("Invalid client certificate verifier: {error}"))?,
            None => Arc::new(NoClientAuth)
        };
        let config = ServerConfig::builder()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(identity.0, identity.1)
            .map_err(|error| format!("Invalid certificate or private key: {error}"))?;
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let cipher = NodeUpstreamEndToken::new();
        let clear = NodeDownstreamEndToken::new();
        Ok(NodeToken::new(
            Box::new(Self {
                cipher: cipher.clone(),
                clear: clear.clone(),
                signal_receiver,
                config: Arc::new(config)
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![cipher]),
            NodeDownstreamInterface::new(vec![clear])
        ))
    }
}

/// TLS client node, has one upstream (clear) and one downstream (cipher).
#[derive(Debug)]
pub struct TLSClientNode {
    clear: NodeUpstreamEndToken,
    cipher: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    config: Arc<ClientConfig>
}

impl TLSClientNode {
    #[allow(clippy::new_ret_no_self)]
    /// Build a TLS client.
    /// 
    /// When `identity` is given, the client may establish mTLS connections.
    /// 
    /// When `trusted` is given, it replaces the regular `web_pki` root certs.
    /// 
    /// When `static_server_san` is given, the server certificate is verified
    /// against this static name instead of the connection's network location.
    pub fn new(identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>, trusted: Option<Vec<CertificateDer<'static>>>, static_server_san: Option<String>) -> Result<NodeToken, String> {
        let roots = match trusted {
            Some(trusted) => root_store(trusted).map_err(|error| format!("Invalid trusted certificate: {error}"))?,
            None => default_root_store()
        };
        let builder = match static_server_san {
            Some(san) => {
                let server_name = ServerName::try_from(san)
                    .map_err(|_| "Invalid static server SAN".to_string())?;
                let verifier = WebPkiServerVerifier::builder(Arc::new(roots))
                    .build()
                    .map_err(|error| format!("Invalid server certificate verifier: {error}"))?;
                ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(StaticServerNameVerifier {
                        inner: verifier,
                        server_name
                    }))
            },
            None => ClientConfig::builder().with_root_certificates(roots)
        };
        let config = match identity {
            Some(identity) => builder
                .with_client_auth_cert(identity.0, identity.1)
                .map_err(|error| format!("Invalid certificate or private key: {error}"))?,
            None => builder.with_no_client_auth(),
        };
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let clear = NodeUpstreamEndToken::new();
        let cipher = NodeDownstreamEndToken::new();
        Ok(NodeToken::new(
            Box::new(Self {
                clear: clear.clone(),
                cipher: cipher.clone(),
                signal_receiver,
                config: Arc::new(config)
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![clear]),
            NodeDownstreamInterface::new(vec![cipher])
        ))
    }
}

/// Build a TLS node. `is_server` or client.
///
/// `identity` is required for server but not the client. A client may optionally
/// provide identity to participate in mTLS connections.
///
/// In a client, `trusted` replaces the `web_pki` regular root certs. 
/// In a server, `trusted`, when given, enforces mTLS connection against 
/// the given root certs.
#[pyfunction]
#[pyo3(name = "TLSNode", signature = (is_server=false, identity=None, trusted=None, static_server_san=None))]
pub(crate) fn tls_node(
    is_server: bool,
    identity: Option<(X509, PrivateKey)>,
    trusted: Option<X509>,
    static_server_san: Option<String>
) -> PyResult<NodeToken> {
    let trusted = trusted.map(|chain| chain.0);
    if is_server {
        let Some(identity) = identity else {
            return Err(PyValueError::new_err("TLS server requires a certificate chain"));
        };
        TLSServerNode::new((identity.0.0, identity.1.0), trusted).map_err(PyValueError::new_err)
    } else {
        TLSClientNode::new(
            identity.map(|identity| (identity.0.0, identity.1.0)),
            trusted,
            static_server_san
        ).map_err(PyValueError::new_err)
    }
}

#[async_trait]
impl Node for TLSServerNode {
    #[tracing::instrument(name="TLSServerNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let cipher_sender = self.cipher.sender().map_err(GraphError::from)?;
        let cipher_receiver = self.cipher.receiver().map_err(GraphError::from)?;
        let clear_sender = self.clear.sender().map_err(GraphError::from)?;
        let clear_receiver = self.clear.receiver().map_err(GraphError::from)?;
        tls_run::<Downward>(
            cipher_sender,
            cipher_receiver,
            clear_sender,
            clear_receiver,
            &mut self.signal_receiver,
            TLSMode::Server(self.config.clone())
        ).await
    }
}

#[async_trait]
impl Node for TLSClientNode {
    #[tracing::instrument(name="TLSClientNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let clear_sender = self.clear.sender().map_err(GraphError::from)?;
        let clear_receiver = self.clear.receiver().map_err(GraphError::from)?;
        let cipher_sender = self.cipher.sender().map_err(GraphError::from)?;
        let cipher_receiver = self.cipher.receiver().map_err(GraphError::from)?;
        tls_run::<Upward>(
            cipher_sender,
            cipher_receiver,
            clear_sender,
            clear_receiver,
            &mut self.signal_receiver,
            TLSMode::Client(self.config.clone())
        ).await
    }
}

/// `ClientConfig` or `ServerConfig`
#[derive(Clone, Debug)]
enum TLSMode {
    Server(Arc<ServerConfig>),
    Client(Arc<ClientConfig>)
}

/// Shared runtime for both TLS server and client.
///
/// Downward `D` is server (decrypting).
#[allow(clippy::mutable_key_type)]
#[tracing::instrument(name="tls_run", skip_all)]
async fn tls_run<D: Direction>(
    cipher_sender: Sender<D::BackwardPacket>,
    mut cipher_receiver: OwnedMutexGuard<Receiver<D::ForwardPacket>>,
    clear_sender: Sender<D::ForwardPacket>,
    mut clear_receiver: OwnedMutexGuard<Receiver<D::BackwardPacket>>,
    signal_receiver: &mut Receiver<Signal>,
    mode: TLSMode
) -> Result<Option<Signal>, GraphError> {
    signal_receiver.clear();
    let trigger_is_cipher = matches!(&mode, TLSMode::Server(_));
    #[allow(clippy::type_complexity)]
    let mut dispatch: HashMap<ConnectionToken, (Sender<D::ForwardPacket>, Sender<D::BackwardPacket>)> = HashMap::new();
    // Use two connections (two buffers) for upstream & downstream to avoid deadlock
    //
    // They share the same address.
    let mut handlers: JoinSet<(ConnectionToken, ConnectionToken, Option<Signal>)> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            signal = signal_receiver.recv() => match signal {
                Some(Signal::SIGTERM) => return Ok(None),
                None => {
                    tracing::error!("Signal receiver is closed");
                    return Err(GraphError::Disconnected)
                },
                _ => continue
            },
            handler = handlers.join_next(), if !handlers.is_empty() => match handler {
                None => unreachable!("Awaiting non-empty join set that is empty"),
                Some(Err(error)) => {
                    tracing::warn!("TLS handler task failed: {error}");
                    continue;
                }
                Some(Ok((cipher, clear, signal))) => {
                    dispatch.remove(&cipher);
                    dispatch.remove(&clear);
                    if let Some(signal) = signal {
                        tracing::warn!("TLS handler returned signal {:?}, propagating", signal);
                        return Ok(Some(signal));
                    }
                    continue;
                }
            },
            packet = cipher_receiver.recv() => match packet {
                Some(packet) if packet.is_syn() && trigger_is_cipher => {
                    if !matches!(packet.connection().transport(), Transport::TCP) {
                        tracing::debug!("TLS is only supported over TCP");
                        cipher_sender.send(D::BackwardPacket::new_fin(packet.connection().clone())).await?;
                        continue;
                    }
                    let cipher = packet.connection().clone();
                    let clear = cipher.clone_new();
                    let (cipher_dispatch, cipher_handler) = channel(CONNECTION_BUFFER_SIZE);
                    let (clear_dispatch, clear_handler) = channel(CONNECTION_BUFFER_SIZE);
                    dispatch.insert(cipher.clone(), (cipher_dispatch.clone(), clear_dispatch.clone()));
                    dispatch.insert(clear.clone(), (cipher_dispatch, clear_dispatch));
                    handlers.spawn(tls_handler::<D>(
                        cipher,
                        clear,
                        cipher_handler,
                        clear_handler,
                        cipher_sender.clone(),
                        clear_sender.clone(),
                        mode.clone()
                    ));
                },
                Some(packet) if packet.is_syn() => {
                    tracing::debug!("Received invalid SYN packet");
                    cipher_sender.send(D::BackwardPacket::new_fin(packet.connection().clone())).await?;
                },
                Some(packet) => {
                    match dispatch.get(packet.connection()) {
                        Some((sender, _)) => { let _ = sender.send(packet).await; },
                        None if !packet.is_fin() => {
                            tracing::debug!("Received packet that does not belong");
                            cipher_sender.send(D::BackwardPacket::new_fin(packet.connection().clone())).await?;
                        },
                        None => continue
                    }
                },
                None => return Ok(None)
            },
            packet = clear_receiver.recv() => match packet {
                Some(packet) if packet.is_syn() && !trigger_is_cipher => {
                    if !matches!(packet.connection().transport(), Transport::TCP) {
                        tracing::debug!("TLS is only supported over TCP");
                        clear_sender.send(D::ForwardPacket::new_fin(packet.connection().clone())).await?;
                        continue;
                    }
                    let clear = packet.connection().clone();
                    let cipher = clear.clone_new();
                    let (cipher_dispatch, cipher_handler) = channel(CONNECTION_BUFFER_SIZE);
                    let (clear_dispatch, clear_handler) = channel(CONNECTION_BUFFER_SIZE);
                    dispatch.insert(cipher.clone(), (cipher_dispatch.clone(), clear_dispatch.clone()));
                    dispatch.insert(clear.clone(), (cipher_dispatch, clear_dispatch));
                    handlers.spawn(tls_handler::<D>(
                        cipher,
                        clear,
                        cipher_handler,
                        clear_handler,
                        cipher_sender.clone(),
                        clear_sender.clone(),
                        mode.clone()
                    ));
                },
                Some(packet) if packet.is_syn() => {
                    tracing::debug!("Received invalid SYN packet");
                    clear_sender.send(D::ForwardPacket::new_fin(packet.connection().clone())).await?;
                },
                Some(packet) => {
                    match dispatch.get(packet.connection()) {
                        Some((_, sender)) => { let _ = sender.send(packet).await; },
                        None if !packet.is_fin() => {
                            tracing::debug!("Received packet that does not belong");
                            clear_sender.send(D::ForwardPacket::new_fin(packet.connection().clone())).await?;
                        },
                        None => continue
                    }
                },
                None => return Ok(None)
            }
        }
    }
}

/// Util: Close the one / two (established) side connections with catch `Signal` failure
async fn tls_close<D: Direction>(
    cipher: ConnectionToken,
    clear: ConnectionToken,
    cipher_sender: &Sender<D::BackwardPacket>,
    clear_sender: &Sender<D::ForwardPacket>,
    established: bool
) -> Option<Signal> {
    if cipher_sender.send(D::BackwardPacket::new_fin(cipher)).await.is_err() {
        return Some(Signal::SIGTERM);
    }
    if established && clear_sender.send(D::ForwardPacket::new_fin(clear)).await.is_err() {
        return Some(Signal::SIGTERM);
    }
    None
}

/// A rustls connection bundled with some missing buffers, and a simple interface.
///
/// Flush on write is necessary due to how rustls works. Follows the usual direction convention.
struct TLSStream {
    connection: TLSConnection,
    /// Ciphertext in
    cipher_buffer: Vec<u8>
}

impl TLSStream {
    fn new(mut connection: TLSConnection) -> Self {
        // A buffer large enough.
        //
        // Because we flush on write, this is only to buffer plaintext
        // during hanshake.
        connection.set_buffer_limit(Some(CONNECTION_BUFFER_SIZE * PACKET_DATA_SIZE));
        Self {
            connection,
            cipher_buffer: Vec::new()
        }
    }

    fn is_handshaking(&self) -> bool {
        self.connection.is_handshaking()
    }

    fn send_close_notify(&mut self) {
        self.connection.send_close_notify();
    }

    /// Push to cipher buffer.
    fn push_cipher(&mut self, data: &[u8]) {
        self.cipher_buffer.extend_from_slice(data);
    }

    /// Push to plaintext buffer.
    /// 
    /// Fails when buffer is full. However, the buffer is large enough that
    /// this should not happen if connection buffer rules are followed.
    fn push_plaintext(&mut self, data: &[u8]) -> Result<(), ()> {
        self.connection.writer().write_all(data).map_err(|error| {
            tracing::debug!("TLS write failed: {error}");
        })
    }

    /// Flush cipher out (rustls to sender) and cipher in (buffer to rustls).
    async fn flush_cipher<D: Direction>(
        &mut self,
        cipher_sender: &Sender<D::BackwardPacket>,
        cipher: &ConnectionToken
    ) -> Result<(), Option<Signal>> {
        let mut tls_buffer = [0u8; PACKET_DATA_SIZE];
        loop {
            while self.connection.wants_write() {
                let Ok(count) = self.connection.write_tls(&mut &mut tls_buffer[..]) else {
                    tracing::warn!("TLS write failed");
                    return Err(None);
                };
                if count == 0 { // EOF
                    return Err(None);
                }
                if cipher_sender.send(D::BackwardPacket::new_data(cipher.clone(), tls_buffer[..count].to_vec().into_boxed_slice()).await).await.is_err() {
                    return Err(Some(Signal::SIGTERM));
                }
            }
            if self.cipher_buffer.is_empty() || !self.connection.wants_read() {
                return Ok(());
            }
            let Ok(count) = self.connection.read_tls(&mut self.cipher_buffer.as_slice()) else {
                tracing::debug!("TLS read failed");
                return Err(None);
            };
            if count == 0 { // close_notify
                return Err(None);
            }
            self.cipher_buffer.drain(..count);
            if let Err(error) = self.connection.process_new_packets() {
                tracing::debug!("TLS processing failed: {error}");
                return Err(None);
            }
        }
    }

    /// Flush plaintext out (send).
    ///
    /// Plaintext in is directly written into rustls in initial push.
    async fn flush_plaintext<D: Direction>(
        &mut self,
        clear_sender: &Sender<D::ForwardPacket>,
        clear: &ConnectionToken
    ) -> Result<(), Option<Signal>> {
        let mut plain_buffer = [0u8; PACKET_DATA_SIZE];
        loop {
            let data = {
                let mut reader = self.connection.reader();
                match reader.read(&mut plain_buffer) {
                    Ok(0) => return Ok(()),
                    Ok(count) => plain_buffer[..count].to_vec().into_boxed_slice(),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                    Err(_) => {
                        tracing::debug!("TLS plaintext read failed");
                        return Err(None);
                    }
                }
            };
            if clear_sender.send(D::ForwardPacket::new_data(clear.clone(), data).await).await.is_err() {
                return Err(Some(Signal::SIGTERM));
            }
        }
    }

    /// Full flush.
    async fn flush<D: Direction>(
        &mut self,
        cipher_sender: &Sender<D::BackwardPacket>,
        clear_sender: &Sender<D::ForwardPacket>,
        cipher: &ConnectionToken,
        clear: &ConnectionToken
    ) -> Result<(), Option<Signal>> {
        loop { // rustls needs a clear out buffer so alternating loop is necessary
            self.flush_cipher::<D>(cipher_sender, cipher).await?;
            self.flush_plaintext::<D>(clear_sender, clear).await?;
            if self.cipher_buffer.is_empty() || !self.connection.wants_read() {
                return Ok(());
            }
        }
    }
}

/// Takes over control until handshake is finished.
#[tracing::instrument(name="tls_handshake", skip_all)]
async fn tls_handshake<D: Direction>(
    cipher: ConnectionToken,
    clear: ConnectionToken,
    cipher_receiver: &mut Receiver<D::ForwardPacket>,
    clear_receiver: &mut Receiver<D::BackwardPacket>,
    cipher_sender: &Sender<D::BackwardPacket>,
    clear_sender: &Sender<D::ForwardPacket>,
    mode: TLSMode
) -> Result<TLSStream, Option<Signal>> {
    let is_client = matches!(&mode, TLSMode::Client(_));
    let mut established = false;
    let connection_tls = match &mode {
        TLSMode::Server(config) => match ServerConnection::new(config.clone()) {
            Ok(tls) => TLSConnection::Server(tls),
            Err(error) => {
                tracing::debug!("Cannot create TLS connection: {error}");
                if cipher_sender.send(D::BackwardPacket::new_fin(cipher)).await.is_err() {
                    return Err(Some(Signal::SIGTERM));
                }
                return Err(None);
            }
        },
        TLSMode::Client(config) => {
            let server_name = match cipher.host() {
                Host::Domain(domain) => ServerName::try_from(domain).ok(),
                Host::IpAddr(ip_addr) => Some(ServerName::from(ip_addr))
            };
            let Some(server_name) = server_name else {
                tracing::debug!("Cannot derive TLS server name");
                return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await);
            };
            match ClientConnection::new(config.clone(), server_name) {
                Ok(tls) => TLSConnection::Client(tls),
                Err(error) => {
                    tracing::debug!("Cannot create TLS connection: {error}");
                    return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await);
                }
            }
        }
    };
    let mut tls = TLSStream::new(connection_tls);
    // Hold permits for backpressure
    let mut queue: Vec<D::BackwardPacket> = Vec::new();
    if is_client {
        if cipher_sender.send(D::BackwardPacket::new_syn(cipher.clone())).await.is_err() {
            return Err(Some(Signal::SIGTERM));
        }
        established = true;
        match tls.flush_cipher::<D>(cipher_sender, &cipher).await {
            Ok(()) => {}
            Err(Some(signal)) => return Err(Some(signal)),
            Err(None) => return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await)
        }
    }
    loop {
        tokio::select! {
            biased;
            packet = cipher_receiver.recv() => {
                let Some(packet) = packet else {
                    return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await);
                };
                let detached: DetachedPacket = packet.into();
                match detached {
                    DetachedPacket::Data(attached) => {
                        tls.push_cipher(&attached.data);
                        match tls.flush_cipher::<D>(cipher_sender, &cipher).await {
                            Ok(()) => {}
                            Err(Some(signal)) => return Err(Some(signal)),
                            Err(None) => return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await)
                        }
                        if !tls.is_handshaking() {
                            break;
                        }
                    },
                    DetachedPacket::FIN(_) => return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await),
                    DetachedPacket::SYN(_) => {
                        tracing::debug!("Received invalid SYN packet");
                        if cipher_sender.send(D::BackwardPacket::new_fin(cipher)).await.is_err() {
                            return Err(Some(Signal::SIGTERM));
                        }
                        return Err(None);
                    }
                }
            },
            packet = clear_receiver.recv() => {
                let Some(mut packet) = packet else {
                    return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await);
                };
                if packet.is_syn() {
                    if clear_sender.send(D::ForwardPacket::new_fin(clear)).await.is_err() {
                        return Err(Some(Signal::SIGTERM));
                    }
                    return Err(None);
                } else if packet.is_fin() {
                    return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await);
                } else {
                    // Keep emptied packets attached to backpressure
                    let data = std::mem::replace(packet.data_mut().expect("Clear data packet has data"), Vec::new().into_boxed_slice());
                    if tls.push_plaintext(&data).is_err() {
                        return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await);
                    }
                    queue.push(packet);
                }
            }
        }
    }
    tracing::debug!("Established TLS connection");
    if !is_client {
        if clear_sender.send(D::ForwardPacket::new_syn(clear.clone())).await.is_err() {
            return Err(Some(Signal::SIGTERM));
        }
        established = true;
    }
    match tls.flush::<D>(cipher_sender, clear_sender, &cipher, &clear).await {
        Ok(()) => {}
        Err(Some(signal)) => return Err(Some(signal)),
        Err(None) => return Err(tls_close::<D>(cipher, clear, cipher_sender, clear_sender, established).await)
    }
    queue.clear();
    Ok(tls)
}

/// Actual handler of the TLS connection. Handshake + forward loop.
#[tracing::instrument(name="tls_handler", skip_all)]
async fn tls_handler<D: Direction>(
    cipher: ConnectionToken,
    clear: ConnectionToken,
    mut cipher_receiver: Receiver<D::ForwardPacket>,
    mut clear_receiver: Receiver<D::BackwardPacket>,
    cipher_sender: Sender<D::BackwardPacket>,
    clear_sender: Sender<D::ForwardPacket>,
    mode: TLSMode
) -> (ConnectionToken, ConnectionToken, Option<Signal>) {
    let mut tls = match tls_handshake::<D>(cipher.clone(), clear.clone(), &mut cipher_receiver, &mut clear_receiver, &cipher_sender, &clear_sender, mode).await {
        Ok(tls) => tls,
        Err(signal) => return (cipher, clear, signal)
    };
    // Established: relay transparently.
    loop {
        tokio::select! {
            biased;
            packet = cipher_receiver.recv() => {
                let Some(packet) = packet else {
                    return (cipher.clone(), clear.clone(), tls_close::<D>(cipher, clear, &cipher_sender, &clear_sender, true).await);
                };
                let detached: DetachedPacket = packet.into();
                match detached {
                    DetachedPacket::Data(attached) => {
                        tls.push_cipher(&attached.data);
                        match tls.flush::<D>(&cipher_sender, &clear_sender, &cipher, &clear).await {
                            Ok(()) => {}
                            Err(Some(signal)) => return (cipher, clear, Some(signal)),
                            Err(None) => return (cipher.clone(), clear.clone(), tls_close::<D>(cipher, clear, &cipher_sender, &clear_sender, true).await)
                        }
                    },
                    DetachedPacket::FIN(_) => {
                        tls.send_close_notify();
                        let _ = tls.flush::<D>(&cipher_sender, &clear_sender, &cipher, &clear).await;
                        return (cipher.clone(), clear.clone(), tls_close::<D>(cipher, clear, &cipher_sender, &clear_sender, true).await);
                    },
                    DetachedPacket::SYN(_) => {
                        tracing::debug!("Received invalid SYN packet");
                        if cipher_sender.send(D::BackwardPacket::new_fin(cipher.clone())).await.is_err() {
                            return (cipher, clear, Some(Signal::SIGTERM));
                        }
                        return (cipher, clear, None);
                    }
                }
            },
            packet = clear_receiver.recv() => {
                let Some(packet) = packet else {
                    return (cipher.clone(), clear.clone(), tls_close::<D>(cipher, clear, &cipher_sender, &clear_sender, true).await);
                };
                let detached: DetachedPacket = packet.into();
                match detached {
                    DetachedPacket::Data(attached) => {
                        if tls.push_plaintext(&attached.data).is_err() {
                            return (cipher.clone(), clear.clone(), tls_close::<D>(cipher, clear, &cipher_sender, &clear_sender, true).await);
                        }
                        match tls.flush::<D>(&cipher_sender, &clear_sender, &cipher, &clear).await {
                            Ok(()) => {}
                            Err(Some(signal)) => return (cipher, clear, Some(signal)),
                            Err(None) => return (cipher.clone(), clear.clone(), tls_close::<D>(cipher, clear, &cipher_sender, &clear_sender, true).await)
                        }
                    },
                    DetachedPacket::FIN(_) => {
                        tls.send_close_notify();
                        let _ = tls.flush::<D>(&cipher_sender, &clear_sender, &cipher, &clear).await;
                        return (cipher.clone(), clear.clone(), tls_close::<D>(cipher, clear, &cipher_sender, &clear_sender, true).await);
                    },
                    DetachedPacket::SYN(_) => {
                        if clear_sender.send(D::ForwardPacket::new_fin(clear.clone())).await.is_err() {
                            return (cipher, clear, Some(Signal::SIGTERM));
                        }
                        return (cipher, clear, None);
                    }
                }
            }
        }
    }
}
