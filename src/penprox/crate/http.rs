use crate::sdk::*;
use std::{collections::HashMap, net::{IpAddr, Ipv6Addr}, sync::{Arc, Mutex as MutexStd}};
use async_trait::async_trait;
use pyo3::prelude::*;
use tokio::{sync::{OwnedMutexGuard, mpsc::{Receiver, Sender, channel}}, task::JoinSet};

const HTTP_HANDSHAKE_BUFFER_SIZE: usize = 8192;

const HTTP_REPLY_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const HTTP_REPLY_BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\r\n";
const HTTP_REPLY_METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\n\r\n";

/// Return code of `parse_request`, reflecting current state of a buffer.
///
/// `usize` is index to bytes consumed so the rest can be forwarded as application data
enum HttpRequest {
    Incomplete,
    Invalid,
    Unsupported,
    Connect(Host, u16, usize)
}

fn parse_request(buffer: &[u8]) -> HttpRequest {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(buffer) {
        Ok(httparse::Status::Complete(consumed)) => {
            let (Some(method), Some(target)) = (request.method, request.path) else {
                return HttpRequest::Invalid;
            };
            if method != "CONNECT" {
                return HttpRequest::Unsupported;
            }
            match parse_authority(target) {
                Some((host, port)) => HttpRequest::Connect(host, port, consumed),
                None => HttpRequest::Invalid
            }
        },
        Ok(httparse::Status::Partial) => {
            if buffer.len() > HTTP_HANDSHAKE_BUFFER_SIZE {
                HttpRequest::Invalid
            } else {
                HttpRequest::Incomplete
            }
        },
        Err(_) => HttpRequest::Invalid
    }
}

/// Return code of `parse_reply`, reflecting current state of a buffer.
///
/// `usize` carries the number of bytes consumed.
enum HttpReply {
    Incomplete,
    Invalid,
    Ok(usize)
}

fn parse_reply(buffer: &[u8]) -> HttpReply {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    match response.parse(buffer) {
        Ok(httparse::Status::Complete(consumed)) => match response.code {
            Some(code) if (200..300).contains(&code) => HttpReply::Ok(consumed),
            _ => HttpReply::Invalid
        },
        Ok(httparse::Status::Partial) => {
            if buffer.len() > HTTP_HANDSHAKE_BUFFER_SIZE {
                HttpReply::Invalid
            } else {
                HttpReply::Incomplete
            }
        },
        Err(_) => HttpReply::Invalid
    }
}

/// Parse an authority-form `host:port`, faithfully keeping a domain as a domain.
fn parse_authority(authority: &str) -> Option<(Host, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6 literal: `[::1]:443`
        let (host, port) = rest.split_once(']')?;
        let port = port.strip_prefix(':')?;
        let ip_addr: Ipv6Addr = host.parse().ok()?;
        return Some((Host::IpAddr(IpAddr::V6(ip_addr)), port.parse().ok()?));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    let host = match host.parse::<IpAddr>() {
        Ok(ip_addr) => Host::IpAddr(ip_addr),
        Err(_) => Host::Domain(host.to_string())
    };
    Some((host, port))
}

fn build_request(host: &Host, port: u16) -> Box<[u8]> {
    let authority = match host {
        Host::Domain(domain) => format!("{domain}:{port}"),
        Host::IpAddr(IpAddr::V4(ip_addr)) => format!("{ip_addr}:{port}"),
        Host::IpAddr(IpAddr::V6(ip_addr)) => format!("[{ip_addr}]:{port}")
    };
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes().into_boxed_slice()
}

/// Dispatch table from a connection to the handler's inbound channel.
#[derive(Default)]
#[allow(clippy::mutable_key_type)]
struct Router {
    upstream: HashMap<ConnectionToken, Sender<DownwardPacket>>,
    downstream: HashMap<ConnectionToken, Sender<UpwardPacket>>
}

/// Senders
struct Relay {
    upstream_sender: Sender<UpwardPacket>,
    downstream_sender: Sender<DownwardPacket>,
    router: Arc<MutexStd<Router>>
}

/// receiver sender pump future
async fn forward_handler<D: Direction>(
    receiver: &mut Receiver<D::ForwardPacket>,
    target: &ConnectionToken,
    sender: &Sender<D::ForwardPacket>,
    queue: Vec<Box<[u8]>>
) -> Result<(), GraphError> {
    for data in queue {
        sender.send(D::ForwardPacket::new_data(target.clone(), data).await).await?;
    }
    loop {
        let Some(packet) = receiver.recv().await else {
            return Ok(());
        };
        let detached: DetachedPacket = packet.into();
        match detached {
            DetachedPacket::Data(attached) => {
                sender.send(D::ForwardPacket::new_data(target.clone(), attached.data).await).await?;
            },
            DetachedPacket::FIN(_) => {
                sender.send(D::ForwardPacket::new_fin(target.clone())).await?;
                return Ok(());
            },
            DetachedPacket::SYN(_) => return Ok(())
        }
    }
}

/// HTTP CONNECT server node. Proxies one upstream of HTTP CONNECT requests into one downstream.
/// 
/// Does not bother DNS.
#[derive(Debug)]
pub struct HTTPServerNode {
    transport: NodeUpstreamEndToken,
    session: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>
}

impl HTTPServerNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let transport = NodeUpstreamEndToken::new();
        let session = NodeDownstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                transport: transport.clone(),
                session: session.clone(),
                signal_receiver
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![transport]),
            NodeDownstreamInterface::new(vec![session])
        )
    }
}

/// HTTP `CONNECT` client node. Wraps one upstream to one downstream of HTTP CONNECT proxy requests.
#[derive(Debug)]
pub struct HTTPClientNode {
    session: NodeUpstreamEndToken,
    transport: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    server: (Host, u16)
}

impl HTTPClientNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(server: Host, port: u16) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let session = NodeUpstreamEndToken::new();
        let transport = NodeDownstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                session: session.clone(),
                transport: transport.clone(),
                signal_receiver,
                server: (server, port)
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![session]),
            NodeDownstreamInterface::new(vec![transport])
        )
    }
}

/// HTTP `CONNECT` proxy node.
/// 
/// When provided `(host, port)`, the node is in client mode and wraps one
/// upstream into one downstream.
///
/// Otherwise, the node is in server mode and unwraps one upstream into one downstream.
#[pyfunction]
#[pyo3(name = "HTTPNode", signature = (server=None))]
pub(crate) fn http_node(server: Option<(Host, u16)>) -> PyResult<NodeToken> {
    match server {
        None => Ok(HTTPServerNode::new()),
        Some((host, port)) => Ok(HTTPClientNode::new(host, port))
    }
}

#[async_trait]
impl Node for HTTPServerNode {
    #[tracing::instrument(name="HTTPServerNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let upstream_sender = self.transport.sender().map_err(GraphError::from)?;
        let upstream_receiver = self.transport.receiver().map_err(GraphError::from)?;
        let downstream_sender = self.session.sender().map_err(GraphError::from)?;
        let downstream_receiver = self.session.receiver().map_err(GraphError::from)?;
        http_run(upstream_sender, upstream_receiver, downstream_sender, downstream_receiver, &mut self.signal_receiver, None).await
    }
}

#[async_trait]
impl Node for HTTPClientNode {
    #[tracing::instrument(name="HTTPClientNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let upstream_sender = self.session.sender().map_err(GraphError::from)?;
        let upstream_receiver = self.session.receiver().map_err(GraphError::from)?;
        let downstream_sender = self.transport.sender().map_err(GraphError::from)?;
        let downstream_receiver = self.transport.receiver().map_err(GraphError::from)?;
        http_run(upstream_sender, upstream_receiver, downstream_sender, downstream_receiver, &mut self.signal_receiver, Some(&self.server)).await
    }
}

/// Shared runtime for both HTTP server and client.
/// 
/// `server` is `None` for the server node and `Some(address)` for the client node.
#[allow(clippy::mutable_key_type)]
#[tracing::instrument(name="http_run", skip_all)]
async fn http_run(
    upstream_sender: Sender<UpwardPacket>,
    mut upstream_receiver: OwnedMutexGuard<Receiver<DownwardPacket>>,
    downstream_sender: Sender<DownwardPacket>,
    mut downstream_receiver: OwnedMutexGuard<Receiver<UpwardPacket>>,
    signal_receiver: &mut Receiver<Signal>,
    server: Option<&(Host, u16)>
) -> Result<Option<Signal>, GraphError> {
    signal_receiver.clear();
    let router: Arc<MutexStd<Router>> = Arc::new(MutexStd::new(Router::default()));
    let mut handlers: JoinSet<Option<Signal>> = JoinSet::new(); // This cancels on drop
    loop {
        tokio::select! {
            biased;
            signal = signal_receiver.recv() => match signal {
                Some(Signal::SIGTERM) => return Ok(None),
                None => {
                    tracing::error!("Signal receiver is closed");
                    return Err(GraphError::Disconnected)
                },
                Some(signal) => {
                    tracing::warn!("Received unknown signal {:?}", signal);
                    continue
                }
            },
            handler = handlers.join_next(), if !handlers.is_empty() => match handler {
                None => unreachable!("Awaiting non-empty join set that is empty"),
                Some(Err(error)) => {
                    tracing::warn!("HTTP handler task failed: {error}");
                    continue;
                },
                Some(Ok(signal)) => {
                    if let Some(signal) = signal {
                        tracing::warn!("HTTP handler returned signal {:?}, propagating", signal);
                        return Ok(Some(signal));
                    }
                    continue;
                }
            },
            packet = upstream_receiver.recv() => match packet {
                Some(packet) if packet.is_syn() => {
                    let connection = packet.connection().clone();
                    let (upstream_dispatch, upstream_handler) = channel(CONNECTION_BUFFER_SIZE);
                    let (downstream_dispatch, downstream_handler) = channel(CONNECTION_BUFFER_SIZE);
                    router.lock().expect("Router is poisoned").upstream.insert(connection.clone(), upstream_dispatch);
                    let relay = Relay {
                        upstream_sender: upstream_sender.clone(),
                        downstream_sender: downstream_sender.clone(),
                        router: router.clone()
                    };
                    match server {
                        None => handlers.spawn(server_handler(connection, upstream_handler, downstream_handler, downstream_dispatch, relay)),
                        Some(server) => handlers.spawn(client_handler(connection, upstream_handler, downstream_handler, downstream_dispatch, server.clone(), relay))
                    };
                },
                Some(packet) => {
                    let sender = router.lock().expect("Router is poisoned").upstream.get(packet.connection()).cloned();
                    match sender {
                        Some(sender) => { let _ = sender.send(packet).await; }, // Guaranteed to success, given that packets after FIN does not matter
                        None if !packet.is_fin() => {
                            tracing::debug!("Received packet that does not belong");
                            upstream_sender.send(UpwardPacket::FIN(packet.connection().clone())).await?;
                        },
                        None => continue
                    }
                },
                None => return Ok(None)
            },
            packet = downstream_receiver.recv() => match packet {
                Some(packet) if packet.is_syn() => {
                    downstream_sender.send(DownwardPacket::FIN(packet.connection().clone())).await?;
                },
                Some(packet) => {
                    let sender = router.lock().expect("Router is poisoned").downstream.get(packet.connection()).cloned();
                    match sender {
                        Some(sender) => { let _ = sender.send(packet).await; },
                        None if !packet.is_fin() => downstream_sender.send(DownwardPacket::FIN(packet.connection().clone())).await?,
                        None => continue
                    }
                },
                None => return Ok(None)
            }
        }
    }
}

/// HTTP server handler wrapper
async fn server_handler(
    transport: ConnectionToken,
    transport_receiver: Receiver<DownwardPacket>,
    session_receiver: Receiver<UpwardPacket>,
    session_sender: Sender<UpwardPacket>,
    relay: Relay
) -> Option<Signal> {
    let mut session = None;
    let signal = server_session(
        transport.clone(),
        &mut session,
        transport_receiver,
        session_receiver,
        session_sender,
        &relay
    ).await;
    let mut guard = relay.router.lock().expect("Router is poisoned");
    guard.upstream.remove(&transport);
    if let Some(session) = &session {
        guard.downstream.remove(session);
    }
    signal
}

/// Actual server handler
async fn server_session(
    transport: ConnectionToken,
    session_out: &mut Option<ConnectionToken>,
    mut transport_receiver: Receiver<DownwardPacket>,
    mut session_receiver: Receiver<UpwardPacket>,
    session_sender: Sender<UpwardPacket>,
    relay: &Relay
) -> Option<Signal> {
    tracing::debug!("Accepted new connection from client");
    let mut buffer = Vec::new();
    let (session, queue) = loop {
        let packet = transport_receiver.recv().await?;
        let detached: DetachedPacket = packet.into();
        let DetachedPacket::Data(attached) = detached else {
            return None;
        };
        buffer.extend_from_slice(&attached.data);
        match parse_request(&buffer) {
            HttpRequest::Incomplete => continue,
            HttpRequest::Invalid => {
                tracing::debug!("Invalid HTTP request");
                let reply = Box::from(HTTP_REPLY_BAD_REQUEST);
                if relay.upstream_sender.send(UpwardPacket::new_data(transport.clone(), reply).await).await.is_err() {
                    return Some(Signal::SIGTERM);
                }
                if relay.upstream_sender.send(UpwardPacket::new_fin(transport)).await.is_err() {
                    return Some(Signal::SIGTERM);
                }
                return None;
            },
            HttpRequest::Unsupported => {
                tracing::debug!("Unsupported HTTP request");
                let reply = Box::from(HTTP_REPLY_METHOD_NOT_ALLOWED);
                if relay.upstream_sender.send(UpwardPacket::new_data(transport.clone(), reply).await).await.is_err() {
                    return Some(Signal::SIGTERM);
                }
                if relay.upstream_sender.send(UpwardPacket::new_fin(transport)).await.is_err() {
                    return Some(Signal::SIGTERM);
                }
                return None;
            },
            HttpRequest::Connect(host, port, consumed) => {
                // Bytes already sent behind the request line belong to the tunnel.
                let queue = if buffer.len() > consumed {
                    vec![buffer.split_off(consumed).into_boxed_slice()]
                } else {
                    Vec::new()
                };
                let session = ConnectionToken::new(host, Transport::TCP, port);
                relay.router.lock().expect("Router is poisoned").downstream.insert(session.clone(), session_sender);
                *session_out = Some(session.clone());
                if relay.downstream_sender.send(DownwardPacket::new_syn(session.clone())).await.is_err() {
                    return Some(Signal::SIGTERM);
                }
                let reply = Box::from(HTTP_REPLY_ESTABLISHED);
                if relay.upstream_sender.send(UpwardPacket::new_data(transport.clone(), reply).await).await.is_err() {
                    return Some(Signal::SIGTERM);
                }
                break (session, queue);
            }
        }
    };
    tracing::debug!("Established HTTP CONNECT tunnel");
    match tokio::select! {
        result = forward_handler::<Downward>(&mut transport_receiver, &session, &relay.downstream_sender, queue) => result,
        result = forward_handler::<Upward>(&mut session_receiver, &transport, &relay.upstream_sender, Vec::new()) => result
    } {
        Ok(()) => {
            tracing::debug!("HTTP CONNECT connection closed");
            None
        },
        Err(error) => {
            tracing::error!("HTTP session downwarding failed: {error}");
            Some(Signal::SIGTERM)
        }
    }
}

/// HTTP client handler wrapper
async fn client_handler(
    session: ConnectionToken,
    session_receiver: Receiver<DownwardPacket>,
    transport_receiver: Receiver<UpwardPacket>,
    transport_sender: Sender<UpwardPacket>,
    server: (Host, u16),
    relay: Relay
) -> Option<Signal> {
    let mut transport_out = None;
    let signal = client_session(
        session.clone(),
        &mut transport_out,
        session_receiver,
        transport_receiver,
        transport_sender,
        server,
        &relay
    ).await;
    let mut guard = relay.router.lock().expect("Router is poisoned");
    guard.upstream.remove(&session);
    if let Some(transport) = &transport_out {
        guard.downstream.remove(transport);
    }
    signal
}

/// Actual client handler
async fn client_session(
    session: ConnectionToken,
    transport_out: &mut Option<ConnectionToken>,
    mut session_receiver: Receiver<DownwardPacket>,
    mut transport_receiver: Receiver<UpwardPacket>,
    transport_sender: Sender<UpwardPacket>,
    server: (Host, u16),
    relay: &Relay
) -> Option<Signal> {
    tracing::debug!("HTTP client connection reached server");
    let transport = ConnectionToken::new(server.0, Transport::TCP, server.1);
    relay.router.lock().expect("Router is poisoned").downstream.insert(transport.clone(), transport_sender);
    *transport_out = Some(transport.clone());
    if relay.downstream_sender.send(DownwardPacket::new_syn(transport.clone())).await.is_err() {
        return Some(Signal::SIGTERM);
    }
    let request = build_request(&session.host(), session.port());
    if relay.downstream_sender.send(DownwardPacket::new_data(transport.clone(), request).await).await.is_err() {
        return Some(Signal::SIGTERM);
    }
    let mut buffer = Vec::new();
    let mut queue: Vec<Box<[u8]>> = Vec::new();
    loop {
        tokio::select! {
            biased;
            packet = transport_receiver.recv() => match packet {
                Some(packet) => {
                    let detached: DetachedPacket = packet.into();
                    match detached {
                        DetachedPacket::Data(attached) => {
                            buffer.extend_from_slice(&attached.data);
                            match parse_reply(&buffer) {
                                HttpReply::Incomplete => continue,
                                HttpReply::Invalid => {
                                    tracing::debug!("Invalid HTTP CONNECT reply");
                                    if relay.upstream_sender.send(UpwardPacket::new_fin(session)).await.is_err() {
                                        return Some(Signal::SIGTERM);
                                    }
                                    if relay.downstream_sender.send(DownwardPacket::new_fin(transport)).await.is_err() {
                                        return Some(Signal::SIGTERM);
                                    }
                                    return None;
                                },
                                HttpReply::Ok(consumed) => {
                                    // Bytes behind the reply header already belong to the tunnel.
                                    let leftover = buffer.split_off(consumed);
                                    if !leftover.is_empty() {
                                        queue.push(leftover.into_boxed_slice());
                                    }
                                    break;
                                }
                            }
                        },
                        DetachedPacket::FIN(_) => {
                            let _ = relay.upstream_sender.send(UpwardPacket::new_fin(session)).await;
                            return None;
                        },
                        DetachedPacket::SYN(_) => {
                            let _ = relay.downstream_sender.send(DownwardPacket::new_fin(transport)).await;
                            return None;
                        }
                    }
                },
                None => {
                    let _ = relay.upstream_sender.send(UpwardPacket::new_fin(session)).await;
                    return None;
                }
            },
            packet = session_receiver.recv() => match packet {
                Some(packet) => {
                    let detached: DetachedPacket = packet.into();
                    match detached {
                        DetachedPacket::Data(attached) => queue.push(attached.data),
                        _ => {
                            let _ = relay.downstream_sender.send(DownwardPacket::new_fin(transport)).await;
                            return None;
                        }
                    }
                },
                None => {
                    let _ = relay.downstream_sender.send(DownwardPacket::new_fin(transport)).await;
                    return None;
                }
            }
        }
    }
    tracing::debug!("Established HTTP CONNECT tunnel with server");
    match tokio::select! {
        result = forward_handler::<Upward>(&mut transport_receiver, &session, &relay.upstream_sender, Vec::new()) => result,
        result = forward_handler::<Downward>(&mut session_receiver, &transport, &relay.downstream_sender, queue) => result
    } {
        Ok(()) => {
            tracing::debug!("HTTP CONNECT connection with server closed");
            None
        },
        Err(error) => {
            tracing::error!("HTTP session downwarding failed: {error}");
            Some(Signal::SIGTERM)
        }
    }
}
