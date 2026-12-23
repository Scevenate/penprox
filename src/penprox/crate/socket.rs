use crate::sdk::*;
use crate::asyncrt::tokio_runtime;
use std::{collections::HashMap, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, time::Duration};
use async_trait::async_trait;
use pyo3::{exceptions::PyValueError, prelude::*};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream, UdpSocket}, sync::mpsc::{Receiver, Sender, channel}, task::JoinSet, time::{Instant, sleep_until}};

pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const TCP_TIMEOUT: Duration = Duration::from_secs(300);

pub const UDP_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, FromPyObject)]
pub(crate) enum SocketNodePythonArgType {
    Upstream((String, IpAddr, u16)),
    Downstream(AddressMode)
}

/// A python interface aggregating `SocketNode`, `TCPNode`, `UDPNode`.
#[pyfunction]
#[pyo3(name = "SocketNode", signature = (mode=SocketNodePythonArgType::Downstream(AddressMode::V4V6)))]
pub(crate) fn socket_node(mode: SocketNodePythonArgType) -> PyResult<NodeToken> {
    match mode {
        SocketNodePythonArgType::Upstream((transport, ip, port)) => {
            match transport.as_str() {
                "TCP" => Ok(TCPNode::new(SocketAddr::new(ip, port))),
                "UDP" => Ok(UDPNode::new(SocketAddr::new(ip, port))),
                _ => Err(PyValueError::new_err("Invalid transport"))
            }
        }
        SocketNodePythonArgType::Downstream(mode) => Ok(SocketNode::new(mode))
    }
}

/// Downstream exit node serving outgoing TCP and UDP connections. Has one upstream.
#[derive(Debug)]
pub struct SocketNode {
    end: NodeUpstreamEndToken,
    signal_receiver: Receiver<Signal>,
    mode: AddressMode
}

impl SocketNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(mode: AddressMode) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let end = NodeUpstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                end: end.clone(),
                signal_receiver,
                mode
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![end]),
            NodeDownstreamInterface::new(vec![])
        )
    }
}

#[async_trait]
impl Node for SocketNode {
    #[tracing::instrument(name="SocketNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let sender = self.end.sender().map_err(GraphError::from)?;
        let mut receiver = self.end.receiver().map_err(GraphError::from)?;
        self.signal_receiver.clear();
        let socket_v4 = match self.mode {
            AddressMode::V6 => None,
            _ => Some(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await.map_err(|error| {
                tracing::error!("Cannot bind ipv4 address: {error}");
                GraphError::NodeError
            })?),
        };
        let socket_v6 = match self.mode {
            AddressMode::V4 => None,
            _ => Some(UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).await.map_err(|error| {
                tracing::error!("Cannot bind ipv6 address: {error}");
                GraphError::NodeError
            })?),
        };
        #[allow(clippy::mutable_key_type)]
        let mut dispatch: HashMap<ConnectionToken, Sender<DownwardPacket>> = HashMap::new();
        let mut handlers: JoinSet<(ConnectionToken, Option<Signal>)> = JoinSet::new();
        let mut connections: HashMap<SocketAddr, (ConnectionToken, Instant)> = HashMap::new();
        let mut buffer_v4 = [0u8; PACKET_DATA_SIZE];
        let mut buffer_v6 = [0u8; PACKET_DATA_SIZE];
        loop {
            let deadline = connections.values().map(|(_, deadline)| *deadline).min();
            tokio::select! {
                biased;
                signal = self.signal_receiver.recv() => match signal {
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
                        tracing::warn!("Socket handler task failed: {error}");
                        continue;
                    }
                    Some(Ok((connection, signal))) => {
                        dispatch.remove(&connection);
                        if let Some(signal) = signal {
                            tracing::debug!("Connection {:?} removed with signal {:?}, return & propagate", connection, signal);
                            return Ok(Some(signal));
                        }
                        continue;
                    }
                },
                packet = receiver.recv() => match packet {
                    Some(packet) => match packet {
                        DownwardPacket::SYN(connection) => match connection.transport() {
                            Transport::TCP => {
                                if dispatch.contains_key(&connection) {
                                    tracing::debug!("Received SYN for existing connection {:?}, closing", connection);
                                    let handler = dispatch.remove(&connection).expect("Unwrapping None that is some");
                                    let _ = handler.send(DownwardPacket::FIN(connection.clone())).await; // Violates standard behaviour
                                    sender.send(UpwardPacket::FIN(connection)).await?;
                                    continue;
                                }
                                let (dispatch_sender, dispatch_receiver) = channel(CONNECTION_BUFFER_SIZE);
                                dispatch.insert(connection.clone(), dispatch_sender);
                                handlers.spawn(tcp_downstream_handler(connection.clone(), dispatch_receiver, sender.clone()));
                            },
                            Transport::UDP => match connection.host() {
                                Host::Domain(_) => sender.send(UpwardPacket::FIN(connection)).await?,
                                Host::IpAddr(ip_addr) => {
                                    connections.insert(SocketAddr::new(ip_addr, connection.port()), (connection, Instant::now() + UDP_TIMEOUT));
                                }
                            }
                        },
                        DownwardPacket::Data(attached) => match attached.connection().transport() {
                            Transport::TCP => match dispatch.get(attached.connection()) {
                                Some(handler) => {
                                    let _ = handler.send(DownwardPacket::Data(attached)).await;
                                },
                                None => {
                                    sender.send(UpwardPacket::FIN(attached.connection().clone())).await?;
                                }
                            },
                            Transport::UDP => match attached.connection().host() {
                                Host::Domain(_) => sender.send(UpwardPacket::FIN(attached.connection().clone())).await?,
                                Host::IpAddr(ip_addr) => {
                                    let socket = match ip_addr {
                                        IpAddr::V4(_) => socket_v4.as_ref(),
                                        IpAddr::V6(_) => socket_v6.as_ref()
                                    };
                                    if let Some(socket) = socket {
                                        socket.send_to(&attached.data[..], SocketAddr::new(ip_addr, attached.connection().port())).await.map_err(|error| {
                                            tracing::error!("UDP socket closed: {error}");
                                            GraphError::NodeError
                                        })?;
                                    };
                                    if let Some((_, deadline)) = connections.get_mut(&SocketAddr::new(ip_addr, attached.connection().port())) {
                                        *deadline = Instant::now() + UDP_TIMEOUT;
                                    }
                                }
                            }
                        },
                        DownwardPacket::FIN(connection) => match connection.transport() {
                            Transport::TCP => {
                                if !dispatch.contains_key(&connection) {
                                    continue;
                                }
                                let handler = dispatch.remove(&connection).expect("Removing non-existent key that is gettable");
                                let _ = handler.send(DownwardPacket::FIN(connection)).await;
                            },
                            Transport::UDP => {
                                if let Host::IpAddr(ip_addr) = connection.host() {
                                    connections.remove(&SocketAddr::new(ip_addr, connection.port()));
                                }
                            }
                        }
                    },
                    None => return Err(GraphError::Disconnected)
                },
                accepted_v4 = async {
                    match socket_v4.as_ref() {
                        Some(socket_v4) => socket_v4.recv_from(&mut buffer_v4).await,
                        None => std::future::pending().await
                    }
                }, if socket_v4.is_some() => {
                    let (count, peer) = match accepted_v4 {
                        Ok(result) => result,
                        Err(error) => {
                            tracing::error!("UDP receive failed: {error}");
                            return Ok(Some(Signal::SIGTERM));
                        }
                    };
                    let connection = match connections.get_mut(&peer) {
                        Some((connection, deadline)) => {
                            *deadline = Instant::now() + UDP_TIMEOUT;
                            connection.clone()
                        }
                        None => continue
                    };
                    let data = buffer_v4[..count].to_vec().into_boxed_slice();
                    if let Ok(upward) = ConnectionUpward::try_new(connection, data) { // Just drop UDP, it's proper "back pressure"
                        sender.send(UpwardPacket::Data(upward)).await?;
                    }
                },
                accepted_v6 = async {
                    match socket_v6.as_ref() {
                        Some(socket_v6) => socket_v6.recv_from(&mut buffer_v6).await,
                        None => std::future::pending().await
                    }
                }, if socket_v6.is_some() => {
                    let (count, peer) = match accepted_v6 {
                        Ok(result) => result,
                        Err(error) => {
                            tracing::error!("UDP receive failed: {error}");
                            return Ok(Some(Signal::SIGTERM));
                        }
                    };
                    let connection = match connections.get_mut(&peer) {
                        Some((connection, deadline)) => {
                            *deadline = Instant::now() + UDP_TIMEOUT;
                            connection.clone()
                        }
                        None => continue
                    };
                    let data = buffer_v6[..count].to_vec().into_boxed_slice();
                    if let Ok(upward) = ConnectionUpward::try_new(connection, data) { // Just drop UDP, it's proper "back pressure"
                        sender.send(UpwardPacket::Data(upward)).await?;
                    }
                },
                _ = async move {
                    match deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending::<()>().await
                    }
                } => {
                    let now = Instant::now();
                    let expired: Vec<SocketAddr> = connections.iter()
                        .filter(|(_, (_, deadline))| *deadline <= now)
                        .map(|(peer, _)| *peer)
                        .collect();
                    for peer in expired {
                        if let Some((connection, _)) = connections.remove(&peer) {
                            sender.send(UpwardPacket::FIN(connection)).await?;
                        }
                    }
                }
            }
        }
    }
}

#[tracing::instrument(name="tcp_downstream_handler", skip_all)]
async fn tcp_downstream_handler(
    connection: ConnectionToken,
    dispatch: Receiver<DownwardPacket>,
    sender: Sender<UpwardPacket>
) -> (ConnectionToken, Option<Signal>) {
    let Host::IpAddr(ip_addr) = connection.host() else {
        tracing::debug!("Host is not resolved");
        if sender.send(UpwardPacket::FIN(connection.clone())).await.is_err() {
            return (connection, Some(Signal::SIGTERM));
        }
        return (connection, None);
    };
    let stream = match tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(SocketAddr::new(ip_addr, connection.port()))).await {
        Ok(Ok(stream)) => {
            tracing::debug!("Established new downstream connection");
            stream
        },
        Ok(Err(error)) => {
            tracing::debug!("Cannot connect to remote host: {error}");
            if sender.send(UpwardPacket::FIN(connection.clone())).await.is_err() {
                return (connection, Some(Signal::SIGTERM));
            };
            return (connection, None);
        },
        _ => {
            tracing::debug!("Cannot connect to remote host (timeout)");
            if sender.send(UpwardPacket::FIN(connection.clone())).await.is_err() {
                return (connection, Some(Signal::SIGTERM));
            };
            return (connection, None);
        }
    };
    let (mut reader, writer) = stream.into_split();
    let writer_sender = sender.clone();
    let writer_connection = connection.clone();
    let mut writer_task = AbortOnDropHandle::new(tokio_runtime().spawn(async move {
        let mut writer = writer;
        let mut receiver = dispatch;
        while let Some(packet) = receiver.recv().await {
            match packet {
                DownwardPacket::SYN(connection) => {
                    tracing::debug!("Received invalid SYN packet");
                    if writer_sender.send(UpwardPacket::FIN(connection)).await.is_err() {
                        return Some(Signal::SIGTERM);
                    }
                    return None;
                }
                DownwardPacket::FIN(_) => {
                    tracing::debug!("Connection to {:?} closed (FIN)", writer_connection.host());
                    return None
                },
                DownwardPacket::Data(attached) => {
                    if !matches!(tokio::time::timeout(TCP_TIMEOUT, writer.write_all(&attached.data)).await, Ok(Ok(()))) {
                        if writer_sender.send(UpwardPacket::FIN(writer_connection)).await.is_err() {
                            return Some(Signal::SIGTERM);
                        }
                        return None;
                    }
                }
            }
        }
        Some(Signal::SIGTERM)
    }));
    let mut buffer = [0u8; PACKET_DATA_SIZE];
    loop {
        tokio::select! {
            biased;
            result = &mut writer_task => {
                return (connection, result.ok().flatten());
            },
            read = tokio::time::timeout(TCP_TIMEOUT, reader.read(&mut buffer)) => match read {
                Ok(Err(_)) | Err(_) => {
                    tracing::debug!("Remote is irresponsive");
                    if sender.send(UpwardPacket::FIN(connection.clone())).await.is_err() {
                        return (connection, Some(Signal::SIGTERM));
                    };
                    return (connection, None);
                }
                Ok(Ok(0)) => {
                    tracing::debug!("Connection to {:?} closed", connection.host());
                    if sender.send(UpwardPacket::FIN(connection.clone())).await.is_err() {
                        return (connection, Some(Signal::SIGTERM));
                    };
                    return (connection, None);
                }

                Ok(Ok(count)) => {
                    let data = buffer[..count].to_vec().into_boxed_slice();
                    if sender.send(UpwardPacket::Data(ConnectionUpward::new(connection.clone(), data).await)).await.is_err() {
                        return (connection, Some(Signal::SIGTERM));
                    }
                }
            }
        }
    }
}

/// Node for listening an upstream TCP port. Has one downstream.
#[derive(Debug)]
pub struct TCPNode {
    end: NodeDownstreamEndToken,
    address: SocketAddr,
    signal_receiver: Receiver<Signal>,
}

impl TCPNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(address: SocketAddr) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let end = NodeDownstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                end: end.clone(),
                address,
                signal_receiver
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![]),
            NodeDownstreamInterface::new(vec![end])
        )
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

#[async_trait]
impl Node for TCPNode {
    #[tracing::instrument(name="TCPNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let sender = self.end.sender().map_err(GraphError::from)?;
        let mut receiver = self.end.receiver().map_err(GraphError::from)?;
        self.signal_receiver.clear();
        let listener = TcpListener::bind(self.address).await.map_err(|error| {
            tracing::error!("Cannot bind address: {error}");
            GraphError::NodeError
        })?;
        // write back ephermal port
        self.address = listener.local_addr().map_err(|error| {
            tracing::error!("Cannot get address: {error}");
            GraphError::NodeError
        })?;
        #[allow(clippy::mutable_key_type)]
        let mut dispatch: HashMap<ConnectionToken, Sender<UpwardPacket>> = HashMap::new();
        let mut handlers: JoinSet<(ConnectionToken, Option<Signal>)> = JoinSet::new(); // This cancels on drop
        loop {
            tokio::select! {
                biased;
                signal = self.signal_receiver.recv() => match signal {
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
                        tracing::warn!("TCP handler join failed: {error}");
                        continue;
                    }
                    Some(Ok((connection, signal))) => {
                        dispatch.remove(&connection);
                        if let Some(signal) = signal {
                            tracing::debug!("Connection {:?} removed with signal {:?}, return & propagate", connection, signal);
                            return Ok(Some(signal));
                        }
                        continue;
                    }
                },
                packet = receiver.recv() => match packet {
                    Some(packet) => {
                        if let Some(handler) = dispatch.get(packet.connection()) {
                            let _ = handler.try_send(packet); // No good countermeasure for this never condition
                        }
                    },
                    None => {
                        tracing::error!("Downstream closed");
                        return Err(GraphError::Disconnected);
                    }
                },
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        let connection = ConnectionToken::new(Host::IpAddr(peer.ip()), Transport::TCP, peer.port());
                        let (dispatch_sender, dispatch_receiver) = channel(CONNECTION_BUFFER_SIZE);
                        dispatch.insert(connection.clone(), dispatch_sender);
                        handlers.spawn(tcp_upstream_handler(
                            connection,
                            stream,
                            dispatch_receiver,
                            sender.clone()
                        ));
                    },
                    Err(error) => {
                        tracing::warn!("TCP accept failed: {error}");
                        continue;
                    }
                }
            }
        }

    }
}

#[tracing::instrument(name="tcp_upstream_handler", skip_all)]
async fn tcp_upstream_handler(
    connection: ConnectionToken,
    stream: TcpStream,
    dispatch: Receiver<UpwardPacket>,
    sender: Sender<DownwardPacket>
) -> (ConnectionToken, Option<Signal>) {
    let (mut reader, writer) = stream.into_split();
    if sender.send(DownwardPacket::SYN(connection.clone())).await.is_err() {
        return (connection, Some(Signal::SIGTERM));
    }
    let writer_sender = sender.clone();
    let writer_connection = connection.clone();
    let mut writer_task = AbortOnDropHandle::new(tokio_runtime().spawn(async move {
        let mut writer = writer;
        let mut receiver = dispatch;
        while let Some(packet) = receiver.recv().await {
            match packet {
                UpwardPacket::SYN(connection) => {
                    tracing::debug!("Received invalid SYN packet");
                    if writer_sender.send(DownwardPacket::FIN(connection)).await.is_err() {
                        return Some(Signal::SIGTERM);
                    }
                    return None;
                }
                UpwardPacket::FIN(_) => {
                    tracing::debug!("Connection to {:?} closed (FIN)", writer_connection.host());
                    return None
                },
                UpwardPacket::Data(attached) => {
                    if !matches!(tokio::time::timeout(TCP_TIMEOUT, writer.write_all(&attached.data)).await, Ok(Ok(()))) {
                        if writer_sender.send(DownwardPacket::FIN(writer_connection)).await.is_err() {
                            return Some(Signal::SIGTERM);
                        }
                        return None;
                    }
                }
            }
        }
        Some(Signal::SIGTERM)
    }));
    let mut buffer = [0u8; PACKET_DATA_SIZE];
    loop {
        tokio::select! {
            biased;
            result = &mut writer_task => {
                return (connection, result.ok().flatten());
            },
            read = tokio::time::timeout(TCP_TIMEOUT, reader.read(&mut buffer)) => match read {
                Ok(Err(_)) | Err(_) => {
                    tracing::debug!("Remote is irresponsive");
                    if sender.send(DownwardPacket::FIN(connection.clone())).await.is_err() {
                        return (connection, Some(Signal::SIGTERM));
                    };
                    return (connection, None);
                }
                Ok(Ok(0)) => {
                    tracing::debug!("Connection to {:?} closed", connection.host());
                    if sender.send(DownwardPacket::FIN(connection.clone())).await.is_err() {
                        return (connection, Some(Signal::SIGTERM));
                    };
                    return (connection, None);
                }
                Ok(Ok(count)) => {
                    let data = buffer[..count].to_vec().into_boxed_slice();
                    if sender.send(DownwardPacket::Data(ConnectionDownward::new(connection.clone(), data).await)).await.is_err() {
                        return (connection, Some(Signal::SIGTERM));
                    }
                }
            }
        }
    }
}

/// UDP node that binds a UDP port. Has one downstream.
#[derive(Debug)]
pub struct UDPNode {
    end: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    address: SocketAddr
}

impl UDPNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(address: SocketAddr) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let end = NodeDownstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                end: end.clone(),
                signal_receiver,
                address
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![]),
            NodeDownstreamInterface::new(vec![end])
        )
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

#[async_trait]
impl Node for UDPNode {
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let sender = self.end.sender().map_err(GraphError::from)?;
        let mut receiver = self.end.receiver().map_err(GraphError::from)?;
        self.signal_receiver.clear();
        let socket = UdpSocket::bind(self.address).await.map_err(|error| {
            tracing::error!("Cannot bind address: {error}");
            GraphError::NodeError
        })?;
        self.address = socket.local_addr().map_err(|_| GraphError::Occupied)?;
        let mut connections: HashMap<SocketAddr, (ConnectionToken, Instant)> = HashMap::new();
        let mut buffer = [0u8; PACKET_DATA_SIZE];
        loop {
            let deadline = connections.values().map(|(_, deadline)| *deadline).min();
            tokio::select! {
                biased;
                signal = self.signal_receiver.recv() => match signal {
                    Some(Signal::SIGTERM) => return Ok(None),
                    None => {
                        tracing::error!("Signal receiver is closed");
                        return Err(GraphError::Disconnected)
                    },
                    _ => continue
                },
                packet = receiver.recv() => match packet {
                    Some(UpwardPacket::SYN(connection)) => {
                        sender.send(DownwardPacket::FIN(connection)).await?;
                        continue;
                    }
                    Some(UpwardPacket::FIN(connection)) => {
                        if let Host::IpAddr(ip_addr) = connection.host() {
                            connections.remove(&SocketAddr::new(ip_addr, connection.port()));
                        }
                    },
                    Some(UpwardPacket::Data(upward)) => {
                        match upward.connection().host() {
                            Host::Domain(_) => sender.send(DownwardPacket::FIN(upward.connection().clone())).await?,
                            Host::IpAddr(ip_addr) => {
                                socket.send_to(&upward.data[..], SocketAddr::new(ip_addr, upward.connection().port())).await.map_err(|error| {
                                    tracing::error!("UDP socket closed: {error}");
                                    GraphError::NodeError
                                })?;
                                if let Some((_, deadline)) = connections.get_mut(&SocketAddr::new(ip_addr, upward.connection().port())) {
                                    *deadline = Instant::now() + UDP_TIMEOUT;
                                }
                            }
                        }
                    },
                    None => return Ok(Some(Signal::SIGTERM))
                },
                accepted = socket.recv_from(&mut buffer) => {
                    let (count, peer) = match accepted {
                        Ok(result) => result,
                        Err(error) => {
                            tracing::error!("UDP receive failed: {error}");
                            return Ok(Some(Signal::SIGTERM));
                        }
                    };
                    let connection = match connections.get_mut(&peer) {
                        Some((connection, deadline)) => {
                            *deadline = Instant::now() + UDP_TIMEOUT;
                            connection.clone()
                        }
                        None => {
                            let connection = ConnectionToken::new(Host::IpAddr(peer.ip()), Transport::UDP, peer.port());
                            sender.send(DownwardPacket::SYN(connection.clone())).await?;
                            connections.insert(peer, (connection.clone(), Instant::now() + UDP_TIMEOUT));
                            connection
                        }
                    };
                    let data = buffer[..count].to_vec().into_boxed_slice();
                    if let Ok(downward) = ConnectionDownward::try_new(connection, data) { // Just drop UDP, it's proper "back pressure"
                        sender.send(DownwardPacket::Data(downward)).await?;
                    }
                },
                _ = async move {
                    match deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending::<()>().await
                    }
                } => {
                    let now = Instant::now();
                    let expired: Vec<SocketAddr> = connections.iter()
                        .filter(|(_, (_, deadline))| *deadline <= now)
                        .map(|(peer, _)| *peer)
                        .collect();
                    for peer in expired {
                        if let Some((connection, _)) = connections.remove(&peer) {
                            sender.send(DownwardPacket::FIN(connection)).await?;
                        }
                    }
                }
            }
        }
    }
}
