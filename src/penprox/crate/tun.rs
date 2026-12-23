use crate::sdk::*;
use crate::asyncrt::tokio_runtime;
use crate::socket::{TCP_TIMEOUT, UDP_TIMEOUT};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpStream};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::mpsc::{Receiver, Sender, channel}, task::JoinSet, time::{Instant, sleep_until}};

/// Two-phase, lazily built TUN device.
///
/// This wrapper turns device-building into two phases because, `async_build`
/// would require runtime startup build, but routing table needs if_index mount
/// in `build_sync` before that.
#[derive(Default)]
struct DeviceSlot(Option<tun_rs::SyncDevice>);

impl std::fmt::Debug for DeviceSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceSlot").field("built", &self.0.is_some()).finish()
    }
}

/// Node listening to an upstream TUN device.
/// Translates packets by a network stack.
#[derive(Debug)]
pub struct TUNNode {
    downstream: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    /// `(address, prefix_length)`.
    ipv4: Option<(Ipv4Addr, u8)>,
    /// `(address, prefix_length)`.
    ipv6: Option<(Ipv6Addr, u8)>,
    // Device stuff:
    device: DeviceSlot,
    name: Option<String>,
    mtu: u16
}

impl TUNNode {
    /// Util: Build a device from self config.
    fn builder(&self) -> tun_rs::DeviceBuilder {
        let mut builder = tun_rs::DeviceBuilder::new();
        if let Some(name) = &self.name {
            builder = builder.name(name);
        }
        if let Some((address, prefix)) = self.ipv4 {
            builder = builder.ipv4(address, prefix, None);
        }
        if let Some((address, prefix)) = self.ipv6 {
            builder = builder.ipv6(address, prefix);
        }
        builder.mtu(self.mtu)
    }
    /// Build a sync device and return `if_index`.
    pub fn interface_index(&mut self) -> std::io::Result<u32> {
        if self.device.0.is_none() {
            let device = self.builder().build_sync()?;
            self.device.0 = Some(device);
        }
        self.device.0.as_ref().expect("TUN device was just built").if_index()
    }
    /// Build a sync device and take it. (Runtime ownership)
    fn take_device(&mut self) -> std::io::Result<tun_rs::SyncDevice> {
        match self.device.0.take() {
            Some(device) => Ok(device),
            None => self.builder().build_sync()
        }
    }
    #[allow(clippy::new_ret_no_self)]
    pub fn new(
        ipv4: Option<(Ipv4Addr, u8)>,
        ipv6: Option<(Ipv6Addr, u8)>,
        name: Option<String>,
        mtu: u16
    ) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let downstream = NodeDownstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                downstream: downstream.clone(),
                signal_receiver,
                ipv4,
                ipv6,
                name,
                mtu,
                device: DeviceSlot::default()
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![]),
            NodeDownstreamInterface::new(vec![downstream])
        )
    }
}

#[pyfunction]
#[pyo3(name = "TUNNode", signature = (ipv4 = None, ipv6 = None, name = None, mtu = PACKET_DATA_SIZE as u16))]
pub(crate) fn tun_node(
    ipv4: Option<(IpAddr, u8)>,
    ipv6: Option<(IpAddr, u8)>,
    name: Option<String>,
    mtu: u16
) -> PyResult<NodeToken> {
    // By version 0.30.1 pyo3 only implements `FromPyObject` for `IpAddr`
    //
    // Should be added in the very near future...
    let ipv4 = ipv4
        .map(|(address, prefix)| match address {
            IpAddr::V4(address) => Ok((address, prefix)),
            IpAddr::V6(_) => Err(PyValueError::new_err("ipv4 must be an IPv4 address")),
        })
        .transpose()?;
    let ipv6 = ipv6
        .map(|(address, prefix)| match address {
            IpAddr::V6(address) => Ok((address, prefix)),
            IpAddr::V4(_) => Err(PyValueError::new_err("ipv6 must be an IPv6 address")),
        })
        .transpose()?;
    Ok(TUNNode::new(ipv4, ipv6, name, mtu))
}

#[async_trait]
impl Node for TUNNode {
    #[tracing::instrument(name="TUNNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let sender = self.downstream.sender().map_err(GraphError::from)?;
        let mut receiver = self.downstream.receiver().map_err(GraphError::from)?;
        self.signal_receiver.clear();

        // First phase build (May be done ahead of time, if previously requested)
        let sync_device = self.take_device().map_err(|error| {
            tracing::error!("Cannot build TUN device: {error}");
            GraphError::NodeError
        })?;
        // Second phase build (Must at async runtime)
        let device = Arc::new(tun_rs::AsyncDevice::new(sync_device).map_err(|error| {
            tracing::error!("Cannot register TUN device: {error}");
            GraphError::NodeError
        })?);

        let mtu = self.mtu as usize;
        let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
            // Those two are channel size
            .stack_buffer_size(512)
            .tcp_buffer_size(4096)
            .enable_udp(true)
            .enable_tcp(true)
            .enable_icmp(true)
            .mtu(mtu)
            .build()
            .map_err(|error| {
                tracing::error!("Cannot build netstack: {error}");
                GraphError::NodeError
            })?;
        let runner = runner.expect("Stack to run not runnable");
        let udp_socket = udp_socket.expect("UDP disabled on a UDP enabled stack");
        let mut tcp_listener = tcp_listener.expect("TCP disabled on a TCP enabled stack");

        let (mut stack_sink, mut stack_stream) = stack.split();
        let (mut udp_read, mut udp_write) = udp_socket.split();

        // Scheduling stuff we just newed (Aborts on drop)
        let mut background: JoinSet<Result<(), GraphError>> = JoinSet::new();
        // Stream -> device (upward)
        background.spawn({
            let device = device.clone();
            async move {
                while let Some(packet) = stack_stream.next().await {
                    let Ok(packet) = packet else {
                        tracing::error!("Netstack stream failed");
                        return Err(GraphError::NodeError);
                    };
                    if device.send(&packet).await.is_err() {
                        tracing::error!("TUN device send failed");
                        return Err(GraphError::NodeError);
                    }
                }
                tracing::error!("Netstack stream closed");
                Err(GraphError::Disconnected)
            }
        });
        // Device -> stream (downward)
        background.spawn({
            let device = device.clone();
            async move {
                let mut buffer = vec![0u8; mtu];
                loop {
                    match device.recv(&mut buffer).await {
                        Ok(count) => {
                            if stack_sink.send(buffer[..count].to_vec()).await.is_err() {
                                tracing::error!("Netstack sink closed");
                                return Err(GraphError::Disconnected);
                            }
                        }
                        Err(error) => {
                            tracing::error!("TUN device receive failed: {error}");
                            return Err(GraphError::NodeError);
                        }
                    }
                }
            }
        });
        // netstack entity (runner)
        background.spawn(async move {
            runner.await.map_err(|error| {
                tracing::error!("Netstack runner failed: {error}");
                GraphError::NodeError
            })
        });

        #[allow(clippy::mutable_key_type)]
        let mut dispatch: HashMap<ConnectionToken, Sender<UpwardPacket>> = HashMap::new();
        // TCP connections
        let mut handlers: JoinSet<(ConnectionToken, Option<Signal>)> = JoinSet::new();
        // UDP connections, map[remote](connection, netstack-decided local address, deadline)
        let mut datagrams: HashMap<SocketAddr, (ConnectionToken, SocketAddr, Instant)> = HashMap::new();
        loop {
            let deadline = datagrams.values().map(|(_, _, deadline)| *deadline).min();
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
                result = background.join_next(), if !background.is_empty() => match result {
                    None => unreachable!("Awaiting non-empty join set that is empty"),
                    Some(Err(error)) => {
                        tracing::warn!("TUN background task failed: {error}");
                        return Ok(Some(Signal::SIGTERM));
                    },
                    Some(Ok(Ok(()))) => {
                        tracing::info!("TUN background task returned");
                        return Ok(Some(Signal::SIGTERM));
                    },
                    Some(Ok(Err(error))) => {
                        tracing::warn!("TUN background task failed: {error}");
                        return Ok(Some(Signal::SIGTERM));
                    }
                },
                handler = handlers.join_next(), if !handlers.is_empty() => match handler {
                    None => unreachable!("Awaiting non-empty join set that is empty"),
                    Some(Err(error)) => {
                        tracing::warn!("TUN handler task failed: {error}");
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
                        UpwardPacket::SYN(connection) => {
                            tracing::debug!("Received invalid SYN packet");
                            sender.send(DownwardPacket::FIN(connection)).await?;
                        },
                        UpwardPacket::Data(upward) => match upward.connection().transport() {
                            Transport::TCP => match dispatch.get(upward.connection()) {
                                Some(handler) => { let _ = handler.send(UpwardPacket::Data(upward)).await; },
                                None => {
                                    sender.send(DownwardPacket::FIN(upward.connection().clone())).await?;
                                }
                            },
                            Transport::UDP => {
                                let Host::IpAddr(ip_addr) = upward.connection().host() else {
                                    continue;
                                };
                                let peer = SocketAddr::new(ip_addr, upward.connection().port());
                                if let Some((_, local, deadline)) = datagrams.get_mut(&peer) {
                                    *deadline = Instant::now() + UDP_TIMEOUT;
                                    let local = *local;
                                    if udp_write.send((upward.data.to_vec(), peer, local)).await.is_err() {
                                        tracing::error!("Netstack UDP stream closed");
                                        return Ok(Some(Signal::SIGTERM));
                                    }
                                }
                            }
                        },
                        UpwardPacket::FIN(connection) => match connection.transport() {
                            Transport::TCP => {
                                if let Some(handler) = dispatch.remove(&connection) {
                                    let _ = handler.send(UpwardPacket::FIN(connection)).await;
                                }
                            },
                            Transport::UDP => {
                                if let Host::IpAddr(ip_addr) = connection.host() {
                                    datagrams.remove(&SocketAddr::new(ip_addr, connection.port()));
                                }
                            }
                        }
                    },
                    None => return Err(GraphError::Disconnected)
                },
                accepted = tcp_listener.next() => match accepted {
                    Some((stream, _local, remote)) => {
                        let connection = ConnectionToken::new(Host::IpAddr(remote.ip()), Transport::TCP, remote.port());
                        let (dispatch_sender, dispatch_receiver) = channel(CONNECTION_BUFFER_SIZE);
                        dispatch.insert(connection.clone(), dispatch_sender);
                        handlers.spawn(tun_tcp_handler(connection, stream, dispatch_receiver, sender.clone()));
                    },
                    None => {
                        tracing::error!("TCP listener closed");
                        return Ok(Some(Signal::SIGTERM));
                    }
                },
                datagram = udp_read.next() => match datagram {
                    Some((data, local, remote)) => {
                        let connection = match datagrams.get_mut(&remote) {
                            Some((connection, _, deadline)) => {
                                *deadline = Instant::now() + UDP_TIMEOUT;
                                connection.clone()
                            }
                            None => {
                                let connection = ConnectionToken::new(Host::IpAddr(remote.ip()), Transport::UDP, remote.port());
                                datagrams.insert(remote, (connection.clone(), local, Instant::now() + UDP_TIMEOUT));
                                sender.send(DownwardPacket::SYN(connection.clone())).await?;
                                connection
                            }
                        };
                        let data = data.into_boxed_slice();
                        if let Ok(downward) = ConnectionDownward::try_new(connection, data) { // Just drop UDP, it's proper "back pressure"
                            sender.send(DownwardPacket::Data(downward)).await?;
                        }
                    },
                    None => {
                        tracing::error!("Netstack UDP stream closed");
                        return Ok(Some(Signal::SIGTERM));
                    }
                },
                _ = async move {
                    match deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending::<()>().await
                    }
                } => {
                    let now = Instant::now();
                    let expired: Vec<SocketAddr> = datagrams.iter()
                        .filter(|(_, (_, _, deadline))| *deadline <= now)
                        .map(|(peer, _)| *peer)
                        .collect();
                    for peer in expired {
                        if let Some((connection, _, _)) = datagrams.remove(&peer) {
                            sender.send(DownwardPacket::FIN(connection)).await?;
                        }
                    }
                }
            }
        }
    }
}

/// Netstack flavor tcp handler
#[tracing::instrument(name="tun_tcp_handler", skip_all)]
async fn tun_tcp_handler(
    connection: ConnectionToken,
    stream: TcpStream,
    dispatch: Receiver<UpwardPacket>,
    sender: Sender<DownwardPacket>
) -> (ConnectionToken, Option<Signal>) {
    if sender.send(DownwardPacket::SYN(connection.clone())).await.is_err() {
        return (connection, Some(Signal::SIGTERM));
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let writer_sender = sender.clone();
    let writer_connection = connection.clone();
    let mut writer_task = AbortOnDropHandle::new(tokio_runtime().spawn(async move {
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
                    // Half-close the netstack stream so the application sees EOF.
                    let _ = tokio::time::timeout(TCP_TIMEOUT, writer.shutdown()).await;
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
