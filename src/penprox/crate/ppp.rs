//! Penprox Packing Protocol (PPP) version 1
//!
//! This protocol packs edge objects into a tunnel. It only serializes the
//! connection on SYN and is not aware of following DNS resolutions.
//!
//! Protocol frame format:
//!
//! ```text
//! +--------+----------------+------------------+
//! | type   | length         | payload          |
//! | u8     | u16            | `length` bytes   |
//! +--------+----------------+------------------+
//! ```
//!
//! Frame types:
//!
//! - `SYN` (`0x01`): `version (u8) | ticket (u32) | transport (u8) | port (u16) | family (u8) | address`
//! - `DATA` (`0x02`): `ticket (u32) | data`
//! - `FIN` (`0x03`): `ticket (u32)`
//!
//! Everything follows network byte order.
//! 
//! ticket `0` is reserved and skipped in normal operation.
//! 
//! `family` of the host is `0x04` (IPv4), `0x06` (IPv6) or `0x00` (domain).
//! Domain is packed as a length-prefixed string.

use crate::sdk::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use async_trait::async_trait;
use pyo3::prelude::*;
use tokio::sync::{OwnedMutexGuard, mpsc::{Receiver, Sender, channel}};

pub const PPP_VERSION: u8 = 0x01;

/// `| type (1 byte) | length (2 bytes, big-endian)|`
const PPP_HEADER_SIZE: usize = 3;

const PPP_TYPE_SYN: u8 = 0x01;
const PPP_TYPE_DATA: u8 = 0x02;
const PPP_TYPE_FIN: u8 = 0x03;

const PPP_TICKET_SIZE: usize = 4;

const PPP_ADDRESS_IPV4: u8 = 0x04;
const PPP_ADDRESS_IPV6: u8 = 0x06;
const PPP_ADDRESS_DOMAIN: u8 = 0x00;

const PPP_TRANSPORT_TCP: u8 = 0x00;
const PPP_TRANSPORT_UDP: u8 = 0x01;

/// Greatest value of frame `length` such that every frame fits `PACKET_DATA_SIZE`.
const PPP_MAX_FRAME_LEN: usize = PACKET_DATA_SIZE - PPP_HEADER_SIZE;

/// Maximum amount of data a frame may carry such that every frame fits `PACKET_DATA_SIZE`.
const PPP_MAX_DATA: usize = PPP_MAX_FRAME_LEN - PPP_TICKET_SIZE;

#[derive(Debug, Clone)]
pub enum PPPFrame {
    Syn { ticket: u32, host: Host, transport: Transport, port: u16 },
    Data { ticket: u32, data: Box<[u8]> },
    Fin { ticket: u32 }
}

impl PPPFrame {
    pub fn build(frame_type: u8, payload: &[u8]) -> Box<[u8]> {
        let mut frame = Vec::with_capacity(PPP_HEADER_SIZE + payload.len());
        frame.push(frame_type);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame.into_boxed_slice()
    }
    pub fn build_syn(ticket: u32, host: &Host, transport: Transport, port: u16) -> Box<[u8]> {
        let mut payload = Vec::with_capacity(1 + PPP_TICKET_SIZE + 3 + 1 + 16);
        payload.push(PPP_VERSION);
        payload.extend_from_slice(&ticket.to_be_bytes());
        payload.push(match transport {
            Transport::TCP => PPP_TRANSPORT_TCP,
            Transport::UDP => PPP_TRANSPORT_UDP
        });
        payload.extend_from_slice(&port.to_be_bytes());
        match host {
            Host::IpAddr(IpAddr::V4(ip_addr)) => {
                payload.push(PPP_ADDRESS_IPV4);
                payload.extend_from_slice(&ip_addr.octets());
            },
            Host::IpAddr(IpAddr::V6(ip_addr)) => {
                payload.push(PPP_ADDRESS_IPV6);
                payload.extend_from_slice(&ip_addr.octets());
            },
            Host::Domain(domain) => {
                let bytes = domain.as_bytes();
                let length = bytes.len().min(u8::MAX as usize);
                payload.push(PPP_ADDRESS_DOMAIN);
                payload.push(length as u8);
                payload.extend_from_slice(&bytes[..length]);
            }
        }
        PPPFrame::build(PPP_TYPE_SYN, &payload)
    }
    /// `data` must be at most `PPP_MAX_DATA` bytes.
    pub fn build_data(ticket: u32, data: &[u8]) -> Box<[u8]> {
        let mut payload = Vec::with_capacity(PPP_TICKET_SIZE + data.len());
        payload.extend_from_slice(&ticket.to_be_bytes());
        payload.extend_from_slice(data);
        PPPFrame::build(PPP_TYPE_DATA, &payload)
    }
    pub fn build_fin(ticket: u32) -> Box<[u8]> {
        PPPFrame::build(PPP_TYPE_FIN, &ticket.to_be_bytes())
    }    
    /// Pollable buffer deserializer that drains every complete frame.
    /// Incomplete trailing bytes are kept.
    /// 
    /// `Err(())` signals a malformed stream that cannot be further deserealized.
    #[allow(clippy::result_unit_err)]
    pub fn deserialze(buffer: &mut Vec<u8>) -> Result<Vec<PPPFrame>, ()> {
        let mut frames = Vec::new();
        let mut offset = 0;
        loop {
            if buffer.len() - offset < PPP_HEADER_SIZE {
                break;
            }
            let frame_type = buffer[offset];
            let length = u16::from_be_bytes([buffer[offset + 1], buffer[offset + 2]]) as usize;
            if length > PPP_MAX_FRAME_LEN {
                return Err(());
            }
            if buffer.len() - offset < PPP_HEADER_SIZE + length {
                break;
            }
            let payload = &buffer[offset + PPP_HEADER_SIZE..offset + PPP_HEADER_SIZE + length];
            frames.push(ppp_deserialize(frame_type, payload)?);
            offset += PPP_HEADER_SIZE + length;
        }
        buffer.drain(..offset);
        Ok(frames)
    }
}

/// Deserializes a single frame
fn ppp_deserialize(frame_type: u8, payload: &[u8]) -> Result<PPPFrame, ()> {
    match frame_type {
        PPP_TYPE_SYN => {
            // version | ticket | transport | port | family
            if payload.len() < 1 + PPP_TICKET_SIZE + 3 + 1 || payload[0] != PPP_VERSION {
                return Err(());
            }
            let ticket = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
            if ticket == 0 {
                return Err(());
            }
            let transport = match payload[5] {
                PPP_TRANSPORT_TCP => Transport::TCP,
                PPP_TRANSPORT_UDP => Transport::UDP,
                _ => return Err(())
            };
            let port = u16::from_be_bytes([payload[6], payload[7]]);
            let host = match payload[8] {
                PPP_ADDRESS_IPV4 => {
                    if payload.len() != 13 {
                        return Err(());
                    }
                    let mut octets = [0u8; 4];
                    octets.copy_from_slice(&payload[9..13]);
                    Host::IpAddr(IpAddr::V4(Ipv4Addr::from(octets)))
                },
                PPP_ADDRESS_IPV6 => {
                    if payload.len() != 25 {
                        return Err(());
                    }
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&payload[9..25]);
                    Host::IpAddr(IpAddr::V6(Ipv6Addr::from(octets)))
                },
                PPP_ADDRESS_DOMAIN => {
                    if payload.len() < 10 {
                        return Err(());
                    }
                    let length = payload[9] as usize;
                    if payload.len() != 10 + length {
                        return Err(());
                    }
                    match std::str::from_utf8(&payload[10..10 + length]) {
                        Ok(domain) => Host::Domain(domain.to_string()),
                        Err(_) => return Err(())
                    }
                },
                _ => return Err(())
            };
            Ok(PPPFrame::Syn { ticket, host, transport, port })
        },
        PPP_TYPE_DATA => {
            if payload.len() < PPP_TICKET_SIZE {
                return Err(());
            }
            let ticket = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if ticket == 0 {
                return Err(());
            }
            Ok(PPPFrame::Data { ticket, data: Box::from(&payload[PPP_TICKET_SIZE..]) })
        },
        PPP_TYPE_FIN => {
            if payload.len() != PPP_TICKET_SIZE {
                return Err(());
            }
            let ticket = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if ticket == 0 {
                return Err(());
            }
            Ok(PPPFrame::Fin { ticket })
        },
        _ => Err(())
    }
}

#[derive(Clone, Debug)]
enum PPPMode {
    Client(Host, u16),
    Server
}

/// Penprox Packing Protocol client node, packing one upstream into one downstream.
#[derive(Debug)]
pub struct PPPClientNode {
    session: NodeUpstreamEndToken,
    transport: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    server: (Host, u16)
}

impl PPPClientNode {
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

/// Penprox Packing Protocol server node, unpacks one upstream to one downstream.
#[derive(Debug)]
pub struct PPPServerNode {
    transport: NodeUpstreamEndToken,
    session: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>
}

impl PPPServerNode {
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

/// Penprox Packing Protocol node.
/// 
/// When provided server `(host, port)`, the node is in client mode, packs one upstream
/// to one downstream.
///
/// When provided `None`, the node is in server mode, unpacks one upstream to one downstream.
#[pyfunction]
#[pyo3(name = "PPPNode", signature = (server=None))]
pub(crate) fn ppp_node(server: Option<(Host, u16)>) -> PyResult<NodeToken> {
    match server {
        None => Ok(PPPServerNode::new()),
        Some((host, port)) => Ok(PPPClientNode::new(host, port))
    }
}

#[async_trait]
impl Node for PPPClientNode {
    #[tracing::instrument(name="PPPClientNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let transport_sender = self.transport.sender().map_err(GraphError::from)?;
        let transport_receiver = self.transport.receiver().map_err(GraphError::from)?;
        let session_sender = self.session.sender().map_err(GraphError::from)?;
        let session_receiver = self.session.receiver().map_err(GraphError::from)?;
        ppp_run::<Upward>(
            transport_sender,
            transport_receiver,
            session_sender,
            session_receiver,
            &mut self.signal_receiver,
            PPPMode::Client(self.server.0.clone(), self.server.1)
        ).await
    }
}

#[async_trait]
impl Node for PPPServerNode {
    #[tracing::instrument(name="PPPServerNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let transport_sender = self.transport.sender().map_err(GraphError::from)?;
        let transport_receiver = self.transport.receiver().map_err(GraphError::from)?;
        let session_sender = self.session.sender().map_err(GraphError::from)?;
        let session_receiver = self.session.receiver().map_err(GraphError::from)?;
        ppp_run::<Downward>(
            transport_sender,
            transport_receiver,
            session_sender,
            session_receiver,
            &mut self.signal_receiver,
            PPPMode::Server
        ).await
    }
}

/// PPPNode runtime. `Downward` is server.
#[allow(clippy::mutable_key_type)]
#[tracing::instrument(name="ppp_run", skip_all)]
async fn ppp_run<D: Direction>(
    transport_sender: Sender<D::BackwardPacket>,
    mut transport_receiver: OwnedMutexGuard<Receiver<D::ForwardPacket>>,
    session_sender: Sender<D::ForwardPacket>,
    mut session_receiver: OwnedMutexGuard<Receiver<D::BackwardPacket>>,
    signal_receiver: &mut Receiver<Signal>,
    mode: PPPMode
) -> Result<Option<Signal>, GraphError> {
    signal_receiver.clear();
    let mut tunnel: Option<ConnectionToken> = None;
    let mut tickets: Bijection<ConnectionToken, u32> = Bijection::new();
    // Iterator capable of yielding next ticket
    let mut next_ticket: u32 = rand::random();
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        tokio::select! {
            biased;
            signal = signal_receiver.recv() => match signal {
                Some(Signal::SIGTERM) => return Ok(None),
                None => {
                    tracing::error!("Signal receiver is closed");
                    return Err(GraphError::Disconnected);
                },
                Some(_) => continue
            },
            packet = session_receiver.recv() => match packet {
                Some(packet) => {
                    let detached: DetachedPacket = packet.into();
                    match ppp_pack::<D>(detached, &mut tunnel, &mut tickets, &mut next_ticket, &transport_sender, &mode).await {
                        Ok(()) => {},
                        Err(Some(signal)) => return Ok(Some(signal)),
                        Err(None) => {
                            buffer.clear();
                            if let Err(Some(signal)) = ppp_reset::<D>(&mut tunnel, &mut tickets, &session_sender).await {
                                return Ok(Some(signal));
                            }
                        }
                    }
                },
                None => return Ok(Some(Signal::SIGTERM))
            },
            packet = transport_receiver.recv() => match packet {
                Some(packet) => {
                    let detached: DetachedPacket = packet.into();
                    match ppp_unpack::<D>(detached, &mut tunnel, &mut tickets, &mut buffer, &session_sender, &transport_sender, &mode).await {
                        Ok(()) => {},
                        Err(Some(signal)) => return Ok(Some(signal)),
                        Err(None) => {
                            buffer.clear();
                            if let Err(Some(signal)) = ppp_reset::<D>(&mut tunnel, &mut tickets, &session_sender).await {
                                return Ok(Some(signal));
                            }
                        }
                    }
                },
                None => return Ok(Some(Signal::SIGTERM))
            }
        }
    }
}

/// Idempotently establish tunnel (`unwrap_or_else`)
async fn ppp_establish<D: Direction>(
    tunnel: &mut Option<ConnectionToken>,
    host: &Host,
    port: u16,
    transport_sender: &Sender<D::BackwardPacket>
) -> Result<ConnectionToken, Option<Signal>> {
    if let Some(tunnel) = tunnel {
        return Ok(tunnel.clone());
    }
    let connection = ConnectionToken::new(host.clone(), Transport::TCP, port);
    transport_sender.send(D::BackwardPacket::new_syn(connection.clone())).await.map_err(|_| Some(Signal::SIGTERM))?;
    *tunnel = Some(connection.clone());
    Ok(connection)
}

/// Handler of raw stream
#[allow(clippy::mutable_key_type)]
async fn ppp_pack<D: Direction>(
    detached: DetachedPacket,
    tunnel: &mut Option<ConnectionToken>,
    tickets: &mut Bijection<ConnectionToken, u32>,
    next_ticket: &mut u32,
    transport_sender: &Sender<D::BackwardPacket>,
    mode: &PPPMode
) -> Result<(), Option<Signal>> {
    match detached {
        DetachedPacket::SYN(connection) => {
            let PPPMode::Client(host, port) = mode else {
                // The server never packs a SYN: its sessions are created by
                // unpacking client SYN frames.
                tracing::debug!("Ignoring unexpected session SYN in server mode");
                return Ok(());
            };
            let tunnel = ppp_establish::<D>(tunnel, host, *port, transport_sender).await?;
            let ticket = ppp_next_ticket(tickets, next_ticket, connection.clone());
            let frame = PPPFrame::build_syn(ticket, &connection.host(), connection.transport(), connection.port());
            ppp_send::<D>(transport_sender, &tunnel, frame).await
        },
        DetachedPacket::Data(detached) => {
            let Some(ticket) = tickets.x_get(detached.connection()) else {
                tracing::debug!("Received data for an unknown session");
                return Ok(());
            };
            let Some(tunnel) = tunnel.clone() else {
                return Ok(());
            };
            for chunk in detached.data.chunks(PPP_MAX_DATA) {
                ppp_send::<D>(transport_sender, &tunnel, PPPFrame::build_data(ticket, chunk)).await?;
            }
            Ok(())
        },
        DetachedPacket::FIN(connection) => {
            let Some(ticket) = tickets.x_remove(&connection) else {
                return Ok(());
            };
            let Some(tunnel) = tunnel.clone() else {
                return Ok(());
            };
            ppp_send::<D>(transport_sender, &tunnel, PPPFrame::build_fin(ticket)).await
        }
    }
}

/// Handler of received packed stream
#[allow(clippy::mutable_key_type)]
async fn ppp_unpack<D: Direction>(
    detached: DetachedPacket,
    tunnel: &mut Option<ConnectionToken>,
    tickets: &mut Bijection<ConnectionToken, u32>,
    buffer: &mut Vec<u8>,
    session_sender: &Sender<D::ForwardPacket>,
    transport_sender: &Sender<D::BackwardPacket>,
    mode: &PPPMode
) -> Result<(), Option<Signal>> {
    match detached {
        DetachedPacket::SYN(connection) => {
            if !matches!(mode, PPPMode::Server) || tunnel.is_some() {
                tracing::debug!("Rejecting unexpected transport SYN");
                let _ = transport_sender.send(D::BackwardPacket::new_fin(connection)).await;
                return Ok(());
            }
            if !matches!(connection.transport(), Transport::TCP) {
                tracing::debug!("PPP tunnel must be TCP");
                let _ = transport_sender.send(D::BackwardPacket::new_fin(connection)).await;
                return Ok(());
            }
            tracing::debug!("Accepted new PPP tunnel");
            *tunnel = Some(connection);
            Ok(())
        },
        DetachedPacket::Data(detached) => {
            if !matches!(tunnel.as_ref(), Some(tunnel) if tunnel == detached.connection()) {
                tracing::debug!("Received packed data for an unknown transport connection");
                return Ok(());
            }
            buffer.extend_from_slice(&detached.data);
            let frames = PPPFrame::deserialze(buffer).map_err(|_| {
                tracing::debug!("Malformed PPP stream, tearing the tunnel down");
                None
            })?;
            for frame in frames {
                ppp_dispatch::<D>(frame, tickets, session_sender).await?;
            }
            Ok(())
        },
        DetachedPacket::FIN(connection) => {
            if matches!(tunnel.as_ref(), Some(tunnel) if tunnel == &connection) {
                tracing::debug!("PPP tunnel closed");
                return Err(None);
            }
            Ok(())
        }
    }
}

/// Send one framed packet down the tunnel
async fn ppp_send<D: Direction>(
    transport_sender: &Sender<D::BackwardPacket>,
    tunnel: &ConnectionToken,
    frame: Box<[u8]>
) -> Result<(), Option<Signal>> {
    transport_sender.send(D::BackwardPacket::new_data(tunnel.clone(), frame).await).await.map_err(|_| Some(Signal::SIGTERM))
}

/// Proceed the `u32` iterator and return a new ticket
#[allow(clippy::mutable_key_type)]
fn ppp_next_ticket(
    tickets: &mut Bijection<ConnectionToken, u32>,
    next_ticket: &mut u32,
    connection: ConnectionToken
) -> u32 {
    loop {
        let ticket = *next_ticket;
        *next_ticket = (*next_ticket).wrapping_add(1);
        if ticket == 0 || tickets.y_get(&ticket).is_some() {
            continue;
        }
        tickets.set(connection, ticket);
        return ticket;
    }
}

/// Turn one decoded frame into a session packet.
#[allow(clippy::mutable_key_type)]
async fn ppp_dispatch<D: Direction>(
    frame: PPPFrame,
    tickets: &mut Bijection<ConnectionToken, u32>,
    session_sender: &Sender<D::ForwardPacket>
) -> Result<(), Option<Signal>> {
    match frame {
        PPPFrame::Syn { ticket, host, transport, port } => {
            // Idempotently drop a session that already owns this ticket.
            if let Some(previous) = tickets.y_get(&ticket) {
                tickets.y_remove(&ticket);
                let _ = session_sender.send(D::ForwardPacket::new_fin(previous)).await;
            }
            let connection = ConnectionToken::new(host, transport, port);
            tickets.set(connection.clone(), ticket);
            session_sender.send(D::ForwardPacket::new_syn(connection)).await.map_err(|_| Some(Signal::SIGTERM))?;
        },
        PPPFrame::Data { ticket, data } => {
            let Some(connection) = tickets.y_get(&ticket) else {
                tracing::debug!("Received packed data for an unknown ticket");
                return Ok(());
            };
            session_sender.send(D::ForwardPacket::new_data(connection, data).await).await.map_err(|_| Some(Signal::SIGTERM))?;
        },
        PPPFrame::Fin { ticket } => {
            let Some(connection) = tickets.y_remove(&ticket) else {
                return Ok(());
            };
            session_sender.send(D::ForwardPacket::new_fin(connection)).await.map_err(|_| Some(Signal::SIGTERM))?;
        }
    }
    Ok(())
}

/// Drop the tunnel and FIN every session it carried.
#[allow(clippy::mutable_key_type)]
async fn ppp_reset<D: Direction>(
    tunnel: &mut Option<ConnectionToken>,
    tickets: &mut Bijection<ConnectionToken, u32>,
    session_sender: &Sender<D::ForwardPacket>
) -> Result<(), Option<Signal>> {
    *tunnel = None;
    for connection in tickets.x_keys() {
        tickets.x_remove(&connection);
        session_sender.send(D::ForwardPacket::new_fin(connection)).await.map_err(|_| Some(Signal::SIGTERM))?;
    }
    Ok(())
}
