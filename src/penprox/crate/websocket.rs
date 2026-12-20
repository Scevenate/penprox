use crate::sdk::*;
use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use pyo3::prelude::*;
use sha1::{Digest, Sha1};
use tokio::{sync::{OwnedMutexGuard, mpsc::{Receiver, Sender, channel}}, task::JoinSet};

const WEBSOCKET_HANDSHAKE_BUFFER_SIZE: usize = 8192;

/// Absolute limit on frame size used to prevent large frame attacks
const WEBSOCKET_FRAME_LIMIT: usize = 1024 * 1024;

/// Worst-case frame overhead: 2 (base header) + 8 (64-bit extended length) + 4 (mask key).
const WEBSOCKET_FRAME_OVERHEAD: usize = 14;

const WEBSOCKET_PING_INTERVAL: Duration = std::time::Duration::from_secs(100);
const WEBSOCKET_PING_TIMEOUT: Duration = Duration::from_secs(20);

/// Largest clear payload whose encoded frame still fits `PACKET_DATA_SIZE`.
const WEBSOCKET_MAX_DATA: usize = PACKET_DATA_SIZE - WEBSOCKET_FRAME_OVERHEAD;

const WEBSOCKET_REPLY_BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
const WEBSOCKET_REPLY_NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const WEBSOCKET_OPCODE_CONTINUATION: u8 = 0x0;
const WEBSOCKET_OPCODE_TEXT: u8 = 0x1;
const WEBSOCKET_OPCODE_BINARY: u8 = 0x2;
const WEBSOCKET_OPCODE_CLOSE: u8 = 0x8;
const WEBSOCKET_OPCODE_PING: u8 = 0x9;
const WEBSOCKET_OPCODE_PONG: u8 = 0xA;

const WEBSOCKET_CLOSE_PROTOCOL_ERROR: [u8; 2] = [0x03, 0xEA];

const WEBSOCKET_PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'?')
    .add(b'{')
    .add(b'}')
    .add(b'%');

// We actually don't need a decode method btw
fn encode_path(path: &str) -> String {
    utf8_percent_encode(path, WEBSOCKET_PATH_ENCODE_SET).to_string()
}

/// Get field in headers by case-insensitive name
fn header<'a>(headers: &'a [httparse::Header<'a>], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value)
}

/// If comma separated header contains a case-insensitive token
fn contains_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
}

/// Compute `Sec-WebSocket-Accept`
fn accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WEBSOCKET_GUID);
    STANDARD.encode(hasher.finalize())
}

/// Generate `Sec-WebSocket-Key`.
fn generate_key() -> String {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    STANDARD.encode(bytes)
}

/// Return code (parse result) of `parse_upgrade`
enum Upgrade {
    Incomplete,
    /// Malformed, or not a WebSocket upgrade request.
    BadRequest,
    /// A valid upgrade request for a path this node does not serve.
    NotFound,
    /// A valid upgrade request; carries the client key and consumed byte count.
    Accept(String, usize),
}

/// Parse a server-side WebSocket upgrade request, validating `path`.
fn parse_upgrade(buffer: &[u8], path: &Option<Arc<str>>) -> Upgrade {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(buffer) {
        Ok(httparse::Status::Complete(consumed)) => {
            let (Some(method), Some(target)) = (request.method, request.path) else {
                return Upgrade::BadRequest;
            };
            if method != "GET" {
                return Upgrade::BadRequest;
            }
            let request_path = target.split('?').next().unwrap_or(target);
            if let Some(path) = path && **path != *request_path {
                return Upgrade::NotFound;
            }
            let Some(upgrade) = header(request.headers, "Upgrade") else {
                return Upgrade::BadRequest;
            };
            if !upgrade.eq_ignore_ascii_case(b"websocket") {
                return Upgrade::BadRequest;
            }
            let Some(connection) = header(request.headers, "Connection") else {
                return Upgrade::BadRequest;
            };
            if !contains_token(connection, b"upgrade") {
                return Upgrade::BadRequest;
            }
            let Some(version) = header(request.headers, "Sec-WebSocket-Version") else {
                return Upgrade::BadRequest;
            };
            if version != b"13" {
                return Upgrade::BadRequest;
            }
            let Some(key) = header(request.headers, "Sec-WebSocket-Key") else {
                return Upgrade::BadRequest;
            };
            let Ok(key) = std::str::from_utf8(key) else {
                return Upgrade::BadRequest;
            };
            Upgrade::Accept(key.trim().to_string(), consumed)
        },
        Ok(httparse::Status::Partial) => {
            if buffer.len() > WEBSOCKET_HANDSHAKE_BUFFER_SIZE {
                Upgrade::BadRequest
            } else {
                Upgrade::Incomplete
            }
        },
        Err(_) => Upgrade::BadRequest
    }
}

/// Return code (parse result) of `parse_accept`
enum Accept {
    Incomplete,
    Invalid,
    Ok(usize)
}

/// Parse a server-side handshake reply, validating against `Sec-WebSocket-Key`.
fn parse_accept(buffer: &[u8], key: &str) -> Accept {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    match response.parse(buffer) {
        Ok(httparse::Status::Complete(consumed)) => {
            if response.code != Some(101) {
                return Accept::Invalid;
            }
            let Some(upgrade) = header(response.headers, "Upgrade") else {
                return Accept::Invalid;
            };
            if !upgrade.eq_ignore_ascii_case(b"websocket") {
                return Accept::Invalid;
            }
            let Some(connection) = header(response.headers, "Connection") else {
                return Accept::Invalid;
            };
            if !contains_token(connection, b"upgrade") {
                return Accept::Invalid;
            }
            let expected = accept_key(key);
            let Some(accept) = header(response.headers, "Sec-WebSocket-Accept") else {
                return Accept::Invalid;
            };
            if accept != expected.as_bytes() {
                return Accept::Invalid;
            }
            Accept::Ok(consumed)
        },
        Ok(httparse::Status::Partial) => {
            if buffer.len() > WEBSOCKET_HANDSHAKE_BUFFER_SIZE {
                Accept::Invalid
            } else {
                Accept::Incomplete
            }
        },
        Err(_) => Accept::Invalid
    }
}

/// Build server handshake reply against `Sec-WebSocket-Key`.
fn build_accept(key: &str) -> Box<[u8]> {
    let accept = accept_key(key);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    ).into_bytes().into_boxed_slice()
}

/// Build a client handshake request.
fn build_upgrade(path: &Option<Arc<str>>, host: &Host, port: u16, key: &str) -> Box<[u8]> {
    let authority = match host {
        Host::Domain(domain) => format!("{domain}:{port}"),
        Host::IpAddr(IpAddr::V4(ip_addr)) => format!("{ip_addr}:{port}"),
        Host::IpAddr(IpAddr::V6(ip_addr)) => format!("[{ip_addr}]:{port}")
    };
    let request_path = match path {
        Some(path) => &**path,
        None => &format!("/{}", uuid::Uuid::new_v4())
    };
    format!(
        "GET {request_path} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ).into_bytes().into_boxed_slice()
}

/// Encode a single WebSocket frame.
fn build_frame(opcode: u8, fin: bool, payload: &[u8], mask: bool) -> Box<[u8]> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push((if fin { 0x80 } else { 0x00 }) | opcode);
    let mask_bit = if mask { 0x80 } else { 0x00 };
    let length = payload.len();
    if length < 126 {
        frame.push(mask_bit | length as u8);
    } else if length <= u16::MAX as usize {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(length as u64).to_be_bytes());
    }
    if mask {
        let key: [u8; 4] = rand::random();
        frame.extend_from_slice(&key);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ key[index % 4]);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    frame.into_boxed_slice()
}

enum WsFrame {
    Incomplete,
    Invalid,
    /// Data frame (text / binary / continuation)
    Data(Box<[u8]>),
    Ping(Box<[u8]>),
    Pong,
    Close
}

/// `BufferedStream` wrapper, place for incomplete inbound data. Also contains basic conf.
struct WebSocketStream {
    /// Raw inbound bytes not yet decoded.
    buffer: Vec<u8>,
    /// Whether inbound frames must be masked (true on the server).
    inbound_masked: bool,
    /// Whether outbound frames must be masked (true on the client).
    outbound_masked: bool
}

impl WebSocketStream {
    fn new(buffer: Vec<u8>, inbound_masked: bool, outbound_masked: bool) -> Self {
        Self {
            buffer,
            inbound_masked,
            outbound_masked
        }
    }

    /// Append raw inbound bytes.
    fn push(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// Poll iter next parse_frame
    fn next_frame(&mut self) -> WsFrame {
        let buffer = &self.buffer;
        if buffer.len() < 2 {
            return WsFrame::Incomplete;
        }
        let first = buffer[0];
        let second = buffer[1];
        // No extensions are negotiated: reserved bits must be clear.
        if first & 0x70 != 0 {
            return WsFrame::Invalid;
        }
        let opcode = first & 0x0F;
        let fin = first & 0x80 != 0;
        let masked = second & 0x80 != 0;
        if masked != self.inbound_masked {
            return WsFrame::Invalid;
        }
        let short = (second & 0x7F) as usize;
        let is_control = opcode >= 0x8;
        // Control frames must be final and carry at most 125 bytes.
        if is_control && (!fin || short > 125) {
            return WsFrame::Invalid;
        }
        let (length, mut offset) = match short {
            126 => {
                if buffer.len() < 4 {
                    return WsFrame::Incomplete;
                }
                (u16::from_be_bytes([buffer[2], buffer[3]]) as usize, 4)
            },
            127 => {
                if buffer.len() < 10 {
                    return WsFrame::Incomplete;
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&buffer[2..10]);
                let length = u64::from_be_bytes(bytes);
                if length > usize::MAX as u64 || length > WEBSOCKET_FRAME_LIMIT as u64 {
                    return WsFrame::Invalid;
                }
                (length as usize, 10)
            },
            length => (length, 2)
        };
        if length > WEBSOCKET_FRAME_LIMIT {
            return WsFrame::Invalid;
        }
        let mask = if masked {
            if buffer.len() < offset + 4 {
                return WsFrame::Incomplete;
            }
            let mut key = [0u8; 4];
            key.copy_from_slice(&buffer[offset..offset + 4]);
            offset += 4;
            Some(key)
        } else {
            None
        };
        if buffer.len() < offset + length {
            return WsFrame::Incomplete;
        }
        let mut payload = buffer[offset..offset + length].to_vec();
        if let Some(key) = mask {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[index % 4];
            }
        }
        self.buffer.drain(..offset + length);
        match opcode {
            WEBSOCKET_OPCODE_CONTINUATION | WEBSOCKET_OPCODE_TEXT | WEBSOCKET_OPCODE_BINARY => {
                WsFrame::Data(payload.into_boxed_slice())
            },
            WEBSOCKET_OPCODE_CLOSE => WsFrame::Close,
            WEBSOCKET_OPCODE_PING => WsFrame::Ping(payload.into_boxed_slice()),
            WEBSOCKET_OPCODE_PONG => WsFrame::Pong,
            _ => WsFrame::Invalid
        }
    }
}

/// Return code of inbound drain + pump
#[allow(clippy::upper_case_acronyms)] // Bro who writes Eof
enum Pump {
    Ok,
    EOF,
    Err
}

/// Drain & pump inbound buffer
async fn websocket_pump<D: Direction>(
    stream: &mut WebSocketStream,
    connection: &ConnectionToken,
    transport_sender: &Sender<D::BackwardPacket>,
    session_sender: &Sender<D::ForwardPacket>,
    ponged: &mut bool
) -> Result<Pump, Option<Signal>> {
    loop {
        match stream.next_frame() {
            WsFrame::Incomplete => return Ok(Pump::Ok),
            WsFrame::Invalid => return Ok(Pump::Err),
            WsFrame::Pong => {
                *ponged = true;
                continue
            },
            WsFrame::Close => return Ok(Pump::EOF),
            WsFrame::Data(payload) => {
                // A decoded frame may be far larger than one session packet.
                for chunk in payload.chunks(PACKET_DATA_SIZE) {
                    let data = Box::from(chunk);
                    if session_sender.send(D::ForwardPacket::new_data(connection.clone(), data).await).await.is_err() {
                        return Err(Some(Signal::SIGTERM));
                    }
                }
            },
            WsFrame::Ping(payload) => {
                let frame = build_frame(WEBSOCKET_OPCODE_PONG, true, &payload, stream.outbound_masked);
                if transport_sender.send(D::BackwardPacket::new_data(connection.clone(), frame).await).await.is_err() {
                    return Err(Some(Signal::SIGTERM));
                }
            }
        }
    }
}

/// Util: Close the one / two (established) side connections with catch `Signal` failure.
async fn websocket_close<D: Direction>(
    connection: ConnectionToken,
    transport_sender: &Sender<D::BackwardPacket>,
    session_sender: &Sender<D::ForwardPacket>,
    established: bool
) -> Option<Signal> {
    if transport_sender.send(D::BackwardPacket::new_fin(connection.clone())).await.is_err() {
        return Some(Signal::SIGTERM);
    }
    if established && session_sender.send(D::ForwardPacket::new_fin(connection)).await.is_err() {
        return Some(Signal::SIGTERM);
    }
    None
}

/// Take over the just-established connection and perform handshake.
/// Will return a established ws conn or err (w/ conn clean up done).
#[tracing::instrument(name="websocket_handshake", skip_all)]
#[allow(clippy::type_complexity)]
async fn websocket_handshake<D: Direction>(
    connection: ConnectionToken,
    transport_receiver: &mut Receiver<D::ForwardPacket>,
    session_receiver: &mut Receiver<D::BackwardPacket>,
    transport_sender: &Sender<D::BackwardPacket>,
    session_sender: &Sender<D::ForwardPacket>,
    is_server: bool,
    path: Option<Arc<str>>
) -> Result<(WebSocketStream, Vec<Box<[u8]>>), Option<Signal>> {
    if is_server {
        let mut buffer = Vec::new();
        loop {
            tokio::select! {
                biased;
                packet = transport_receiver.recv() => {
                    let Some(packet) = packet else {
                        return Err(websocket_close::<D>(connection, transport_sender, session_sender, false).await);
                    };
                    let detached: DetachedPacket = packet.into();
                    match detached {
                        DetachedPacket::Data(attached) => {
                            buffer.extend_from_slice(&attached.data);
                            match parse_upgrade(&buffer, &path) {
                                Upgrade::Incomplete => continue,
                                Upgrade::BadRequest => {
                                    tracing::debug!("Invalid WebSocket upgrade request");
                                    let _ = transport_sender.send(D::BackwardPacket::new_data(connection.clone(), Box::from(WEBSOCKET_REPLY_BAD_REQUEST)).await).await;
                                    let _ = transport_sender.send(D::BackwardPacket::new_fin(connection)).await;
                                    return Err(None);
                                },
                                Upgrade::NotFound => {
                                    tracing::debug!("WebSocket path not found");
                                    let _ = transport_sender.send(D::BackwardPacket::new_data(connection.clone(), Box::from(WEBSOCKET_REPLY_NOT_FOUND)).await).await;
                                    let _ = transport_sender.send(D::BackwardPacket::new_fin(connection)).await;
                                    return Err(None);
                                },
                                Upgrade::Accept(key, consumed) => {
                                    let response = build_accept(&key);
                                    if transport_sender.send(D::BackwardPacket::new_data(connection.clone(), response).await).await.is_err() {
                                        return Err(Some(Signal::SIGTERM));
                                    }
                                    if session_sender.send(D::ForwardPacket::new_syn(connection.clone())).await.is_err() {
                                        return Err(Some(Signal::SIGTERM));
                                    }
                                    tracing::debug!("Established WebSocket connection");
                                    let leftover = buffer.split_off(consumed);
                                    return Ok((WebSocketStream::new(leftover, true, false), Vec::new()));
                                }
                            }
                        },
                        DetachedPacket::FIN(_) => return Err(websocket_close::<D>(connection, transport_sender, session_sender, false).await),
                        DetachedPacket::SYN(_) => {
                            tracing::debug!("Received invalid SYN packet");
                            if transport_sender.send(D::BackwardPacket::new_fin(connection)).await.is_err() {
                                return Err(Some(Signal::SIGTERM));
                            }
                            return Err(None);
                        }
                    }
                },
                packet = session_receiver.recv() => {
                    // The clear side is downstream and must stay silent until the
                    // handshake establishes it.
                    let Some(packet) = packet else {
                        return Err(websocket_close::<D>(connection, transport_sender, session_sender, false).await);
                    };
                    let detached: DetachedPacket = packet.into();
                    if detached.is_syn() {
                        tracing::debug!("Received invalid SYN packet");
                        if transport_sender.send(D::BackwardPacket::new_fin(connection)).await.is_err() {
                            return Err(Some(Signal::SIGTERM));
                        }
                        return Err(None);
                    }
                    return Err(websocket_close::<D>(connection, transport_sender, session_sender, false).await);
                }
            }
        }
    } else {
        let key = generate_key();
        let request = build_upgrade(&path, &connection.host(), connection.port(), &key);
        if transport_sender.send(D::BackwardPacket::new_syn(connection.clone())).await.is_err() {
            return Err(Some(Signal::SIGTERM));
        }
        if transport_sender.send(D::BackwardPacket::new_data(connection.clone(), request).await).await.is_err() {
            return Err(Some(Signal::SIGTERM));
        }
        let mut buffer = Vec::new();
        let mut queue: Vec<Box<[u8]>> = Vec::new();
        loop {
            tokio::select! {
                biased;
                packet = transport_receiver.recv() => {
                    let Some(packet) = packet else {
                        return Err(websocket_close::<D>(connection, transport_sender, session_sender, true).await);
                    };
                    let detached: DetachedPacket = packet.into();
                    match detached {
                        DetachedPacket::Data(attached) => {
                            buffer.extend_from_slice(&attached.data);
                            match parse_accept(&buffer, &key) {
                                Accept::Incomplete => continue,
                                Accept::Invalid => {
                                    tracing::debug!("Invalid WebSocket handshake reply");
                                    return Err(websocket_close::<D>(connection, transport_sender, session_sender, true).await);
                                },
                                Accept::Ok(consumed) => {
                                    tracing::debug!("Established WebSocket connection with server");
                                    let leftover = buffer.split_off(consumed);
                                    return Ok((WebSocketStream::new(leftover, false, true), queue));
                                }
                            }
                        },
                        DetachedPacket::FIN(_) => return Err(websocket_close::<D>(connection, transport_sender, session_sender, true).await),
                        DetachedPacket::SYN(_) => {
                            tracing::debug!("Received invalid SYN packet");
                            if transport_sender.send(D::BackwardPacket::new_fin(connection)).await.is_err() {
                                return Err(Some(Signal::SIGTERM));
                            }
                            return Err(None);
                        }
                    }
                },
                packet = session_receiver.recv() => {
                    let Some(packet) = packet else {
                        return Err(websocket_close::<D>(connection, transport_sender, session_sender, true).await);
                    };
                    let detached: DetachedPacket = packet.into();
                    match detached {
                        // Clear payload sent before the handshake completes is
                        // framed once the connection is established.
                        DetachedPacket::Data(attached) => queue.push(attached.data),
                        DetachedPacket::FIN(_) => return Err(websocket_close::<D>(connection, transport_sender, session_sender, true).await),
                        DetachedPacket::SYN(_) => {
                            tracing::debug!("Received invalid SYN packet");
                            if transport_sender.send(D::BackwardPacket::new_fin(connection)).await.is_err() {
                                return Err(Some(Signal::SIGTERM));
                            }
                            return Err(None);
                        }
                    }
                }
            }
        }
    }
}

/// Main handler of a connection (handshake + relay)
#[tracing::instrument(name="websocket_handler", skip_all)]
async fn websocket_handler<D: Direction>(
    connection: ConnectionToken,
    mut transport_receiver: Receiver<D::ForwardPacket>,
    mut session_receiver: Receiver<D::BackwardPacket>,
    transport_sender: Sender<D::BackwardPacket>,
    session_sender: Sender<D::ForwardPacket>,
    is_server: bool,
    path: Option<Arc<str>>
) -> (ConnectionToken, Option<Signal>) {
    let (mut stream, queue) = match websocket_handshake::<D>(
        connection.clone(),
        &mut transport_receiver,
        &mut session_receiver,
        &transport_sender,
        &session_sender,
        is_server,
        path
    ).await {
        Ok(established) => established,
        Err(signal) => return (connection, signal)
    };
    // Flush clear payload that arrived before the handshake completed.
    // 
    // AI did this because TLS did this, which is reasonable for efficiency.
    // Not necessary for ws but okay to add...
    for data in queue {
        for chunk in data.chunks(WEBSOCKET_MAX_DATA) {
            let frame = build_frame(WEBSOCKET_OPCODE_BINARY, true, chunk, stream.outbound_masked);
            if transport_sender.send(D::BackwardPacket::new_data(connection.clone(), frame).await).await.is_err() {
                return (connection, Some(Signal::SIGTERM));
            }
        }
    }
    // ping timer
    let mut ping = tokio::time::interval(WEBSOCKET_PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    // pong timer
    let mut pong = None;
    loop {
        // output parameter for if pump received a pong
        let mut ponged = false;
        let result = websocket_pump::<D>(&mut stream, &connection, &transport_sender, &session_sender, &mut ponged).await;
        if ponged {
            pong = None;
        }
        match result {
            Ok(Pump::Ok) => {}
            Ok(Pump::EOF) => {
                tracing::debug!("WebSocket connection closed by peer");
                let close = build_frame(WEBSOCKET_OPCODE_CLOSE, true, &[], stream.outbound_masked);
                let _ = transport_sender.send(D::BackwardPacket::new_data(connection.clone(), close).await).await;
                return (connection.clone(), websocket_close::<D>(connection, &transport_sender, &session_sender, true).await);
            },
            Ok(Pump::Err) => {
                tracing::debug!("WebSocket protocol violation");
                let close = build_frame(WEBSOCKET_OPCODE_CLOSE, true, &WEBSOCKET_CLOSE_PROTOCOL_ERROR, stream.outbound_masked);
                let _ = transport_sender.send(D::BackwardPacket::new_data(connection.clone(), close).await).await;
                return (connection.clone(), websocket_close::<D>(connection, &transport_sender, &session_sender, true).await);
            },
            Err(signal) => return (connection, signal)
        }
        tokio::select! {
            biased;
            packet = transport_receiver.recv() => match packet {
                Some(packet) => {
                    let detached: DetachedPacket = packet.into();
                    match detached {
                        DetachedPacket::Data(attached) => stream.push(&attached.data),
                        DetachedPacket::FIN(_) => {
                            let close = build_frame(WEBSOCKET_OPCODE_CLOSE, true, &[], stream.outbound_masked);
                            let _ = transport_sender.send(D::BackwardPacket::new_data(connection.clone(), close).await).await;
                            return (connection.clone(), websocket_close::<D>(connection, &transport_sender, &session_sender, true).await);
                        },
                        DetachedPacket::SYN(_) => {
                            tracing::debug!("Received invalid SYN packet");
                            if transport_sender.send(D::BackwardPacket::new_fin(connection.clone())).await.is_err() {
                                return (connection, Some(Signal::SIGTERM));
                            }
                            return (connection, None);
                        }
                    }
                },
                None => return (connection.clone(), websocket_close::<D>(connection, &transport_sender, &session_sender, true).await)
            },
            packet = session_receiver.recv() => match packet {
                Some(packet) => {
                    let detached: DetachedPacket = packet.into();
                    match detached {
                        DetachedPacket::Data(attached) => {
                            for chunk in attached.data.chunks(WEBSOCKET_MAX_DATA) {
                                let frame = build_frame(WEBSOCKET_OPCODE_BINARY, true, chunk, stream.outbound_masked);
                                if transport_sender.send(D::BackwardPacket::new_data(connection.clone(), frame).await).await.is_err() {
                                    return (connection, Some(Signal::SIGTERM));
                                }
                            }
                        },
                        DetachedPacket::FIN(_) => {
                            let close = build_frame(WEBSOCKET_OPCODE_CLOSE, true, &[], stream.outbound_masked);
                            let _ = transport_sender.send(D::BackwardPacket::new_data(connection.clone(), close).await).await;
                            return (connection.clone(), websocket_close::<D>(connection, &transport_sender, &session_sender, true).await);
                        },
                        DetachedPacket::SYN(_) => {
                            tracing::debug!("Received invalid SYN packet");
                            if session_sender.send(D::ForwardPacket::new_fin(connection.clone())).await.is_err() {
                                return (connection, Some(Signal::SIGTERM));
                            }
                            return (connection, None);
                        }
                    }
                },
                None => return (connection.clone(), websocket_close::<D>(connection, &transport_sender, &session_sender, true).await)
            },
            _ = ping.tick() => {
                if transport_sender.send(D::BackwardPacket::new_data(connection.clone(), build_frame(
                    WEBSOCKET_OPCODE_PING,
                    true,
                    &[],
                    stream.outbound_masked
                )).await).await.is_err() {
                    return (connection, Some(Signal::SIGTERM));
                };
                pong = Some(tokio::time::Instant::now() + WEBSOCKET_PING_TIMEOUT);
            },
            _ = async {
                match pong {
                    Some(pong) => tokio::time::sleep_until(pong).await,
                    None => std::future::pending().await
                }
            }, if pong.is_some() => {
                tracing::debug!("WebSocket pong timeout");
                // No close notify to disconnected peer
                return (connection.clone(), websocket_close::<D>(connection, &transport_sender, &session_sender, true).await);
            }
        }
    }
}

/// WebSocket server node. Unwraps one upstream ws payload into one downstream.
///
/// Returns `404` on other paths, and `400` on plain http protocol.
#[derive(Debug)]
pub struct WebSocketServerNode {
    transport: NodeUpstreamEndToken,
    session: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    path: Option<Arc<str>>
}

impl WebSocketServerNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(path: Option<String>) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let transport = NodeUpstreamEndToken::new();
        let session = NodeDownstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                transport: transport.clone(),
                session: session.clone(),
                signal_receiver,
                path: path.map(|p| Arc::from(encode_path(&p)))
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![transport]),
            NodeDownstreamInterface::new(vec![session])
        )
    }
}

/// WebSocket client node. Wraps one upstream into one ws downstream.
///
/// Requests ws upgrade on http `path`.
#[derive(Debug)]
pub struct WebSocketClientNode {
    session: NodeUpstreamEndToken,
    transport: NodeDownstreamEndToken,
    signal_receiver: Receiver<Signal>,
    path: Option<Arc<str>>
}

impl WebSocketClientNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(path: Option<String>) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let session = NodeUpstreamEndToken::new();
        let transport = NodeDownstreamEndToken::new();
        NodeToken::new(
            Box::new(Self {
                session: session.clone(),
                transport: transport.clone(),
                signal_receiver,
                path: path.map(|p| Arc::from(encode_path(&p)))
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![session]),
            NodeDownstreamInterface::new(vec![transport])
        )
    }
}

/// Build a WebSocket node. `is_server` or client.
///
/// A WebSocket node is a trivial wrapper middleware without proxy semantics.
#[pyfunction]
#[pyo3(name = "WebSocketNode", signature = (is_server=false, path=None))]
pub(crate) fn websocket_node(is_server: bool, path: Option<String>) -> PyResult<NodeToken> {
    if is_server {
        Ok(WebSocketServerNode::new(path))
    } else {
        Ok(WebSocketClientNode::new(path))
    }
}

#[async_trait]
impl Node for WebSocketServerNode {
    #[tracing::instrument(name="WebSocketServerNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let transport_sender = self.transport.sender().map_err(GraphError::from)?;
        let transport_receiver = self.transport.receiver().map_err(GraphError::from)?;
        let session_sender = self.session.sender().map_err(GraphError::from)?;
        let session_receiver = self.session.receiver().map_err(GraphError::from)?;
        websocket_run::<Downward>(
            transport_sender,
            transport_receiver,
            session_sender,
            session_receiver,
            &mut self.signal_receiver,
            true,
            self.path.clone()
        ).await
    }
}

#[async_trait]
impl Node for WebSocketClientNode {
    #[tracing::instrument(name="WebSocketClientNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let session_sender = self.session.sender().map_err(GraphError::from)?;
        let session_receiver = self.session.receiver().map_err(GraphError::from)?;
        let transport_sender = self.transport.sender().map_err(GraphError::from)?;
        let transport_receiver = self.transport.receiver().map_err(GraphError::from)?;
        websocket_run::<Upward>(
            transport_sender,
            transport_receiver,
            session_sender,
            session_receiver,
            &mut self.signal_receiver,
            false,
            self.path.clone()
        ).await
    }
}

/// Shared runtime for both WebSocket server and client.
#[allow(clippy::mutable_key_type)]
#[tracing::instrument(name="websocket_run", skip_all)]
async fn websocket_run<D: Direction>(
    transport_sender: Sender<D::BackwardPacket>,
    mut transport_receiver: OwnedMutexGuard<Receiver<D::ForwardPacket>>,
    session_sender: Sender<D::ForwardPacket>,
    mut session_receiver: OwnedMutexGuard<Receiver<D::BackwardPacket>>,
    signal_receiver: &mut Receiver<Signal>,
    is_server: bool,
    path: Option<Arc<str>>
) -> Result<Option<Signal>, GraphError> {
    signal_receiver.clear();
    let trigger_is_transport = is_server;
    #[allow(clippy::type_complexity)]
    let mut dispatch: HashMap<ConnectionToken, (Sender<D::ForwardPacket>, Sender<D::BackwardPacket>)> = HashMap::new();
    let mut handlers: JoinSet<(ConnectionToken, Option<Signal>)> = JoinSet::new();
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
                    tracing::warn!("WebSocket handler task failed: {error}");
                    continue;
                }
                Some(Ok((connection, signal))) => {
                    dispatch.remove(&connection);
                    if let Some(signal) = signal {
                        tracing::warn!("WebSocket handler returned signal {:?}, propagating", signal);
                        return Ok(Some(signal));
                    }
                    continue;
                }
            },
            packet = transport_receiver.recv() => match packet {
                Some(packet) if packet.is_syn() && trigger_is_transport => {
                    if !matches!(packet.connection().transport(), Transport::TCP) {
                        tracing::debug!("WebSocket is only supported over TCP");
                        transport_sender.send(D::BackwardPacket::new_fin(packet.connection().clone())).await?;
                        continue;
                    }
                    let connection = packet.connection().clone();
                    let (transport_dispatch, transport_handler) = channel(CONNECTION_BUFFER_SIZE);
                    let (session_dispatch, session_handler) = channel(CONNECTION_BUFFER_SIZE);
                    dispatch.insert(connection.clone(), (transport_dispatch, session_dispatch));
                    handlers.spawn(websocket_handler::<D>(
                        connection,
                        transport_handler,
                        session_handler,
                        transport_sender.clone(),
                        session_sender.clone(),
                        is_server,
                        path.clone()
                    ));
                },
                Some(packet) if packet.is_syn() => {
                    tracing::debug!("Received invalid SYN packet");
                    transport_sender.send(D::BackwardPacket::new_fin(packet.connection().clone())).await?;
                },
                Some(packet) => {
                    match dispatch.get(packet.connection()) {
                        Some((sender, _)) => { let _ = sender.send(packet).await; },
                        None if !packet.is_fin() => {
                            tracing::debug!("Received packet that does not belong");
                            transport_sender.send(D::BackwardPacket::new_fin(packet.connection().clone())).await?;
                        },
                        None => continue
                    }
                },
                None => return Ok(None)
            },
            packet = session_receiver.recv() => match packet {
                Some(packet) if packet.is_syn() && !trigger_is_transport => {
                    if !matches!(packet.connection().transport(), Transport::TCP) {
                        tracing::debug!("WebSocket is only supported over TCP");
                        session_sender.send(D::ForwardPacket::new_fin(packet.connection().clone())).await?;
                        continue;
                    }
                    let connection = packet.connection().clone();
                    let (transport_dispatch, transport_handler) = channel(CONNECTION_BUFFER_SIZE);
                    let (session_dispatch, session_handler) = channel(CONNECTION_BUFFER_SIZE);
                    dispatch.insert(connection.clone(), (transport_dispatch, session_dispatch));
                    handlers.spawn(websocket_handler::<D>(
                        connection,
                        transport_handler,
                        session_handler,
                        transport_sender.clone(),
                        session_sender.clone(),
                        is_server,
                        path.clone()
                    ));
                },
                Some(packet) if packet.is_syn() => {
                    tracing::debug!("Received invalid SYN packet");
                    session_sender.send(D::ForwardPacket::new_fin(packet.connection().clone())).await?;
                },
                Some(packet) => {
                    match dispatch.get(packet.connection()) {
                        Some((_, sender)) => { let _ = sender.send(packet).await; },
                        None if !packet.is_fin() => {
                            tracing::debug!("Received packet that does not belong");
                            session_sender.send(D::ForwardPacket::new_fin(packet.connection().clone())).await?;
                        },
                        None => continue
                    }
                },
                None => return Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_encode() {
        let websocket_client = WebSocketClientNode::new(Some(r"/Beep ^^&&%%//\\/\/   Boop ".to_string()));
        let websocket_server = WebSocketServerNode::new(Some(r"/Beep ^^&&%%//\\/\/   Boop ".to_string()));
        let graph_source = websocket_client.upstreams().get(0).expect("WebSocketNode has no upstream");
        let graph_destination = websocket_server.downstreams().get(0).expect("WebSocketNode has no downstream");
        let source = NodeDownstreamEndToken::new();
        let destination = NodeUpstreamEndToken::new();
        source.connect(&graph_source);
        destination.connect(&graph_destination);
        websocket_client.downstreams().connect(&websocket_server.upstreams()).expect("Cannot connect nodes");
        let graph = GraphNode::new(vec![websocket_client, websocket_server]);
        let rt_graph = graph.clone();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Cannot build tokio runtime");
            rt.block_on(rt_graph.run()).expect("Cannot run graph").expect("Graph died");
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Cannot build tokio runtime");
        rt.block_on(async move {
            let connection = ConnectionToken::new(Host::Domain("Beep Boop".to_string()), Transport::TCP, 53);
            let sender = source.sender().expect("Cannot get sender");
            let mut receiver = destination.receiver().expect("Cannot get receiver");
            sender.send(DownwardPacket::SYN(connection.clone())).await.expect("Cannot send SYN");
            assert!(matches!(receiver.recv().await, Some(DownwardPacket::SYN(_))));
            sender.send(DownwardPacket::Data(ConnectionAttached::new(connection.clone(), Box::new([112u8; PACKET_DATA_SIZE])).await)).await.expect("Cannot send data");
            assert!(matches!(receiver.recv().await, Some(DownwardPacket::Data(_))));
            sender.send(DownwardPacket::FIN(connection)).await.expect("Cannot send FIN");
            graph.signal(Signal::SIGTERM);
            handle.join().expect("Cannot join thread");
        });
    }
}
