pub mod sdk;
pub mod asyncrt;
pub mod socks5;
pub mod dns;
pub mod python;
pub mod tls;
pub mod socket;
pub mod log;
pub mod tun;
pub mod router;
pub mod http;
pub mod ppp;
pub mod websocket;

#[pyo3::pymodule]
mod penprox {
    #[pymodule_export] // Does not work on use const export
    const PACKET_DATA_SIZE: usize = super::sdk::PACKET_DATA_SIZE;

    #[pymodule_export]
    use super::sdk::{
        ConnectionToken,
        PyPacketToken,
        NodeUpstreamEndToken,
        NodeDownstreamEndToken,
        NodeUpstreamInterface,
        NodeDownstreamInterface,
        NodeToken,
        GraphNode,
        NullNode
    };
    #[pymodule_export]
    use super::log::{LogLevel, set_logger, debug, info, warn, error};
    #[pymodule_export]
    use super::socket::{socket_node};
    #[pymodule_export]
    use super::socks5::{socks5_node};
    #[pymodule_export]
    use super::dns::{DNSNode};
    #[pymodule_export]
    use super::python::{PythonNode};
    #[pymodule_export]
    use super::tls::{tls_node};
    #[pymodule_export]
    use super::tun::{tun_node};
    #[pymodule_export]
    use super::router::{router_node, RoutingTableToken};
    #[pymodule_export]
    use super::ppp::{ppp_node};
    #[pymodule_export]
    use super::http::{http_node};
    #[pymodule_export]
    use super::websocket::{websocket_node};
}
