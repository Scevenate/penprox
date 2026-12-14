use std::{collections::HashMap, net::{IpAddr, Ipv4Addr, Ipv6Addr}, sync::{Arc, Mutex as MutexStd}};
use async_trait::async_trait;
use pyo3::{Borrowed, FromPyObject, IntoPyObject, exceptions::PyValueError, prelude::*, pyclass, pyfunction, pymethods, types::{PyFrozenSet, PyTuple}};
use tokio::{sync::mpsc::{Receiver, Sender, channel}, task::JoinSet};
use crate::sdk::*;

/// CIDR -> index
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Route {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub to: usize
}

impl Ipv4Route {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefix == 0 {
            return true;
        }
        let mask = u32::MAX << (32 - self.prefix);
        (u32::from(ip) & mask) == (u32::from(self.ip) & mask)
    }
}

impl<'a, 'py> FromPyObject<'a, 'py> for Ipv4Route {
    type Error = PyErr;
    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        let (ip, prefix, to) = obj.extract::<(IpAddr, u8, usize)>()?;
        let IpAddr::V4(ip) = ip else {
            return Err(PyValueError::new_err("Expected IPv4 address"));
        };
        if prefix > 32 {
            return Err(PyValueError::new_err("IPv4 prefix length must not exceed 32"));
        }
        Ok(Self { ip, prefix, to })
    }
}

impl<'py> IntoPyObject<'py> for Ipv4Route {
    type Error = PyErr;
    type Target = PyTuple;
    type Output = Bound<'py, Self::Target>;
    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        (self.ip, self.prefix, self.to).into_pyobject(py)
    }
}

/// CIDR -> index
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Route {
    pub ip: Ipv6Addr,
    pub prefix: u8,
    pub to: usize
}

impl Ipv6Route {
    fn contains(&self, ip: Ipv6Addr) -> bool {
        if self.prefix == 0 {
            return true;
        }
        let mask = u128::MAX << (128 - self.prefix);
        (u128::from(ip) & mask) == (u128::from(self.ip) & mask)
    }
}

impl<'a, 'py> FromPyObject<'a, 'py> for Ipv6Route {
    type Error = PyErr;
    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        let (ip, prefix, to) = obj.extract::<(IpAddr, u8, usize)>()?;
        let IpAddr::V6(ip) = ip else {
            return Err(PyValueError::new_err("Expected IPv6 address"));
        };
        if prefix > 128 {
            return Err(PyValueError::new_err("IPv6 prefix length must not exceed 128"));
        }
        Ok(Self { ip, prefix, to })
    }
}

impl<'py> IntoPyObject<'py> for Ipv6Route {
    type Error = PyErr;
    type Target = PyTuple;
    type Output = Bound<'py, Self::Target>;
    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        (self.ip, self.prefix, self.to).into_pyobject(py)
    }
}

/// `Ipv4Route` OR `Ipv6Route`.
/// 
/// Routes are exposed as a simple native tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PyRoute {
    Ipv4(Ipv4Route),
    Ipv6(Ipv6Route)
}

impl<'a, 'py> FromPyObject<'a, 'py> for PyRoute {
    type Error = PyErr;
    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(route) = obj.extract::<Ipv4Route>() {
            return Ok(Self::Ipv4(route));
        }
        if let Ok(route) = obj.extract::<Ipv6Route>() {
            return Ok(Self::Ipv6(route));
        }
        Err(PyValueError::new_err("Invalid route, expected (address, prefix, downstream)"))
    }
}

impl<'py> IntoPyObject<'py> for PyRoute {
    type Error = PyErr;
    type Target = PyAny;
    type Output = Bound<'py, Self::Target>;
    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        match self {
            Self::Ipv4(route) => Ok(route.into_pyobject(py)?.into_any()),
            Self::Ipv6(route) => Ok(route.into_pyobject(py)?.into_any())
        }
    }
}

/// Sorted list of routes.
#[derive(Debug, Default, Clone)]
pub struct RoutingTable {
    ipv4: Vec<Ipv4Route>,
    ipv6: Vec<Ipv6Route>,
}

impl RoutingTable {
    pub fn new() -> Self {
        Self::default()
    }
    fn from_frozen_set(set: &Bound<'_, PyFrozenSet>) -> PyResult<Self> {
        let mut table = Self::new();
        for item in set.iter() {
            match item.extract::<PyRoute>()? {
                PyRoute::Ipv4(ipv4) => table.insert_ipv4(ipv4),
                PyRoute::Ipv6(ipv6) => table.insert_ipv6(ipv6),
            };
        };
        Ok(table)
    }
    pub fn insert_ipv4(&mut self, route: Ipv4Route) {
        self.ipv4.push(route);
        self.ipv4.sort_by_key(|route| std::cmp::Reverse(route.prefix));
    }
    pub fn insert_ipv6(&mut self, route: Ipv6Route) {
        self.ipv6.push(route);
        self.ipv6.sort_by_key(|route| std::cmp::Reverse(route.prefix));
    }
    pub fn remove_ipv4(&mut self, route: &Ipv4Route) {
        self.ipv4.retain(|existing| !(existing.ip == route.ip && existing.prefix == route.prefix));
    }
    pub fn remove_ipv6(&mut self, route: &Ipv6Route) {
        self.ipv6.retain(|existing| !(existing.ip == route.ip && existing.prefix == route.prefix));
    }
    pub fn route_ipv4(&self, ip: Ipv4Addr) -> Option<usize> {
        self.ipv4.iter().find(|route| route.contains(ip)).map(|route| route.to)
    }
    pub fn route_ipv6(&self, ip: Ipv6Addr) -> Option<usize> {
        self.ipv6.iter().find(|route| route.contains(ip)).map(|route| route.to)
    }
    pub fn route(&self, ip: IpAddr) -> Option<usize> {
        match ip {
            IpAddr::V4(ipv4) => self.route_ipv4(ipv4),
            IpAddr::V6(ipv6) => self.route_ipv6(ipv6)
        }
    }
    pub fn ipv4(&self) -> &Vec<Ipv4Route> {
        &self.ipv4
    }
    pub fn ipv6(&self) -> &Vec<Ipv6Route> {
        &self.ipv6
    }
}

/// Routing table with interior mutability, also python type.
#[pyclass(from_py_object, name="RoutingTable")]
#[derive(Debug, Clone)]
pub struct RoutingTableToken(Arc<MutexStd<RoutingTable>>);

#[pymethods]
impl RoutingTableToken {
    #[new]
    fn new(set: Bound<'_, PyFrozenSet>) -> PyResult<Self> {
        Ok(Self(Arc::new(MutexStd::new(RoutingTable::from_frozen_set(&set)?))))
    }
    pub fn insert(&self, route: PyRoute) {
        match route {
            PyRoute::Ipv4(ipv4) => self.0.lock().expect("Routing table is poisoned").insert_ipv4(ipv4),
            PyRoute::Ipv6(ipv6) => self.0.lock().expect("Routing table is poisoned").insert_ipv6(ipv6)
        }
    }
    pub fn remove(&self, route: PyRoute) {
        match route {
            PyRoute::Ipv4(ipv4) => self.0.lock().expect("Routing table is poisoned").remove_ipv4(&ipv4),
            PyRoute::Ipv6(ipv6) => self.0.lock().expect("Routing table is poisoned").remove_ipv6(&ipv6)
        }
    }
    pub fn route(&self, ip: IpAddr) -> Option<usize> {
        match ip {
            IpAddr::V4(ipv4) => self.0.lock().expect("Routing table is poisoned").route_ipv4(ipv4),
            IpAddr::V6(ipv6) => self.0.lock().expect("Routing table is poisoned").route_ipv6(ipv6)
        }
    }
}

/// Routing table, either static or volatile.
/// 
/// A static table is faster but immutable at runtime.
#[derive(Debug, Clone)]
pub enum RoutingTableKind {
    Volatile(RoutingTableToken),
    Static(RoutingTable)
}

/// from frozenset | RoutingTable
impl<'a, 'py> FromPyObject<'a, 'py> for RoutingTableKind {
    type Error = PyErr;
    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(set) = obj.cast::<PyFrozenSet>() {
            return Ok(Self::Static(RoutingTable::from_frozen_set(&set)?));
        }
        if let Ok(token) = obj.extract::<RoutingTableToken>() {
            return Ok(Self::Volatile(token));
        }
        Err(PyValueError::new_err("Expected a frozenset of routes or a RoutingTable"))
    }
}

/// Node that routes upstream connections to downstreams by a LPM routing table.
#[derive(Debug)]
pub struct RouterNode {
    routes: RoutingTableKind,
    upstream: NodeUpstreamEndToken,
    downstream: Vec<NodeDownstreamEndToken>,
    signal_receiver: Receiver<Signal>
}

impl RouterNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(downstreams: usize, routes: RoutingTableKind) -> NodeToken {
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let upstream = NodeUpstreamEndToken::new();
        let downstream: Vec<NodeDownstreamEndToken> = (0..downstreams).map(|_| NodeDownstreamEndToken::new()).collect();
        NodeToken::new(
            Box::new(Self {
                routes,
                upstream: upstream.clone(),
                downstream: downstream.clone(),
                signal_receiver
            }),
            signal_sender,
            NodeUpstreamInterface::new(vec![upstream]),
            NodeDownstreamInterface::new(downstream)
        )
    }
}

#[pyfunction]
#[pyo3(name = "RouterNode")]
pub(crate) fn router_node(downstreams: usize, routes: RoutingTableKind) -> PyResult<NodeToken> {
    Ok(RouterNode::new(downstreams, routes))
}

#[async_trait]
impl Node for RouterNode {
    #[tracing::instrument(name="RouterNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let upstream_sender = self.upstream.sender().map_err(GraphError::from)?;
        let mut upstream_receiver = self.upstream.receiver().map_err(GraphError::from)?;
        let mut downstream_senders: Vec<Sender<DownwardPacket>> = Vec::with_capacity(self.downstream.len());
        let signal_receiver = &mut self.signal_receiver;
        signal_receiver.clear();
        // One future for each upward fw
        // This seems to be an efficient approach
        let mut forwarders: JoinSet<()> = JoinSet::new();
        for downstream in &self.downstream {
            let sender = downstream.sender().map_err(GraphError::from)?;
            let mut receiver = downstream.receiver().map_err(GraphError::from)?;
            let upward_sender = upstream_sender.clone();
            forwarders.spawn(async move {
                while let Some(packet) = receiver.recv().await {
                    if upward_sender.send(packet).await.is_err() {
                        break;
                    }
                }
            });
            downstream_senders.push(sender);
        }
        #[allow(clippy::mutable_key_type)]
        let mut dispatch: HashMap<ConnectionToken, usize> = HashMap::new();
        let routes = &self.routes;
        loop {
            tokio::select! {
                biased;
                signal = signal_receiver.recv() => match signal {
                    Some(Signal::SIGTERM) => return Ok(None),
                    Some(_) => continue,
                    None => {
                        tracing::error!("Signal receiver is closed");
                        return Err(GraphError::Disconnected);
                    }
                },
                packet = upstream_receiver.recv() => match packet {
                    Some(packet) => {
                        let connection = packet.connection().clone();
                        let is_syn = packet.is_syn();
                        let is_fin = packet.is_fin();
                        let target = if is_syn {
                            let routed = 'routed: {
                                let Host::IpAddr(ip) = connection.host() else {
                                    break 'routed None;
                                };
                                match routes {
                                    RoutingTableKind::Static(table) => table.route(ip),
                                    RoutingTableKind::Volatile(token) => token.route(ip)
                                }
                            };
                            match routed {
                                Some(index) => {
                                    dispatch.insert(connection.clone(), index);
                                    Some(index)
                                }
                                None => {
                                    tracing::debug!("No route for connection to {:?}", connection.host());
                                    upstream_sender.send(UpwardPacket::FIN(connection)).await?;
                                    continue;
                                }
                            }
                        } else {
                            dispatch.get(&connection).copied()
                        };
                        match target.and_then(|index| downstream_senders.get(index)) {
                            Some(sender) => {
                                if sender.send(packet).await.is_err() {
                                    dispatch.remove(&connection);
                                    upstream_sender.send(UpwardPacket::FIN(connection)).await?;
                                } else if is_fin {
                                    dispatch.remove(&connection);
                                }
                            }
                            None => {
                                dispatch.remove(&connection);
                                if !is_fin {
                                    upstream_sender.send(UpwardPacket::FIN(connection)).await?;
                                }
                            }
                        }
                    }
                    None => {
                        tracing::error!("Upstream closed");
                        return Err(GraphError::Disconnected);
                    }
                }
            }
        }
    }
}
