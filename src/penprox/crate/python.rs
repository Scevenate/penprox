use crate::sdk::*;
use crate::asyncrt::{asyncio_runtime, python_schedule};
use std::pin::Pin;
use async_trait::async_trait;
use futures::future::select_all;
use pyo3::{FromPyObject, exceptions::PyValueError, prelude::*, pyclass, pymethods};
use tokio::sync::mpsc::{Receiver, channel};

#[derive(IntoPyObject, Debug)]
enum PythonCallbackArgumentObject {
    Packet(PyPacketToken),
    Signal(Signal),
    /// This value is just used to pass error within rust, it will not reach python
    Error(())
}

#[derive(FromPyObject, Debug)]
enum PythonCallbackReturnCode {
    Control(bool),
    Signal(Signal)
}

#[pyclass]
pub struct PythonNode {
    // This is passed per packet, so using python-side storage is more efficient
    pub upstreams: Py<PyAny>,
    pub downstreams: Py<PyAny>,
    pub signal_receiver: Receiver<Signal>,
    pub callback: Py<PyAny>
}

impl PythonNode {
    #[allow(clippy::new_ret_no_self)]
    pub fn new<'py>(callback: Bound<'py, PyAny>, upstreams: usize, downstreams: usize) -> Result<NodeToken, &'static str> {
        if !callback.is_callable() {
            tracing::error!("Callback is not callable");
            return Err("Callback is not callable");
        }
        // Pre initialize asyncio runtime if function is async
        let _event_loop = match callback
            .py()
            .import("inspect")
            .and_then(|inspect| inspect.call_method1("iscoroutinefunction", (&callback,)))
            .and_then(|is_coroutine| is_coroutine.extract::<bool>())
        {
            Ok(true) => match asyncio_runtime(callback.py()) {
                Ok(event_loop) => Some(event_loop),
                Err(error) => {
                    tracing::error!("Cannot start asyncio runtime: {error}");
                    return Err("Cannot start asyncio runtime");
                }
            },
            Ok(false) => None,
            Err(error) => {
                tracing::error!("Cannot inspect callback: {error}");
                return Err("Cannot inspect callback");
            }
        };
        let mut u = Vec::with_capacity(upstreams);
        let mut d = Vec::with_capacity(downstreams);
        u.resize_with(upstreams, NodeUpstreamEndToken::new);
        d.resize_with(downstreams, NodeDownstreamEndToken::new);
        let (signal_sender, signal_receiver) = channel(SIGNAL_BUFFER_SIZE);
        let py = callback.py();
        let u = NodeUpstreamInterface::new(u);
        let d = NodeDownstreamInterface::new(d);
        Ok(NodeToken::new(
            Box::new(Self {
                upstreams: u.clone().into_pyobject(py).or(Err("Cannot spawn node interfaces on the python heap"))?.into(),
                downstreams: d.clone().into_pyobject(py).or(Err("Cannot spawn node interfaces on the python heap"))?.into(),
                signal_receiver,
                callback: callback.unbind()
            }),
            signal_sender,
            u,
            d
        ))
    }
}

#[pymethods]
impl PythonNode {
    #[new]
    #[allow(clippy::new_ret_no_self)]
    fn python_new<'py>(callback: Bound<'py, PyAny>, upstreams: usize, downstreams: usize) -> PyResult<NodeToken> {
        Self::new(callback, upstreams, downstreams).map_err(PyValueError::new_err)
    }
}

#[async_trait]
impl Node for PythonNode {
    #[tracing::instrument(name="PythonNode::run", skip_all)]
    async fn run(&mut self) -> Result<Option<Signal>, GraphError> {
        let (node_upstreams, node_downstreams) = Python::attach(
            |py| -> PyResult<(NodeUpstreamInterface, NodeDownstreamInterface)> {
                Ok((
                    self.upstreams.bind(py).extract()?,
                    self.downstreams.bind(py).extract()?
                ))
            }
        ).map_err(|error| {
            tracing::error!("Cannot read python node ends: {error}");
            GraphError::NodeError
        })?;
        let mut upstreams = Vec::with_capacity(node_upstreams.len());
        for upstream in node_upstreams.get_all() {
            upstreams.push(upstream.receiver().map_err(GraphError::from)?);
        }
        let mut downstreams = Vec::with_capacity(node_downstreams.len());
        for downstream in node_downstreams.get_all() {
            downstreams.push(downstream.receiver().map_err(GraphError::from)?);
        }
        loop {
            let (channel_object, channel_index) = {
                let mut node_ends: Vec<Pin<Box<dyn Future<Output = (PythonCallbackArgumentObject, usize)> + Send + '_>>> = Vec::with_capacity(upstreams.len() + downstreams.len());
                for (index, receiver) in upstreams.iter_mut().enumerate() {
                    node_ends.push(Box::pin(async move {
                        match receiver.recv().await {
                            Some(packet) => (PythonCallbackArgumentObject::Packet(packet.into()), index),
                            None => (PythonCallbackArgumentObject::Error(()), 0) // This error is mapped to actual error later in loop
                        }
                    }));
                }
                for (index, receiver) in downstreams.iter_mut().enumerate() {
                    node_ends.push(Box::pin(async move {
                        match receiver.recv().await {
                            Some(packet) => (PythonCallbackArgumentObject::Packet(packet.into()), index),
                            None => (PythonCallbackArgumentObject::Error(()), 0)
                        }
                    }));
                }
                if node_ends.is_empty() {
                    match self.signal_receiver.recv().await {
                        Some(signal) => (PythonCallbackArgumentObject::Signal(signal), 0),
                        None => {
                            tracing::error!("Signal handle closed");
                            return Err(GraphError::Disconnected)
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        signal = self.signal_receiver.recv() => match signal {
                            Some(signal) => {
                                if signal == Signal::SIGTERM {
                                    return Ok(None);
                                }
                                (PythonCallbackArgumentObject::Signal(signal), 0)
                            },
                            None => {
                                tracing::error!("Signal handle closed");
                                return Err(GraphError::Disconnected)
                            }
                        },
                        packet = select_all(node_ends) => packet.0, // Cancel safe
                    }
                }
            };
            if matches!(&channel_object, PythonCallbackArgumentObject::Error(())) {
                tracing::error!("End is closed");
                return Err(GraphError::Disconnected);
            }
            // Need to call it syncly first anyway
            let object = Python::attach(|py| -> PyResult<Py<PyAny>> {
                self.callback.call1(py, (
                    channel_object,
                    channel_index,
                    self.upstreams.bind(py),
                    self.downstreams.bind(py)
                ))
            });
            let result: PyResult<PythonCallbackReturnCode> = match object {
                Err(error) => Err(error),
                // There can be stuff like async `__call__`, unwrapped decorators that misses initial detection
                // So we treat init as early fetch and still do decisive branch at runtime here
                Ok(object) => match Python::attach(|py|
                    object.bind(py).hasattr("__await__")
                ) {
                    Err(error) => Err(error),
                    Ok(false) => Python::attach(|py|
                        object.bind(py).extract::<PythonCallbackReturnCode>()
                    ),
                    Ok(true) => {
                        let task = Python::attach(|py| -> PyResult<_> {
                            python_schedule(py, object.into_bound(py))
                        });
                        match task {
                            Err(error) => Err(error),
                            // The future cancels its task if `run` is dropped mid-await
                            // This await is outside attached context
                            // Maybe should call it "surrounded" to be precise
                            Ok(future) => match future.await {
                                Err(error) => Err(error),
                                Ok(value) => Python::attach(|py|
                                    value.bind(py).extract::<PythonCallbackReturnCode>()
                                )
                            }
                        }
                    }
                }
            };
            match result {
                Ok(PythonCallbackReturnCode::Control(false)) => continue,
                Ok(PythonCallbackReturnCode::Control(true)) => return Ok(None),
                Ok(PythonCallbackReturnCode::Signal(signal)) => return Ok(Some(signal)),
                _ => {
                    tracing::error!("Python callback returned invalid value {:?}", result);
                    return Ok(Some(Signal::SIGTERM));
                }
            }
        }
    }
}
