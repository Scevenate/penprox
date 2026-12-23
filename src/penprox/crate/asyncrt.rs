//! Module managing the process's async runtimes 

use std::{pin::Pin, sync::OnceLock};
use pyo3::{exceptions::PyRuntimeError, prelude::*, pyclass, pymethods};
use tokio::sync::oneshot;

/// Global main tokio runtime
/// 
/// This runtime is multi-threaded; Its handle can be cloned anywhere
pub fn tokio_runtime() -> &'static tokio::runtime::Runtime {
    static TOKIO_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    TOKIO_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Cannot build the shared tokio runtime")
    })
}

/// Run a rust future using the native tokio workers.
/// 
/// This is to run reactor-based futures in pyo3 asyncio-async context.
/// Directly spawn on the `tokio_runtime` if you just want to spawn a future.
pub async fn tokio_schedule<F, T>(future: F) -> Option<T> where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static 
{
    let (sender, receiver) = oneshot::channel();
    tokio_runtime().spawn(async move {
        if sender.send(future.await).is_err() {
            tracing::error!("Cannot send tokio future result")
        }
    });
    receiver.await.ok()
}

/// Global asyncio worker thread
///
/// This runtime is single-threaded (GIL) and requires thread-safe scheduling
pub fn asyncio_runtime(py: Python<'_>) -> PyResult<Py<PyAny>> {
    static ASYNCIO_RUNTIME: OnceLock<Py<PyAny>> = OnceLock::new();
    if let Some(event_loop) = ASYNCIO_RUNTIME.get() {
        return Ok(event_loop.clone_ref(py));
    }
    let event_loop = py.import("asyncio")?.call_method0("new_event_loop")?;
    let thread_event_loop = event_loop.clone().unbind();
    std::thread::Builder::new()
        .name("penprox-asyncio".into())
        .spawn(move || {
            Python::attach(|py| {
                let event_loop = thread_event_loop.bind(py);
                match (|| -> PyResult<()> {
                    py.import("asyncio")?.call_method1("set_event_loop", (&event_loop,))?;
                    event_loop.call_method0("run_forever")?;
                    Ok(())
                })() {
                    Ok(()) => tracing::error!("Asyncio loop exited unexpectedly"),
                    Err(error) => {
                        error.print_and_set_sys_last_vars(py);
                        tracing::error!("Asyncio loop failed");
                    }
                }
            })
        })
        .map_err(|error| PyRuntimeError::new_err(format!("Cannot spawn asyncio thread: {error}")))?;
    if ASYNCIO_RUNTIME.set(event_loop.unbind()).is_err() { // Race
        return Ok(ASYNCIO_RUNTIME.get().expect("Asyncio loop must be initialized").clone_ref(py));
    }
    Ok(ASYNCIO_RUNTIME.get().expect("Asyncio loop must be initialized").clone_ref(py))
}

/// Util: A python function for awaitable into coroutine (So it can `asyncio.run_coroutine_threadsafe`)
fn python_into_coroutine(py: Python<'_>) -> PyResult<&'static Py<PyAny>> {
    static WRAPPER: OnceLock<Py<PyAny>> = OnceLock::new();
    if WRAPPER.get().is_none() {
        let module = PyModule::from_code(
            py,
            c"async def into_corotine(awaitable):\n    return await awaitable\n",
            c"penprox_python_coroutine_wrapper.py",
            c"penprox_python_coroutine_wrapper"
        )?;
        let _ = WRAPPER.set(module.getattr("into_corotine")?.unbind());
    }
    Ok(WRAPPER.get().expect("Await driver must be initialized"))
}

/// `AbortOnDropHandle` for asyncio task
struct PythonTask(Py<PyAny>);

impl Drop for PythonTask {
    fn drop(&mut self) {
        Python::attach(|py| {
            let future = self.0.bind(py);
            if future.call_method0("done").and_then(|done| done.is_truthy()).unwrap_or(true) {
                return;
            }
            let _ = future.call_method0("cancel");
        });
    }
}

/// Callback function that sends result back to rust
#[pyclass]
struct PythonTaskCompleter {
    sender: Option<oneshot::Sender<PyResult<Py<PyAny>>>>
}

#[pymethods]
impl PythonTaskCompleter {
    fn __call__(&mut self, future: Bound<'_, PyAny>) -> PyResult<()> {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(future.call_method0("result").map(Bound::unbind));
        }
        Ok(())
    }
}

/// High level handle to send python future into asyncio worker, wait for result or abort on drop.
#[allow(clippy::type_complexity)]
pub fn python_schedule(
    py: Python<'_>,
    awaitable: Bound<'_, PyAny>
) -> PyResult<Pin<Box<dyn Future<Output = PyResult<Py<PyAny>>> + Send>>> {
    let coroutine = python_into_coroutine(py)?.bind(py).call1((awaitable,))?;
    let future = py.import("asyncio")?.call_method1("run_coroutine_threadsafe", (coroutine, asyncio_runtime(py)?))?;
    let (sender, receiver) = oneshot::channel();
    future.call_method1("add_done_callback", (PythonTaskCompleter { sender: Some(sender) },))?;
    let task = PythonTask(future.unbind());
    Ok(Box::pin(async move {
        let _task = task; // Cancels on drop if the caller aborts mid-await
        match receiver.await {
            Ok(result) => result,
            Err(_) => Python::attach(|py| {
                Err(PyErr::from_value(py.import("asyncio")?.call_method0("CancelledError")?))
            })
        }
    }))
}
