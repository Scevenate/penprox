use std::{io::IsTerminal, sync::Arc};
use pyo3::{Borrowed, FromPyObject, PyAny, PyErr, PyResult, exceptions::{PyFileNotFoundError, PyRuntimeError, PyValueError}, pyclass, pyfunction, types::PyAnyMethods};
use tracing_subscriber::fmt::writer::BoxMakeWriter;

#[derive(Clone, Debug)]
pub enum LogDestination {
    Stdout,
    Stderr,
    File(std::path::PathBuf)
}

impl<'a, 'py> FromPyObject<'a, 'py> for LogDestination {
    type Error = PyErr;
    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        let sys = obj.py().import("sys")?;
        if obj.is(sys.getattr("stdout")?) {
            return Ok(Self::Stdout);
        }
        if obj.is(sys.getattr("stderr")?) {
            return Ok(Self::Stderr);
        }
        match obj.extract::<std::path::PathBuf>() {
            Ok(path) => Ok(Self::File(path)),
            Err(_) => Err(PyValueError::new_err("Invalid log destination. Expected sys.stdout, sys.stderr or a path"))
        }
    }
}

#[pyclass(from_py_object, frozen, eq)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogLevel {
    TRACE,
    DEBUG,
    INFO,
    WARN,
    ERROR
}

#[pyfunction]
#[pyo3(signature = (dest, level = LogLevel::INFO))]
pub fn set_logger(dest: LogDestination, level: LogLevel) -> PyResult<()> {
    let (make_writer, ansi) = match dest {
        LogDestination::Stdout => (BoxMakeWriter::new(std::io::stdout), std::io::stdout().is_terminal()),
        LogDestination::Stderr => (BoxMakeWriter::new(std::io::stderr), std::io::stderr().is_terminal()),
        LogDestination::File(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|error| PyFileNotFoundError::new_err(error.to_string()))?;
            (BoxMakeWriter::new(Arc::new(file)), false)
        }
    };
    let level = match level {
        LogLevel::TRACE => tracing::Level::TRACE,
        LogLevel::DEBUG => tracing::Level::DEBUG,
        LogLevel::INFO => tracing::Level::INFO,
        LogLevel::WARN => tracing::Level::WARN,
        LogLevel::ERROR => tracing::Level::ERROR
    };
    let subscriber = tracing_subscriber::fmt()
        .with_writer(make_writer)
        .with_ansi(ansi)
        .with_max_level(level)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|error| PyRuntimeError::new_err(error.to_string()))
}

#[pyfunction]
pub(crate) fn debug(message: String) {
    tracing::debug!(message);
}

#[pyfunction]
pub(crate) fn info(message: String) {
    tracing::info!(message);
}

#[pyfunction]
pub(crate) fn warn(message: String) {
    tracing::warn!(message);
}

#[pyfunction]
pub(crate) fn error(message: String) {
    tracing::error!(message);
}
