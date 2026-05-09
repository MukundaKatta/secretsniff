//! PyO3 bindings exposing `secretsniff_core` as `secretsniff._native`.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use secretsniff_core::{Finding, Scanner, ScannerConfig, ScannerError};

pyo3::create_exception!(_native, SecretsniffError, pyo3::exceptions::PyException);

fn map_err(e: ScannerError) -> PyErr {
    match e {
        ScannerError::InvalidConfig(_) => PyValueError::new_err(e.to_string()),
        other => SecretsniffError::new_err(other.to_string()),
    }
}

#[pyclass(name = "Finding", module = "secretsniff._native", frozen)]
#[derive(Clone)]
struct PyFinding {
    inner: Finding,
}

#[pymethods]
impl PyFinding {
    #[getter]
    fn kind(&self) -> &str {
        &self.inner.kind
    }
    #[getter]
    fn line(&self) -> usize {
        self.inner.line
    }
    #[getter]
    fn column(&self) -> usize {
        self.inner.column
    }
    #[getter]
    fn start(&self) -> usize {
        self.inner.start
    }
    #[getter]
    fn end(&self) -> usize {
        self.inner.end
    }
    #[getter]
    fn matched(&self) -> &str {
        &self.inner.matched
    }
    #[getter]
    fn entropy(&self) -> f32 {
        self.inner.entropy
    }
    fn __repr__(&self) -> String {
        format!(
            "Finding(kind={:?}, line={}, column={}, entropy={:.2})",
            self.inner.kind, self.inner.line, self.inner.column, self.inner.entropy
        )
    }
}

#[pyclass(name = "Scanner", module = "secretsniff._native")]
struct PyScanner {
    inner: Scanner,
}

#[pymethods]
impl PyScanner {
    #[new]
    #[pyo3(signature = (
        *,
        min_entropy=4.5,
        min_entropy_length=32,
        include_high_entropy=true,
    ))]
    fn new(
        min_entropy: f32,
        min_entropy_length: usize,
        include_high_entropy: bool,
    ) -> PyResult<Self> {
        let cfg = ScannerConfig {
            min_entropy,
            min_entropy_length,
            include_high_entropy,
        };
        let inner = Scanner::with_config(cfg).map_err(map_err)?;
        Ok(Self { inner })
    }

    fn scan(&self, py: Python<'_>, source: &str) -> Vec<PyFinding> {
        let owned = source.to_owned();
        let raw = py.allow_threads(move || self.inner.scan(&owned));
        raw.into_iter().map(|inner| PyFinding { inner }).collect()
    }

    #[pyo3(signature = (sources, *, parallel=false))]
    fn scan_many(
        &self,
        py: Python<'_>,
        sources: Vec<String>,
        parallel: bool,
    ) -> Vec<Vec<PyFinding>> {
        let raw = py.allow_threads(move || {
            let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
            self.inner.scan_many(&refs, parallel)
        });
        raw.into_iter()
            .map(|v| v.into_iter().map(|inner| PyFinding { inner }).collect())
            .collect()
    }

    fn __repr__(&self) -> &'static str {
        "Scanner(...)"
    }
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("SecretsniffError", m.py().get_type::<SecretsniffError>())?;
    m.add_class::<PyFinding>()?;
    m.add_class::<PyScanner>()?;
    Ok(())
}
