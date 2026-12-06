//! One error type with a stable code, so callers and gates can match diagnostics.

use std::fmt;

/// A failure with a stable machine-readable code and a human detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub detail: String,
}

impl Error {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Build an `Err` with a stable code.
pub fn fail<T>(code: &'static str, detail: impl Into<String>) -> Result<T> {
    Err(Error::new(code, detail))
}

/// Checked addition that reports overflow instead of wrapping.
pub fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| Error::new("arithmetic_overflow", format!("{a} + {b}")))
}

/// Checked subtraction that reports underflow instead of wrapping.
pub fn sub(a: u64, b: u64) -> Result<u64> {
    a.checked_sub(b)
        .ok_or_else(|| Error::new("arithmetic_underflow", format!("{a} - {b}")))
}
