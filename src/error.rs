use std::{fmt, io};

use serde::Serialize;

#[derive(Debug, Clone)]
pub enum DaemonError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    Kernel { raw_os_error: Option<i32>, message: String },
    Internal(String),
}

#[derive(Serialize)]
struct WireError<'a> {
    ok: bool,
    code: u16,
    error: &'a str,
    message: &'a str,
}

impl DaemonError {
    pub fn from_io(context: &str, err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::NotFound => Self::NotFound(format!("{context}: {err}")),
            io::ErrorKind::InvalidInput => Self::BadRequest(format!("{context}: {err}")),
            _ => Self::Kernel {
                raw_os_error: err.raw_os_error(),
                message: format!("{context}: {err}"),
            },
        }
    }

    /// Formats the error as a single NDJSON line (`\n`-terminated).
    pub fn to_wire_line(&self) -> String {
        let (code, error, message) = match self {
            Self::BadRequest(m) => (400, "bad_request", m.as_str()),
            Self::Forbidden(m) => (403, "forbidden", m.as_str()),
            Self::NotFound(m) => (404, "not_found", m.as_str()),
            Self::Kernel { message, .. } => (500, "kernel_error", message.as_str()),
            Self::Internal(m) => (500, "internal_error", m.as_str()),
        };

        let payload = WireError { ok: false, code, error, message };
        match serde_json::to_string(&payload) {
            Ok(mut s) => {
                s.push('\n');
                s
            }
            Err(_) => {
                "{\"ok\":false,\"code\":500,\"error\":\"internal_error\",\"message\":\"failed to serialize error\"}\n"
                    .to_owned()
            }
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m) => write!(f, "bad request: {m}"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Kernel { message, .. } => write!(f, "kernel error: {message}"),
            Self::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for DaemonError {}
