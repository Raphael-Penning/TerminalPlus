//! Error type shared by all commands. Serialized to the frontend as
//! `{ message, code }`; the JS bridge rethrows it as an `Error` with `.code`.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AppError {
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl AppError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: None,
        }
    }
    pub fn with_code(message: impl Into<String>, code: &str) -> Self {
        Self {
            message: message.into(),
            code: Some(code.to_string()),
        }
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

pub type AppResult<T> = Result<T, AppError>;

macro_rules! from_err {
    ($t:ty) => {
        impl From<$t> for AppError {
            fn from(e: $t) -> Self {
                AppError::new(e.to_string())
            }
        }
    };
}

from_err!(std::io::Error);
from_err!(serde_json::Error);
from_err!(russh::Error);
from_err!(russh::keys::Error);
from_err!(russh::keys::ssh_key::Error);
from_err!(russh_sftp::client::error::Error);
from_err!(anyhow::Error);
from_err!(tauri::Error);

impl From<String> for AppError {
    fn from(s: String) -> Self {
        AppError::new(s)
    }
}

impl From<&str> for AppError {
    fn from(s: &str) -> Self {
        AppError::new(s)
    }
}

/// Shorthand: `bail!("text")` returns an `AppError`.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::error::AppError::new(format!($($arg)*)))
    };
}
