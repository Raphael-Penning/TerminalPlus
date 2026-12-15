//! TerminalPlus – SSH client and terminal (Tauri backend).

mod app;
pub mod certkey;
pub mod commands;
pub mod error;
pub mod forwards;
pub mod keys;
pub mod knownhosts;
pub mod localfs;
pub mod oslock;
pub mod piv;
pub mod prompt;
pub mod secrets;
pub mod sessions;
pub mod sftp;
pub mod slots;
pub mod ssh;
pub mod sshconfig;
pub mod store;
pub mod update;
pub mod vault;
pub mod yubikey;

use std::sync::Arc;

/// Emits a named event with a JSON payload to the frontend (no-op in tests).
pub type EmitFn = Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

pub fn run() {
    app::run()
}
