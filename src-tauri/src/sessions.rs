//! Terminal sessions: local PTY shells and SSH shell channels.
//!
//! Output is forwarded to the frontend as [`SessionEvent`]s with the raw bytes
//! base64-encoded. Local sessions are driven directly through the PTY handles;
//! SSH sessions own their channel inside a task and receive writes, resizes and
//! close requests through an mpsc command queue.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Notify};

use crate::error::{AppError, AppResult};
use crate::prompt::{SharedPrompter, TaggedPrompter};
use crate::ssh::{build_target, vault_id_of, ConnectOptions, Connector, SshHandle, Target};
use crate::store::{new_id, Store};

/// Event sent to the frontend for one session.
#[derive(serde::Serialize, Clone)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SessionEvent {
    /// `data` is base64 of the raw bytes, not decoded text.
    Data {
        data: String,
    },
    /// `status` is one of `connecting`, `connected`, `error`.
    Status {
        status: String,
        detail: Option<String>,
    },
    Exit {
        code: i32,
    },
}

pub type EventSink = Arc<dyn Fn(SessionEvent) + Send + Sync>;

/// Commands for the SSH writer task. Closing is signalled separately through
/// a [`Notify`], because the writer may be blocked inside a write and would
/// not receive a queued command in time.
enum Cmd {
    Write(Vec<u8>),
    Resize(u16, u16),
}

/// How a live session is reached. Cloned out of the map so no lock is held
/// while doing I/O.
#[derive(Clone)]
enum Backend {
    Local {
        /// Bytes for the per-session PTY writer thread.
        writer: std::sync::mpsc::Sender<Vec<u8>>,
        master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
        killer: Arc<Mutex<Box<dyn ChildKiller + Send + Sync>>>,
    },
    Ssh {
        tx: mpsc::UnboundedSender<Cmd>,
        stop: Arc<Notify>,
    },
}

type SessionMap = Arc<Mutex<HashMap<String, Backend>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct SessionManager {
    store: Arc<Store>,
    connector: Arc<Connector>,
    sessions: SessionMap,
}

impl SessionManager {
    pub fn new(store: Arc<Store>, connector: Arc<Connector>) -> Self {
        Self {
            store,
            connector,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Starts a local shell in a new PTY. Returns `{"id", "title"}`.
    pub fn create_local(&self, cols: u16, rows: u16, cwd: Option<String>, sink: EventSink) -> AppResult<Value> {
        let settings = self.store.settings();
        let shell = select_shell(
            settings["defaultShell"].as_str().unwrap_or(""),
            cfg!(windows),
            std::env::var("SHELL").ok().as_deref(),
            std::env::var("COMSPEC").ok().as_deref(),
        );
        let title = title_of(&shell.program);

        let pair = native_pty_system()
            .openpty(pty_size(cols, rows))
            .map_err(|e| AppError::new(format!("Terminal konnte nicht geöffnet werden: {e}")))?;

        let mut cmd = CommandBuilder::new(&shell.program);
        cmd.args(&shell.args);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "TerminalPlus");
        if cfg!(unix) && std::env::var("LANG").map(|v| v.is_empty()).unwrap_or(true) {
            cmd.env("LANG", "en_US.UTF-8");
        }
        let dir = cwd
            .filter(|c| !c.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(dirs::home_dir);
        if let Some(d) = dir {
            cmd.cwd(d);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| AppError::new(format!("Shell konnte nicht gestartet werden ({}): {e}", shell.program)))?;
        let killer = child.clone_killer();
        // The slave must be closed in this process, otherwise EOF never arrives.
        drop(pair.slave);
        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| AppError::new(format!("PTY-Lesezugriff fehlgeschlagen: {e}")))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| AppError::new(format!("PTY-Schreibzugriff fehlgeschlagen: {e}")))?;

        let id = new_id();
        // Writes go through a dedicated thread so that a blocking PTY write never
        // runs on the IPC thread or while holding a lock. The thread ends when the
        // last sender (the session entry) is dropped.
        let (write_tx, write_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let mut writer = writer;
        let spawned_writer = std::thread::Builder::new().name(format!("pty-write-{id}")).spawn(move || {
            for bytes in write_rx {
                if writer.write_all(&bytes).and_then(|_| writer.flush()).is_err() {
                    break;
                }
            }
        });
        if let Err(e) = spawned_writer {
            let mut killer = killer;
            let _ = killer.kill();
            return Err(AppError::new(format!("Schreib-Thread konnte nicht gestartet werden: {e}")));
        }

        lock(&self.sessions).insert(
            id.clone(),
            Backend::Local {
                writer: write_tx,
                master: Arc::new(Mutex::new(pair.master)),
                killer: Arc::new(Mutex::new(killer)),
            },
        );

        let sessions = self.sessions.clone();
        let thread_id = id.clone();
        let spawned = std::thread::Builder::new().name(format!("pty-{id}")).spawn(move || {
            let mut child = child;
            let mut reader = reader;
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => sink(SessionEvent::Data {
                        data: B64.encode(&buf[..n]),
                    }),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let code = child.wait().map(|s| s.exit_code() as i32).unwrap_or(-1);
            lock(&sessions).remove(&thread_id);
            sink(SessionEvent::Exit { code });
        });
        if let Err(e) = spawned {
            lock(&self.sessions).remove(&id);
            return Err(AppError::new(format!("Lese-Thread konnte nicht gestartet werden: {e}")));
        }

        Ok(json!({ "id": id, "title": title }))
    }

    /// Starts an SSH shell in the background and returns `{"id"}` immediately.
    /// Progress and errors arrive through `sink`.
    pub fn create_ssh(&self, target: Value, cols: u16, rows: u16, sink: EventSink) -> AppResult<Value> {
        let id = new_id();
        let (tx, rx) = mpsc::unbounded_channel();
        let stop = Arc::new(Notify::new());
        lock(&self.sessions).insert(id.clone(), Backend::Ssh { tx, stop: stop.clone() });
        let ctx = SshCtx {
            id: id.clone(),
            sink,
            store: self.store.clone(),
            connector: self.connector.clone(),
            sessions: self.sessions.clone(),
            stop,
        };
        tauri::async_runtime::spawn(run_ssh(ctx, target, cols, rows, rx));
        Ok(json!({ "id": id }))
    }

    /// Sends input to a session. Unknown ids are ignored.
    pub fn write(&self, id: &str, data: &[u8]) {
        let Some(backend) = lock(&self.sessions).get(id).cloned() else {
            return;
        };
        match backend {
            Backend::Local { writer, .. } => {
                let _ = writer.send(data.to_vec());
            }
            Backend::Ssh { tx, .. } => {
                let _ = tx.send(Cmd::Write(data.to_vec()));
            }
        }
    }

    /// Resizes the terminal of a session. Unknown ids are ignored.
    pub fn resize(&self, id: &str, cols: u16, rows: u16) {
        let Some(backend) = lock(&self.sessions).get(id).cloned() else {
            return;
        };
        match backend {
            Backend::Local { master, .. } => {
                let _ = lock(&master).resize(pty_size(cols, rows));
            }
            Backend::Ssh { tx, .. } => {
                let _ = tx.send(Cmd::Resize(cols, rows));
            }
        }
    }

    /// Closes a session: kills the local shell or disconnects SSH.
    pub fn close(&self, id: &str) {
        let removed = lock(&self.sessions).remove(id);
        match removed {
            Some(Backend::Local { killer, .. }) => {
                let _ = lock(&killer).kill();
            }
            // Notify instead of queueing a command: the writer may be blocked.
            Some(Backend::Ssh { stop, .. }) => stop.notify_one(),
            None => {}
        }
    }

    pub fn count(&self) -> usize {
        lock(&self.sessions).len()
    }

    pub fn close_all(&self) {
        let ids: Vec<String> = lock(&self.sessions).keys().cloned().collect();
        for id in ids {
            self.close(&id);
        }
    }
}

// ---------------------------------------------------------------------------
// helpers (pure, unit-tested)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellSpec {
    pub program: String,
    pub args: Vec<String>,
}

/// Picks the shell for a local session. Order: configured setting, then the
/// platform default. Unix shells are started as login shells (`-l`); on Windows
/// `COMSPEC` is used, falling back to `powershell.exe`.
pub fn select_shell(configured: &str, is_windows: bool, env_shell: Option<&str>, env_comspec: Option<&str>) -> ShellSpec {
    let configured = configured.trim();
    let non_empty = |s: Option<&str>| s.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if is_windows {
        let program = non_empty(Some(configured))
            .or_else(|| non_empty(env_comspec))
            .unwrap_or_else(|| "powershell.exe".to_string());
        ShellSpec { program, args: vec![] }
    } else {
        let program = non_empty(Some(configured))
            .or_else(|| non_empty(env_shell))
            .unwrap_or_else(|| "/bin/sh".to_string());
        ShellSpec {
            program,
            args: vec!["-l".to_string()],
        }
    }
}

/// Tab title: the file name of the shell program.
pub fn title_of(program: &str) -> String {
    Path::new(program)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| program.to_string())
}

/// Bytes sent to the remote shell for a startup snippet: LF becomes CR and a
/// final CR executes the last line.
pub fn snippet_input(script: &str) -> Vec<u8> {
    let normalized = script.replace("\r\n", "\r").replace('\n', "\r");
    let mut out = normalized.into_bytes();
    out.push(b'\r');
    out
}

fn pty_size(cols: u16, rows: u16) -> PtySize {
    PtySize {
        rows: rows.max(1),
        cols: cols.max(1),
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// `user@host:port`, or `host:port` when no user is known.
fn address_of(t: &Target) -> String {
    let host = format!("{}:{}", t.address, t.port);
    if t.username.is_empty() {
        host
    } else {
        format!("{}@{}", t.username, host)
    }
}

fn startup_script(store: &Store, snippet_id: Option<&str>) -> Option<String> {
    let item = store.get("snippets", snippet_id?)?;
    ["script", "content", "text", "command", "body"].iter().find_map(|k| {
        item.get(*k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
    })
}

// ---------------------------------------------------------------------------
// SSH

struct SshCtx {
    id: String,
    sink: EventSink,
    store: Arc<Store>,
    connector: Arc<Connector>,
    sessions: SessionMap,
    /// Notified when the session is closed by the user or the writer fails.
    stop: Arc<Notify>,
}

/// How long to keep reading after the remote sent EOF without a channel close.
const EOF_GRACE: Duration = Duration::from_secs(5);

impl SshCtx {
    fn is_open(&self) -> bool {
        lock(&self.sessions).contains_key(&self.id)
    }

    fn forget(&self) {
        lock(&self.sessions).remove(&self.id);
    }
}

/// Reports a failed connect/setup: red message, error status, session removed.
fn fail(ctx: &SshCtx, history_id: Option<&str>, msg: &str) {
    (ctx.sink)(SessionEvent::Data {
        data: B64.encode(format!("\r\n\x1b[31m✖ {msg}\x1b[0m\r\n")),
    });
    (ctx.sink)(SessionEvent::Status {
        status: "error".into(),
        detail: Some(msg.to_string()),
    });
    ctx.forget();
    if let Some(hid) = history_id {
        ctx.store.update_history(hid, json!({ "error": msg, "endedAt": Store::now_iso() }));
    }
}

async fn open_shell(handle: &SshHandle, t: &Target, cols: u16, rows: u16) -> AppResult<Channel<Msg>> {
    let ch = handle.channel_open_session().await?;
    ch.request_pty(true, "xterm-256color", cols as u32, rows as u32, 0, 0, &[]).await?;
    for (k, v) in &t.env {
        let _ = ch.set_env(false, k.clone(), v.clone()).await;
    }
    if t.agent_forwarding {
        let _ = ch.agent_forward(false).await;
    }
    ch.request_shell(true).await?;
    Ok(ch)
}

async fn run_ssh(ctx: SshCtx, target: Value, cols: u16, rows: u16, rx: mpsc::UnboundedReceiver<Cmd>) {
    (ctx.sink)(SessionEvent::Status {
        status: "connecting".into(),
        detail: None,
    });

    // Items of a vault target come from the vault's store; a locked vault fails here.
    let store = match ctx.connector.store_for(vault_id_of(&target)) {
        Ok(store) => store,
        Err(e) => return fail(&ctx, None, &e.message),
    };
    let pre = match build_target(&store, &target) {
        Ok(t) => t,
        Err(e) => return fail(&ctx, None, &e.message),
    };
    // The startup snippet is read before connecting, from the same store as the host.
    let startup_text = startup_script(&store, pre.startup_snippet_id.as_deref());
    drop(store);

    let log_sink = ctx.sink.clone();
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |line: String| {
        log_sink(SessionEvent::Data {
            data: B64.encode(format!("\x1b[2m{line}\x1b[0m\r\n")),
        });
    });
    let prompter: SharedPrompter = Arc::new(TaggedPrompter {
        inner: ctx.connector.prompter.clone(),
        tags: json!({ "sessionId": ctx.id }),
    });
    let connector = ctx.connector.with_log(log, prompter);

    let connected = match connector.connect(&target, ConnectOptions { want_forwarded: false }).await {
        Ok(c) => c,
        Err(e) => {
            let hid = ctx.store.add_history(json!({
                "type": "ssh",
                "hostId": pre.host_id,
                "vaultId": pre.vault_id,
                "label": pre.label,
                "address": address_of(&pre),
                "startedAt": Store::now_iso(),
            }));
            return fail(&ctx, Some(&hid), &e.message);
        }
    };

    let hid = ctx.store.add_history(json!({
        "type": "ssh",
        "hostId": connected.target.host_id,
        "vaultId": connected.target.vault_id,
        "label": connected.target.label,
        "address": address_of(&connected.target),
        "startedAt": Store::now_iso(),
    }));

    if !ctx.is_open() {
        // Closed while connecting.
        connected.close().await;
        ctx.store.update_history(&hid, json!({ "endedAt": Store::now_iso() }));
        return;
    }

    let ch = match open_shell(&connected.handle, &connected.target, cols, rows).await {
        Ok(ch) => ch,
        Err(e) => {
            connected.close().await;
            return fail(&ctx, Some(&hid), &e.message);
        }
    };

    (ctx.sink)(SessionEvent::Status {
        status: "connected".into(),
        detail: Some(connected.target.label.clone()),
    });

    // Reads and writes run in separate tasks: a write that waits for window
    // space must never stop the loop that drains inbound data.
    let (mut read_half, write_half) = ch.split();
    let write_half = Arc::new(write_half);
    let startup = startup_text.map(|script| snippet_input(&script));
    let writer = tokio::spawn(write_loop(write_half.clone(), rx, startup, ctx.stop.clone()));

    let mut exit_status: Option<u32> = None;
    let mut eof_seen = false;
    loop {
        tokio::select! {
            msg = next_msg(&mut read_half, eof_seen) => match msg {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    (ctx.sink)(SessionEvent::Data { data: B64.encode(&data[..]) });
                }
                Some(ChannelMsg::ExitStatus { exit_status: code }) => exit_status = Some(code),
                // EOF does not end the session: the exit status may still follow.
                Some(ChannelMsg::Eof) => eof_seen = true,
                Some(ChannelMsg::Close) | None => break,
                _ => {}
            },
            _ = ctx.stop.notified() => break,
        }
    }

    // Best effort: a blocked writer is aborted below and the connection close
    // tears the channel down anyway.
    let _ = tokio::time::timeout(Duration::from_secs(2), write_half.close()).await;
    writer.abort();
    connected.close().await;
    ctx.forget();
    ctx.store.update_history(&hid, json!({ "endedAt": Store::now_iso() }));
    (ctx.sink)(SessionEvent::Exit {
        code: exit_status.map(|c| c as i32).unwrap_or(0),
    });
}

/// Reads the next channel message. After EOF the wait is bounded so a server
/// that never closes the channel cannot keep the session alive forever.
async fn next_msg(read_half: &mut ChannelReadHalf, after_eof: bool) -> Option<ChannelMsg> {
    if after_eof {
        tokio::time::timeout(EOF_GRACE, read_half.wait()).await.ok().flatten()
    } else {
        read_half.wait().await
    }
}

/// Sends the startup snippet and then queued input and resizes, in order. Any
/// write failure or the end of the command queue ends the session via `stop`.
async fn write_loop(
    write_half: Arc<ChannelWriteHalf<Msg>>,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    startup: Option<Vec<u8>>,
    stop: Arc<Notify>,
) {
    if let Some(bytes) = startup {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if write_half.data_bytes(bytes).await.is_err() {
            stop.notify_one();
            return;
        }
    }
    while let Some(cmd) = rx.recv().await {
        match cmd {
            Cmd::Write(bytes) => {
                if write_half.data_bytes(bytes).await.is_err() {
                    break;
                }
            }
            Cmd::Resize(c, r) => {
                let _ = write_half.window_change(c as u32, r as u32, 0, 0).await;
            }
        }
    }
    stop.notify_one();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompt::ScriptedPrompter;
    use crate::secrets::{MemorySource, SecretBox};
    use std::sync::mpsc as std_mpsc;

    #[test]
    fn event_serialization_shape() {
        let d = serde_json::to_value(SessionEvent::Data { data: "aGk=".into() }).unwrap();
        assert_eq!(d, json!({ "kind": "data", "data": "aGk=" }));
        let s = serde_json::to_value(SessionEvent::Status {
            status: "connecting".into(),
            detail: None,
        })
        .unwrap();
        assert_eq!(s, json!({ "kind": "status", "status": "connecting", "detail": null }));
        let s = serde_json::to_value(SessionEvent::Status {
            status: "error".into(),
            detail: Some("x".into()),
        })
        .unwrap();
        assert_eq!(s, json!({ "kind": "status", "status": "error", "detail": "x" }));
        let e = serde_json::to_value(SessionEvent::Exit { code: 3 }).unwrap();
        assert_eq!(e, json!({ "kind": "exit", "code": 3 }));
    }

    #[test]
    fn unix_shell_selection() {
        let configured = select_shell("/bin/bash", false, Some("/bin/zsh"), None);
        assert_eq!(
            configured,
            ShellSpec {
                program: "/bin/bash".into(),
                args: vec!["-l".into()]
            }
        );
        let env = select_shell("  ", false, Some("/bin/zsh"), None);
        assert_eq!(env.program, "/bin/zsh");
        assert_eq!(env.args, vec!["-l".to_string()]);
        let fallback = select_shell("", false, None, None);
        assert_eq!(fallback.program, "/bin/sh");
    }

    #[test]
    fn windows_shell_selection() {
        let comspec = select_shell("", true, None, Some("C:\\Windows\\system32\\cmd.exe"));
        assert_eq!(comspec.program, "C:\\Windows\\system32\\cmd.exe");
        assert!(comspec.args.is_empty());
        let fallback = select_shell("", true, None, None);
        assert_eq!(
            fallback,
            ShellSpec {
                program: "powershell.exe".into(),
                args: vec![]
            }
        );
    }

    #[test]
    fn title_is_file_name() {
        assert_eq!(title_of("/bin/zsh"), "zsh");
        assert_eq!(title_of("powershell.exe"), "powershell.exe");
    }

    #[test]
    fn snippet_input_uses_carriage_returns() {
        assert_eq!(snippet_input("ls\ncd x\n"), b"ls\rcd x\r\r".to_vec());
        assert_eq!(snippet_input("a\r\nb"), b"a\rb\r".to_vec());
    }

    #[test]
    fn pty_size_is_at_least_one() {
        let s = pty_size(0, 0);
        assert_eq!((s.cols, s.rows), (1, 1));
    }

    #[test]
    fn unknown_session_ids_are_ignored() {
        let store = Arc::new(Store::open(None, SecretBox::new(Box::new(MemorySource::default()))));
        let prompter: SharedPrompter = Arc::new(ScriptedPrompter(Mutex::new(vec![])));
        let mgr = SessionManager::new(store.clone(), Arc::new(Connector::new(store, prompter)));
        mgr.write("nope", b"x");
        mgr.resize("nope", 80, 24);
        mgr.close("nope");
        assert_eq!(mgr.count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn local_shell_runs_and_reports_exit_code() {
        let store = Arc::new(Store::open(None, SecretBox::new(Box::new(MemorySource::default()))));
        store.set_settings(json!({ "defaultShell": "/bin/sh" })).unwrap();
        let prompter: SharedPrompter = Arc::new(ScriptedPrompter(Mutex::new(vec![])));
        let mgr = SessionManager::new(store.clone(), Arc::new(Connector::new(store, prompter)));

        let (tx, rx) = std_mpsc::channel::<SessionEvent>();
        let sink: EventSink = Arc::new(move |e| {
            let _ = tx.send(e);
        });
        let created = mgr.create_local(80, 24, None, sink).unwrap();
        assert_eq!(created["title"], "sh");
        let id = created["id"].as_str().unwrap().to_string();
        assert_eq!(mgr.count(), 1);

        mgr.write(&id, b"exit 3\n");
        let code = loop {
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(SessionEvent::Exit { code }) => break code,
                Ok(_) => continue,
                Err(e) => panic!("no exit event: {e}"),
            }
        };
        assert_eq!(code, 3);
        assert_eq!(mgr.count(), 0);
    }
}
