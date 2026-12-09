//! Port forwarding manager: local (-L), remote (-R) and dynamic (SOCKS5, -D)
//! forwards over the SSH connections created by [`crate::ssh::Connector`].
//!
//! Every rule has at most one entry in `entries`. Each start attempt gets a
//! fresh generation number; all async steps re-check that the entry still
//! belongs to that generation, so a stale attempt can never tear down a newer
//! one. Cancellation goes through a `watch` channel that every worker observes.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{AppError, AppResult};
use crate::prompt::{SharedPrompter, TaggedPrompter};
use crate::ssh::{host_target, ConnectOptions, Connected, Connector, ForwardedConn, SshHandle};
use crate::store::Store;
use crate::EmitFn;

const MONITOR_INTERVAL: Duration = Duration::from_secs(2);
const SOCKS_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Connecting,
    Running,
}

struct Entry {
    gen: u64,
    /// Host the forward was started with (the rule's hostId may change later).
    host_id: String,
    state: State,
    cancel: watch::Sender<bool>,
    connections: Arc<AtomicUsize>,
    tasks: Vec<JoinHandle<()>>,
    session: Option<Connected>,
    remote_bind: Option<(String, u32)>,
}

impl Entry {
    /// Signals all workers, aborts the accept/consumer tasks, cancels a remote
    /// forward and closes the SSH connection(s).
    async fn shutdown(mut self) {
        self.cancel.send_replace(true);
        for t in self.tasks.drain(..) {
            t.abort();
        }
        if let Some(conn) = self.session.take() {
            if let Some((addr, port)) = self.remote_bind.take() {
                let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, conn.handle.cancel_tcpip_forward(addr, port)).await;
            }
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, conn.close()).await;
        }
    }
}

struct Inner {
    store: Arc<Store>,
    connector: Arc<Connector>,
    emit: EmitFn,
    entries: Mutex<HashMap<String, Entry>>,
    next_gen: AtomicU64,
}

/// Cheap to clone; clones are handed to spawned workers.
#[derive(Clone)]
pub struct ForwardManager {
    inner: Arc<Inner>,
}

/// Counts one live connection of a rule and emits a status update on change.
struct ConnGuard {
    mgr: ForwardManager,
    counter: Arc<AtomicUsize>,
}

impl ConnGuard {
    fn new(mgr: &ForwardManager, counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        mgr.emit_status();
        Self {
            mgr: mgr.clone(),
            counter: counter.clone(),
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
        self.mgr.emit_status();
    }
}

impl ForwardManager {
    pub fn new(store: Arc<Store>, connector: Arc<Connector>, emit: EmitFn) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                connector,
                emit,
                entries: Mutex::new(HashMap::new()),
                next_gen: AtomicU64::new(1),
            }),
        }
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.inner.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_current(&self, rule_id: &str, gen: u64) -> bool {
        self.entries().get(rule_id).is_some_and(|e| e.gen == gen)
    }

    fn emit_status(&self) {
        let status = self.status();
        (self.inner.emit)("forward:status", status);
    }

    /// `{ruleId: {"state": "connecting"|"running", "error": null, "connections": n}}`
    pub fn status(&self) -> Value {
        let entries = self.entries();
        let mut out = Map::new();
        for (id, e) in entries.iter() {
            let state = match e.state {
                State::Connecting => "connecting",
                State::Running => "running",
            };
            out.insert(
                id.clone(),
                json!({
                    "state": state,
                    "error": Value::Null,
                    "connections": e.connections.load(Ordering::SeqCst),
                }),
            );
        }
        Value::Object(out)
    }

    /// Starts the forward. Returns the status map; fails if the rule is
    /// invalid or the connection / listener could not be set up. An attempt
    /// that was stopped meanwhile returns quietly with the current status.
    /// Rules of a shared vault are read from its store (`VAULT_LOCKED` if locked).
    pub async fn start(&self, rule_id: &str, vault_id: Option<&str>) -> AppResult<Value> {
        let store = match vault_id {
            None => self.inner.store.clone(),
            Some(_) => self.inner.connector.store_for(vault_id)?,
        };
        let rule = store
            .get("forwards", rule_id)
            .ok_or_else(|| AppError::new("Weiterleitung nicht gefunden"))?;
        let kind = s(&rule, "type");
        if !matches!(kind.as_str(), "local" | "remote" | "dynamic") {
            return Err(AppError::new("Unbekannter Weiterleitungstyp"));
        }
        let host_id = s(&rule, "hostId");
        if host_id.is_empty() {
            return Err(AppError::new("Kein Host für diese Weiterleitung ausgewählt"));
        }
        let bind_addr = opt(&rule, "bindAddress").unwrap_or_else(|| "127.0.0.1".to_string());
        let bind_port = port_field(&rule, "bindPort").ok_or_else(|| AppError::new("Ungültiger Bind-Port"))?;
        let dest: Option<(String, u16)> = if kind == "dynamic" {
            None
        } else {
            let host = opt(&rule, "destHost").ok_or_else(|| AppError::new("Ziel-Host fehlt"))?;
            let port = port_field(&rule, "destPort").ok_or_else(|| AppError::new("Ungültiger Ziel-Port"))?;
            Some((host, port))
        };

        // From here on `rule_id` is the status key (see `forward_key`).
        let key = forward_key(rule_id, vault_id);
        let rule_id = key.as_str();

        // Register the attempt; a previous entry for this rule is torn down.
        let gen = self.inner.next_gen.fetch_add(1, Ordering::SeqCst);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let counter = Arc::new(AtomicUsize::new(0));
        let previous = self.entries().insert(
            rule_id.to_string(),
            Entry {
                gen,
                host_id: host_id.clone(),
                state: State::Connecting,
                cancel: cancel_tx,
                connections: counter.clone(),
                tasks: Vec::new(),
                session: None,
                remote_bind: None,
            },
        );
        if let Some(previous) = previous {
            previous.shutdown().await;
        }
        self.emit_status();

        // Connect, with progress and prompts tagged with this forward.
        let prompter: SharedPrompter = Arc::new(TaggedPrompter {
            inner: self.inner.connector.prompter.clone(),
            tags: json!({ "forwardId": rule_id }),
        });
        let connector = self.inner.connector.with_log(Arc::new(|_: String| {}), prompter);
        let target = host_target(&host_id, vault_id);
        let attempt = connector.connect(
            &target,
            ConnectOptions {
                want_forwarded: kind == "remote",
            },
        );
        let connected = tokio::select! {
            r = attempt => r,
            _ = wait_cancelled(cancel_rx.clone()) => return Ok(self.status()),
        };
        let connected = match connected {
            Ok(c) => c,
            Err(e) => return self.abort_attempt(rule_id, gen, e).await,
        };
        if !self.is_current(rule_id, gen) {
            connected.close().await;
            return Ok(self.status());
        }

        let mut slot = Some(connected);
        let handle: Arc<SshHandle> = match slot.as_ref() {
            Some(c) => c.handle.clone(),
            None => return Ok(self.status()),
        };
        let mut forwarded: Option<mpsc::UnboundedReceiver<ForwardedConn>> = slot.as_mut().and_then(|c| c.forwarded.take());
        let mut listener: Option<TcpListener> = None;
        let mut remote_bind: Option<(String, u32)> = None;

        // Bind the local side (listener or remote forward) before going live.
        if kind == "remote" {
            match handle.tcpip_forward(bind_addr.clone(), bind_port as u32).await {
                Ok(_) => remote_bind = Some((bind_addr.clone(), bind_port as u32)),
                Err(e) => {
                    return self
                        .fail_attempt(
                            &mut slot,
                            rule_id,
                            gen,
                            AppError::new(format!("Remote-Weiterleitung auf {bind_addr}:{bind_port} fehlgeschlagen: {e}")),
                        )
                        .await
                }
            }
        } else {
            match TcpListener::bind((bind_addr.as_str(), bind_port)).await {
                Ok(l) => listener = Some(l),
                Err(e) => {
                    return self
                        .fail_attempt(
                            &mut slot,
                            rule_id,
                            gen,
                            AppError::new(format!("Port {bind_addr}:{bind_port} kann nicht geöffnet werden: {e}")),
                        )
                        .await
                }
            }
        }
        if !self.is_current(rule_id, gen) {
            if let Some(c) = slot.take() {
                c.close().await;
            }
            return Ok(self.status());
        }

        // Attach workers and go live, atomically with the generation check.
        let attached = {
            let mut entries = self.entries();
            match entries.get_mut(rule_id) {
                Some(entry) if entry.gen == gen => {
                    let mut tasks = Vec::new();
                    match kind.as_str() {
                        "local" => {
                            if let (Some(l), Some(d)) = (listener.take(), dest.clone()) {
                                tasks.push(self.spawn_local(l, handle.clone(), d, cancel_rx.clone(), counter.clone()));
                            }
                        }
                        "dynamic" => {
                            if let Some(l) = listener.take() {
                                tasks.push(self.spawn_dynamic(l, handle.clone(), cancel_rx.clone(), counter.clone()));
                            }
                        }
                        _ => {
                            if let (Some(rx), Some(d)) = (forwarded.take(), dest.clone()) {
                                tasks.push(self.spawn_remote(rx, d, cancel_rx.clone(), counter.clone()));
                            }
                        }
                    }
                    self.spawn_monitor(rule_id.to_string(), gen, handle.clone(), cancel_rx.clone());
                    entry.state = State::Running;
                    entry.tasks = tasks;
                    entry.session = slot.take();
                    entry.remote_bind = remote_bind.take();
                    true
                }
                _ => false,
            }
        };
        if !attached {
            if let Some(c) = slot.take() {
                c.close().await;
            }
            return Ok(self.status());
        }
        self.emit_status();
        Ok(self.status())
    }

    /// Closes a connection that belongs to a failed attempt and reports the error,
    /// unless the attempt is stale (then nothing is reported).
    async fn fail_attempt(&self, slot: &mut Option<Connected>, rule_id: &str, gen: u64, err: AppError) -> AppResult<Value> {
        if let Some(c) = slot.take() {
            c.close().await;
        }
        self.abort_attempt(rule_id, gen, err).await
    }

    /// Removes the entry of a failed attempt. Stale attempts return quietly.
    async fn abort_attempt(&self, rule_id: &str, gen: u64, err: AppError) -> AppResult<Value> {
        if self.remove(rule_id, Some(gen)).await {
            self.emit_status();
            Err(err)
        } else {
            Ok(self.status())
        }
    }

    /// Stops a forward. `error` is reported via `forward:error` when given.
    pub async fn stop(&self, rule_id: &str, error: Option<String>) -> Value {
        self.stop_inner(rule_id, None, error).await
    }

    /// Stops the entry only if it still belongs to `gen` (when given).
    async fn stop_inner(&self, rule_id: &str, gen: Option<u64>, error: Option<String>) -> Value {
        let removed = self.remove(rule_id, gen).await;
        if removed || gen.is_none() {
            self.emit_status();
            if let Some(msg) = error {
                (self.inner.emit)("forward:error", json!({ "id": rule_id, "error": msg }));
            }
        }
        self.status()
    }

    /// Removes the entry (if it matches `gen`) and shuts it down. Returns whether
    /// an entry was removed. The lock is never held across an await or abort.
    async fn remove(&self, rule_id: &str, gen: Option<u64>) -> bool {
        let entry = {
            let mut entries = self.entries();
            let matches = entries.get(rule_id).is_some_and(|e| gen.is_none_or(|g| g == e.gen));
            if matches {
                entries.remove(rule_id)
            } else {
                None
            }
        };
        match entry {
            Some(e) => {
                e.shutdown().await;
                true
            }
            None => false,
        }
    }

    pub async fn stop_all(&self) {
        let ids: Vec<String> = self.entries().keys().cloned().collect();
        for id in ids {
            self.remove(&id, None).await;
        }
        self.emit_status();
    }

    /// Stops every active forward of a shared vault (vault forgotten or removed).
    pub async fn stop_for_vault(&self, vault_id: &str) {
        let prefix = format!("{vault_id}:");
        let ids: Vec<String> = self.entries().keys().filter(|k| k.starts_with(&prefix)).cloned().collect();
        for id in ids {
            self.stop_inner(&id, None, None).await;
        }
    }

    /// Stops every active forward that uses the given host.
    pub async fn stop_for_host(&self, host_id: &str) {
        // Compare against the host recorded at start, not the rule's current hostId.
        let ids: Vec<String> = self
            .entries()
            .iter()
            .filter(|(_, e)| e.host_id == host_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.stop_inner(&id, None, None).await;
        }
    }

    // -----------------------------------------------------------------------
    // workers

    /// Local forward: accept on the listener and open a direct-tcpip channel per socket.
    fn spawn_local(
        &self,
        listener: TcpListener,
        handle: Arc<SshHandle>,
        dest: (String, u16),
        cancel: watch::Receiver<bool>,
        counter: Arc<AtomicUsize>,
    ) -> JoinHandle<()> {
        let mgr = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_cancelled(cancel.clone()) => break,
                    accepted = listener.accept() => {
                        let Ok((sock, peer)) = accepted else {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let guard = ConnGuard::new(&mgr, &counter);
                        let handle = handle.clone();
                        let dest = dest.clone();
                        let cancel = cancel.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            if let Ok(ch) = handle
                                .channel_open_direct_tcpip(dest.0, dest.1 as u32, peer.ip().to_string(), peer.port() as u32)
                                .await
                            {
                                pipe(sock, ch.into_stream(), cancel).await;
                            }
                        });
                    }
                }
            }
        })
    }

    /// Dynamic forward: a minimal SOCKS5 server (no auth, CONNECT only).
    fn spawn_dynamic(
        &self,
        listener: TcpListener,
        handle: Arc<SshHandle>,
        cancel: watch::Receiver<bool>,
        counter: Arc<AtomicUsize>,
    ) -> JoinHandle<()> {
        let mgr = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_cancelled(cancel.clone()) => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, peer)) = accepted else {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let guard = ConnGuard::new(&mgr, &counter);
                        let handle = handle.clone();
                        let cancel = cancel.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            let hs = tokio::time::timeout(SOCKS_TIMEOUT, socks5_handshake(&mut sock)).await;
                            let (host, port, rest) = match hs {
                                Ok(Ok(Ok(v))) => v,
                                Ok(Ok(Err(code))) => {
                                    let _ = sock.write_all(&socks_reply(code)).await;
                                    return;
                                }
                                _ => return,
                            };
                            let (peer_ip, peer_port) = (peer.ip().to_string(), peer.port() as u32);
                            match handle.channel_open_direct_tcpip(host, port as u32, peer_ip, peer_port).await {
                                Ok(ch) => {
                                    let mut ch = ch.into_stream();
                                    if sock.write_all(&socks_reply(0)).await.is_err() {
                                        return;
                                    }
                                    if !rest.is_empty() && ch.write_all(&rest).await.is_err() {
                                        return;
                                    }
                                    pipe(sock, ch, cancel).await;
                                }
                                Err(_) => {
                                    let _ = sock.write_all(&socks_reply(5)).await;
                                }
                            }
                        });
                    }
                }
            }
        })
    }

    /// Remote forward: every connection the server opens is piped to the local destination.
    fn spawn_remote(
        &self,
        mut rx: mpsc::UnboundedReceiver<ForwardedConn>,
        dest: (String, u16),
        cancel: watch::Receiver<bool>,
        counter: Arc<AtomicUsize>,
    ) -> JoinHandle<()> {
        let mgr = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_cancelled(cancel.clone()) => break,
                    incoming = rx.recv() => {
                        let Some(fc) = incoming else { break };
                        let guard = ConnGuard::new(&mgr, &counter);
                        let dest = dest.clone();
                        let cancel = cancel.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            if let Ok(sock) = TcpStream::connect((dest.0.as_str(), dest.1)).await {
                                let _ = sock.set_nodelay(true);
                                pipe(sock, fc.channel.into_stream(), cancel).await;
                            }
                        });
                    }
                }
            }
        })
    }

    /// Ends the entry when the SSH connection has dropped (checked every few seconds).
    fn spawn_monitor(&self, rule_id: String, gen: u64, handle: Arc<SshHandle>, cancel: watch::Receiver<bool>) {
        let mgr = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_cancelled(cancel.clone()) => return,
                    _ = tokio::time::sleep(MONITOR_INTERVAL) => {}
                }
                if handle.is_closed() {
                    mgr.stop_inner(&rule_id, Some(gen), Some("Verbindung getrennt".to_string())).await;
                    return;
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// helpers

/// Resolves once the watch value becomes `true` (or the sender is gone).
async fn wait_cancelled(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Copies in both directions until either side ends or the forward is cancelled.
async fn pipe<A, B>(mut a: A, mut b: B, cancel: watch::Receiver<bool>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
        _ = wait_cancelled(cancel) => {}
    }
}

/// SOCKS5 reply with a zero bound address.
fn socks_reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Greeting (no-auth only) plus request. Outer `Err` is an I/O or protocol
/// failure (close silently); inner `Err(code)` is a SOCKS reply code to send.
/// The inner `Ok` carries the target host, port and any bytes read beyond the request.
async fn socks5_handshake(sock: &mut TcpStream) -> std::io::Result<Result<(String, u16, Vec<u8>), u8>> {
    let mut hdr = [0u8; 2];
    sock.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "kein SOCKS5"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    sock.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        sock.write_all(&[5, 0xFF]).await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "keine unterstützte Anmeldemethode",
        ));
    }
    sock.write_all(&[5, 0]).await?;

    let mut buf: Vec<u8> = Vec::with_capacity(262);
    loop {
        match parse_socks_request(&buf) {
            Ok(Some((host, port, used))) => return Ok(Ok((host, port, buf[used..].to_vec()))),
            Err(code) => return Ok(Err(code)),
            Ok(None) => {}
        }
        let mut chunk = [0u8; 262];
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "Verbindung geschlossen"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Parses a SOCKS5 request. Returns `Ok(Some((host, port, bytes_used)))` when
/// complete, `Ok(None)` when more input is needed, and `Err(reply_code)` for
/// requests that must be refused: 1 general failure (bad version, bad domain),
/// 7 command not supported, 8 address type not supported.
pub fn parse_socks_request(buf: &[u8]) -> Result<Option<(String, u16, usize)>, u8> {
    if buf.len() < 2 {
        return Ok(None);
    }
    if buf[0] != 5 {
        return Err(1);
    }
    if buf[1] != 1 {
        return Err(7);
    }
    if buf.len() < 4 {
        return Ok(None);
    }
    let (host, start) = match buf[3] {
        1 => {
            if buf.len() < 8 {
                return Ok(None);
            }
            (Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]).to_string(), 8)
        }
        3 => {
            if buf.len() < 5 {
                return Ok(None);
            }
            let len = buf[4] as usize;
            if len == 0 {
                return Err(1);
            }
            if buf.len() < 5 + len {
                return Ok(None);
            }
            let name = std::str::from_utf8(&buf[5..5 + len]).map_err(|_| 1u8)?;
            (name.to_string(), 5 + len)
        }
        4 => {
            if buf.len() < 20 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            (Ipv6Addr::from(octets).to_string(), 20)
        }
        _ => return Err(8),
    };
    if buf.len() < start + 2 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([buf[start], buf[start + 1]]);
    Ok(Some((host, port, start + 2)))
}

/// Status key of a forward. Rules of a shared vault get a `vaultId:` prefix, so
/// they cannot collide with local rules that have the same ID.
pub fn forward_key(rule_id: &str, vault_id: Option<&str>) -> String {
    match vault_id {
        Some(vid) => format!("{vid}:{rule_id}"),
        None => rule_id.to_string(),
    }
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn opt(v: &Value, k: &str) -> Option<String> {
    let x = s(v, k);
    if x.is_empty() {
        None
    } else {
        Some(x)
    }
}

/// Port in 1..=65535 from a number or numeric string.
fn port_field(v: &Value, k: &str) -> Option<u16> {
    let n: u64 = match v.get(k) {
        Some(Value::Number(n)) => n.as_u64()?,
        Some(Value::String(x)) => x.trim().parse().ok()?,
        _ => return None,
    };
    u16::try_from(n).ok().filter(|p| *p > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_ipv4_request() {
        let req = [5, 1, 0, 1, 127, 0, 0, 1, 0x1F, 0x90];
        assert_eq!(parse_socks_request(&req), Ok(Some(("127.0.0.1".to_string(), 8080, 10))));
    }

    #[test]
    fn socks_ipv4_ignores_trailing_bytes() {
        let req = [5, 1, 0, 1, 10, 0, 0, 2, 0, 22, 0xAA, 0xBB];
        assert_eq!(parse_socks_request(&req), Ok(Some(("10.0.0.2".to_string(), 22, 10))));
    }

    #[test]
    fn socks_domain_request() {
        let mut req = vec![5, 1, 0, 3, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&[0x01, 0xBB]);
        assert_eq!(parse_socks_request(&req), Ok(Some(("example.com".to_string(), 443, 18))));
    }

    #[test]
    fn socks_ipv6_request() {
        let mut req = vec![5, 1, 0, 4];
        req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&[0, 80]);
        assert_eq!(parse_socks_request(&req), Ok(Some(("::1".to_string(), 80, 22))));
    }

    #[test]
    fn socks_partial_input_needs_more() {
        assert_eq!(parse_socks_request(&[]), Ok(None));
        assert_eq!(parse_socks_request(&[5]), Ok(None));
        assert_eq!(parse_socks_request(&[5, 1, 0]), Ok(None));
        assert_eq!(parse_socks_request(&[5, 1, 0, 1, 127, 0]), Ok(None));
        assert_eq!(parse_socks_request(&[5, 1, 0, 3]), Ok(None));
        assert_eq!(parse_socks_request(&[5, 1, 0, 3, 5, b'a', b'b']), Ok(None));
        let mut v6 = vec![5, 1, 0, 4];
        v6.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_socks_request(&v6), Ok(None));
    }

    #[test]
    fn socks_unsupported_command() {
        assert_eq!(parse_socks_request(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80]), Err(7));
        assert_eq!(parse_socks_request(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 80]), Err(7));
    }

    #[test]
    fn socks_unsupported_address_type_and_version() {
        assert_eq!(parse_socks_request(&[5, 1, 0, 9, 1, 2, 3, 4, 0, 80]), Err(8));
        assert_eq!(parse_socks_request(&[4, 1, 0, 1, 127, 0, 0, 1, 0, 80]), Err(1));
    }

    #[test]
    fn socks_invalid_domain() {
        assert_eq!(parse_socks_request(&[5, 1, 0, 3, 0, 0, 80]), Err(1));
        assert_eq!(parse_socks_request(&[5, 1, 0, 3, 1, 0xFF, 0, 80]), Err(1));
    }

    #[test]
    fn port_field_bounds() {
        assert_eq!(port_field(&json!({"p": 8080}), "p"), Some(8080));
        assert_eq!(port_field(&json!({"p": "22"}), "p"), Some(22));
        assert_eq!(port_field(&json!({"p": 0}), "p"), None);
        assert_eq!(port_field(&json!({"p": 65536}), "p"), None);
        assert_eq!(port_field(&json!({"p": "abc"}), "p"), None);
        assert_eq!(port_field(&json!({}), "p"), None);
    }
}
