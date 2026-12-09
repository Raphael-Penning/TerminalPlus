//! SSH connection setup: resolves host settings (group inheritance, identity,
//! key), verifies host keys against the app's known hosts (asking the user),
//! supports chained jump hosts, SOCKS5/HTTP proxies and authenticates with
//! key → agent → password → keyboard-interactive → prompted password.

use russh::client::{self, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey};
use russh::{Channel, ChannelMsg};
use russh::{MethodKind, MethodSet};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::error::{AppError, AppResult};
use crate::prompt::SharedPrompter;
use crate::store::Store;
use crate::vault::{MemoryPasswordStore, VaultManager};

/// A connection that arrived through a remote (-R) forward.
pub struct ForwardedConn {
    pub channel: Channel<client::Msg>,
    pub connected_address: String,
    pub connected_port: u32,
}

#[derive(Clone, Debug)]
pub struct Proxy {
    pub kind: String, // "socks5" | "http"
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug)]
pub struct Target {
    pub host_id: Option<String>,
    /// Shared vault the host lives in (`None` for local hosts).
    pub vault_id: Option<String>,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub key_id: Option<String>,
    pub jump_host_id: Option<String>,
    pub agent_forwarding: bool,
    pub use_agent: bool,
    pub keep_alive_seconds: Option<u64>,
    pub env: Vec<(String, String)>,
    pub startup_snippet_id: Option<String>,
    pub proxy: Option<Proxy>,
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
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
fn num(v: &Value, k: &str) -> Option<u64> {
    match v.get(k) {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)),
        Some(Value::String(x)) => x.trim().parse().ok(),
        _ => None,
    }
}

/// Merge empty host fields with defaults from its group chain.
pub fn resolve_host_config(store: &Store, host: &Value) -> Value {
    let mut merged = host.clone();
    let mut seen = std::collections::HashSet::new();
    let mut gid = opt(host, "groupId");
    while let Some(g_id) = gid {
        if !seen.insert(g_id.clone()) {
            break;
        }
        let Some(g) = store.get("groups", &g_id) else { break };
        for k in [
            "username",
            "port",
            "identityId",
            "keyId",
            "jumpHostId",
            "keepAliveSeconds",
            "agentForwarding",
            "startupSnippetId",
        ] {
            let empty = match merged.get(k) {
                None | Some(Value::Null) => true,
                Some(Value::String(x)) => x.is_empty(),
                _ => false,
            };
            let gv = g.get(k).cloned().unwrap_or(Value::Null);
            let g_has = !matches!(&gv, Value::Null) && gv != Value::String(String::new());
            if empty && g_has {
                merged[k] = gv;
            }
        }
        gid = opt(&g, "parentId");
    }
    merged
}

pub fn build_target(store: &Store, target: &Value) -> AppResult<Target> {
    if let Some(host_id) = opt(target, "hostId") {
        let raw = store
            .get_resolved("hosts", &host_id)?
            .ok_or_else(|| AppError::new("Host nicht gefunden"))?;
        let h = resolve_host_config(store, &raw);
        let mut t = Target {
            host_id: Some(host_id),
            vault_id: opt(target, "vaultId"),
            label: opt(&h, "label").unwrap_or_else(|| s(&h, "address")),
            address: s(&h, "address"),
            port: num(&h, "port").filter(|p| *p > 0 && *p < 65536).unwrap_or(22) as u16,
            username: s(&h, "username"),
            password: s(&raw, "password"),
            key_id: opt(&h, "keyId"),
            jump_host_id: opt(&h, "jumpHostId"),
            agent_forwarding: h.get("agentForwarding").and_then(|v| v.as_bool()).unwrap_or(false),
            use_agent: h.get("useAgent").and_then(|v| v.as_bool()).unwrap_or(true),
            keep_alive_seconds: num(&h, "keepAliveSeconds"),
            env: h
                .get("env")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|e| opt(e, "key").map(|k| (k, s(e, "value")))).collect())
                .unwrap_or_default(),
            startup_snippet_id: opt(&h, "startupSnippetId"),
            proxy: match (opt(&h, "proxyType"), opt(&h, "proxyHost")) {
                (Some(kind), Some(host)) => Some(Proxy {
                    port: num(&h, "proxyPort")
                        .map(|p| p as u16)
                        .unwrap_or(if kind == "http" { 3128 } else { 1080 }),
                    kind,
                    host,
                    username: s(&h, "proxyUser"),
                    password: s(&raw, "proxyPassword"),
                }),
                _ => None,
            },
        };
        if let Some(ident_id) = opt(&h, "identityId") {
            if let Some(ident) = store.get_resolved("identities", &ident_id)? {
                if t.username.is_empty() {
                    t.username = s(&ident, "username");
                }
                if t.password.is_empty() {
                    t.password = s(&ident, "password");
                }
                if t.key_id.is_none() {
                    t.key_id = opt(&ident, "keyId");
                }
            }
        }
        return Ok(t);
    }
    let address = s(target, "address");
    if address.is_empty() {
        return Err("Keine Adresse angegeben".into());
    }
    Ok(Target {
        host_id: None,
        vault_id: None,
        label: opt(target, "label").unwrap_or_else(|| address.clone()),
        port: num(target, "port").unwrap_or(22) as u16,
        username: opt(target, "username").unwrap_or_else(whoami),
        password: s(target, "password"),
        key_id: opt(target, "keyId"),
        jump_host_id: opt(target, "jumpHostId"),
        agent_forwarding: target.get("agentForwarding").and_then(|v| v.as_bool()).unwrap_or(false),
        use_agent: true,
        keep_alive_seconds: None,
        env: vec![],
        startup_snippet_id: None,
        proxy: None,
        address,
    })
}

/// `vaultId` of a connect target, if it names a shared vault.
pub fn vault_id_of(target: &Value) -> Option<&str> {
    target.get("vaultId").and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Target JSON for a host, in the local store or in the given shared vault.
pub fn host_target(host_id: &str, vault_id: Option<&str>) -> Value {
    match vault_id {
        Some(vid) => json!({ "hostId": host_id, "vaultId": vid }),
        None => json!({ "hostId": host_id }),
    }
}

fn whoami() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default()
}

pub fn host_key_id(address: &str, port: u16) -> String {
    if port == 22 {
        address.to_string()
    } else {
        format!("[{address}]:{port}")
    }
}

// ---------------------------------------------------------------------------
// client handler

pub struct ClientHandler {
    store: Arc<Store>,
    prompter: SharedPrompter,
    host_id: String,
    rejected: Arc<AtomicBool>,
    forwarded: Option<mpsc::UnboundedSender<ForwardedConn>>,
    agent_forwarding: bool,
}

impl ClientHandler {
    async fn verify(&self, key: &PublicKey) -> bool {
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        let key_type = key.algorithm().as_str().to_string();
        let known: Vec<Value> = self
            .store
            .all("knownHosts")
            .into_iter()
            .filter(|k| k["host"] == self.host_id.as_str())
            .collect();
        if known.iter().any(|k| k["fingerprint"] == fp.as_str()) {
            return true;
        }
        // Any stored key for this host that doesn't match counts as a change.
        let changed = known.iter().find(|k| k["keyType"] == key_type.as_str()).or(known.first());
        let answer = self
            .prompter
            .ask(json!({
                "kind": "hostkey",
                "host": self.host_id,
                "keyType": key_type,
                "fingerprint": fp,
                "previousFingerprint": changed.map(|c| c["fingerprint"].clone()).unwrap_or(Value::Null),
            }))
            .await;
        let accept = answer
            .as_ref()
            .and_then(|a| a.get("accept"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !accept {
            return false;
        }
        for k in &known {
            if let Some(id) = k["id"].as_str() {
                let _ = self.store.remove("knownHosts", id);
            }
        }
        let b64 = key
            .to_openssh()
            .ok()
            .and_then(|s| s.split_whitespace().nth(1).map(|x| x.to_string()))
            .unwrap_or_default();
        let _ = self.store.upsert(
            "knownHosts",
            json!({ "host": self.host_id, "keyType": key_type, "fingerprint": fp, "publicKey": b64 }),
        );
        true
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, server_public_key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let key = match server_public_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            russh::keys::PublicKeyOrCertificate::Certificate(c) => PublicKey::new(c.public_key().clone(), ""),
        };
        let ok = self.verify(&key).await;
        if !ok {
            self.rejected.store(true, Ordering::SeqCst);
        }
        Ok(ok)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        match &self.forwarded {
            Some(tx) => {
                reply.accept().await;
                let _ = tx.send(ForwardedConn {
                    channel,
                    connected_address: connected_address.to_string(),
                    connected_port,
                });
            }
            None => reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await,
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if !self.agent_forwarding {
            reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        }
        reply.accept().await;
        tokio::spawn(async move {
            let mut ch = channel.into_stream();
            #[cfg(unix)]
            if let Ok(path) = std::env::var("SSH_AUTH_SOCK") {
                if let Ok(mut sock) = tokio::net::UnixStream::connect(path).await {
                    let _ = tokio::io::copy_bidirectional(&mut ch, &mut sock).await;
                }
            }
            #[cfg(windows)]
            if let Ok(mut pipe) = tokio::net::windows::named_pipe::ClientOptions::new().open(r"\\.\pipe\openssh-ssh-agent") {
                let _ = tokio::io::copy_bidirectional(&mut ch, &mut pipe).await;
            }
        });
        Ok(())
    }
}

pub type SshHandle = Handle<ClientHandler>;

/// An authenticated connection plus the jump-host connections it depends on.
pub struct Connected {
    pub handle: Arc<SshHandle>,
    pub chain: Vec<Arc<SshHandle>>,
    pub target: Target,
    pub forwarded: Option<mpsc::UnboundedReceiver<ForwardedConn>>,
}

impl Connected {
    pub async fn close(&self) {
        let _ = self.handle.disconnect(russh::Disconnect::ByApplication, "", "de").await;
        for c in &self.chain {
            let _ = c.disconnect(russh::Disconnect::ByApplication, "", "de").await;
        }
    }
}

pub struct ConnectOptions {
    /// Accept channels opened by the server for remote (-R) forwards.
    pub want_forwarded: bool,
}

pub struct Connector {
    /// Local store (hosts, keys, known hosts). Known hosts always stay here.
    pub store: Arc<Store>,
    /// Shared vaults; targets with `vaultId` resolve all their items in the vault's store.
    pub vaults: Arc<VaultManager>,
    pub prompter: SharedPrompter,
    /// Progress lines ("Verbinde mit …"); may be a no-op.
    pub log: Arc<dyn Fn(String) + Send + Sync>,
}

impl Connector {
    /// Connector without shared vaults (no vault is ever unlocked).
    pub fn new(store: Arc<Store>, prompter: SharedPrompter) -> Self {
        let vaults = Arc::new(VaultManager::new(
            Vec::new(),
            Box::new(MemoryPasswordStore::default()),
            Box::new(|_| {}),
        ));
        Self::with_vaults(store, prompter, vaults)
    }

    pub fn with_vaults(store: Arc<Store>, prompter: SharedPrompter, vaults: Arc<VaultManager>) -> Self {
        Self {
            store,
            vaults,
            prompter,
            log: Arc::new(|_| {}),
        }
    }

    pub fn with_log(&self, log: Arc<dyn Fn(String) + Send + Sync>, prompter: SharedPrompter) -> Self {
        Self {
            store: self.store.clone(),
            vaults: self.vaults.clone(),
            prompter,
            log,
        }
    }

    /// Store that holds the items of a target: the local store, or the store of
    /// an unlocked shared vault (`VAULT_LOCKED` otherwise).
    pub fn store_for(&self, vault_id: Option<&str>) -> AppResult<Arc<Store>> {
        match vault_id {
            None => Ok(self.store.clone()),
            Some(id) => self.vaults.get_store(id),
        }
    }

    pub async fn connect(&self, target: &Value, opts: ConnectOptions) -> AppResult<Connected> {
        let mut visited = std::collections::HashSet::new();
        self.connect_inner(target, &opts, 0, &mut visited).await
    }

    fn connect_inner<'a>(
        &'a self,
        target: &'a Value,
        opts: &'a ConnectOptions,
        depth: usize,
        visited: &'a mut std::collections::HashSet<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<Connected>> + Send + 'a>> {
        Box::pin(async move {
            // All lookups of this target (host, group, identity, key, jump host) use one store.
            let store = self.store_for(vault_id_of(target))?;
            let mut t = build_target(&store, target)?;
            if depth > 5 {
                return Err("Zu viele verschachtelte Jump-Hosts".into());
            }
            if let Some(id) = &t.host_id {
                if !visited.insert(id.clone()) {
                    return Err("Jump-Host-Schleife erkannt".into());
                }
            }

            let keep = t
                .keep_alive_seconds
                .unwrap_or_else(|| self.store.settings()["keepAliveSeconds"].as_u64().unwrap_or(30));
            let config = Arc::new(client::Config {
                keepalive_interval: if keep > 0 { Some(Duration::from_secs(keep)) } else { None },
                keepalive_max: 3,
                inactivity_timeout: None,
                nodelay: true,
                ..Default::default()
            });
            let rejected = Arc::new(AtomicBool::new(false));
            let (fw_tx, fw_rx) = if opts.want_forwarded {
                let (a, b) = mpsc::unbounded_channel();
                (Some(a), Some(b))
            } else {
                (None, None)
            };
            let handler = ClientHandler {
                store: self.store.clone(),
                prompter: self.prompter.clone(),
                host_id: host_key_id(&t.address, t.port),
                rejected: rejected.clone(),
                forwarded: fw_tx,
                agent_forwarding: t.agent_forwarding,
            };

            let mut chain: Vec<Arc<SshHandle>> = Vec::new();
            let connect_result: AppResult<SshHandle> = async {
                if let Some(jump_id) = t.jump_host_id.clone() {
                    (self.log)("Verbinde über Jump-Host …".into());
                    let jump = self
                        .connect_inner(
                            &host_target(&jump_id, t.vault_id.as_deref()),
                            &ConnectOptions { want_forwarded: false },
                            depth + 1,
                            visited,
                        )
                        .await?;
                    chain.extend(jump.chain.iter().cloned());
                    chain.push(jump.handle.clone());
                    let ch = jump
                        .handle
                        .channel_open_direct_tcpip(t.address.clone(), t.port as u32, "127.0.0.1", 0)
                        .await?;
                    (self.log)(format!("Verbinde mit {}@{}:{} …", t.username, t.address, t.port));
                    Ok(client::connect_stream(config.clone(), ch.into_stream(), handler).await?)
                } else {
                    let stream = self.tcp_connect(&t).await?;
                    (self.log)(format!(
                        "Verbinde mit {}@{}:{} …",
                        if t.username.is_empty() { "?" } else { &t.username },
                        t.address,
                        t.port
                    ));
                    Ok(client::connect_stream(config.clone(), stream, handler).await?)
                }
            }
            .await;
            let mut handle = match connect_result {
                Ok(h) => h,
                Err(e) => {
                    for c in &chain {
                        let _ = c.disconnect(russh::Disconnect::ByApplication, "", "de").await;
                    }
                    if rejected.load(Ordering::SeqCst) {
                        return Err(AppError::with_code(
                            "Hostschlüssel nicht akzeptiert – Verbindung abgebrochen",
                            "HOSTKEY_REJECTED",
                        ));
                    }
                    return Err(e);
                }
            };

            let auth = self.authenticate(&store, &mut handle, &mut t).await.map_err(|e| {
                // A dropped connection mid-auth (e.g. server's MaxAuthTries) surfaces as a channel error.
                if handle.is_closed() && e.code.is_none() {
                    AppError::with_code(
                        format!(
                            "Authentifizierung fehlgeschlagen – der Server hat die Verbindung getrennt ({})",
                            e.message
                        ),
                        "AUTH_FAILED",
                    )
                } else {
                    e
                }
            });
            if let Err(e) = auth {
                let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "de").await;
                for c in &chain {
                    let _ = c.disconnect(russh::Disconnect::ByApplication, "", "de").await;
                }
                return Err(e);
            }
            Ok(Connected {
                handle: Arc::new(handle),
                chain,
                target: t,
                forwarded: fw_rx,
            })
        })
    }

    async fn tcp_connect(&self, t: &Target) -> AppResult<TcpStream> {
        let (host, port) = match &t.proxy {
            Some(p) => {
                (self.log)(format!("Über {}-Proxy {}:{} …", p.kind.to_uppercase(), p.host, p.port));
                (p.host.clone(), p.port)
            }
            None => {
                (self.log)(format!("Öffne TCP-Verbindung zu {}:{} …", t.address, t.port));
                (t.address.clone(), t.port)
            }
        };
        let fut = async {
            let mut sock = TcpStream::connect((host.as_str(), port)).await.map_err(|e| {
                AppError::new(match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => format!("Verbindung abgelehnt ({host}:{port})"),
                    _ if e.to_string().contains("lookup") || e.to_string().contains("resolve") || e.to_string().contains("not known") => {
                        format!("Host nicht gefunden: {host}")
                    }
                    _ => format!("{host}:{port}: {e}"),
                })
            })?;
            let _ = sock.set_nodelay(true);
            if let Some(p) = &t.proxy {
                proxy_handshake(&mut sock, p, &t.address, t.port).await?;
            }
            Ok::<_, AppError>(sock)
        };
        match tokio::time::timeout(Duration::from_secs(15), fut).await {
            Ok(r) => r,
            Err(_) => Err(AppError::new(format!(
                "Zeitüberschreitung beim Verbinden mit {}:{}",
                t.address, t.port
            ))),
        }
    }

    async fn authenticate(&self, store: &Store, h: &mut SshHandle, t: &mut Target) -> AppResult<()> {
        within_auth_timeout(AUTH_TIMEOUT, self.authenticate_inner(store, h, t)).await
    }

    #[allow(unused_assignments)] // `methods` is updated by every attempt; the last update may go unread
    async fn authenticate_inner(&self, store: &Store, h: &mut SshHandle, t: &mut Target) -> AppResult<()> {
        if t.username.is_empty() {
            let r = self
                .prompter
                .ask(json!({ "kind": "text", "title": format!("Benutzername für {}", t.label), "placeholder": "root" }))
                .await;
            match r.and_then(|v| v.get("value").and_then(|x| x.as_str()).map(|x| x.to_string())) {
                Some(u) if !u.is_empty() => t.username = u,
                _ => return Err("Abgebrochen".into()),
            }
        }
        let user = t.username.clone();

        // Ask which methods the server accepts ("none" probe, like OpenSSH).
        #[allow(unused_assignments)]
        let mut methods: MethodSet = match h.authenticate_none(user.clone()).await? {
            russh::client::AuthResult::Success => return Ok(()),
            russh::client::AuthResult::Failure { remaining_methods, .. } => remaining_methods,
        };
        let allows = |m: &MethodSet, k: MethodKind| m.is_empty() || m.contains(&k);
        #[allow(unused_macros, unused_assignments)]
        macro_rules! attempt {
            ($e:expr) => {
                match $e {
                    russh::client::AuthResult::Success => return Ok(()),
                    russh::client::AuthResult::Failure { remaining_methods, .. } => {
                        if !remaining_methods.is_empty() {
                            methods = remaining_methods;
                        }
                    }
                }
            };
        }

        // 1) stored private key
        if let Some(key_id) = t.key_id.clone().filter(|_| allows(&methods, MethodKind::PublicKey)) {
            let key_id = &key_id;
            if let Some(k) = store.get_resolved("keys", key_id)? {
                let pem = k["privateKey"].as_str().unwrap_or("").to_string();
                if !pem.is_empty() {
                    let mut pass = k["passphrase"].as_str().unwrap_or("").to_string();
                    let label = k["label"].as_str().unwrap_or("Schlüssel").to_string();
                    let key = match russh::keys::decode_secret_key(&pem, if pass.is_empty() { None } else { Some(&pass) }) {
                        Ok(k) => Some(k),
                        Err(_) if pass.is_empty() => {
                            let r = self
                                .prompter
                                .ask(json!({ "kind": "password", "title": format!("Passphrase für Schlüssel „{label}“") }))
                                .await;
                            let Some(v) = r else { return Err("Abgebrochen".into()) };
                            pass = v["value"].as_str().unwrap_or("").to_string();
                            Some(
                                russh::keys::decode_secret_key(&pem, Some(&pass))
                                    .map_err(|_| AppError::new("Falsche Passphrase für den Schlüssel"))?,
                            )
                        }
                        Err(e) => return Err(AppError::new(format!("Schlüssel „{label}“ kann nicht gelesen werden: {e}"))),
                    };
                    if let Some(key) = key {
                        let hash = h.best_supported_rsa_hash().await?.flatten();
                        attempt!(
                            h.authenticate_publickey(user.clone(), PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                                .await?
                        );
                    }
                }
            }
        }

        // 2) SSH agent
        if t.use_agent && allows(&methods, MethodKind::PublicKey) && self.try_agent(h, &user).await {
            return Ok(());
        }

        // 3) stored password
        if !t.password.is_empty() && allows(&methods, MethodKind::Password) {
            attempt!(h.authenticate_password(user.clone(), t.password.clone()).await?);
        }

        // 4) keyboard-interactive (OTP etc.)
        let mut used_stored = false;
        let mut ki_rounds = 0u32;
        let mut resp = if allows(&methods, MethodKind::KeyboardInteractive) {
            h.authenticate_keyboard_interactive_start(user.clone(), None).await?
        } else {
            KeyboardInteractiveAuthResponse::Failure {
                remaining_methods: methods.clone(),
                partial_success: false,
            }
        };
        loop {
            match resp {
                KeyboardInteractiveAuthResponse::Success => return Ok(()),
                KeyboardInteractiveAuthResponse::Failure { remaining_methods, .. } => {
                    if !remaining_methods.is_empty() {
                        methods = remaining_methods;
                    }
                    break;
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    // Empty-prompt rounds count too, so a misbehaving server cannot loop forever.
                    ki_rounds += 1;
                    if ki_rounds > KI_MAX_ROUNDS {
                        return Err(AppError::with_code(
                            "Authentifizierung fehlgeschlagen – zu viele Anmeldeabfragen des Servers",
                            "AUTH_FAILED",
                        ));
                    }
                    if prompts.is_empty() {
                        resp = h.authenticate_keyboard_interactive_respond(vec![]).await?;
                        continue;
                    }
                    let answers: Vec<String> = if prompts.len() == 1
                        && prompts[0].prompt.to_lowercase().contains("pass")
                        && !t.password.is_empty()
                        && !used_stored
                    {
                        used_stored = true;
                        vec![t.password.clone()]
                    } else {
                        let r = self
                            .prompter
                            .ask(json!({
                                "kind": "keyboard-interactive",
                                "title": if name.is_empty() { format!("Anmeldung {}@{}", user, t.address) } else { name.clone() },
                                "instructions": instructions,
                                "prompts": prompts.iter().map(|p| json!({ "prompt": p.prompt, "echo": p.echo })).collect::<Vec<_>>(),
                            }))
                            .await;
                        match r.and_then(|v| v.get("values").cloned()) {
                            Some(Value::Array(a)) => a.into_iter().map(|x| x.as_str().unwrap_or("").to_string()).collect(),
                            _ => return Err("Abgebrochen".into()),
                        }
                    };
                    resp = h.authenticate_keyboard_interactive_respond(answers).await?;
                }
            }
        }

        // 5) ask for a password (up to 3 attempts)
        if !allows(&methods, MethodKind::Password) {
            return Err(AppError::with_code(
                "Authentifizierung fehlgeschlagen – keine passende Anmeldemethode (Server erlaubt nur andere Verfahren)",
                "AUTH_FAILED",
            ));
        }
        for _ in 0..3 {
            let r = self
                .prompter
                .ask(json!({ "kind": "password", "title": format!("Passwort für {}@{}", user, t.address) }))
                .await;
            let Some(v) = r else { return Err("Abgebrochen".into()) };
            let pw = v["value"].as_str().unwrap_or("").to_string();
            attempt!(h.authenticate_password(user.clone(), pw).await?);
        }
        Err(AppError::with_code("Authentifizierung fehlgeschlagen", "AUTH_FAILED"))
    }

    async fn try_agent(&self, h: &mut SshHandle, user: &str) -> bool {
        #[cfg(unix)]
        let agent = if std::env::var_os("SSH_AUTH_SOCK").is_some() {
            russh::keys::agent::client::AgentClient::connect_env().await.ok()
        } else {
            None
        };
        #[cfg(windows)]
        let agent = russh::keys::agent::client::AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
            .await
            .ok();
        let Some(mut agent) = agent else { return false };
        let Ok(ids) = agent.request_identities().await else { return false };
        let hash = h.best_supported_rsa_hash().await.ok().flatten().flatten();
        for id in ids {
            let key = id.public_key().into_owned();
            if let Ok(r) = h.authenticate_publickey_with(user.to_string(), key, hash, &mut agent).await {
                if r.success() {
                    return true;
                }
            }
        }
        false
    }
}

pub fn agent_available() -> bool {
    #[cfg(unix)]
    {
        std::env::var_os("SSH_AUTH_SOCK").is_some()
    }
    #[cfg(windows)]
    {
        std::path::Path::new(r"\\.\pipe\openssh-ssh-agent").exists()
    }
}

/// Tunnel through a SOCKS5 or HTTP CONNECT proxy on an open socket.
pub async fn proxy_handshake(sock: &mut TcpStream, p: &Proxy, host: &str, port: u16) -> AppResult<()> {
    if p.kind == "http" {
        let req = http_connect_request(host, port, &p.username, &p.password);
        sock.write_all(req.as_bytes()).await?;
        // Read byte-wise up to the end of the header so no tunnel data is consumed.
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if sock.read(&mut b).await? == 0 || buf.len() > 16384 {
                return Err("Proxy hat die Verbindung geschlossen".into());
            }
            buf.push(b[0]);
        }
        let status = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
        let ok = status.starts_with("HTTP/1.") && status.split_whitespace().nth(1).map(|c| c.starts_with('2')).unwrap_or(false);
        if !ok {
            return Err(AppError::new(format!("Proxy lehnt ab: {status}")));
        }
        return Ok(());
    }
    // SOCKS5 – build (and validate) all request frames before touching the socket.
    let auth = !p.username.is_empty();
    let auth_req = if auth {
        Some(socks5_auth_request(&p.username, &p.password)?)
    } else {
        None
    };
    let connect_req = socks5_connect_request(host, port)?;
    sock.write_all(if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] }).await?;
    let mut rep = [0u8; 2];
    sock.read_exact(&mut rep).await?;
    match rep[1] {
        0x00 => {}
        0x02 if auth => {
            let m = auth_req.unwrap_or_default();
            sock.write_all(&m).await?;
            sock.read_exact(&mut rep).await?;
            if rep[1] != 0 {
                return Err("SOCKS-Proxy: Anmeldung fehlgeschlagen".into());
            }
        }
        _ => return Err("SOCKS-Proxy: keine unterstützte Anmeldemethode".into()),
    }
    sock.write_all(&connect_req).await?;
    let mut head = [0u8; 4];
    sock.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(AppError::new(format!("SOCKS-Proxy: Verbindung abgelehnt (Code {})", head[1])));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        _ => return Err("SOCKS-Proxy: ungültige Antwort".into()),
    };
    let mut rest = vec![0u8; skip];
    sock.read_exact(&mut rest).await?;
    Ok(())
}

/// Builds the HTTP `CONNECT` request. IPv6 literals are wrapped in `[]` for the
/// authority and `Host` header. Basic auth is added when `username` is non-empty.
pub fn http_connect_request(host: &str, port: u16, username: &str, password: &str) -> String {
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !username.is_empty() {
        use base64::Engine;
        let cred = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    req.push_str("\r\n");
    req
}

/// Builds the SOCKS5 username/password sub-negotiation frame (RFC 1929).
/// Username and password are limited to 255 bytes each by the wire format.
pub fn socks5_auth_request(username: &str, password: &str) -> AppResult<Vec<u8>> {
    if username.len() > 255 || password.len() > 255 {
        return Err(AppError::new(
            "SOCKS-Proxy: Benutzername oder Passwort ist zu lang (max. 255 Bytes)",
        ));
    }
    let mut m = vec![1u8, username.len() as u8];
    m.extend_from_slice(username.as_bytes());
    m.push(password.len() as u8);
    m.extend_from_slice(password.as_bytes());
    Ok(m)
}

/// Builds the SOCKS5 CONNECT request. IPv4/IPv6 literals use ATYP 1/4, anything
/// else is sent as a domain name (ATYP 3), which is limited to 255 bytes.
pub fn socks5_connect_request(host: &str, port: u16) -> AppResult<Vec<u8>> {
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let mut req = vec![5u8, 1, 0];
    if let Ok(v4) = bare.parse::<std::net::Ipv4Addr>() {
        req.push(1);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = bare.parse::<std::net::Ipv6Addr>() {
        req.push(4);
        req.extend_from_slice(&v6.octets());
    } else {
        if host.is_empty() {
            return Err(AppError::new("SOCKS-Proxy: leerer Zielhost"));
        }
        if host.len() > 255 {
            return Err(AppError::new("SOCKS-Proxy: Zielhost ist zu lang (max. 255 Bytes)"));
        }
        req.push(3);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

/// Runs `fut` with a time limit; on expiry returns an `AUTH_FAILED` error.
async fn within_auth_timeout<T>(limit: Duration, fut: impl std::future::Future<Output = AppResult<T>>) -> AppResult<T> {
    match tokio::time::timeout(limit, fut).await {
        Ok(r) => r,
        Err(_) => Err(AppError::with_code("Zeitüberschreitung bei der Anmeldung", "AUTH_FAILED")),
    }
}

/// Upper bound for the whole authentication phase (user prompts may take a while).
const AUTH_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Maximum keyboard-interactive rounds (server info requests) per connection.
const KI_MAX_ROUNDS: u32 = 10;

/// Run a command and collect stdout (used to install public keys).
pub async fn exec(handle: &SshHandle, command: &str) -> AppResult<(u32, String, String)> {
    let mut ch = handle.channel_open_session().await?;
    ch.exec(true, command).await?;
    let (mut out, mut err, mut code) = (Vec::new(), Vec::new(), 0u32);
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, .. } => err.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => code = exit_status,
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok((
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_connect_ipv4_and_domain() {
        assert_eq!(
            http_connect_request("example.com", 22, "", ""),
            "CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n"
        );
    }

    #[test]
    fn http_connect_wraps_ipv6_literal() {
        assert_eq!(
            http_connect_request("2001:db8::1", 2222, "", ""),
            "CONNECT [2001:db8::1]:2222 HTTP/1.1\r\nHost: [2001:db8::1]:2222\r\n\r\n"
        );
        // Already bracketed input is not wrapped twice.
        assert!(http_connect_request("[::1]", 22, "", "").starts_with("CONNECT [::1]:22 "));
    }

    #[test]
    fn http_connect_adds_basic_auth() {
        let req = http_connect_request("h", 443, "user", "pw");
        assert!(req.contains("Proxy-Authorization: Basic dXNlcjpwdw==\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn socks5_ipv4_uses_atyp_1() {
        let req = socks5_connect_request("10.0.0.5", 22).unwrap();
        assert_eq!(req, vec![5, 1, 0, 1, 10, 0, 0, 5, 0, 22]);
    }

    #[test]
    fn socks5_ipv6_uses_atyp_4() {
        let req = socks5_connect_request("[::1]", 80).unwrap();
        assert_eq!(&req[..4], &[5, 1, 0, 4]);
        assert_eq!(req.len(), 4 + 16 + 2);
        assert_eq!(&req[20..], &[0, 80]);
        let bare = socks5_connect_request("::1", 80).unwrap();
        assert_eq!(req, bare);
    }

    #[test]
    fn socks5_domain_uses_atyp_3() {
        let req = socks5_connect_request("example.com", 2222).unwrap();
        assert_eq!(&req[..5], &[5, 1, 0, 3, 11]);
        assert_eq!(&req[5..16], b"example.com");
        assert_eq!(&req[16..], &2222u16.to_be_bytes());
    }

    #[test]
    fn socks5_rejects_overlong_host() {
        let long = "a".repeat(256);
        assert!(socks5_connect_request(&long, 22).is_err());
        let max = "a".repeat(255);
        assert!(socks5_connect_request(&max, 22).is_ok());
        assert!(socks5_connect_request("", 22).is_err());
    }

    #[test]
    fn socks5_auth_limits() {
        let ok = socks5_auth_request("u", "p").unwrap();
        assert_eq!(ok, vec![1, 1, b'u', 1, b'p']);
        assert!(socks5_auth_request(&"u".repeat(256), "p").is_err());
        assert!(socks5_auth_request("u", &"p".repeat(256)).is_err());
        assert!(socks5_auth_request(&"u".repeat(255), &"p".repeat(255)).is_ok());
    }

    #[tokio::test]
    async fn auth_timeout_maps_to_auth_failed() {
        let r: AppResult<()> = within_auth_timeout(Duration::from_millis(10), async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        })
        .await;
        let e = r.unwrap_err();
        assert_eq!(e.code.as_deref(), Some("AUTH_FAILED"));
        assert_eq!(e.message, "Zeitüberschreitung bei der Anmeldung");
        let ok: AppResult<u8> = within_auth_timeout(Duration::from_secs(5), async { Ok(7) }).await;
        assert_eq!(ok.unwrap(), 7);
    }
}
