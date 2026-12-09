//! End-to-end tests against an in-process russh SSH server.
//! Covers host-key prompting, password auth, shell sessions (env, UTF-8),
//! local / dynamic port forwarding and cancel-while-connecting.
//! SFTP is tested against an external server when `TP_SFTP_PORT` is set.

use base64::Engine;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use terminalplus_lib::forwards::ForwardManager;
use terminalplus_lib::prompt::{Prompter, ScriptedPrompter, SharedPrompter};
use terminalplus_lib::secrets::{MemorySource, SecretBox};
use terminalplus_lib::sessions::{SessionEvent, SessionManager};
use terminalplus_lib::ssh::{ConnectOptions, Connector};
use terminalplus_lib::store::Store;
use terminalplus_lib::vault::{KdfParams, LockReason, MemoryPasswordStore, VaultManager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// test server

#[derive(Clone, Default)]
struct Shared {
    env: Arc<Mutex<Vec<(String, String)>>>,
}

#[derive(Clone)]
struct TestServer {
    shared: Shared,
}

impl russh::server::Server for TestServer {
    type Handler = Conn;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Conn {
        Conn {
            shared: self.shared.clone(),
            lines: HashMap::new(),
        }
    }
}

struct Conn {
    shared: Shared,
    lines: HashMap<ChannelId, Vec<u8>>,
}

impl russh::server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tp" && password == "test" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _t: &str,
        _c: u32,
        _r: u32,
        _pw: u32,
        _ph: u32,
        _m: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(&mut self, channel: ChannelId, name: &str, value: &str, session: &mut Session) -> Result<(), Self::Error> {
        self.shared.env.lock().unwrap().push((name.to_string(), value.to_string()));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"Willkommen\r\n$ ".to_vec())?;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let buf = self.lines.entry(channel).or_default();
        for &b in data {
            if b == b'\r' {
                let line = std::mem::take(buf);
                let mut out = b"\r\nECHO:".to_vec();
                out.extend_from_slice(&line);
                out.extend_from_slice(b"\r\n$ ");
                session.data(channel, out)?;
            } else {
                buf.push(b);
            }
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _oa: &str,
        _op: u32,
        reply: russh::server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        match TcpStream::connect((host, port as u16)).await {
            Ok(mut sock) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut ch = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ch, &mut sock).await;
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

async fn start_server() -> (u16, Shared) {
    let shared = Shared::default();
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        methods: russh::MethodSet::from(&[russh::MethodKind::Password][..]),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut server = TestServer { shared: shared.clone() };
    tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (port, shared)
}

/// TCP service that answers every connection with FORWARD_OK.
async fn start_target() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"FORWARD_OK").await;
                let _ = s.shutdown().await;
            });
        }
    });
    port
}

fn mem_store() -> Arc<Store> {
    Arc::new(Store::open(None, SecretBox::new(Box::new(MemorySource::default()))))
}

fn accept_all(n: usize) -> SharedPrompter {
    Arc::new(ScriptedPrompter(Mutex::new(
        (0..n).map(|_| Some(json!({ "accept": true }))).collect(),
    )))
}

fn add_host(store: &Store, port: u16) -> String {
    let h = store
        .upsert("hosts", json!({ "label": "test", "address": "127.0.0.1", "port": port, "username": "tp", "password": "test", "useAgent": false, "env": [{ "key": "FOO", "value": "bar" }] }))
        .unwrap();
    h["id"].as_str().unwrap().to_string()
}

// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn host_key_is_prompted_once_and_remembered() {
    let (port, _) = start_server().await;
    let store = mem_store();
    let host = add_host(&store, port);
    let conn = Connector::new(store.clone(), accept_all(1));
    let c = conn
        .connect(&json!({ "hostId": host }), ConnectOptions { want_forwarded: false })
        .await
        .expect("first connect");
    c.close().await;
    let known = store.all("knownHosts");
    assert_eq!(known.len(), 1);
    assert_eq!(known[0]["host"], format!("[127.0.0.1]:{port}"));
    // Second connect: no prompt available, must still succeed via known host.
    let conn2 = Connector::new(store.clone(), Arc::new(ScriptedPrompter(Mutex::new(vec![]))));
    conn2
        .connect(&json!({ "hostId": host }), ConnectOptions { want_forwarded: false })
        .await
        .expect("known host")
        .close()
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_host_key_aborts() {
    let (port, _) = start_server().await;
    let store = mem_store();
    let host = add_host(&store, port);
    let conn = Connector::new(store.clone(), Arc::new(ScriptedPrompter(Mutex::new(vec![None]))));
    let err = conn
        .connect(&json!({ "hostId": host }), ConnectOptions { want_forwarded: false })
        .await
        .err()
        .expect("must fail");
    assert_eq!(err.code.as_deref(), Some("HOSTKEY_REJECTED"), "{err:?}");
    assert!(store.all("knownHosts").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_host_key_is_reported() {
    let (port, _) = start_server().await;
    let store = mem_store();
    let host = add_host(&store, port);
    store
        .upsert(
            "knownHosts",
            json!({ "host": format!("[127.0.0.1]:{port}"), "keyType": "ssh-ed25519", "fingerprint": "SHA256:old" }),
        )
        .unwrap();
    struct Capture(Mutex<Vec<Value>>);
    #[async_trait::async_trait]
    impl Prompter for Capture {
        async fn ask(&self, r: Value) -> Option<Value> {
            self.0.lock().unwrap().push(r);
            None
        }
    }
    let cap = Arc::new(Capture(Mutex::new(vec![])));
    let conn = Connector::new(store.clone(), cap.clone());
    assert!(conn
        .connect(&json!({ "hostId": host }), ConnectOptions { want_forwarded: false })
        .await
        .is_err());
    let reqs = cap.0.lock().unwrap();
    assert_eq!(reqs[0]["kind"], "hostkey");
    assert_eq!(reqs[0]["previousFingerprint"], "SHA256:old");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_fails_after_prompts() {
    let (port, _) = start_server().await;
    let store = mem_store();
    let h = store
        .upsert(
            "hosts",
            json!({ "address": "127.0.0.1", "port": port, "username": "tp", "password": "falsch", "useAgent": false }),
        )
        .unwrap();
    let answers = vec![
        Some(json!({ "accept": true })),
        Some(json!({ "value": "nope" })),
        Some(json!({ "value": "nope" })),
        Some(json!({ "value": "nope" })),
    ];
    let conn = Connector::new(store.clone(), Arc::new(ScriptedPrompter(Mutex::new(answers))));
    let err = conn
        .connect(&json!({ "hostId": h["id"] }), ConnectOptions { want_forwarded: false })
        .await
        .err()
        .expect("must fail");
    assert_eq!(err.code.as_deref(), Some("AUTH_FAILED"), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_session_env_and_utf8_echo() {
    let (port, shared) = start_server().await;
    let store = mem_store();
    let host = add_host(&store, port);
    let conn = Arc::new(Connector::new(store.clone(), accept_all(1)));
    let mgr = SessionManager::new(store.clone(), conn);
    let events: Arc<Mutex<Vec<SessionEvent>>> = Arc::default();
    let ev2 = events.clone();
    let r = mgr
        .create_ssh(json!({ "hostId": host }), 80, 24, Arc::new(move |e| ev2.lock().unwrap().push(e)))
        .unwrap();
    let id = r["id"].as_str().unwrap().to_string();

    let output = || {
        let mut bytes = Vec::new();
        for e in events.lock().unwrap().iter() {
            if let SessionEvent::Data { data } = e {
                bytes.extend(base64::engine::general_purpose::STANDARD.decode(data).unwrap());
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let connected = || {
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SessionEvent::Status { status, .. } if status == "connected"))
    };
    for _ in 0..100 {
        if connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(connected(), "never connected: {}", output());
    mgr.write(&id, "hallo äöü€\r".as_bytes());
    for _ in 0..100 {
        if output().contains("ECHO:hallo äöü€") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(output().contains("ECHO:hallo äöü€"), "{}", output());
    assert!(shared.env.lock().unwrap().iter().any(|(k, v)| k == "FOO" && v == "bar"));
    assert_eq!(store.all("history").len(), 1);
    mgr.close(&id);
}

async fn read_all(mut s: TcpStream) -> String {
    let mut out = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
    out
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread")]
async fn local_and_dynamic_forwarding() {
    let (port, _) = start_server().await;
    let target = start_target().await;
    let store = mem_store();
    let host = add_host(&store, port);
    let conn = Arc::new(Connector::new(store.clone(), accept_all(2)));
    let fm = ForwardManager::new(store.clone(), conn, Arc::new(|_, _| {}));

    let lp = free_port();
    let local = store.upsert("forwards", json!({ "type": "local", "hostId": host, "bindAddress": "127.0.0.1", "bindPort": lp, "destHost": "127.0.0.1", "destPort": target })).unwrap();
    let lid = local["id"].as_str().unwrap().to_string();
    let st = fm.start(&lid, None).await.expect("start local");
    assert_eq!(st[&lid]["state"], "running");
    assert_eq!(read_all(TcpStream::connect(("127.0.0.1", lp)).await.unwrap()).await, "FORWARD_OK");

    let dp = free_port();
    let dynamic = store
        .upsert(
            "forwards",
            json!({ "type": "dynamic", "hostId": host, "bindAddress": "127.0.0.1", "bindPort": dp }),
        )
        .unwrap();
    let did = dynamic["id"].as_str().unwrap().to_string();
    fm.start(&did, None).await.expect("start dynamic");
    let mut s = TcpStream::connect(("127.0.0.1", dp)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "SOCKS reply {head:?}");
    assert_eq!(read_all(s).await, "FORWARD_OK");

    fm.stop(&lid, None).await;
    fm.stop(&did, None).await;
    assert!(
        TcpStream::connect(("127.0.0.1", lp)).await.is_err(),
        "listener must be closed after stop"
    );
}

/// Stop while the host-key prompt is still open: nothing may leak and a
/// restart must be able to bind the same port.
#[tokio::test(flavor = "multi_thread")]
async fn stop_while_connecting_leaks_nothing() {
    let (port, _) = start_server().await;
    let target = start_target().await;
    let store = mem_store();
    let host = add_host(&store, port);

    struct Gate(tokio::sync::Notify);
    #[async_trait::async_trait]
    impl Prompter for Gate {
        async fn ask(&self, _r: Value) -> Option<Value> {
            self.0.notified().await;
            Some(json!({ "accept": true }))
        }
    }
    let gate = Arc::new(Gate(tokio::sync::Notify::new()));
    let conn = Arc::new(Connector::new(store.clone(), gate.clone()));
    let fm = Arc::new(ForwardManager::new(store.clone(), conn, Arc::new(|_, _| {})));
    let lp = free_port();
    let rule = store
        .upsert(
            "forwards",
            json!({ "type": "local", "hostId": host, "bindPort": lp, "destHost": "127.0.0.1", "destPort": target }),
        )
        .unwrap();
    let rid = rule["id"].as_str().unwrap().to_string();

    let fm2 = fm.clone();
    let rid2 = rid.clone();
    let pending = tokio::spawn(async move { fm2.start(&rid2, None).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fm.status()[&rid]["state"], "connecting");
    fm.stop(&rid, None).await;
    gate.0.notify_one();
    let _ = pending.await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        fm.status().get(&rid).is_none(),
        "stale attempt must not resurrect the rule: {}",
        fm.status()
    );
    assert!(TcpStream::connect(("127.0.0.1", lp)).await.is_err(), "no orphaned listener");

    // Restart works (host key now known → no prompt).
    let st = fm.start(&rid, None).await.expect("restart");
    assert_eq!(st[&rid]["state"], "running");
    assert_eq!(read_all(TcpStream::connect(("127.0.0.1", lp)).await.unwrap()).await, "FORWARD_OK");
    fm.stop_all().await;
}

/// Optional: run against an external SFTP-capable server, e.g.
/// `TP_SFTP_PORT=2222 TP_SFTP_USER=tp TP_SFTP_PASS=test cargo test sftp_roundtrip`.
#[tokio::test(flavor = "multi_thread")]
async fn sftp_roundtrip() {
    let Ok(port) = std::env::var("TP_SFTP_PORT") else { return };
    let store = mem_store();
    let h = store
        .upsert("hosts", json!({ "address": "127.0.0.1", "port": port.parse::<u16>().unwrap(), "username": std::env::var("TP_SFTP_USER").unwrap_or("tp".into()), "password": std::env::var("TP_SFTP_PASS").unwrap_or("test".into()), "useAgent": false }))
        .unwrap();
    let conn = Arc::new(Connector::new(store.clone(), accept_all(1)));
    let sftp = terminalplus_lib::sftp::SftpManager::new(conn, Arc::new(|_, _| {}));
    let s = sftp.open(json!({ "hostId": h["id"] })).await.expect("open");
    let id = s["id"].as_str().unwrap().to_string();
    let list = sftp.list(&id, "/").await.expect("list");
    assert!(!list.is_empty());
    sftp.write_text(&id, "/tp-test.txt", "zweite Zeile\n").await.expect("write");
    sftp.write_text(&id, "/tp-test.txt", "kurz\n").await.expect("overwrite");
    assert_eq!(
        sftp.read_text(&id, "/tp-test.txt").await.unwrap(),
        "kurz\n",
        "write_text must truncate"
    );
    sftp.mkdir(&id, "/tp-dir").await.unwrap();
    sftp.rename(&id, "/tp-dir", "/tp-dir2").await.unwrap();
    let tmp = std::env::temp_dir().join(format!("tp-sftp-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let local = sftp.download(&id, "/tp-test.txt", tmp.to_str().unwrap(), false).await.unwrap();
    assert_eq!(std::fs::read_to_string(&local).unwrap(), "kurz\n");
    sftp.upload(&id, &local, "/tp-dir2").await.unwrap();
    sftp.remove(&id, "/tp-dir2", true).await.unwrap();
    sftp.remove(&id, "/tp-test.txt", false).await.unwrap();
    sftp.close(&id).await;
}

// ---------------------------------------------------------------------------
// shared vaults

#[tokio::test(flavor = "multi_thread")]
async fn vault_host_connects_and_locked_vault_is_refused() {
    let (port, _) = start_server().await;
    let dir = std::env::temp_dir().join(format!("tp-int-vault-{}", terminalplus_lib::store::new_id()));
    let vaults = Arc::new(
        VaultManager::new(Vec::new(), Box::new(MemoryPasswordStore::default()), Box::new(|_| {})).with_kdf_params(KdfParams {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        }),
    );
    let vid = vaults.create(&dir.join("team.tpvault"), "Team", "geheim", None, false).unwrap().id;
    let host = vaults
        .upsert(
            &vid,
            "hosts",
            json!({ "label": "test", "address": "127.0.0.1", "port": port, "username": "tp", "password": "test", "useAgent": false }),
        )
        .unwrap();
    let target = json!({ "hostId": host["id"], "vaultId": vid });
    // Known hosts stay in the local store, so the host key is asked once.
    let conn = Connector::with_vaults(mem_store(), accept_all(1), vaults.clone());

    let c = conn
        .connect(&target, ConnectOptions { want_forwarded: false })
        .await
        .expect("connect via vault");
    assert_eq!(c.target.vault_id.as_deref(), Some(vid.as_str()));
    c.close().await;

    // Locked: the target is refused before anything is connected.
    vaults.lock(&vid, LockReason::Manual);
    let err = conn
        .connect(&target, ConnectOptions { want_forwarded: false })
        .await
        .err()
        .expect("locked vault");
    assert_eq!(err.code.as_deref(), Some("VAULT_LOCKED"));

    // Unlocked again: the same target connects.
    vaults.unlock(&vid, Some("geheim"), None, None).unwrap();
    let c = conn
        .connect(&target, ConnectOptions { want_forwarded: false })
        .await
        .expect("reconnect after unlock");
    c.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}
