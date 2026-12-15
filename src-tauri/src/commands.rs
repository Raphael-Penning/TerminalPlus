//! Tauri commands: thin wrappers that map the frontend API (`window.tp`) onto
//! the backend modules. Only these commands are exposed to the webview.

use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::ipc::Channel;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use crate::error::{AppError, AppResult};
use crate::forwards::{forward_key, ForwardManager};
use crate::prompt::PendingPrompts;
use crate::sessions::{SessionEvent, SessionManager};
use crate::sftp::SftpManager;
use crate::slots::{CertParams, CertWrap};
use crate::ssh::{host_target, ConnectOptions, Connector};
use crate::store::Store;
use crate::vault::{generate_keyfile, LockReason, Locked, NewSlot, RenewResult, UnlockMethod, VaultManager, VaultSnapshot, VaultSummary};
use crate::{keys, knownhosts, localfs, sshconfig};

pub struct AppState {
    pub store: Arc<Store>,
    pub connector: Arc<Connector>,
    /// Shared vaults (`.tpvault` files). Shares the registry with `connector`.
    pub vaults: Arc<VaultManager>,
    pub pending: PendingPrompts,
    pub sessions: Arc<SessionManager>,
    pub sftp: Arc<SftpManager>,
    pub forwards: Arc<ForwardManager>,
    pub ready_once: std::sync::Once,
}

type S<'a> = State<'a, AppState>;

// ---- store -------------------------------------------------------------------

#[tauri::command]
pub fn store_snapshot(st: S) -> Value {
    st.store.snapshot()
}

#[tauri::command]
pub fn store_list(st: S, collection: String) -> AppResult<Vec<Value>> {
    st.store.list(&collection)
}

#[tauri::command]
pub async fn store_upsert(st: S<'_>, collection: String, item: Value) -> AppResult<Value> {
    let store = st.store.clone();
    // Encryption may hit the OS keychain (and a permission prompt) – keep it off the IPC thread.
    tauri::async_runtime::spawn_blocking(move || store.upsert(&collection, item))
        .await
        .map_err(|e| AppError::new(e.to_string()))?
}

#[tauri::command]
pub async fn store_remove(st: S<'_>, collection: String, id: String) -> AppResult<bool> {
    if collection == "hosts" {
        st.forwards.stop_for_host(&id).await;
    }
    if collection == "forwards" {
        st.forwards.stop(&id, None).await;
    }
    st.store.remove(&collection, &id)
}

#[tauri::command]
pub fn store_clear_history(st: S) -> AppResult<bool> {
    st.store.clear("history")?;
    Ok(true)
}

#[tauri::command]
pub fn settings_get(st: S) -> Value {
    st.store.settings()
}

#[tauri::command]
pub fn settings_set(st: S, mut patch: Value) -> AppResult<Value> {
    // The vault registry is owned by the backend (see `VaultManager`), never by the renderer.
    if let Value::Object(map) = &mut patch {
        map.remove("vaults");
    }
    st.store.set_settings(patch)
}

// ---- sessions ------------------------------------------------------------------

fn sink(ch: Channel<SessionEvent>) -> crate::sessions::EventSink {
    Arc::new(move |ev| {
        let _ = ch.send(ev);
    })
}

#[tauri::command]
pub fn session_local(st: S, cols: u16, rows: u16, cwd: Option<String>, on_event: Channel<SessionEvent>) -> AppResult<Value> {
    st.sessions.create_local(cols.max(2), rows.max(2), cwd, sink(on_event))
}

#[tauri::command]
pub fn session_ssh(st: S, target: Value, cols: u16, rows: u16, on_event: Channel<SessionEvent>) -> AppResult<Value> {
    st.sessions.create_ssh(target, cols.max(2), rows.max(2), sink(on_event))
}

#[tauri::command]
pub fn session_write(st: S, id: String, data: String) {
    st.sessions.write(&id, data.as_bytes());
}

#[tauri::command]
pub fn session_resize(st: S, id: String, cols: u16, rows: u16) {
    st.sessions.resize(&id, cols, rows);
}

#[tauri::command]
pub fn session_close(st: S, id: String) {
    st.pending.cancel_matching("sessionId", &id);
    st.sessions.close(&id);
}

// ---- sftp ------------------------------------------------------------------------

#[tauri::command]
pub async fn sftp_open(st: S<'_>, target: Value) -> AppResult<Value> {
    st.sftp.open(target).await
}
#[tauri::command]
pub async fn sftp_list(st: S<'_>, id: String, dir: String) -> AppResult<Vec<Value>> {
    st.sftp.list(&id, &dir).await
}
#[tauri::command]
pub async fn sftp_mkdir(st: S<'_>, id: String, path: String) -> AppResult<bool> {
    st.sftp.mkdir(&id, &path).await
}
#[tauri::command]
pub async fn sftp_rename(st: S<'_>, id: String, from: String, to: String) -> AppResult<bool> {
    st.sftp.rename(&id, &from, &to).await
}
#[tauri::command]
pub async fn sftp_remove(st: S<'_>, id: String, path: String, is_dir: bool) -> AppResult<bool> {
    st.sftp.remove(&id, &path, is_dir).await
}
#[tauri::command]
pub async fn sftp_chmod(st: S<'_>, id: String, path: String, mode: u32) -> AppResult<bool> {
    st.sftp.chmod(&id, &path, mode).await
}
#[tauri::command]
pub async fn sftp_read_text(st: S<'_>, id: String, path: String) -> AppResult<String> {
    st.sftp.read_text(&id, &path).await
}
#[tauri::command]
pub async fn sftp_write_text(st: S<'_>, id: String, path: String, text: String) -> AppResult<bool> {
    st.sftp.write_text(&id, &path, &text).await
}
#[tauri::command]
pub async fn sftp_download(st: S<'_>, id: String, remote: String, local_dir: String, is_dir: bool) -> AppResult<String> {
    st.sftp.download(&id, &remote, &local_dir, is_dir).await
}
#[tauri::command]
pub async fn sftp_upload(st: S<'_>, id: String, local_path: String, remote_dir: String) -> AppResult<String> {
    st.sftp.upload(&id, &local_path, &remote_dir).await
}
#[tauri::command]
pub async fn sftp_close(st: S<'_>, id: String) -> AppResult<bool> {
    st.pending.cancel_matching("sftpId", &id);
    st.sftp.close(&id).await;
    Ok(true)
}

// ---- local filesystem --------------------------------------------------------------

#[tauri::command]
pub fn local_home() -> String {
    localfs::home()
}
#[tauri::command]
pub async fn local_list(dir: String) -> AppResult<Vec<Value>> {
    tauri::async_runtime::spawn_blocking(move || localfs::list(&dir))
        .await
        .map_err(|e| AppError::new(e.to_string()))?
}
#[tauri::command]
pub fn local_mkdir(dir: String) -> AppResult<bool> {
    localfs::mkdir(&dir)
}
#[tauri::command]
pub fn local_rename(from: String, to: String) -> AppResult<bool> {
    localfs::rename(&from, &to)
}
#[tauri::command]
pub async fn local_trash(path: String) -> AppResult<bool> {
    tauri::async_runtime::spawn_blocking(move || localfs::trash(&path))
        .await
        .map_err(|e| AppError::new(e.to_string()))?
}
#[tauri::command]
pub fn local_reveal(app: AppHandle, path: String) -> AppResult<bool> {
    app.opener().reveal_item_in_dir(&path).map_err(|e| AppError::new(e.to_string()))?;
    Ok(true)
}
#[tauri::command]
pub fn local_open(app: AppHandle, path: String) -> AppResult<bool> {
    app.opener()
        .open_path(&path, None::<&str>)
        .map_err(|e| AppError::new(e.to_string()))?;
    Ok(true)
}

// ---- forwards ------------------------------------------------------------------------

#[tauri::command]
pub async fn forward_start(st: S<'_>, id: String, vault_id: Option<String>) -> AppResult<Value> {
    st.forwards.start(&id, vault_id.as_deref()).await
}
#[tauri::command]
pub async fn forward_stop(st: S<'_>, id: String, vault_id: Option<String>) -> AppResult<Value> {
    let key = forward_key(&id, vault_id.as_deref());
    st.pending.cancel_matching("forwardId", &key);
    Ok(st.forwards.stop(&key, None).await)
}
#[tauri::command]
pub fn forward_status(st: S) -> Value {
    st.forwards.status()
}

// ---- keys ------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct GenerateOpts {
    #[serde(default)]
    label: String,
    #[serde(rename = "type", default)]
    key_type: String,
    #[serde(default)]
    bits: Option<Value>,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    passphrase: String,
}

fn bits_of(v: &Option<Value>) -> Option<u32> {
    match v {
        Some(Value::Number(n)) => n.as_u64().map(|x| x as u32),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Writes an item to the local store, or to the shared vault `vault_id` (saved to its file at once).
fn write_item(vaults: &VaultManager, local: &Store, vault_id: Option<&str>, collection: &str, item: Value) -> AppResult<Value> {
    match vault_id {
        Some(id) => vaults.upsert(id, collection, item),
        None => local.upsert(collection, item),
    }
}

#[tauri::command]
pub async fn keys_generate(st: S<'_>, opts: GenerateOpts, vault_id: Option<String>) -> AppResult<Value> {
    let key_type = if opts.key_type.is_empty() {
        "ed25519".to_string()
    } else {
        opts.key_type.clone()
    };
    let bits = bits_of(&opts.bits);
    let (comment, pass) = (opts.comment.clone(), opts.passphrase.clone());
    // RSA generation can take seconds – run it off the async threads.
    let k = tauri::async_runtime::spawn_blocking(move || keys::generate(&key_type, bits, &comment, &pass))
        .await
        .map_err(|e| AppError::new(e.to_string()))??;
    let (store, vaults) = (st.store.clone(), st.vaults.clone());
    let label = if opts.label.is_empty() {
        format!("{}-Schlüssel", k.key_type)
    } else {
        opts.label
    };
    let encrypted = !opts.passphrase.is_empty();
    tauri::async_runtime::spawn_blocking(move || {
        write_item(
            &vaults,
            &store,
            vault_id.as_deref(),
            "keys",
            json!({ "label": label, "type": k.key_type, "privateKey": k.private_key, "publicKey": k.public_key,
                    "fingerprint": k.fingerprint, "passphrase": opts.passphrase, "encrypted": encrypted, "generated": true }),
        )
    })
    .await
    .map_err(|e| AppError::new(e.to_string()))?
}

#[derive(Deserialize)]
pub struct ImportOpts {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    label: String,
    #[serde(rename = "privateKey")]
    private_key: String,
    #[serde(default)]
    passphrase: String,
}

#[tauri::command]
pub async fn keys_import(st: S<'_>, opts: ImportOpts, vault_id: Option<String>) -> AppResult<Value> {
    let k = keys::import(&opts.private_key, &opts.passphrase)?;
    let label = if opts.label.trim().is_empty() {
        format!("Importierter {}-Schlüssel", k.key_type)
    } else {
        opts.label.trim().to_string()
    };
    let mut item = json!({ "label": label, "type": k.key_type, "privateKey": k.private_key, "publicKey": k.public_key,
                           "fingerprint": k.fingerprint, "passphrase": opts.passphrase, "encrypted": k.encrypted });
    if let Some(id) = opts.id {
        item["id"] = json!(id);
    }
    let (store, vaults) = (st.store.clone(), st.vaults.clone());
    tauri::async_runtime::spawn_blocking(move || write_item(&vaults, &store, vault_id.as_deref(), "keys", item))
        .await
        .map_err(|e| AppError::new(e.to_string()))?
}

#[tauri::command]
pub async fn keys_import_file(app: AppHandle) -> AppResult<Option<Value>> {
    let start = dirs::home_dir().map(|h| h.join(".ssh"));
    let mut dlg = app.dialog().file().set_title("Privaten Schlüssel wählen");
    if let Some(d) = start.filter(|d| d.exists()) {
        dlg = dlg.set_directory(d);
    }
    let Some(fp) = dlg.blocking_pick_file() else { return Ok(None) };
    let path = fp.into_path().map_err(|e| AppError::new(e.to_string()))?;
    let meta = std::fs::metadata(&path)?;
    if meta.len() > 64 * 1024 {
        return Err("Datei ist zu groß für einen privaten Schlüssel".into());
    }
    let text = std::fs::read_to_string(&path)?;
    Ok(Some(
        json!({ "name": path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), "privateKey": text }),
    ))
}

#[tauri::command]
pub async fn keys_export_private(app: AppHandle, st: S<'_>, id: String, vault_id: Option<String>) -> AppResult<bool> {
    let k = st
        .connector
        .store_for(vault_id.as_deref())?
        .get_resolved("keys", &id)?
        .ok_or_else(|| AppError::new("Schlüssel nicht gefunden"))?;
    let label = k["label"]
        .as_str()
        .unwrap_or("id_key")
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    let Some(fp) = app
        .dialog()
        .file()
        .set_title("Privaten Schlüssel speichern")
        .set_file_name(&label)
        .blocking_save_file()
    else {
        return Ok(false);
    };
    let path = fp.into_path().map_err(|e| AppError::new(e.to_string()))?;
    write_private_file(&path, k["privateKey"].as_str().unwrap_or(""))?;
    Ok(true)
}

/// Writes a file that is never readable by others: on unix the file is created
/// with mode 0600 (and an existing file is restricted before any data is written).
fn write_private_file(path: &std::path::Path, content: &str) -> AppResult<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let mut f = opts.open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(content.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        let mut f = opts.open(path)?;
        f.write_all(content.as_bytes())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn keys_install_on_host(st: S<'_>, key_id: String, host_id: String, vault_id: Option<String>) -> AppResult<bool> {
    let k = st
        .connector
        .store_for(vault_id.as_deref())?
        .get("keys", &key_id)
        .ok_or_else(|| AppError::new("Schlüssel nicht gefunden"))?;
    let public = k["publicKey"].as_str().unwrap_or("").to_string();
    if public.is_empty() {
        return Err("Öffentlicher Schlüssel nicht verfügbar".into());
    }
    let conn = st
        .connector
        .connect(
            &host_target(&host_id, vault_id.as_deref()),
            ConnectOptions { want_forwarded: false },
        )
        .await?;
    let r = keys::install_public_key(&conn.handle, &public).await;
    conn.close().await;
    r.map(|_| true)
}

// ---- known hosts / ssh config ------------------------------------------------------------

#[tauri::command]
pub async fn knownhosts_import_system(st: S<'_>) -> AppResult<usize> {
    let text = knownhosts::read_default()?;
    let existing = st.store.all("knownHosts");
    let mut added = 0;
    for l in knownhosts::parse(&text) {
        if existing
            .iter()
            .any(|k| k["host"] == l.host.as_str() && k["fingerprint"] == l.fingerprint.as_str())
        {
            continue;
        }
        st.store.upsert("knownHosts", json!({ "host": l.host, "keyType": l.key_type, "fingerprint": l.fingerprint, "publicKey": l.public_key_b64, "source": "known_hosts" }))?;
        added += 1;
    }
    Ok(added)
}

#[tauri::command]
pub fn knownhosts_clear(st: S) -> AppResult<bool> {
    st.store.clear("knownHosts")?;
    Ok(true)
}

#[tauri::command]
pub async fn sshconfig_preview(app: AppHandle, use_dialog: bool) -> AppResult<Option<Vec<Value>>> {
    let text = if use_dialog {
        let mut dlg = app.dialog().file();
        if let Some(d) = dirs::home_dir().map(|h| h.join(".ssh")).filter(|d| d.exists()) {
            dlg = dlg.set_directory(d);
        }
        let Some(fp) = dlg.blocking_pick_file() else { return Ok(None) };
        std::fs::read_to_string(fp.into_path().map_err(|e| AppError::new(e.to_string()))?)?
    } else {
        sshconfig::read_default()
    };
    Ok(Some(sshconfig::parse(&text)))
}

#[tauri::command]
pub async fn sshconfig_import(st: S<'_>, entries: Vec<Value>) -> AppResult<usize> {
    let store = st.store.clone();
    tauri::async_runtime::spawn_blocking(move || -> AppResult<usize> {
        let mut by_alias = std::collections::HashMap::new();
        let mut created = Vec::new();
        for e in &entries {
            let mut key_id = Value::Null;
            if let Some(path) = e["identityFile"].as_str() {
                let existing = store.all("keys").into_iter().find(|k| k["sourcePath"] == path);
                if let Some(k) = existing {
                    key_id = k["id"].clone();
                } else if let Ok(text) = std::fs::read_to_string(path) {
                    let name = std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    let item = match keys::import(&text, "") {
                        Ok(k) => json!({ "label": name, "type": k.key_type, "privateKey": k.private_key, "publicKey": k.public_key, "fingerprint": k.fingerprint, "encrypted": false, "sourcePath": path }),
                        Err(err) if err.code.as_deref() == Some("NEEDS_PASSPHRASE") => {
                            json!({ "label": name, "type": "verschlüsselt", "privateKey": text, "publicKey": "", "fingerprint": "", "encrypted": true, "sourcePath": path })
                        }
                        Err(_) => Value::Null,
                    };
                    if !item.is_null() {
                        key_id = store.upsert("keys", item)?["id"].clone();
                    }
                }
            }
            let h = store.upsert(
                "hosts",
                json!({ "label": e["label"], "address": e["address"], "port": e["port"], "username": e["username"],
                        "keyId": key_id, "agentForwarding": e["agentForwarding"], "tags": ["ssh-config"] }),
            )?;
            if let Some(alias) = e["label"].as_str() {
                by_alias.insert(alias.to_string(), h["id"].clone());
            }
            created.push((h["id"].clone(), e["proxyJump"].as_str().map(|s| s.to_string())));
        }
        for (id, pj) in &created {
            if let Some(pj) = pj {
                let first = pj.split(',').next().unwrap_or("").trim();
                let alias = first.rsplit('@').next().unwrap_or(first);
                let alias = alias.split(':').next().unwrap_or(alias);
                if let Some(jid) = by_alias.get(alias) {
                    store.upsert("hosts", json!({ "id": id, "jumpHostId": jid }))?;
                }
            }
        }
        Ok(created.len())
    })
    .await
    .map_err(|e| AppError::new(e.to_string()))?
}

// ---- dialogs / clipboard / app -----------------------------------------------------------

#[tauri::command]
pub async fn dialog_open_files(app: AppHandle, dirs: bool) -> AppResult<Vec<String>> {
    let dlg = app.dialog().file();
    let picked = if dirs {
        dlg.blocking_pick_folders()
    } else {
        dlg.blocking_pick_files()
    };
    Ok(picked
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().to_string())
        .collect())
}

#[derive(Deserialize)]
pub struct DialogFilter {
    name: String,
    extensions: Vec<String>,
}

#[tauri::command]
pub async fn dialog_save_file(app: AppHandle, default_name: String, filters: Option<Vec<DialogFilter>>) -> AppResult<Option<String>> {
    let mut dlg = app.dialog().file().set_file_name(default_name);
    for f in filters.unwrap_or_default() {
        let exts: Vec<&str> = f.extensions.iter().map(String::as_str).collect();
        dlg = dlg.add_filter(f.name, &exts);
    }
    let Some(fp) = dlg.blocking_save_file() else { return Ok(None) };
    let path = fp.into_path().map_err(|e| AppError::new(e.to_string()))?;
    Ok(Some(path.to_string_lossy().to_string()))
}

#[tauri::command]
pub async fn dialog_choose_dir(app: AppHandle) -> AppResult<Option<String>> {
    Ok(app
        .dialog()
        .file()
        .blocking_pick_folder()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().to_string()))
}

#[tauri::command]
pub fn clipboard_read() -> AppResult<String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| AppError::new(e.to_string()))?;
    Ok(cb.get_text().unwrap_or_default())
}

#[tauri::command]
pub fn clipboard_write(text: String) -> AppResult<bool> {
    let mut cb = arboard::Clipboard::new().map_err(|e| AppError::new(e.to_string()))?;
    cb.set_text(text).map_err(|e| AppError::new(e.to_string()))?;
    Ok(true)
}

#[tauri::command]
pub fn app_info(app: AppHandle) -> Value {
    json!({
        "version": app.package_info().version.to_string(),
        "platform": std::env::consts::OS,
        "userData": app.path().app_data_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
        "agent": crate::ssh::agent_available(),
        "selftest": std::env::var_os("TP_SELFTEST").is_some(),
        "selftestSsh": std::env::var("TP_SELFTEST_SSH").ok(),
    })
}

/// Checks the latest GitHub release (see `update.rs`).
#[tauri::command]
pub async fn update_check(app: AppHandle, state: State<'_, crate::update::UpdateState>) -> AppResult<crate::update::UpdateInfo> {
    crate::update::check(&app, &state).await
}

/// Downloads, verifies and installs the update found by `update_check`, then restarts.
#[tauri::command]
pub async fn update_install(app: AppHandle, state: State<'_, crate::update::UpdateState>) -> AppResult<()> {
    crate::update::install(&app, &state).await
}

/// Receives the UI self-test result (only used with TP_SELFTEST=1), prints it and quits.
#[tauri::command]
pub fn selftest_report(app: AppHandle, result: Value) {
    if std::env::var_os("TP_SELFTEST").is_none() {
        return;
    }
    println!("TP_SELFTEST_RESULT {}", result);
    let ok = result["ok"].as_bool().unwrap_or(false);
    app.state::<AppState>().sessions.close_all();
    std::process::exit(if ok { 0 } else { 1 });
}

#[tauri::command]
pub fn open_external(app: AppHandle, url: String) -> AppResult<bool> {
    if url.starts_with("https://") || url.starts_with("http://") {
        app.opener()
            .open_url(&url, None::<&str>)
            .map_err(|e| AppError::new(e.to_string()))?;
    }
    Ok(true)
}

/// Called by the frontend once it has rendered: shows the window, reports
/// store load problems and starts auto-start tunnels.
#[tauri::command]
pub fn app_ready(app: AppHandle, st: S) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.set_focus();
    }
    st.ready_once.call_once(|| {
        let (err, warn) = st.store.load_messages();
        if let Some(msg) = err {
            app.dialog()
                .message(format!(
                    "{msg}\n\nUm Datenverlust zu vermeiden, speichert TerminalPlus in dieser Sitzung keine Änderungen."
                ))
                .title("Gespeicherte Daten konnten nicht gelesen werden")
                .kind(tauri_plugin_dialog::MessageDialogKind::Error)
                .show(|_| {});
        } else if let Some(msg) = warn {
            app.dialog()
                .message(msg)
                .title("Datendatei war beschädigt")
                .kind(tauri_plugin_dialog::MessageDialogKind::Warning)
                .show(|_| {});
        }
        let forwards = st.forwards.clone();
        let ids: Vec<String> = st
            .store
            .all("forwards")
            .into_iter()
            .filter(|r| r["autoStart"].as_bool().unwrap_or(false))
            .filter_map(|r| r["id"].as_str().map(|s| s.to_string()))
            .collect();
        tauri::async_runtime::spawn(async move {
            for id in ids {
                let _ = forwards.start(&id, None).await;
            }
        });
    });
}

#[tauri::command]
pub fn prompt_reply(st: S, req_id: String, value: Option<Value>) {
    st.pending.resolve(&req_id, value);
}

// ---- shared vaults ---------------------------------------------------------------------

/// Emits `vault:locked` for every vault that was just locked.
pub fn emit_locked(app: &AppHandle, locked: Vec<Locked>) {
    for l in locked {
        let _ = app.emit("vault:locked", l);
    }
}

/// Runs vault work that derives keys (Argon2) or touches files off the IPC thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> AppResult<T> + Send + 'static) -> AppResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| AppError::new(e.to_string()))?
}

#[tauri::command]
pub async fn vault_list(st: S<'_>) -> AppResult<Vec<VaultSummary>> {
    let vaults = st.vaults.clone();
    blocking(move || Ok(vaults.list())).await
}

#[tauri::command]
pub async fn vault_create(
    st: S<'_>,
    path: String,
    name: String,
    password: String,
    keyfile_path: Option<String>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let keyfile = keyfile_path.map(PathBuf::from);
        // Master passwords are never remembered.
        vaults.create(Path::new(&path), &name, &password, keyfile.as_deref(), false)
    })
    .await
}

#[tauri::command]
pub async fn vault_add_existing(st: S<'_>, path: String) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || vaults.add_existing(Path::new(&path))).await
}

#[tauri::command]
pub async fn vault_unlock(
    st: S<'_>,
    id: String,
    password: String,
    keyfile_path: Option<String>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let keyfile = keyfile_path.map(PathBuf::from);
        // The password must always be typed; `Some(false)` also drops one remembered earlier.
        vaults.unlock(&id, Some(&password), keyfile.as_deref(), Some(false))
    })
    .await
}

#[tauri::command]
pub async fn vault_lock(app: AppHandle, st: S<'_>, id: String) -> AppResult<()> {
    let vaults = st.vaults.clone();
    let locked = blocking(move || Ok(vaults.lock(&id, LockReason::Manual).into_iter().collect::<Vec<_>>())).await?;
    emit_locked(&app, locked);
    Ok(())
}

#[tauri::command]
pub async fn vault_lock_all(app: AppHandle, st: S<'_>) -> AppResult<()> {
    let vaults = st.vaults.clone();
    let locked = blocking(move || Ok(vaults.lock_all(LockReason::Manual))).await?;
    emit_locked(&app, locked);
    Ok(())
}

/// Removes the vault from the list (file kept) and stops its forwards.
#[tauri::command]
pub async fn vault_forget(st: S<'_>, id: String) -> AppResult<()> {
    let vaults = st.vaults.clone();
    let forgotten = id.clone();
    blocking(move || vaults.forget(&forgotten)).await?;
    st.forwards.stop_for_vault(&id).await;
    Ok(())
}

#[tauri::command]
pub async fn vault_snapshot(st: S<'_>, id: String) -> AppResult<VaultSnapshot> {
    let vaults = st.vaults.clone();
    blocking(move || vaults.snapshot(&id)).await
}

#[tauri::command]
pub async fn vault_upsert(st: S<'_>, id: String, collection: String, item: Value) -> AppResult<Value> {
    let vaults = st.vaults.clone();
    blocking(move || vaults.upsert(&id, &collection, item)).await
}

#[tauri::command]
pub async fn vault_remove(st: S<'_>, id: String, collection: String, item_id: String) -> AppResult<()> {
    // Same cleanup as for local items: forwards that use a removed host or rule stop.
    if collection == "hosts" {
        st.forwards.stop_for_host(&item_id).await;
    }
    if collection == "forwards" {
        st.forwards.stop(&forward_key(&item_id, Some(&id)), None).await;
    }
    let vaults = st.vaults.clone();
    blocking(move || vaults.remove(&id, &collection, &item_id)).await
}

#[tauri::command]
pub async fn vault_rename(st: S<'_>, id: String, name: String) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || vaults.rename(&id, &name)).await
}

#[tauri::command]
pub async fn vault_change_credentials(st: S<'_>, id: String, password: String, keyfile_path: Option<String>) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let keyfile = keyfile_path.map(PathBuf::from);
        vaults.change_credentials(&id, &password, keyfile.as_deref())
    })
    .await
}

// ---- vault key slots (YubiKey, certificate file, smartcard) ----------------------------

fn to_wrapped(w: &CertWrap) -> crate::certkey::Wrapped {
    crate::certkey::Wrapped {
        alg: w.alg.clone(),
        data: w.data.clone(),
    }
}

fn from_wrapped(w: crate::certkey::Wrapped) -> CertWrap {
    CertWrap { alg: w.alg, data: w.data }
}

fn cert_params(c: &crate::certkey::RecipientCert, wrapped: CertWrap) -> CertParams {
    CertParams {
        fingerprint: c.summary.fingerprint.clone(),
        subject: c.summary.subject.clone(),
        algorithm: c.summary.algorithm.clone(),
        not_after: c.summary.not_after.clone(),
        spki: c.spki_der.clone(),
        wrapped,
    }
}

/// YubiKey HMAC-SHA1 response for a stored (unpadded) challenge. Emits `vault:touch`
/// when the key waits for a touch.
fn yubikey_respond(app: &AppHandle, serial: u32, slot: u8, challenge: &[u8]) -> AppResult<zeroize::Zeroizing<Vec<u8>>> {
    let padded = crate::yubikey::pad_challenge(challenge);
    let touch_app = app.clone();
    let r = crate::yubikey::challenge_response(serial, slot, &padded, &move || {
        let _ = touch_app.emit("vault:touch", json!({ "serial": serial }));
    })?;
    Ok(zeroize::Zeroizing::new(r.to_vec()))
}

fn read_small_file(path: &Path, what: &str) -> AppResult<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|e| AppError::new(format!("{what} nicht lesbar: {e}")))?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return Err(AppError::new(format!("{what} ist keine gültige Datei")));
    }
    Ok(std::fs::read(path)?)
}

#[tauri::command]
pub async fn yubikey_list() -> AppResult<Vec<crate::yubikey::YubiKeyInfo>> {
    blocking(crate::yubikey::list).await
}

#[tauri::command]
pub async fn smartcard_list() -> AppResult<Vec<crate::piv::CardCert>> {
    blocking(crate::piv::list_certificates).await
}

#[tauri::command]
pub async fn cert_inspect(path: String) -> AppResult<crate::certkey::CertSummary> {
    blocking(move || Ok(crate::certkey::load_recipient(&read_small_file(Path::new(&path), "Zertifikat")?)?.summary)).await
}

#[tauri::command]
pub async fn vault_unlock_yubikey(app: AppHandle, st: S<'_>, id: String, password: Option<String>) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let serials: Vec<u32> = crate::yubikey::list()?.iter().map(|k| k.serial).collect();
        if serials.is_empty() {
            return Err(AppError::with_code(
                "Kein YubiKey gefunden. Bitte einstecken (unter Linux ggf. die udev-Regeln von Yubico installieren).",
                "YUBIKEY_NOT_FOUND",
            ));
        }
        let respond = |serial: u32, slot: u8, c: &[u8]| yubikey_respond(&app, serial, slot, c);
        vaults.unlock_with(
            &id,
            UnlockMethod::YubiKey {
                serials: &serials,
                password: password.as_deref().filter(|p| !p.is_empty()),
                respond: &respond,
            },
        )
    })
    .await
}

#[tauri::command]
pub async fn vault_unlock_certificate(
    st: S<'_>,
    id: String,
    key_path: String,
    key_password: Option<String>,
    password: Option<String>,
    trust_new: Option<bool>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let bytes = zeroize::Zeroizing::new(read_small_file(Path::new(&key_path), "Schlüsseldatei")?);
        let key = crate::certkey::load_private_key(&bytes, key_password.as_deref().filter(|p| !p.is_empty()))?;
        let fps = vec![key.fingerprint()];
        let unwrap = |fp: &str, w: &CertWrap| crate::certkey::unwrap_secret(&key, fp, &to_wrapped(w));
        vaults.unlock_with(
            &id,
            UnlockMethod::Certificate {
                fingerprints: &fps,
                password: password.as_deref().filter(|p| !p.is_empty()),
                unwrap: &unwrap,
                trust_new: trust_new.unwrap_or(false),
            },
        )
    })
    .await
}

#[tauri::command]
pub async fn vault_unlock_smartcard(
    st: S<'_>,
    id: String,
    pin: String,
    password: Option<String>,
    trust_new: Option<bool>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let pin = zeroize::Zeroizing::new(pin);
        let fps: Vec<String> = crate::piv::list_certificates()?.into_iter().map(|c| c.cert.fingerprint).collect();
        if fps.is_empty() {
            return Err(AppError::with_code("Keine Smartcard mit Zertifikat gefunden", "PIV_NOT_FOUND"));
        }
        let unwrap = |fp: &str, w: &CertWrap| crate::piv::unwrap_with_card(fp, &pin, &to_wrapped(w));
        vaults.unlock_with(
            &id,
            UnlockMethod::Certificate {
                fingerprints: &fps,
                password: password.as_deref().filter(|p| !p.is_empty()),
                unwrap: &unwrap,
                trust_new: trust_new.unwrap_or(false),
            },
        )
    })
    .await
}

#[tauri::command]
pub async fn vault_add_slot_password(
    st: S<'_>,
    id: String,
    label: String,
    password: String,
    keyfile_path: Option<String>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let password = zeroize::Zeroizing::new(password);
        let keyfile = keyfile_path.map(PathBuf::from);
        vaults.add_slot(
            &id,
            NewSlot::Password {
                label: &label,
                password: &password,
                keyfile: keyfile.as_deref(),
            },
        )
    })
    .await
}

#[tauri::command]
pub async fn vault_add_slot_yubikey(
    app: AppHandle,
    st: S<'_>,
    id: String,
    label: String,
    serial: u32,
    slot: u8,
    password: Option<String>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let respond = |serial: u32, slot: u8, c: &[u8]| yubikey_respond(&app, serial, slot, c);
        vaults.add_slot(
            &id,
            NewSlot::YubiKey {
                label: &label,
                serial,
                slot,
                password: password.as_deref().filter(|p| !p.is_empty()),
                respond: &respond,
            },
        )
    })
    .await
}

#[tauri::command]
pub async fn vault_add_slot_certificate(
    st: S<'_>,
    id: String,
    label: String,
    cert_path: String,
    password: Option<String>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let recipient = crate::certkey::load_recipient(&read_small_file(Path::new(&cert_path), "Zertifikat")?)?;
        let (secret, wrapped) = crate::certkey::wrap_secret(&recipient)?;
        vaults.add_slot(
            &id,
            NewSlot::Certificate {
                label: &label,
                cert: cert_params(&recipient, from_wrapped(wrapped)),
                secret: &secret[..],
                password: password.as_deref().filter(|p| !p.is_empty()),
            },
        )
    })
    .await
}

/// Adds the certificate of a smartcard after a test decryption with the PIN, so a card
/// whose key does not work cannot become an access nobody can use.
#[tauri::command]
pub async fn vault_add_slot_smartcard(
    st: S<'_>,
    id: String,
    label: String,
    fingerprint: String,
    pin: String,
    password: Option<String>,
) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let pin = zeroize::Zeroizing::new(pin);
        let card = crate::piv::list_certificates()?
            .into_iter()
            .find(|c| c.cert.fingerprint == fingerprint)
            .ok_or_else(|| AppError::with_code("Diese Karte ist nicht mehr eingesteckt", "PIV_NOT_FOUND"))?;
        let recipient = crate::certkey::recipient_from_spki(&card.spki_der)?;
        let (secret, wrapped) = crate::certkey::wrap_secret(&recipient)?;
        let check = crate::piv::unwrap_with_card(&fingerprint, &pin, &wrapped)?;
        if check[..] != secret[..] {
            return Err(AppError::with_code(
                "Die Karte konnte die Probe nicht entschlüsseln. Der Zugang wurde nicht hinzugefügt",
                "PIV_CHECK_FAILED",
            ));
        }
        vaults.add_slot(
            &id,
            NewSlot::Certificate {
                label: &label,
                cert: cert_params(&recipient, from_wrapped(wrapped)),
                secret: &secret[..],
                password: password.as_deref().filter(|p| !p.is_empty()),
            },
        )
    })
    .await
}

#[tauri::command]
pub async fn vault_remove_slot(st: S<'_>, id: String, slot_id: String) -> AppResult<VaultSummary> {
    let vaults = st.vaults.clone();
    blocking(move || vaults.remove_slot(&id, &slot_id)).await
}

#[tauri::command]
pub async fn vault_renew_key(st: S<'_>, id: String) -> AppResult<RenewResult> {
    let vaults = st.vaults.clone();
    blocking(move || {
        let rewrap = |c: &CertParams| {
            let recipient = crate::certkey::recipient_from_spki(&c.spki)?;
            if recipient.summary.fingerprint != c.fingerprint {
                return Err(AppError::new("Gespeichertes Zertifikat passt nicht zum Fingerabdruck"));
            }
            let (secret, wrapped) = crate::certkey::wrap_secret(&recipient)?;
            Ok((secret, from_wrapped(wrapped)))
        };
        vaults.renew_key(&id, &rewrap)
    })
    .await
}

#[tauri::command]
pub async fn vault_copy_from_local(st: S<'_>, id: String, collection: String, item_id: String) -> AppResult<Value> {
    let vaults = st.vaults.clone();
    let local = st.store.clone();
    blocking(move || vaults.copy_from_local(&id, &local, &collection, &item_id)).await
}

#[tauri::command]
pub async fn vault_generate_keyfile(path: String) -> AppResult<bool> {
    blocking(move || {
        generate_keyfile(Path::new(&path))?;
        Ok(true)
    })
    .await
}

/// Activity signal from the UI; resets the idle auto-lock timer.
#[tauri::command]
pub fn vault_touch(st: S) {
    st.vaults.touch();
}

#[cfg(all(test, unix))]
mod tests {
    use super::write_private_file;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_file_is_0600_and_content_written() {
        let dir = std::env::temp_dir().join(format!("tp-export-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("key");
        write_private_file(&p, "SECRET").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "SECRET");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        // Existing world-readable file gets restricted and truncated.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&p, "X").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "X");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
