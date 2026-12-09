//! Persistent JSON store (hosts, groups, keys, …). Items are kept as JSON
//! objects so the frontend's data model stays flexible. Secret fields are
//! encrypted with [`SecretBox`] and never returned to the frontend.

use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::error::{AppError, AppResult};
use crate::secrets::SecretBox;

pub const COLLECTIONS: &[&str] = &[
    "hosts",
    "groups",
    "identities",
    "keys",
    "snippets",
    "forwards",
    "knownHosts",
    "history",
];

pub fn secret_fields(collection: &str) -> &'static [&'static str] {
    match collection {
        "hosts" => &["password", "proxyPassword"],
        "identities" => &["password"],
        "keys" => &["privateKey", "passphrase"],
        _ => &[],
    }
}

pub fn default_settings() -> Value {
    json!({
        "appTheme": "dark",
        "terminalTheme": "Nachtblau",
        "fontFamily": if cfg!(target_os = "windows") { "Cascadia Mono, Consolas, monospace" } else if cfg!(target_os = "macos") { "SF Mono, Menlo, Monaco, monospace" } else { "DejaVu Sans Mono, Liberation Mono, monospace" },
        "fontSize": 13,
        "lineHeight": 1.15,
        "letterSpacing": 0,
        "cursorStyle": "block",
        "cursorBlink": true,
        "scrollback": 10000,
        "copyOnSelect": false,
        "rightClickPaste": false,
        "bell": "visual",
        "defaultShell": "",
        "keepAliveSeconds": 30,
        "confirmClose": true,
        "openLocalOnStart": false,
        "sftpShowHidden": false,
        "hostView": "grid",
        "backspace": "del",
        "autoReconnect": false,
        "vaultAutoLockMinutes": 15,
        "vaultLockOnScreenLock": true,
        "autoUpdateCheck": true
    })
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
}

fn now_iso() -> String {
    iso_from_system_time(std::time::SystemTime::now())
}

/// RFC 3339 with milliseconds, UTC, without external crates. Fixed width, so
/// string comparison equals time comparison (vault merge relies on this).
pub fn iso_from_system_time(t: std::time::SystemTime) -> String {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{:03}Z", d.subsec_millis())
}

fn readonly_err() -> AppError {
    AppError::with_code(
        "Änderungen können nicht gespeichert werden: die Datendatei konnte beim Start nicht gelesen werden",
        "STORE_READONLY",
    )
}

fn set_null(data: &mut Map<String, Value>, id: &str, coll: &str, field: &str, value: Value) {
    for item in data.get_mut(coll).unwrap().as_array_mut().unwrap() {
        if item.get(field).and_then(|v| v.as_str()) == Some(id) {
            item[field] = value.clone();
        }
    }
}

/// Writes `data` to `file` via a temp file: fsync the temp file, rename it over
/// the target (std::fs::rename replaces an existing file on Windows too, via
/// MoveFileExW with MOVEFILE_REPLACE_EXISTING), then fsync the directory on unix.
fn write_atomic(file: &std::path::Path, data: &Map<String, Value>) -> AppResult<()> {
    use std::io::Write;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let bytes = serde_json::to_vec_pretty(data)?;
    let tmp = file.with_extension("json.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, file)?;
    #[cfg(unix)]
    {
        if let Some(dir) = file.parent() {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
    }
    Ok(())
}

pub struct StoreInner {
    pub data: Map<String, Value>,
    pub load_error: Option<String>,
    pub load_warning: Option<String>,
}

pub struct Store {
    file: Option<PathBuf>,
    pub secrets: SecretBox,
    inner: Mutex<StoreInner>,
}

impl Store {
    /// `file = None` gives an in-memory store (tests).
    pub fn open(file: Option<PathBuf>, secrets: SecretBox) -> Self {
        let mut load_error = None;
        let mut load_warning = None;
        let mut raw = Map::new();
        if let Some(f) = &file {
            match std::fs::read_to_string(f) {
                Ok(text) => match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(m)) => raw = m,
                    _ => {
                        let backup = f.with_extension(format!("corrupt-{}.json", std::process::id()));
                        match std::fs::copy(f, &backup) {
                            Ok(_) => {
                                load_warning = Some(format!(
                                    "Die Datendatei war beschädigt und wurde nach {} gesichert.",
                                    backup.display()
                                ))
                            }
                            Err(e) => load_error = Some(e.to_string()),
                        }
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => load_error = Some(e.to_string()), // unreadable: never overwrite
            }
        }
        let mut data = Map::new();
        data.insert("version".into(), json!(1));
        let mut settings = default_settings();
        if let Some(Value::Object(s)) = raw.get("settings") {
            for (k, v) in s {
                settings[k] = v.clone();
            }
        }
        data.insert("settings".into(), settings);
        for c in COLLECTIONS {
            let list = match raw.get(*c) {
                Some(Value::Array(a)) => Value::Array(a.clone()),
                _ => Value::Array(vec![]),
            };
            data.insert((*c).into(), list);
        }
        Self {
            file,
            secrets,
            inner: Mutex::new(StoreInner {
                data,
                load_error,
                load_warning,
            }),
        }
    }

    pub fn load_messages(&self) -> (Option<String>, Option<String>) {
        let i = self.inner.lock().unwrap();
        (i.load_error.clone(), i.load_warning.clone())
    }

    /// Runs a mutation on a copy of the data. The copy replaces the live data
    /// only after it was written to disk, so a failed save leaves memory unchanged.
    fn mutate<T>(&self, f: impl FnOnce(&mut Map<String, Value>) -> AppResult<T>) -> AppResult<T> {
        let mut i = self.inner.lock().unwrap();
        if i.load_error.is_some() {
            return Err(readonly_err());
        }
        let mut next = i.data.clone();
        let out = f(&mut next)?;
        if let Some(file) = &self.file {
            write_atomic(file, &next)?;
        }
        i.data = next;
        Ok(out)
    }

    fn check(collection: &str) -> AppResult<()> {
        if COLLECTIONS.contains(&collection) {
            Ok(())
        } else {
            Err(AppError::new("Unbekannte Sammlung"))
        }
    }

    /// Renderer-safe copy: secrets replaced by `has<Field>` booleans.
    pub fn sanitize(collection: &str, item: &Value) -> Value {
        let mut out = item.clone();
        if let Value::Object(m) = &mut out {
            for f in secret_fields(collection) {
                let has = m.get(*f).and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
                m.remove(*f);
                let mut name = String::from("has");
                name.push_str(&f[..1].to_uppercase());
                name.push_str(&f[1..]);
                m.insert(name, Value::Bool(has));
            }
        }
        out
    }

    pub fn list(&self, collection: &str) -> AppResult<Vec<Value>> {
        Self::check(collection)?;
        let i = self.inner.lock().unwrap();
        Ok(i.data[collection]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| Self::sanitize(collection, v))
            .collect())
    }

    pub fn snapshot(&self) -> Value {
        let mut out = Map::new();
        out.insert("settings".into(), self.settings());
        for c in COLLECTIONS {
            out.insert((*c).into(), Value::Array(self.list(c).unwrap()));
        }
        Value::Object(out)
    }

    /// Raw item (secrets still encrypted).
    pub fn get(&self, collection: &str, id: &str) -> Option<Value> {
        let i = self.inner.lock().unwrap();
        i.data.get(collection)?.as_array()?.iter().find(|v| v["id"] == id).cloned()
    }

    /// Item with secrets decrypted. Main-process use only.
    pub fn get_resolved(&self, collection: &str, id: &str) -> AppResult<Option<Value>> {
        let Some(mut item) = self.get(collection, id) else {
            return Ok(None);
        };
        for f in secret_fields(collection) {
            let enc = item.get(*f).and_then(|v| v.as_str()).unwrap_or("").to_string();
            item[*f] = Value::String(self.secrets.decrypt(&enc)?);
        }
        Ok(Some(item))
    }

    pub fn all(&self, collection: &str) -> Vec<Value> {
        let i = self.inner.lock().unwrap();
        i.data.get(collection).and_then(|v| v.as_array()).cloned().unwrap_or_default()
    }

    /// Insert or merge. Secret field semantics: `null`/missing = keep,
    /// `""` = clear, string = replace. Keys starting with `has` are ignored.
    pub fn upsert(&self, collection: &str, input: Value) -> AppResult<Value> {
        Self::check(collection)?;
        let Value::Object(input) = input else {
            return Err("Ungültiges Objekt".into());
        };
        let secrets = secret_fields(collection);
        // Encrypt before taking the lock so a keychain prompt can't block other calls.
        let mut encrypted = Map::new();
        for f in secrets {
            if let Some(Value::String(s)) = input.get(*f) {
                encrypted.insert((*f).into(), Value::String(self.secrets.encrypt(s)?));
            }
        }
        self.mutate(|data| {
            let list = data.get_mut(collection).unwrap().as_array_mut().unwrap();
            let id = input.get("id").and_then(|v| v.as_str()).map(|s| s.to_string());
            let now = now_iso();
            let idx = id.as_ref().and_then(|id| list.iter().position(|v| v["id"] == id.as_str()));
            let idx = match idx {
                Some(i) => i,
                None => {
                    list.push(json!({ "id": id.clone().unwrap_or_else(new_id), "createdAt": now }));
                    list.len() - 1
                }
            };
            let item = list[idx].as_object_mut().unwrap();
            for (k, v) in &input {
                if k == "id" || k == "createdAt" || k.starts_with("has") {
                    continue;
                }
                if secrets.contains(&k.as_str()) {
                    if let Some(e) = encrypted.get(k) {
                        item.insert(k.clone(), e.clone());
                    }
                    continue;
                }
                item.insert(k.clone(), v.clone());
            }
            item.insert("updatedAt".into(), Value::String(now));
            Ok(Self::sanitize(collection, &Value::Object(item.clone())))
        })
    }

    pub fn remove(&self, collection: &str, id: &str) -> AppResult<bool> {
        Self::check(collection)?;
        self.mutate(|data| {
            let removed = {
                let list = data.get_mut(collection).unwrap().as_array_mut().unwrap();
                let pos = list.iter().position(|v| v["id"] == id);
                pos.map(|p| list.remove(p))
            };
            match collection {
                "groups" => {
                    // Children move up one level to the deleted group's parent.
                    let parent = removed.as_ref().and_then(|g| g.get("parentId")).cloned().unwrap_or(Value::Null);
                    set_null(data, id, "hosts", "groupId", parent.clone());
                    set_null(data, id, "groups", "parentId", parent);
                }
                "keys" => {
                    set_null(data, id, "hosts", "keyId", Value::Null);
                    set_null(data, id, "identities", "keyId", Value::Null);
                    set_null(data, id, "groups", "keyId", Value::Null);
                }
                "identities" => {
                    set_null(data, id, "hosts", "identityId", Value::Null);
                    set_null(data, id, "groups", "identityId", Value::Null);
                }
                "hosts" => {
                    set_null(data, id, "hosts", "jumpHostId", Value::Null);
                    set_null(data, id, "groups", "jumpHostId", Value::Null);
                    let fw = data.get_mut("forwards").unwrap().as_array_mut().unwrap();
                    fw.retain(|f| f.get("hostId").and_then(|v| v.as_str()) != Some(id));
                }
                "snippets" => {
                    set_null(data, id, "hosts", "startupSnippetId", Value::Null);
                    set_null(data, id, "groups", "startupSnippetId", Value::Null);
                }
                _ => {}
            }
            Ok(true)
        })
    }

    pub fn clear(&self, collection: &str) -> AppResult<()> {
        Self::check(collection)?;
        self.mutate(|data| {
            data.insert(collection.into(), Value::Array(vec![]));
            Ok(())
        })
    }

    pub fn settings(&self) -> Value {
        self.inner.lock().unwrap().data["settings"].clone()
    }

    pub fn set_settings(&self, patch: Value) -> AppResult<Value> {
        self.mutate(|data| {
            if let Value::Object(p) = patch {
                let s = data.get_mut("settings").unwrap();
                for (k, v) in p {
                    s[k] = v;
                }
            }
            Ok(data["settings"].clone())
        })
    }

    /// History is best effort: a failed write must not break the connection flow.
    pub fn add_history(&self, mut entry: Value) -> String {
        let id = new_id();
        entry["id"] = Value::String(id.clone());
        let _ = self.mutate(|data| {
            let list = data.get_mut("history").unwrap().as_array_mut().unwrap();
            list.insert(0, entry);
            list.truncate(500);
            Ok(())
        });
        id
    }

    /// Best effort, see [`Store::add_history`].
    pub fn update_history(&self, id: &str, patch: Value) {
        let _ = self.mutate(|data| {
            if let Some(e) = data
                .get_mut("history")
                .unwrap()
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|e| e["id"] == id)
            {
                if let (Value::Object(e), Value::Object(p)) = (e, patch) {
                    for (k, v) in p {
                        e.insert(k, v);
                    }
                }
            }
            Ok(())
        });
    }

    pub fn now_iso() -> String {
        now_iso()
    }

    /// All items of a collection with secret fields decrypted, timestamps kept.
    /// Only for vault payloads; never sent to the renderer.
    pub fn export_resolved(&self, collection: &str) -> AppResult<Vec<Value>> {
        Self::check(collection)?;
        self.all(collection)
            .into_iter()
            .map(|mut item| {
                for f in secret_fields(collection) {
                    if let Some(enc) = item.get(*f).and_then(|v| v.as_str()).map(str::to_owned) {
                        item[*f] = Value::String(self.secrets.decrypt(&enc)?);
                    }
                }
                Ok(item)
            })
            .collect::<AppResult<Vec<Value>>>()
    }

    /// Replaces a whole collection with resolved items (see [`Store::export_resolved`]).
    /// Secret fields are encrypted again; `id`, `createdAt` and `updatedAt` are kept as given.
    pub fn import_resolved(&self, collection: &str, items: Vec<Value>) -> AppResult<()> {
        Self::check(collection)?;
        let mut encrypted = Vec::with_capacity(items.len());
        for mut item in items {
            if !item.is_object() {
                return Err("Ungültiges Objekt".into());
            }
            for f in secret_fields(collection) {
                if let Some(Value::String(s)) = item.get(*f).cloned() {
                    item[*f] = Value::String(self.secrets.encrypt(&s)?);
                }
            }
            encrypted.push(item);
        }
        self.mutate(|data| {
            data.insert(collection.into(), Value::Array(encrypted));
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::MemorySource;
    use std::path::PathBuf;

    fn mem() -> Store {
        Store::open(None, SecretBox::new(Box::new(MemorySource::default())))
    }

    #[test]
    fn secrets_are_hidden_and_kept() {
        let s = mem();
        let h = s.upsert("hosts", json!({"label":"a","address":"x","password":"pw"})).unwrap();
        assert_eq!(h["hasPassword"], true);
        assert!(h.get("password").is_none());
        let id = h["id"].as_str().unwrap().to_string();
        // null keeps the secret
        s.upsert("hosts", json!({"id": id, "password": null, "label":"b"})).unwrap();
        assert_eq!(s.get_resolved("hosts", &id).unwrap().unwrap()["password"], "pw");
        // "" clears it
        let h = s.upsert("hosts", json!({"id": id, "password": ""})).unwrap();
        assert_eq!(h["hasPassword"], false);
    }

    #[test]
    fn group_delete_moves_children_to_parent() {
        let s = mem();
        let root = s.upsert("groups", json!({"name":"root"})).unwrap();
        let rid = root["id"].as_str().unwrap();
        let child = s.upsert("groups", json!({"name":"child","parentId": rid})).unwrap();
        let cid = child["id"].as_str().unwrap();
        let gc = s.upsert("groups", json!({"name":"gc","parentId": cid})).unwrap();
        let h = s.upsert("hosts", json!({"address":"h","groupId": cid})).unwrap();
        s.remove("groups", cid).unwrap();
        assert_eq!(s.get("groups", gc["id"].as_str().unwrap()).unwrap()["parentId"], rid);
        assert_eq!(s.get("hosts", h["id"].as_str().unwrap()).unwrap()["groupId"], rid);
    }

    #[test]
    fn host_delete_removes_forwards() {
        let s = mem();
        let h = s.upsert("hosts", json!({"address":"h"})).unwrap();
        let hid = h["id"].as_str().unwrap();
        s.upsert("forwards", json!({"hostId": hid, "bindPort": 1})).unwrap();
        s.remove("hosts", hid).unwrap();
        assert!(s.all("forwards").is_empty());
    }

    fn temp_dir_unique() -> PathBuf {
        std::env::temp_dir().join(format!("tp-store-test-{}", new_id()))
    }

    #[test]
    fn load_error_blocks_writes_and_leaves_memory() {
        let s = mem();
        s.inner.lock().unwrap().load_error = Some("denied".into());
        let err = s.upsert("hosts", json!({"address":"h"})).unwrap_err();
        assert_eq!(err.code.as_deref(), Some("STORE_READONLY"));
        assert!(s.set_settings(json!({"fontSize": 20})).is_err());
        assert!(s.all("hosts").is_empty());
        assert_eq!(s.settings()["fontSize"], 13);
    }

    #[test]
    fn failed_save_keeps_memory_unchanged() {
        // The parent "directory" is a regular file, so the write must fail.
        let base = temp_dir_unique();
        std::fs::create_dir_all(&base).unwrap();
        let blocker = base.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let file = blocker.join("terminalplus.json");
        let s = Store::open(Some(file), SecretBox::new(Box::new(MemorySource::default())));
        assert!(s.upsert("hosts", json!({"address":"h"})).is_err());
        assert!(s.all("hosts").is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn file_roundtrip_persists() {
        let base = temp_dir_unique();
        let file = base.join("terminalplus.json");
        let s = Store::open(Some(file.clone()), SecretBox::new(Box::new(MemorySource::default())));
        let h = s.upsert("hosts", json!({"address":"h","password":"pw"})).unwrap();
        drop(s);
        let s2 = Store::open(Some(file), SecretBox::new(Box::new(MemorySource::default())));
        let id = h["id"].as_str().unwrap();
        assert_eq!(s2.all("hosts").len(), 1);
        assert_eq!(s2.get("hosts", id).unwrap()["address"], "h");
        assert!(!base.join("terminalplus.json.tmp").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unknown_collection_rejected() {
        assert!(mem().list("evil").is_err());
    }
}
