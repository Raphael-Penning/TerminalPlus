//! SFTP sessions on top of the shared SSH connector (russh-sftp).
//!
//! Each session owns one SSH connection (plus its jump-host chain) and one SFTP
//! subsystem channel. Transfers stream in chunks and report progress through the
//! `sftp:transfer` event; a dropped connection is reported via `sftp:closed`.

use crate::error::{AppError, AppResult};
use crate::localfs::entry_json;
use crate::prompt::TaggedPrompter;
use crate::ssh::{ConnectOptions, Connected, Connector};
use crate::store::new_id;
use crate::EmitFn;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

const MAX_TEXT_BYTES: u64 = 5 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
const PROGRESS_BYTES: u64 = 64 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
const NOT_CONNECTED: &str = "SFTP-Sitzung ist nicht mehr verbunden";

struct Session {
    sftp: SftpSession,
    conn: Connected,
}

pub struct SftpManager {
    connector: Arc<Connector>,
    emit: EmitFn,
    sessions: Arc<Mutex<HashMap<String, Arc<Session>>>>,
}

impl SftpManager {
    pub fn new(connector: Arc<Connector>, emit: EmitFn) -> Self {
        Self {
            connector,
            emit,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Connects to `target` and opens an SFTP subsystem. Returns `{id, home, label}`.
    pub async fn open(&self, target: Value) -> AppResult<Value> {
        let id = new_id();
        let tagged = Arc::new(TaggedPrompter {
            inner: self.connector.prompter.clone(),
            tags: json!({ "sftpId": id }),
        });
        let connector = self.connector.with_log(self.connector.log.clone(), tagged);
        let conn = connector.connect(&target, ConnectOptions { want_forwarded: false }).await?;
        let sftp = match open_sftp(&conn).await {
            Ok(s) => s,
            Err(e) => {
                conn.close().await;
                return Err(e);
            }
        };
        let home = sftp.canonicalize(".").await.unwrap_or_else(|_| "/".to_string());
        let label = if conn.target.label.is_empty() {
            format!("{}@{}", conn.target.username, conn.target.address)
        } else {
            conn.target.label.clone()
        };
        let handle = conn.handle.clone();
        let session = Arc::new(Session { sftp, conn });
        self.sessions.lock().await.insert(id.clone(), session);

        // Watch the connection; report it once it drops on its own. Intentional
        // close() removes the id first, so the watcher then exits silently.
        let sessions = self.sessions.clone();
        let emit = self.emit.clone();
        let watch_id = id.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let closed = {
                    let map = sessions.lock().await;
                    if !map.contains_key(&watch_id) {
                        return;
                    }
                    handle.is_closed()
                };
                if closed {
                    let removed = sessions.lock().await.remove(&watch_id);
                    if let Some(s) = removed {
                        s.conn.close().await;
                    }
                    emit("sftp:closed", json!(watch_id));
                    return;
                }
            }
        });

        Ok(json!({ "id": id, "home": home, "label": label }))
    }

    pub async fn list(&self, id: &str, dir: &str) -> AppResult<Vec<Value>> {
        let s = self.get(id).await?;
        let mut out = Vec::new();
        for ent in s.sftp.read_dir(dir).await? {
            let name = ent.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let ft = ent.file_type();
            let is_link = ft.is_symlink();
            let lattrs = ent.metadata();
            let (is_dir, attrs) = if is_link {
                // Follow the link for the kind and size; keep the link's own attributes on failure.
                match s.sftp.metadata(join_remote(dir, &name)).await {
                    Ok(a) => (a.file_type().is_dir(), a),
                    Err(_) => (false, lattrs),
                }
            } else {
                (ft.is_dir(), lattrs)
            };
            out.push(attr_entry(&name, is_dir, is_link, &attrs));
        }
        crate::localfs::sort_entries(&mut out);
        Ok(out)
    }

    pub async fn mkdir(&self, id: &str, path: &str) -> AppResult<bool> {
        let s = self.get(id).await?;
        s.sftp.create_dir(path).await?;
        Ok(true)
    }

    pub async fn rename(&self, id: &str, from: &str, to: &str) -> AppResult<bool> {
        let s = self.get(id).await?;
        s.sftp.rename(from, to).await?;
        Ok(true)
    }

    /// Removes a file, or a directory tree when `is_dir` is set. Symlinks are
    /// removed as links and never followed, including when the root itself is one.
    pub async fn remove(&self, id: &str, path: &str, is_dir: bool) -> AppResult<bool> {
        let s = self.get(id).await?;
        if is_dir {
            remove_remote_path(&s.sftp, path).await?;
        } else {
            s.sftp.remove_file(path).await?;
        }
        Ok(true)
    }

    /// Sets the permission bits (`mode & 0o7777`), keeping the file-type bits of the current entry.
    pub async fn chmod(&self, id: &str, path: &str, mode: u32) -> AppResult<bool> {
        let s = self.get(id).await?;
        let cur = s.sftp.metadata(path).await?;
        let type_bits = cur.permissions.unwrap_or(0) & 0o170000;
        let attrs = FileAttributes {
            permissions: Some(type_bits | (mode & 0o7777)),
            ..FileAttributes::empty()
        };
        s.sftp.set_metadata(path, attrs).await?;
        Ok(true)
    }

    pub async fn read_text(&self, id: &str, path: &str) -> AppResult<String> {
        let s = self.get(id).await?;
        let md = s.sftp.metadata(path).await?;
        if md.len() > MAX_TEXT_BYTES {
            return Err(too_large());
        }
        let file = s.sftp.open(path).await?;
        let mut buf = Vec::new();
        // Read at most one byte past the limit, in case the file grew since stat().
        file.take(MAX_TEXT_BYTES + 1).read_to_end(&mut buf).await?;
        decode_text(buf)
    }

    /// Writes `text` to `path`, replacing the previous content. The data goes to a
    /// temporary sibling first, so a failed write leaves the original untouched.
    pub async fn write_text(&self, id: &str, path: &str, text: &str) -> AppResult<bool> {
        let s = self.get(id).await?;
        // A symlink is replaced by its target, not by a regular file.
        let is_link = s
            .sftp
            .symlink_metadata(path)
            .await
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let target = if is_link {
            s.sftp.canonicalize(path).await?
        } else {
            path.to_string()
        };
        let existed = s.sftp.try_exists(target.as_str()).await?;
        let perms = match s.sftp.metadata(target.as_str()).await {
            Ok(m) => m.permissions.map(|p| p & 0o7777),
            Err(_) => None,
        };
        let temp = format!("{}.tp-tmp-{}", target, new_id());

        if let Err(e) = write_remote_file(&s.sftp, &temp, text).await {
            let _ = s.sftp.remove_file(temp.as_str()).await;
            return Err(e);
        }
        if let Some(mode) = perms {
            // Best effort: keep the original permission bits on the new file.
            let attrs = FileAttributes {
                permissions: Some(mode),
                ..FileAttributes::empty()
            };
            let _ = s.sftp.set_metadata(temp.as_str(), attrs).await;
        }
        if let Err(e) = replace_remote_file(&s.sftp, &temp, &target, existed).await {
            let _ = s.sftp.remove_file(temp.as_str()).await;
            return Err(e);
        }
        Ok(true)
    }

    /// Downloads a file or directory into `local_dir`. Returns the local path of the result.
    pub async fn download(&self, id: &str, remote: &str, local_dir: &str, is_dir: bool) -> AppResult<String> {
        let s = self.get(id).await?;
        let name = remote_basename(remote);
        if !is_safe_local_name(&name) {
            return Err(AppError::new("Ungültiger Name"));
        }
        let root = unique_local(Path::new(local_dir), &name, is_dir);
        // A pre-existing root (name space exhausted) must never be cleaned up.
        let root_preexisting = std::fs::symlink_metadata(&root).is_ok();
        let mut prog = Progress::new(self.emit.clone(), "down", name, 0);
        let result: AppResult<()> = async {
            let plan = if is_dir {
                plan_remote(&s.sftp, remote, &root).await?
            } else {
                let size = s.sftp.metadata(remote).await?.len();
                RemotePlan {
                    dirs: Vec::new(),
                    files: vec![(remote.to_string(), root.clone(), size)],
                }
            };
            prog.total = plan.total();
            prog.report("running", None);
            download_plan(&s.sftp, &plan, &mut prog).await
        }
        .await;
        match result {
            Ok(()) => {
                prog.report("done", None);
                Ok(root.to_string_lossy().into_owned())
            }
            Err(e) => {
                if !root_preexisting {
                    // Best effort; never mask the original error.
                    let _ = remove_local_path(&root);
                }
                prog.report("error", Some(&e.message));
                Err(e)
            }
        }
    }

    /// Uploads a local file or directory into `remote_dir`. Returns the remote path of the result.
    pub async fn upload(&self, id: &str, local_path: &str, remote_dir: &str) -> AppResult<String> {
        let s = self.get(id).await?;
        let local = PathBuf::from(local_path);
        let name = local
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| AppError::new("Ungültiger Dateiname"))?;
        if !is_plain_name(&name) {
            return Err(AppError::new("Ungültiger Name"));
        }
        let md = tokio::fs::metadata(&local).await?;
        let root = unique_remote(&s.sftp, remote_dir, &name, md.is_dir()).await?;
        let mut prog = Progress::new(self.emit.clone(), "up", name, 0);
        let result: AppResult<()> = async {
            let plan = {
                let (local, root) = (local.clone(), root.clone());
                tokio::task::spawn_blocking(move || plan_local(&local, &root))
                    .await
                    .map_err(|e| AppError::new(e.to_string()))??
            };
            prog.total = plan.total();
            prog.report("running", None);
            upload_plan(&s.sftp, &plan, &mut prog).await
        }
        .await;
        match result {
            Ok(()) => {
                prog.report("done", None);
                Ok(root)
            }
            Err(e) => {
                // The root was created by this transfer (unique_remote); remove it again.
                // Best effort: a missing root or cleanup failure must not mask the error.
                let _ = remove_remote_path(&s.sftp, &root).await;
                prog.report("error", Some(&e.message));
                Err(e)
            }
        }
    }

    pub async fn close(&self, id: &str) {
        let removed = self.sessions.lock().await.remove(id);
        if let Some(s) = removed {
            let _ = s.sftp.close().await;
            s.conn.close().await;
        }
    }

    pub async fn close_all(&self) {
        let all: Vec<Arc<Session>> = self.sessions.lock().await.drain().map(|(_, v)| v).collect();
        for s in all {
            let _ = s.sftp.close().await;
            s.conn.close().await;
        }
    }

    async fn get(&self, id: &str) -> AppResult<Arc<Session>> {
        self.sessions
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::new(NOT_CONNECTED))
    }
}

async fn open_sftp(conn: &Connected) -> AppResult<SftpSession> {
    let channel = conn.handle.channel_open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    Ok(SftpSession::new(channel.into_stream()).await?)
}

fn too_large() -> AppError {
    AppError::new("Datei ist zu groß für den Texteditor (max. 5 MB). Bitte herunterladen.")
}

/// Validates the bytes of a text file: size, no NUL bytes, valid UTF-8.
fn decode_text(buf: Vec<u8>) -> AppResult<String> {
    if buf.len() as u64 > MAX_TEXT_BYTES {
        return Err(too_large());
    }
    if buf.contains(&0) {
        return Err(AppError::new(
            "Binärdatei – kann nicht im Texteditor geöffnet werden. Bitte herunterladen.",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| AppError::new("Datei ist nicht UTF-8-kodiert – Bearbeiten würde sie beschädigen. Bitte herunterladen."))
}

/// Entry JSON for a remote item. `attrs` carries the permission bits; the type comes from `is_dir`/`is_link`.
fn attr_entry(name: &str, is_dir: bool, is_link: bool, attrs: &FileAttributes) -> Value {
    let raw = attrs.permissions.unwrap_or(0);
    let type_bits = if is_link {
        0o120000
    } else if is_dir {
        0o040000
    } else if raw & 0o170000 != 0 {
        raw & 0o170000
    } else {
        0o100000
    };
    let mode = type_bits | (raw & 0o7777);
    let mtime = attrs.mtime.map(|t| t as i64 * 1000).unwrap_or(0);
    entry_json(name, is_dir, is_link, attrs.len(), mtime, mode)
}

/// Joins a POSIX remote directory and a child name without doubling slashes.
pub fn join_remote(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

/// Last path segment of a remote path ("" for "/").
pub fn remote_basename(path: &str) -> String {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string()
}

/// True when `name` is safe to use as a single path component on the local side.
pub fn is_plain_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\') && !name.contains('\0')
}

/// Stricter check for names that come from the server. Enforces the Windows
/// rules on every platform, so a download cannot produce an unusable or
/// dangerous local name there: exactly one normal path component, no drive
/// prefixes (`:`), no `<>"|?*`, no control characters, no trailing `.` or space,
/// and no reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or
/// without an extension).
pub fn is_safe_local_name(name: &str) -> bool {
    if !is_plain_name(name) {
        return false;
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    let mut comps = Path::new(name).components();
    if !matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None)) {
        return false;
    }
    // Windows ignores trailing spaces and everything after the first dot for device names.
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    let reserved_port = |prefix: &str| {
        stem.chars().count() == prefix.len() + 1
            && stem.starts_with(prefix)
            && matches!(stem.chars().last(), Some('0'..='9' | '¹' | '²' | '³'))
    };
    !(matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || reserved_port("COM") || reserved_port("LPT"))
}

/// "name (2).ext" style candidate; directories and dotfiles keep the whole name.
fn numbered_name(name: &str, i: u32, is_dir: bool) -> String {
    match name.rfind('.') {
        Some(dot) if !is_dir && dot > 0 => format!("{} ({}){}", &name[..dot], i, &name[dot..]),
        _ => format!("{} ({})", name, i),
    }
}

fn unique_local(parent: &Path, name: &str, is_dir: bool) -> PathBuf {
    let first = parent.join(name);
    if !first.exists() {
        return first;
    }
    for i in 2..10_000 {
        let candidate = parent.join(numbered_name(name, i, is_dir));
        if !candidate.exists() {
            return candidate;
        }
    }
    first
}

async fn unique_remote(sftp: &SftpSession, dir: &str, name: &str, is_dir: bool) -> AppResult<String> {
    let first = join_remote(dir, name);
    if !sftp.try_exists(first.as_str()).await? {
        return Ok(first);
    }
    for i in 2..10_000 {
        let candidate = join_remote(dir, &numbered_name(name, i, is_dir));
        if !sftp.try_exists(candidate.as_str()).await? {
            return Ok(candidate);
        }
    }
    Err(AppError::new("Kein freier Name am Zielort gefunden"))
}

/// Removes whatever `path` is, without following it: a real directory is removed
/// recursively, anything else (files and symlinks, including links to directories)
/// is removed as a single entry.
async fn remove_remote_path(sftp: &SftpSession, path: &str) -> AppResult<()> {
    let attrs = sftp.symlink_metadata(path).await?;
    if attrs.file_type().is_dir() {
        remove_tree(sftp, path.to_string()).await
    } else {
        sftp.remove_file(path).await?;
        Ok(())
    }
}

/// Recursively deletes a remote directory. Every child is checked with lstat
/// (not the type from the directory listing), so symlinks are removed as links
/// and never descended into.
fn remove_tree<'a>(sftp: &'a SftpSession, path: String) -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<()>> + Send + 'a>> {
    Box::pin(async move {
        for ent in sftp.read_dir(path.as_str()).await? {
            let name = ent.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let child = join_remote(&path, &name);
            let attrs = sftp.symlink_metadata(child.as_str()).await?;
            if attrs.file_type().is_dir() {
                remove_tree(sftp, child).await?;
            } else {
                sftp.remove_file(child).await?;
            }
        }
        sftp.remove_dir(path.as_str()).await?;
        Ok(())
    })
}

/// Writes `text` to a new remote file (CREATE|TRUNCATE is fine: the name is unique).
async fn write_remote_file(sftp: &SftpSession, path: &str, text: &str) -> AppResult<()> {
    let mut file = sftp
        .open_with_flags(path, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
        .await?;
    file.write_all(text.as_bytes()).await?;
    file.flush().await?;
    file.shutdown().await?;
    Ok(())
}

/// Moves the finished temporary file onto `target`. Prefers an atomic
/// posix-rename; otherwise moves the old file aside, renames the new one in, and
/// restores the old file if that fails.
async fn replace_remote_file(sftp: &SftpSession, temp: &str, target: &str, existed: bool) -> AppResult<()> {
    if matches!(sftp.posix_rename(temp, target).await, Ok(true)) {
        return Ok(());
    }
    if !existed {
        sftp.rename(temp, target).await?;
        return Ok(());
    }
    let backup = format!("{}.tp-bak-{}", target, new_id());
    sftp.rename(target, backup.as_str()).await?;
    if let Err(e) = sftp.rename(temp, target).await {
        // Restore the original. If this also fails, the original stays at `backup`
        // on the server, so the backup is deliberately not removed.
        let _ = sftp.rename(backup.as_str(), target).await;
        return Err(e.into());
    }
    let _ = sftp.remove_file(backup.as_str()).await;
    Ok(())
}

/// Removes a local path without following symlinks: links are unlinked, real
/// directories are emptied recursively. Used to clean up a failed download.
fn remove_local_path(path: &Path) -> std::io::Result<()> {
    let md = std::fs::symlink_metadata(path)?;
    if md.is_dir() {
        for ent in std::fs::read_dir(path)? {
            remove_local_path(&ent?.path())?;
        }
        std::fs::remove_dir(path)
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            // Windows directory symlinks and junctions need remove_dir.
            Err(e) if md.file_type().is_symlink() => std::fs::remove_dir(path).map_err(|_| e),
            Err(e) => Err(e),
        }
    }
}

/// Files and directories to fetch. Directories come before their children.
#[derive(Default)]
struct RemotePlan {
    dirs: Vec<PathBuf>,
    files: Vec<(String, PathBuf, u64)>,
}

impl RemotePlan {
    fn total(&self) -> u64 {
        self.files.iter().map(|f| f.2).sum()
    }
}

/// Iterative walk of a remote tree (no recursion, so no boxing). Symlinked
/// directories are not followed; symlinked files are fetched as files.
async fn plan_remote(sftp: &SftpSession, remote: &str, local: &Path) -> AppResult<RemotePlan> {
    let mut plan = RemotePlan::default();
    let mut stack = vec![(remote.to_string(), local.to_path_buf())];
    while let Some((r, l)) = stack.pop() {
        plan.dirs.push(l.clone());
        for ent in sftp.read_dir(r.as_str()).await? {
            let name = ent.file_name();
            // Server-supplied names: skipped (not fatal) when unsafe for the local side.
            if !is_safe_local_name(&name) {
                continue;
            }
            let child_r = join_remote(&r, &name);
            let child_l = l.join(&name);
            let ft = ent.file_type();
            if ft.is_dir() {
                stack.push((child_r, child_l));
            } else if ft.is_symlink() {
                if let Ok(a) = sftp.metadata(child_r.as_str()).await {
                    if !a.file_type().is_dir() {
                        plan.files.push((child_r, child_l, a.len()));
                    }
                }
            } else {
                plan.files.push((child_r, child_l, ent.metadata().len()));
            }
        }
    }
    Ok(plan)
}

async fn download_plan(sftp: &SftpSession, plan: &RemotePlan, prog: &mut Progress) -> AppResult<()> {
    for d in &plan.dirs {
        tokio::fs::create_dir_all(d).await?;
    }
    for (remote, local, _) in &plan.files {
        let mut rf = sftp.open(remote.as_str()).await?;
        let mut lf = tokio::fs::File::create(local).await?;
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = rf.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            lf.write_all(&buf[..n]).await?;
            prog.add(n as u64);
        }
        lf.flush().await?;
    }
    Ok(())
}

/// Files and directories to send. Directories come before their children.
#[derive(Default)]
struct LocalPlan {
    dirs: Vec<String>,
    files: Vec<(PathBuf, String, u64)>,
}

impl LocalPlan {
    fn total(&self) -> u64 {
        self.files.iter().map(|f| f.2).sum()
    }
}

/// Blocking walk of a local tree; run it via `spawn_blocking`.
fn plan_local(local: &Path, remote_root: &str) -> AppResult<LocalPlan> {
    let md = std::fs::metadata(local)?;
    let mut plan = LocalPlan::default();
    if !md.is_dir() {
        plan.files.push((local.to_path_buf(), remote_root.to_string(), md.len()));
        return Ok(plan);
    }
    let mut stack = vec![(local.to_path_buf(), remote_root.to_string())];
    while let Some((l, r)) = stack.pop() {
        plan.dirs.push(r.clone());
        let rd = match std::fs::read_dir(&l) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !is_plain_name(&name) {
                continue;
            }
            let cl = ent.path();
            let cr = join_remote(&r, &name);
            let lm = match std::fs::symlink_metadata(&cl) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if lm.file_type().is_symlink() {
                // Follow symlinked files only; symlinked directories could loop.
                if let Ok(m) = std::fs::metadata(&cl) {
                    if m.is_file() {
                        plan.files.push((cl, cr, m.len()));
                    }
                }
            } else if lm.is_dir() {
                stack.push((cl, cr));
            } else if lm.is_file() {
                plan.files.push((cl, cr, lm.len()));
            }
        }
    }
    Ok(plan)
}

async fn upload_plan(sftp: &SftpSession, plan: &LocalPlan, prog: &mut Progress) -> AppResult<()> {
    for d in &plan.dirs {
        if !sftp.try_exists(d.as_str()).await? {
            sftp.create_dir(d.as_str()).await?;
        }
    }
    for (local, remote, _) in &plan.files {
        let mut lf = tokio::fs::File::open(local).await?;
        let mut rf = sftp.create(remote.as_str()).await?;
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = lf.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            rf.write_all(&buf[..n]).await?;
            prog.add(n as u64);
        }
        rf.flush().await?;
        rf.shutdown().await?;
    }
    Ok(())
}

/// Emits `sftp:transfer` events, throttled to every 64 KiB or 100 ms.
struct Progress {
    emit: EmitFn,
    id: String,
    direction: &'static str,
    name: String,
    total: u64,
    transferred: u64,
    last_sent: u64,
    last_time: Instant,
}

impl Progress {
    fn new(emit: EmitFn, direction: &'static str, name: String, total: u64) -> Self {
        Self {
            emit,
            id: new_id(),
            direction,
            name,
            total,
            transferred: 0,
            last_sent: 0,
            last_time: Instant::now(),
        }
    }

    fn add(&mut self, n: u64) {
        self.transferred += n;
        if self.transferred - self.last_sent >= PROGRESS_BYTES || self.last_time.elapsed() >= PROGRESS_INTERVAL {
            self.report("running", None);
        }
    }

    fn report(&mut self, state: &str, error: Option<&str>) {
        self.last_sent = self.transferred;
        self.last_time = Instant::now();
        (self.emit)(
            "sftp:transfer",
            json!({
                "id": self.id,
                "direction": self.direction,
                "name": self.name,
                "state": state,
                "transferred": self.transferred,
                "total": self.total,
                "error": error,
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_remote_no_double_slash() {
        assert_eq!(join_remote("/", "a"), "/a");
        assert_eq!(join_remote("/home/x/", "a"), "/home/x/a");
        assert_eq!(join_remote("/home", "a"), "/home/a");
    }

    #[test]
    fn remote_basename_cases() {
        assert_eq!(remote_basename("/a/b.txt"), "b.txt");
        assert_eq!(remote_basename("/a/dir/"), "dir");
        assert_eq!(remote_basename("/"), "");
        assert_eq!(remote_basename("name"), "name");
    }

    #[test]
    fn plain_names_reject_traversal() {
        assert!(is_plain_name("file.txt"));
        assert!(is_plain_name(".hidden"));
        assert!(!is_plain_name(""));
        assert!(!is_plain_name("."));
        assert!(!is_plain_name(".."));
        assert!(!is_plain_name("a/b"));
        assert!(!is_plain_name("a\\b"));
        assert!(!is_plain_name("a\0b"));
    }

    #[test]
    fn numbered_names() {
        assert_eq!(numbered_name("report.txt", 2, false), "report (2).txt");
        assert_eq!(numbered_name("archive.tar.gz", 3, false), "archive.tar (3).gz");
        assert_eq!(numbered_name("folder.v2", 2, true), "folder.v2 (2)");
        assert_eq!(numbered_name(".bashrc", 2, false), ".bashrc (2)");
    }

    #[test]
    fn decode_text_accepts_utf8() {
        assert_eq!(decode_text("héllo\nwelt".as_bytes().to_vec()).unwrap(), "héllo\nwelt");
        assert_eq!(decode_text(Vec::new()).unwrap(), "");
    }

    #[test]
    fn decode_text_rejects_binary_and_invalid_utf8() {
        let bin = decode_text(vec![b'a', 0, b'b']).unwrap_err();
        assert!(bin.message.starts_with("Binärdatei"));
        let bad = decode_text(vec![0xff, 0xfe, b'x']).unwrap_err();
        assert!(bad.message.starts_with("Datei ist nicht UTF-8"));
        let big = decode_text(vec![b'a'; (MAX_TEXT_BYTES + 1) as usize]).unwrap_err();
        assert!(big.message.contains("zu groß"));
    }

    #[test]
    fn attr_entry_shapes() {
        let dir = FileAttributes {
            permissions: Some(0o040755),
            mtime: Some(10),
            ..FileAttributes::empty()
        };
        let v = attr_entry("src", true, false, &dir);
        assert_eq!(v["isDir"], json!(true));
        assert_eq!(v["perms"], json!("drwxr-xr-x"));
        assert_eq!(v["mode"], json!(0o755));
        assert_eq!(v["mtime"], json!(10_000));
        let file = FileAttributes {
            permissions: Some(0o100600),
            size: Some(7),
            ..FileAttributes::empty()
        };
        let f = attr_entry("k.pem", false, false, &file);
        assert_eq!(f["perms"], json!("-rw-------"));
        assert_eq!(f["size"], json!(7));
        let link = attr_entry("ln", true, true, &dir);
        assert_eq!(link["isLink"], json!(true));
        assert!(link["perms"].as_str().unwrap().starts_with('l'));
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("tp-sftp-{}-{}", tag, new_id()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn plan_local_walks_tree_parents_first() {
        let root = temp_root("plan");
        let src = root.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"12345").unwrap();
        std::fs::write(src.join("sub").join("b.txt"), b"123").unwrap();
        let plan = plan_local(&src, "/remote/src").unwrap();
        assert_eq!(plan.dirs[0], "/remote/src");
        assert!(plan.dirs.contains(&"/remote/src/sub".to_string()));
        assert_eq!(plan.files.len(), 2);
        assert_eq!(plan.total(), 8);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_local_single_file() {
        let root = temp_root("plan-file");
        let f = root.join("solo.bin");
        std::fs::write(&f, b"abcd").unwrap();
        let plan = plan_local(&f, "/r/solo.bin").unwrap();
        assert!(plan.dirs.is_empty());
        assert_eq!(plan.files, vec![(f.clone(), "/r/solo.bin".to_string(), 4)]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unique_local_avoids_overwrite() {
        let root = temp_root("uniq");
        std::fs::write(root.join("x.txt"), b"").unwrap();
        assert_eq!(unique_local(&root, "x.txt", false), root.join("x (2).txt"));
        assert_eq!(unique_local(&root, "y.txt", false), root.join("y.txt"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn progress_reports_done_totals() {
        let events: Arc<std::sync::Mutex<Vec<Value>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let emit: EmitFn = Arc::new(move |name: &str, v: Value| {
            assert_eq!(name, "sftp:transfer");
            sink.lock().unwrap().push(v);
        });
        let mut p = Progress::new(emit, "down", "f".into(), 10);
        p.add(4);
        p.report("done", None);
        let ev = events.lock().unwrap();
        let last = ev.last().unwrap();
        assert_eq!(last["state"], json!("done"));
        assert_eq!(last["transferred"], json!(4));
        assert_eq!(last["total"], json!(10));
        assert_eq!(last["direction"], json!("down"));
    }

    #[test]
    fn safe_local_names_accept_ordinary_names() {
        for ok in [
            "report.txt",
            ".bashrc",
            "a b.txt",
            "CONSOLE.txt",
            "com10.txt",
            "lpt.txt",
            "COM0x",
            "archive.tar.gz",
            "ü.md",
        ] {
            assert!(is_safe_local_name(ok), "should accept {ok:?}");
        }
    }

    #[test]
    fn safe_local_names_reject_windows_hazards() {
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a\0b",
            "C:x",
            "a:b",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "tab\tname",
            "bell\u{7}",
            "file.",
            "file ",
            "...",
            "CON",
            "con",
            "NUL.tar.gz",
            "aux.log",
            "PRN ",
            "COM1",
            "com9.txt",
            "LPT1",
            "lpt5.log",
            "COM0",
            "COM¹.txt",
            "LPT³",
        ] {
            assert!(!is_safe_local_name(bad), "should reject {bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn remove_local_path_unlinks_symlinks_without_following() {
        let root = temp_root("rmlocal");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), b"precious").unwrap();
        let tree = root.join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("sub").join("a.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("link")).unwrap();
        remove_local_path(&tree).unwrap();
        assert!(!tree.exists());
        assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"precious");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn remove_local_path_removes_single_file() {
        let root = temp_root("rmfile");
        let f = root.join("partial.bin");
        std::fs::write(&f, b"abc").unwrap();
        remove_local_path(&f).unwrap();
        assert!(!f.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
