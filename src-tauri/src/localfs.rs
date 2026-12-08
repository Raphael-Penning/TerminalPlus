//! Local file system access for the dual-pane file browser (synchronous, std-based).

use crate::error::{AppError, AppResult};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// Home directory of the current user, falling back to the root directory.
pub fn home() -> String {
    match dirs::home_dir() {
        Some(p) => p.to_string_lossy().into_owned(),
        None => {
            if cfg!(windows) {
                "C:\\".to_string()
            } else {
                "/".to_string()
            }
        }
    }
}

/// `ls -l` style permission string, e.g. `drwxr-xr-x`.
///
/// `mode` is the full POSIX mode including the file-type bits (`S_IFMT`).
/// Unknown type bits render as `?`.
pub fn perms_string(mode: u32) -> String {
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o100000 => '-',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '?',
    };
    let mut s = String::with_capacity(10);
    s.push(kind);
    let triads = [(0o400, 0o200, 0o100, 0o4000, 's'), (0o040, 0o020, 0o010, 0o2000, 's')];
    // Owner / group: setuid and setgid show up in the execute slot.
    for (r, w, x, special, special_ch) in triads {
        s.push(if mode & r != 0 { 'r' } else { '-' });
        s.push(if mode & w != 0 { 'w' } else { '-' });
        let exec = mode & x != 0;
        let sp = mode & special != 0;
        s.push(match (sp, exec) {
            (true, true) => special_ch,
            (true, false) => special_ch.to_ascii_uppercase(),
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    // Others: sticky bit in the execute slot.
    s.push(if mode & 0o004 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o002 != 0 { 'w' } else { '-' });
    let exec = mode & 0o001 != 0;
    let sticky = mode & 0o1000 != 0;
    s.push(match (sticky, exec) {
        (true, true) => 't',
        (true, false) => 'T',
        (false, true) => 'x',
        (false, false) => '-',
    });
    s
}

/// Unix mode of a local file, including type bits.
#[cfg(unix)]
fn full_mode(md: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode()
}

/// Synthesized mode on platforms without POSIX permissions (Windows).
#[cfg(not(unix))]
fn full_mode(md: &fs::Metadata) -> u32 {
    let ft = md.file_type();
    let (type_bits, base) = if ft.is_symlink() {
        (0o120000, 0o777)
    } else if md.is_dir() {
        (0o040000, 0o755)
    } else {
        (0o100000, 0o644)
    };
    let perm = if md.permissions().readonly() { base & !0o222 } else { base | 0o200 };
    type_bits | perm
}

fn mtime_ms(md: &fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Shared entry shape for the frontend: `mode` is perm bits only, `perms` is derived from the full mode.
pub fn entry_json(name: &str, is_dir: bool, is_link: bool, size: u64, mtime: i64, mode: u32) -> Value {
    let perm_bits = mode & 0o777;
    json!({
        "name": name,
        "isDir": is_dir,
        "isLink": is_link,
        "size": if is_dir { 0 } else { size },
        "mtime": mtime,
        "mode": perm_bits,
        "perms": perms_string(mode),
    })
}

/// Builds the entry for one path. Returns `None` when the path cannot be stat'ed.
fn entry_for(name: &str, path: &Path) -> Option<Value> {
    let lmd = fs::symlink_metadata(path).ok()?;
    let is_link = lmd.file_type().is_symlink();
    // Symlinks: report the target's kind and size; keep the link's own mode for perms.
    let target = if is_link { fs::metadata(path).ok() } else { None };
    let (is_dir, size, mtime) = match &target {
        Some(md) => (md.is_dir(), md.len(), mtime_ms(md)),
        None => (lmd.is_dir(), lmd.len(), mtime_ms(&lmd)),
    };
    let mode = full_mode(&lmd);
    Some(entry_json(name, is_dir, is_link, size, mtime, mode))
}

/// Lists a directory: directories first, then by case-insensitive name.
/// Entries that cannot be read are skipped.
pub fn list(dir: &str) -> AppResult<Vec<Value>> {
    let rd = fs::read_dir(dir).map_err(|e| AppError::new(format!("Ordner kann nicht gelesen werden: {e}")))?;
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if let Some(v) = entry_for(&name, &ent.path()) {
            out.push(v);
        }
    }
    sort_entries(&mut out);
    Ok(out)
}

/// Sorts entries: directories first, then by case-insensitive name.
pub fn sort_entries(entries: &mut [Value]) {
    entries.sort_by(|a, b| {
        let da = a["isDir"].as_bool().unwrap_or(false);
        let db = b["isDir"].as_bool().unwrap_or(false);
        db.cmp(&da).then_with(|| {
            let na = a["name"].as_str().unwrap_or("").to_lowercase();
            let nb = b["name"].as_str().unwrap_or("").to_lowercase();
            na.cmp(&nb)
        })
    });
}

/// Creates a single directory (the parent must exist).
pub fn mkdir(dir: &str) -> AppResult<bool> {
    fs::create_dir(dir).map_err(|e| AppError::new(format!("Ordner konnte nicht erstellt werden: {e}")))?;
    Ok(true)
}

/// True when `a` and `b` refer to the same file system entry (no symlink following).
#[cfg(unix)]
fn same_entry(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

/// Best-effort identity check on platforms without inode numbers: canonical paths
/// must match case-insensitively and the size/mtime must agree.
#[cfg(not(unix))]
fn same_entry(a: &Path, b: &Path) -> bool {
    let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) else {
        return false;
    };
    if !ca.to_string_lossy().eq_ignore_ascii_case(&cb.to_string_lossy()) {
        return false;
    }
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.len() == y.len() && x.modified().ok() == y.modified().ok(),
        _ => false,
    }
}

/// Renames or moves `from` to `to`. Refuses to overwrite an existing target unless
/// the target is the very same entry (e.g. a case-only rename on a case-insensitive
/// file system). A distinct file is never overwritten.
pub fn rename(from: &str, to: &str) -> AppResult<bool> {
    let to_path = Path::new(to);
    // symlink_metadata also sees dangling links, which `exists()` would miss.
    if fs::symlink_metadata(to_path).is_ok() && !same_entry(Path::new(from), to_path) {
        return Err(AppError::new("Ziel existiert bereits"));
    }
    fs::rename(from, to).map_err(|e| AppError::new(format!("Umbenennen fehlgeschlagen: {e}")))?;
    Ok(true)
}

/// Moves a path to the system trash (recoverable, never a hard delete).
pub fn trash(path: &str) -> AppResult<bool> {
    let p = Path::new(path);
    if fs::symlink_metadata(p).is_err() {
        return Err(AppError::new("Datei oder Ordner nicht gefunden"));
    }
    #[allow(unused_mut)]
    let mut ctx = trash::TrashContext::default();
    // macOS: NSFileManager instead of scripting Finder (no Automation permission prompt, no hang).
    #[cfg(target_os = "macos")]
    {
        use trash::macos::{DeleteMethod, TrashContextExtMacos};
        ctx.set_delete_method(DeleteMethod::NsFileManager);
    }
    ctx.delete(p)
        .map_err(|e| AppError::new(format!("Papierkorb-Verschieben fehlgeschlagen: {e}")))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perms_regular_and_dir() {
        assert_eq!(perms_string(0o100644), "-rw-r--r--");
        assert_eq!(perms_string(0o040755), "drwxr-xr-x");
        assert_eq!(perms_string(0o120777), "lrwxrwxrwx");
    }

    #[test]
    fn perms_special_bits() {
        assert_eq!(perms_string(0o104755), "-rwsr-xr-x");
        assert_eq!(perms_string(0o104644), "-rwSr--r--");
        assert_eq!(perms_string(0o102755), "-rwxr-sr-x");
        assert_eq!(perms_string(0o041777), "drwxrwxrwt");
        assert_eq!(perms_string(0o041776), "drwxrwxrwT");
    }

    #[test]
    fn perms_unknown_type() {
        assert_eq!(perms_string(0o000644), "?rw-r--r--");
    }

    #[test]
    fn home_is_not_empty() {
        assert!(!home().is_empty());
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("tp-localfs-{}-{}", tag, crate::store::new_id()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn list_sorts_dirs_first_and_reports_kinds() {
        let root = temp_root("list");
        fs::write(root.join("b.txt"), b"hello").unwrap();
        fs::write(root.join("A.txt"), b"").unwrap();
        fs::create_dir(root.join("zdir")).unwrap();
        let entries = list(root.to_str().unwrap()).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["zdir", "A.txt", "b.txt"]);
        assert_eq!(entries[0]["isDir"], json!(true));
        assert_eq!(entries[1]["isDir"], json!(false));
        assert_eq!(entries[2]["size"], json!(5));
        assert!(entries[1]["perms"].as_str().unwrap().starts_with('-'));
        assert!(entries[0]["perms"].as_str().unwrap().starts_with('d'));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn list_symlink_to_dir_is_dir_and_link() {
        let root = temp_root("link");
        fs::create_dir(root.join("target")).unwrap();
        std::os::unix::fs::symlink(root.join("target"), root.join("ln")).unwrap();
        std::os::unix::fs::symlink(root.join("missing"), root.join("broken")).unwrap();
        let entries = list(root.to_str().unwrap()).unwrap();
        let ln = entries.iter().find(|e| e["name"] == "ln").unwrap();
        assert_eq!(ln["isLink"], json!(true));
        assert_eq!(ln["isDir"], json!(true));
        assert!(ln["perms"].as_str().unwrap().starts_with('l'));
        let broken = entries.iter().find(|e| e["name"] == "broken").unwrap();
        assert_eq!(broken["isLink"], json!(true));
        assert_eq!(broken["isDir"], json!(false));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn list_missing_dir_errors() {
        assert!(list("/definitely/not/here/tp-xyz").is_err());
    }

    #[test]
    fn mkdir_rename_and_no_overwrite() {
        let root = temp_root("ops");
        let a = root.join("a");
        assert!(mkdir(a.to_str().unwrap()).unwrap());
        assert!(mkdir(a.to_str().unwrap()).is_err());
        fs::write(root.join("x.txt"), b"x").unwrap();
        fs::write(root.join("y.txt"), b"y").unwrap();
        let x = root.join("x.txt");
        let y = root.join("y.txt");
        assert!(rename(x.to_str().unwrap(), y.to_str().unwrap()).is_err());
        assert!(x.exists());
        let z = root.join("z.txt");
        assert!(rename(x.to_str().unwrap(), z.to_str().unwrap()).unwrap());
        assert!(z.exists() && !x.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trash_missing_path_errors() {
        assert!(trash("/definitely/not/here/tp-xyz").is_err());
    }

    #[test]
    fn rename_case_only_of_same_file_is_allowed() {
        let root = temp_root("case");
        fs::write(root.join("ci.txt"), b"same").unwrap();
        let from = root.join("ci.txt");
        let to = root.join("CI.txt");
        assert!(rename(from.to_str().unwrap(), to.to_str().unwrap()).unwrap());
        assert_eq!(fs::read(&to).unwrap(), b"same");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rename_never_overwrites_distinct_file_differing_only_in_case() {
        let root = temp_root("case-distinct");
        // Probe: on a case-insensitive file system the second name is the same file.
        fs::write(root.join("probe_a"), b"").unwrap();
        if root.join("PROBE_A").exists() {
            let _ = fs::remove_dir_all(&root);
            return;
        }
        // Two distinct files whose names differ only in case (case-sensitive FS only).
        let from = root.join("lower.txt");
        let target = root.join("LOWER.txt");
        fs::write(&from, b"keep-me").unwrap();
        fs::write(&target, b"other").unwrap();
        assert!(rename(from.to_str().unwrap(), target.to_str().unwrap()).is_err());
        assert_eq!(fs::read(&from).unwrap(), b"keep-me");
        assert_eq!(fs::read(&target).unwrap(), b"other");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trash_moves_file_away() {
        // Linux: the trash must be on the same filesystem as the file (home), /tmp often is not.
        let base = if cfg!(target_os = "linux") {
            dirs::home_dir().unwrap()
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!(".tp-trash-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("weg.txt");
        std::fs::write(&f, b"x").unwrap();
        trash(f.to_str().unwrap()).unwrap();
        assert!(!f.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
