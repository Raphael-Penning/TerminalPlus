//! Self-update from the latest GitHub release, without admin rights.
//!
//! The Tauri updater plugin checks `latest.json` and verifies every download against the
//! public key in `tauri.conf.json`. Its install paths can ask for admin rights (AppleScript
//! on macOS, msiexec on Windows, pkexec/sudo for .deb/.rpm), so this module decides
//! up front whether the current installation can be replaced by the user alone:
//!
//! - macOS `.app` whose bundle and parent folder are writable → this module swaps the
//!   bundle itself (the plugin would fall back to an AppleScript admin prompt on EPERM).
//! - Linux AppImage in a writable folder → the plugin replaces the file.
//! - Windows NSIS per-user install (`uninstall.exe` next to the exe) → per-user installer.
//! - Windows portable exe in a writable folder → the new portable exe replaces this one.
//! - Everything else (MSI, Program Files, .deb/.rpm, read-only or translocated apps) only
//!   gets a link to the release page.

use serde::Serialize;
use std::path::{Path, PathBuf};

pub const RELEASES_URL: &str = "https://github.com/Raphael-Penning/TerminalPlus/releases/latest";

/// Keys in `latest.json` (written by the release workflow).
pub const TARGET_MAC: &str = "darwin-universal";
pub const TARGET_LINUX: &str = "linux-x86_64";
pub const TARGET_WINDOWS: &str = "windows-x86_64";
pub const TARGET_NSIS: &str = "windows-x86_64-nsis";
pub const TARGET_PORTABLE: &str = "windows-x86_64-portable";

pub const REASON_TRANSLOCATED: &str =
    "TerminalPlus läuft aus einem schreibgeschützten Ort (z. B. direkt aus „Downloads“ oder einem DMG). Verschiebe die App nach „Programme“, dann aktualisiert sie sich selbst.";
pub const REASON_MAC_READONLY: &str =
    "Der Ordner der App ist nicht beschreibbar. Ein Update würde Administratorrechte brauchen. Bitte die neue Version manuell installieren.";
pub const REASON_LINUX_PACKAGE: &str =
    "Installationen über .deb oder .rpm werden über die Paketverwaltung aktualisiert. Nur die AppImage aktualisiert sich selbst.";
pub const REASON_LINUX_READONLY: &str = "Die AppImage liegt in einem nicht beschreibbaren Ordner.";
pub const REASON_LINUX_ARCH: &str = "Für diese Prozessorarchitektur gibt es kein automatisches Update.";
pub const REASON_WINDOWS_ADMIN: &str =
    "Diese Installation (MSI oder „Programme“) braucht für Updates Administratorrechte. Installiere einmal den Setup-Installer (.exe), danach aktualisiert sich TerminalPlus ohne Admin-Rechte.";
pub const REASON_WINDOWS_READONLY: &str = "Der Ordner von TerminalPlus ist nicht beschreibbar.";
pub const REASON_UNSUPPORTED: &str = "Automatische Updates werden auf diesem System nicht unterstützt.";

/// How this installation can be updated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallKind {
    /// macOS app bundle (at this path) the user can replace.
    MacApp(PathBuf),
    /// Linux AppImage the user can replace.
    AppImage,
    /// Windows NSIS per-user install.
    Nsis,
    /// Windows portable exe at this path.
    Portable(PathBuf),
    /// Only a link to the release page; the reason is shown to the user.
    Manual(&'static str),
}

impl InstallKind {
    pub fn is_auto(&self) -> bool {
        !matches!(self, InstallKind::Manual(_))
    }

    /// The `latest.json` platform key this installation reads.
    pub fn target(&self) -> &'static str {
        match self {
            InstallKind::MacApp(_) => TARGET_MAC,
            InstallKind::AppImage => TARGET_LINUX,
            InstallKind::Nsis => TARGET_NSIS,
            InstallKind::Portable(_) => TARGET_PORTABLE,
            InstallKind::Manual(_) => platform_target(),
        }
    }

    pub fn mode(&self) -> &'static str {
        match self {
            InstallKind::MacApp(_) => "app",
            InstallKind::AppImage => "appimage",
            InstallKind::Nsis => "nsis",
            InstallKind::Portable(_) => "portable",
            InstallKind::Manual(_) => "manual",
        }
    }
}

/// The platform key used for the version check when the install is manual.
pub fn platform_target() -> &'static str {
    if cfg!(target_os = "macos") {
        TARGET_MAC
    } else if cfg!(windows) {
        TARGET_WINDOWS
    } else {
        TARGET_LINUX
    }
}

/// macOS: `<X>.app/Contents/MacOS/<bin>` → `<X>.app`, if the exe sits in a bundle.
pub fn mac_bundle_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?;
    let is_bundle = macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && bundle.extension().is_some_and(|e| e.eq_ignore_ascii_case("app"));
    is_bundle.then(|| bundle.to_path_buf())
}

/// macOS decision. Moving the bundle needs write access to the bundle itself (its `..`
/// entry changes) and to its parent folder; without both the plugin would fall back to
/// an AppleScript admin prompt.
pub fn detect_macos(exe: &Path, writable: impl Fn(&Path) -> bool) -> InstallKind {
    let Some(bundle) = mac_bundle_of(exe) else {
        return InstallKind::Manual(REASON_UNSUPPORTED);
    };
    if bundle.to_string_lossy().contains("/AppTranslocation/") {
        return InstallKind::Manual(REASON_TRANSLOCATED);
    }
    match bundle.parent() {
        Some(parent) if writable(&bundle) && writable(parent) => InstallKind::MacApp(bundle.clone()),
        _ => InstallKind::Manual(REASON_MAC_READONLY),
    }
}

/// Linux decision: only a writable AppImage on x86_64 (the only Linux build).
///
/// `appimage_build` is the bundle type baked into this binary: the plugin picks its
/// installer from it, and for .deb/.rpm that is pkexec/sudo. `APPIMAGE` alone is not
/// enough, since a .deb build started from inside another AppImage inherits it.
pub fn detect_linux(appimage: Option<PathBuf>, appimage_build: bool, x86_64: bool, writable: impl Fn(&Path) -> bool) -> InstallKind {
    if !appimage_build {
        return InstallKind::Manual(REASON_LINUX_PACKAGE);
    }
    let Some(path) = appimage.filter(|p| p.is_file()) else {
        return InstallKind::Manual(REASON_LINUX_PACKAGE);
    };
    if !x86_64 {
        return InstallKind::Manual(REASON_LINUX_ARCH);
    }
    match path.parent() {
        Some(dir) if writable(&path) && writable(dir) => InstallKind::AppImage,
        _ => InstallKind::Manual(REASON_LINUX_READONLY),
    }
}

/// Windows decision from the files on disk (the bundle-type marker in the binary is not
/// reliable for the portable exe, which is a copy of the build output).
pub fn detect_windows(
    exe: &Path,
    program_dirs: &[PathBuf],
    writable: impl Fn(&Path) -> bool,
    exists: impl Fn(&Path) -> bool,
) -> InstallKind {
    // Split on both separators so the logic is the same (and testable) on every host.
    let exe_s = exe.to_string_lossy();
    let Some(cut) = exe_s.rfind(['\\', '/']) else {
        return InstallKind::Manual(REASON_UNSUPPORTED);
    };
    let dir_buf = PathBuf::from(&exe_s[..cut]);
    let dir = dir_buf.as_path();
    let lower = |p: &Path| win_normalize(&p.to_string_lossy());
    let dir_l = lower(dir);
    let under_program_files = program_dirs.iter().any(|p| {
        let p = lower(p);
        let p = p.trim_end_matches('\\');
        !p.is_empty() && (dir_l == p || dir_l.starts_with(&format!("{p}\\")))
    });
    if under_program_files {
        return InstallKind::Manual(REASON_WINDOWS_ADMIN);
    }
    if !writable(dir) {
        return InstallKind::Manual(REASON_WINDOWS_READONLY);
    }
    if exists(&PathBuf::from(format!("{}{}uninstall.exe", &exe_s[..cut], &exe_s[cut..=cut]))) {
        InstallKind::Nsis
    } else {
        InstallKind::Portable(exe.to_path_buf())
    }
}

/// Lower-case, backslashes, and without the `\\?\` / `\\?\UNC\` verbatim prefix that
/// `canonicalize` adds on Windows.
fn win_normalize(p: &str) -> String {
    let p = p.replace('/', "\\");
    let p = if let Some(rest) = p.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = p.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        p
    };
    p.to_lowercase()
}

/// True if the current user can write to `path` (file or folder).
pub fn writable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
        unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        if path.is_dir() {
            let probe = path.join(format!(".tp-write-test-{}", std::process::id()));
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
                Ok(f) => {
                    drop(f);
                    let _ = std::fs::remove_file(&probe);
                    true
                }
                Err(_) => false,
            }
        } else {
            std::fs::OpenOptions::new().write(true).open(path).is_ok()
        }
    }
}

/// Detects the installation kind of the running app.
pub fn detect() -> InstallKind {
    let Ok(exe) = std::env::current_exe() else {
        return InstallKind::Manual(REASON_UNSUPPORTED);
    };
    // Resolve symlinks on Unix (the bundle/AppImage itself must be replaced). On Windows
    // `canonicalize` adds a verbatim `\\?\` prefix, so the plain path is used there.
    #[cfg(unix)]
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    if cfg!(target_os = "macos") {
        detect_macos(&exe, writable)
    } else if cfg!(windows) {
        let program_dirs: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
            .iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .collect();
        detect_windows(&exe, &program_dirs, writable, |p| p.exists())
    } else if cfg!(target_os = "linux") {
        detect_linux(
            std::env::var_os("APPIMAGE").map(PathBuf::from),
            tauri::utils::platform::bundle_type() == Some(tauri::utils::config::BundleType::AppImage),
            cfg!(target_arch = "x86_64"),
            writable,
        )
    } else {
        InstallKind::Manual(REASON_UNSUPPORTED)
    }
}

/// Where the previous portable exe is parked until the next start.
pub fn old_exe_path(exe: &Path) -> PathBuf {
    let name = exe.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    exe.with_file_name(format!("{name}.old"))
}

/// Removes the exe left behind by a portable self-update (best effort).
pub fn cleanup_old_exe() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(old_exe_path(&exe));
        let name = exe.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let _ = std::fs::remove_file(exe.with_file_name(format!("{name}.new")));
    }
}

/// Replaces the (running) executable with `bytes`, which the caller has verified.
/// Windows allows renaming a running exe, so the current one is moved aside to
/// `<name>.old` and the new file takes its place; on failure the old one is restored.
pub fn replace_executable(exe: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if !bytes.starts_with(b"MZ") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Download ist keine Windows-Programmdatei",
        ));
    }
    let name = exe
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Pfad ohne Dateinamen"))?
        .to_string_lossy()
        .to_string();
    let new = exe.with_file_name(format!("{name}.new"));
    let old = old_exe_path(exe);
    {
        let mut f = std::fs::File::create(&new)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::rename(exe, &old) {
        let _ = std::fs::remove_file(&new);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&new, exe) {
        let _ = std::fs::rename(&old, exe);
        let _ = std::fs::remove_file(&new);
        return Err(e);
    }
    Ok(())
}

/// Replaces the macOS app bundle with the one in `archive` (`.app.tar.gz`, already
/// signature-checked). Everything happens inside the bundle's parent folder with plain
/// renames, so a missing permission is an error and never an admin prompt.
pub fn install_mac_bundle(bundle: &Path, archive: &[u8]) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let parent = bundle
        .parent()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "App ohne übergeordneten Ordner"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    let staging = parent.join(format!(".terminalplus-update-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&staging)?;
    let result = (|| {
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
        tar.set_preserve_permissions(true);
        // `unpack` refuses entries that would land outside `staging`.
        tar.unpack(&staging)?;
        let mut apps: Vec<PathBuf> = std::fs::read_dir(&staging)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "app") && p.is_dir())
            .collect();
        if apps.len() != 1 || !apps[0].join("Contents").join("Info.plist").is_file() {
            return Err(Error::new(ErrorKind::InvalidData, "Das Update enthält keine gültige App"));
        }
        let new_app = apps.remove(0);
        let backup = staging.join("previous.app");
        std::fs::rename(bundle, &backup)?;
        if let Err(e) = std::fs::rename(&new_app, bundle) {
            let _ = std::fs::rename(&backup, bundle);
            return Err(e);
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Result of an update check, sent to the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub available: bool,
    pub version: Option<String>,
    pub notes: Option<String>,
    pub date: Option<String>,
    /// `app`, `appimage`, `nsis`, `portable` or `manual`.
    pub mode: &'static str,
    /// Why only a manual update is possible.
    pub reason: Option<&'static str>,
    pub release_url: &'static str,
}

// ---- Tauri glue -------------------------------------------------------------

use crate::error::{AppError, AppResult};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::{Update, UpdaterExt};

/// The last update found by `update_check`, installed by `update_install`.
#[derive(Default)]
pub struct UpdateState {
    pending: Mutex<Option<Update>>,
    busy: AtomicBool,
}

fn updater(app: &AppHandle, kind: &InstallKind) -> AppResult<tauri_plugin_updater::Updater> {
    use std::time::Duration;
    // Connect/read timeouts instead of a total timeout, which would also cap the download.
    #[allow(unused_mut)]
    let mut builder = app
        .updater_builder()
        .target(kind.target())
        .configure_client(|c| c.connect_timeout(Duration::from_secs(20)).read_timeout(Duration::from_secs(60)));
    // Local end-to-end tests: debug builds may point at a test server.
    #[cfg(debug_assertions)]
    if let Ok(url) = std::env::var("TP_UPDATE_ENDPOINT") {
        let url = url.parse().map_err(|e| AppError::new(format!("TP_UPDATE_ENDPOINT: {e}")))?;
        builder = builder
            .endpoints(vec![url])
            .map_err(|e| AppError::new(e.to_string()))?
            .configure_client(|c| {
                c.connect_timeout(Duration::from_secs(20))
                    .read_timeout(Duration::from_secs(60))
                    .danger_accept_invalid_certs(true)
            });
    }
    builder.build().map_err(|e| AppError::new(format!("Updater: {e}")))
}

fn check_error(e: tauri_plugin_updater::Error) -> AppError {
    AppError::with_code(format!("Update-Prüfung fehlgeschlagen: {e}"), "UPDATE_CHECK_FAILED")
}

pub async fn check(app: &AppHandle, state: &UpdateState) -> AppResult<UpdateInfo> {
    let kind = detect();
    let current_version = app.package_info().version.to_string();
    let update = updater(app, &kind)?.check().await.map_err(check_error)?;
    let info = UpdateInfo {
        current_version,
        available: update.is_some(),
        version: update.as_ref().map(|u| u.version.clone()),
        notes: update.as_ref().and_then(|u| u.body.clone()),
        date: update.as_ref().and_then(|u| u.date).map(|d| d.to_string()),
        mode: kind.mode(),
        reason: match kind {
            InstallKind::Manual(r) => Some(r),
            _ => None,
        },
        release_url: RELEASES_URL,
    };
    *state.pending.lock().unwrap_or_else(|e| e.into_inner()) = update;
    Ok(info)
}

/// Clears the busy flag when the install attempt ends without exiting the app.
struct BusyGuard<'a>(&'a AtomicBool);
impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

pub async fn install(app: &AppHandle, state: &UpdateState) -> AppResult<()> {
    if state.busy.swap(true, Ordering::SeqCst) {
        return Err(AppError::new("Das Update läuft bereits."));
    }
    let _busy = BusyGuard(&state.busy);
    let kind = detect();
    if let InstallKind::Manual(reason) = kind {
        return Err(AppError::with_code(reason, "UPDATE_MANUAL"));
    }
    let update = state
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| AppError::new("Kein Update gefunden. Bitte erneut prüfen."))?;
    if update.target != kind.target() {
        return Err(AppError::new(
            "Die Installation hat sich geändert. Bitte erneut nach Updates suchen.",
        ));
    }

    // Download (the plugin verifies the signature against the embedded public key).
    let progress_app = app.clone();
    let mut downloaded: u64 = 0;
    let mut last_emit: u64 = 0;
    let bytes = update
        .download(
            move |chunk, total| {
                downloaded += chunk as u64;
                if downloaded - last_emit >= 256 * 1024 || Some(downloaded) == total {
                    last_emit = downloaded;
                    let _ = progress_app.emit("update:progress", serde_json::json!({ "downloaded": downloaded, "total": total }));
                }
            },
            || {},
        )
        .await
        .map_err(|e| AppError::with_code(format!("Download fehlgeschlagen: {e}"), "UPDATE_DOWNLOAD_FAILED"))?;
    let _ = app.emit("update:installing", serde_json::json!({}));

    match kind {
        InstallKind::Portable(exe) => {
            let swap_exe = exe.clone();
            tauri::async_runtime::spawn_blocking(move || replace_executable(&swap_exe, &bytes))
                .await
                .map_err(|e| AppError::new(e.to_string()))?
                .map_err(|e| AppError::with_code(format!("Installation fehlgeschlagen: {e}"), "UPDATE_INSTALL_FAILED"))?;
            // Release the single-instance lock first, or the new process would hand over
            // to this one and quit. Sessions and vaults are only closed once it runs.
            #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
            tauri_plugin_single_instance::destroy(app);
            if let Err(e) = std::process::Command::new(&exe).spawn() {
                // The new exe is in place; this instance keeps running unchanged.
                return Err(AppError::new(format!("Update installiert. TerminalPlus bitte neu starten ({e}).")));
            }
            crate::app::prepare_exit(app);
            app.exit(0);
        }
        InstallKind::MacApp(bundle) => {
            tauri::async_runtime::spawn_blocking(move || install_mac_bundle(&bundle, &bytes))
                .await
                .map_err(|e| AppError::new(e.to_string()))?
                .map_err(|e| {
                    let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
                        " macOS erlaubt TerminalPlus nicht, die App zu ersetzen (Systemeinstellungen → Datenschutz & Sicherheit → App-Verwaltung). Bitte die neue Version manuell installieren."
                    } else {
                        ""
                    };
                    AppError::with_code(format!("Installation fehlgeschlagen: {e}.{hint}"), "UPDATE_INSTALL_FAILED")
                })?;
            crate::app::prepare_exit(app);
            app.request_restart();
        }
        _ => {
            // Linux: replaces the AppImage in place. Windows NSIS: starts the per-user
            // installer and exits the process right away (the OS ends sessions and frees
            // vault memory); if the start fails, the app keeps running unchanged.
            let install_update = update.clone();
            tauri::async_runtime::spawn_blocking(move || install_update.install(bytes))
                .await
                .map_err(|e| AppError::new(e.to_string()))?
                .map_err(|e| AppError::with_code(format!("Installation fehlgeschlagen: {e}"), "UPDATE_INSTALL_FAILED"))?;
            crate::app::prepare_exit(app);
            app.request_restart();
        }
    }
    Ok(())
}

/// Local end-to-end test hook (debug builds only): with `TP_UPDATE_AUTORUN=1` the app
/// checks and installs right after start, without the UI. Results go to stderr.
#[cfg(debug_assertions)]
pub fn debug_autorun(app: &AppHandle) {
    use tauri::Manager;
    if std::env::var_os("TP_UPDATE_AUTORUN").is_none() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<UpdateState>();
        match check(&app, &state).await {
            Ok(info) => {
                eprintln!("[update-autorun] {info:?}");
                if info.available {
                    if let Err(e) = install(&app, &state).await {
                        eprintln!("[update-autorun] install failed: {e}");
                    }
                }
            }
            Err(e) => eprintln!("[update-autorun] check failed: {e}"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yes(_: &Path) -> bool {
        true
    }
    fn no(_: &Path) -> bool {
        false
    }

    #[test]
    fn mac_bundle_detection() {
        let exe = Path::new("/Applications/TerminalPlus.app/Contents/MacOS/terminalplus");
        assert_eq!(mac_bundle_of(exe), Some(PathBuf::from("/Applications/TerminalPlus.app")));
        assert_eq!(mac_bundle_of(Path::new("/usr/local/bin/terminalplus")), None);
        assert_eq!(
            detect_macos(exe, yes),
            InstallKind::MacApp(PathBuf::from("/Applications/TerminalPlus.app"))
        );
        assert_eq!(detect_macos(exe, no), InstallKind::Manual(REASON_MAC_READONLY));
        // Parent writable but bundle not (e.g. owned by root): still manual.
        let only_parent = |p: &Path| p == Path::new("/Applications");
        assert_eq!(detect_macos(exe, only_parent), InstallKind::Manual(REASON_MAC_READONLY));
        let tl = Path::new("/private/var/folders/x/AppTranslocation/ABC/d/TerminalPlus.app/Contents/MacOS/terminalplus");
        assert_eq!(detect_macos(tl, yes), InstallKind::Manual(REASON_TRANSLOCATED));
        assert_eq!(
            detect_macos(Path::new("/tmp/terminalplus"), yes),
            InstallKind::Manual(REASON_UNSUPPORTED)
        );
    }

    #[test]
    fn linux_detection() {
        let dir = std::env::temp_dir().join(format!("tp-upd-linux-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("TerminalPlus.AppImage");
        std::fs::write(&img, b"x").unwrap();
        assert_eq!(detect_linux(Some(img.clone()), true, true, yes), InstallKind::AppImage);
        assert_eq!(
            detect_linux(Some(img.clone()), true, true, no),
            InstallKind::Manual(REASON_LINUX_READONLY)
        );
        assert_eq!(
            detect_linux(Some(img.clone()), true, false, yes),
            InstallKind::Manual(REASON_LINUX_ARCH)
        );
        assert_eq!(detect_linux(None, true, true, yes), InstallKind::Manual(REASON_LINUX_PACKAGE));
        assert_eq!(
            detect_linux(Some(dir.join("missing")), true, true, yes),
            InstallKind::Manual(REASON_LINUX_PACKAGE)
        );
        // A .deb/.rpm build with an inherited APPIMAGE variable must not use the plugin
        // (it would install the package with pkexec/sudo).
        assert_eq!(
            detect_linux(Some(img.clone()), false, true, yes),
            InstallKind::Manual(REASON_LINUX_PACKAGE)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn windows_detection() {
        let pf = vec![PathBuf::from("C:\\Program Files"), PathBuf::from("C:\\Program Files (x86)")];
        let exe_pf = Path::new("C:\\Program Files\\TerminalPlus\\terminalplus.exe");
        assert_eq!(detect_windows(exe_pf, &pf, yes, yes), InstallKind::Manual(REASON_WINDOWS_ADMIN));
        let exe_pf_case = Path::new("c:\\program files (x86)\\TerminalPlus\\terminalplus.exe");
        assert_eq!(detect_windows(exe_pf_case, &pf, yes, no), InstallKind::Manual(REASON_WINDOWS_ADMIN));
        // A sibling folder that only shares the prefix is not Program Files.
        let exe_like = Path::new("C:\\Program Files Tools\\terminalplus.exe");
        assert_eq!(
            detect_windows(exe_like, &pf, yes, no),
            InstallKind::Portable(exe_like.to_path_buf())
        );

        let exe_nsis = Path::new("C:\\Users\\a\\AppData\\Local\\TerminalPlus\\terminalplus.exe");
        let has_uninstaller = |p: &Path| p.to_string_lossy().ends_with("uninstall.exe");
        assert_eq!(detect_windows(exe_nsis, &pf, yes, has_uninstaller), InstallKind::Nsis);
        assert_eq!(
            detect_windows(exe_nsis, &pf, no, has_uninstaller),
            InstallKind::Manual(REASON_WINDOWS_READONLY)
        );

        // `canonicalize` on Windows yields verbatim paths; they must still match.
        let exe_verbatim = Path::new("\\\\?\\C:\\Program Files\\TerminalPlus\\terminalplus.exe");
        assert_eq!(
            detect_windows(exe_verbatim, &pf, yes, no),
            InstallKind::Manual(REASON_WINDOWS_ADMIN)
        );
        let pf_unc = vec![PathBuf::from("\\\\server\\apps")];
        let exe_unc = Path::new("\\\\?\\UNC\\server\\apps\\TerminalPlus\\terminalplus.exe");
        assert_eq!(detect_windows(exe_unc, &pf_unc, yes, no), InstallKind::Manual(REASON_WINDOWS_ADMIN));

        let exe_port = Path::new("D:\\Tools\\TerminalPlus_1.2.0_x64_portable.exe");
        assert_eq!(
            detect_windows(exe_port, &pf, yes, no),
            InstallKind::Portable(exe_port.to_path_buf())
        );
    }

    #[test]
    fn targets_per_kind() {
        assert_eq!(InstallKind::MacApp(PathBuf::new()).target(), "darwin-universal");
        assert_eq!(InstallKind::Nsis.target(), "windows-x86_64-nsis");
        assert_eq!(InstallKind::Portable(PathBuf::new()).target(), "windows-x86_64-portable");
        assert_eq!(InstallKind::AppImage.target(), "linux-x86_64");
        assert!(!InstallKind::Manual(REASON_UNSUPPORTED).is_auto());
    }

    #[test]
    fn replace_executable_swaps_and_keeps_old() {
        let dir = std::env::temp_dir().join(format!("tp-upd-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tp.exe");
        std::fs::write(&exe, b"MZold").unwrap();
        replace_executable(&exe, b"MZnew").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZnew");
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), b"MZold");
        assert!(!dir.join("tp.exe.new").exists());
        // Second update replaces a leftover .old.
        replace_executable(&exe, b"MZnewer").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZnewer");
        assert_eq!(std::fs::read(old_exe_path(&exe)).unwrap(), b"MZnew");
        // Non-PE data is refused and nothing changes.
        assert!(replace_executable(&exe, b"<html>").is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZnewer");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn app_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            // Raw name bytes: the builder itself refuses `..`, a hostile archive would not.
            let name = &mut header.as_gnu_mut().unwrap().name;
            name[..path.len()].copy_from_slice(path.as_bytes());
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn mac_bundle_swap() {
        let dir = std::env::temp_dir().join(format!("tp-upd-mac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bundle = dir.join("TerminalPlus.app");
        std::fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        std::fs::write(bundle.join("Contents/Info.plist"), b"old").unwrap();
        std::fs::write(bundle.join("Contents/MacOS/terminalplus"), b"old-bin").unwrap();
        std::fs::write(bundle.join("Contents/MacOS/stale"), b"x").unwrap();

        let good = app_archive(&[
            ("TerminalPlus.app/Contents/Info.plist", b"new"),
            ("TerminalPlus.app/Contents/MacOS/terminalplus", b"new-bin"),
        ]);
        install_mac_bundle(&bundle, &good).unwrap();
        assert_eq!(std::fs::read(bundle.join("Contents/Info.plist")).unwrap(), b"new");
        assert_eq!(std::fs::read(bundle.join("Contents/MacOS/terminalplus")).unwrap(), b"new-bin");
        assert!(!bundle.join("Contents/MacOS/stale").exists(), "old files must not survive");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(bundle.join("Contents/MacOS/terminalplus"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111, "binary stays executable");
        }
        // Only the bundle is left in the folder (staging and backup are gone).
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("TerminalPlus.app")]);

        // An archive without an app leaves the installed one untouched.
        let bad = app_archive(&[("readme.txt", b"hi")]);
        assert!(install_mac_bundle(&bundle, &bad).is_err());
        assert_eq!(std::fs::read(bundle.join("Contents/Info.plist")).unwrap(), b"new");
        assert!(install_mac_bundle(&bundle, b"not a gzip").is_err());
        assert_eq!(std::fs::read(bundle.join("Contents/Info.plist")).unwrap(), b"new");

        // Path traversal entries are refused.
        let evil = app_archive(&[("../escaped.txt", b"x"), ("TerminalPlus.app/Contents/Info.plist", b"evil")]);
        let _ = install_mac_bundle(&bundle, &evil);
        assert!(!dir.parent().unwrap().join("escaped.txt").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // A read-only parent is an error (no prompt), and the app stays as it was.
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let before = std::fs::read(bundle.join("Contents/Info.plist")).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let err = install_mac_bundle(&bundle, &good).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(std::fs::read(bundle.join("Contents/Info.plist")).unwrap(), before);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn writable_checks_real_paths() {
        let dir = std::env::temp_dir().join(format!("tp-upd-w-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(writable(&dir));
        assert!(!writable(&dir.join("missing").join("deeper")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            // root ignores mode bits; only assert for normal users.
            if unsafe { libc::geteuid() } != 0 {
                assert!(!writable(&dir));
            }
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
