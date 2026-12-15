//! Application bootstrap: state, menu, window behaviour.

use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::menu::{Menu, MenuBuilder, MenuItem, PredefinedMenuItem, SubmenuBuilder};
use tauri::{AppHandle, Emitter, Manager, RunEvent, Runtime, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

use crate::commands::{self, AppState};
use crate::forwards::ForwardManager;
use crate::oslock;
use crate::prompt::{PendingPrompts, SharedPrompter, TauriPrompter};
use crate::secrets::{KeyringSource, SecretBox};
use crate::sessions::SessionManager;
use crate::sftp::SftpManager;
use crate::ssh::Connector;
use crate::store::Store;
use crate::vault::{KeyringPasswordStore, LockReason, PollOutcome, VaultEntry, VaultManager};

/// How often unlocked vault files are checked for changes made elsewhere (synced copies).
const VAULT_POLL_INTERVAL: Duration = Duration::from_secs(3);
/// How often the idle auto-lock is checked.
const VAULT_IDLE_INTERVAL: Duration = Duration::from_secs(15);

/// Packaged macOS/Linux apps start with a minimal environment; recover the
/// login shell's PATH and SSH_AUTH_SOCK so local shells and agent auth work.
#[cfg(unix)]
fn load_login_env() {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into());
    use std::io::Read;
    // Started from a terminal: the environment is already complete.
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        return;
    }
    let Ok(mut child) = std::process::Command::new(&shell)
        .args(["-ilc", "printf '__TP__%s__TP__%s__TP__' \"$PATH\" \"$SSH_AUTH_SOCK\""])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };
    // A slow or hanging rc file must not keep the app from starting.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    {
        let text = stdout;
        let parts: Vec<&str> = text.split("__TP__").collect();
        if parts.len() >= 4 {
            if !parts[1].is_empty() {
                std::env::set_var("PATH", parts[1]);
            }
            if !parts[2].is_empty() && std::env::var_os("SSH_AUTH_SOCK").is_none() {
                std::env::set_var("SSH_AUTH_SOCK", parts[2]);
            }
        }
    }
}

struct Shortcut(&'static str, &'static str, &'static str); // id, label, accelerator(mac|other)

fn item<R: Runtime>(app: &AppHandle<R>, id: &str, label: &str, mac: &str, other: &str) -> tauri::Result<MenuItem<R>> {
    let accel = if cfg!(target_os = "macos") { mac } else { other };
    MenuItem::with_id(app, id, label, true, if accel.is_empty() { None } else { Some(accel) })
}

fn build_menu<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<Menu<R>> {
    let mac = cfg!(target_os = "macos");
    let i = |id: &str, label: &str, m: &str, o: &str| item(app, id, label, m, o);

    let file = SubmenuBuilder::new(app, "Ablage")
        .item(&i("new-local", "Neues lokales Terminal", "Cmd+T", "Ctrl+Shift+T")?)
        .item(&i("new-host", "Neuer Host …", "Cmd+N", "Ctrl+Shift+N")?)
        .item(&i("quick-connect", "Schnellverbindung …", "Cmd+K", "Ctrl+Shift+K")?)
        .item(&i("palette", "Befehlspalette …", "Cmd+Shift+P", "Ctrl+Shift+P")?)
        .separator()
        .item(&i("import-ssh-config", "Hosts aus ~/.ssh/config importieren …", "", "")?)
        .separator()
        .item(&i("close-tab", "Tab schließen", "Cmd+W", "Ctrl+Shift+W")?);
    let file = if mac {
        file
    } else {
        file.separator()
            .item(&i("settings", "Einstellungen …", "", "Ctrl+,")?)
            .separator()
            .item(&PredefinedMenuItem::quit(app, Some("Beenden"))?)
    };

    let mut edit = SubmenuBuilder::new(app, "Bearbeiten");
    if mac {
        // Native items so ⌘C/⌘V work in inputs and in the terminal (xterm handles copy/paste events).
        edit = edit
            .item(&PredefinedMenuItem::undo(app, Some("Widerrufen"))?)
            .item(&PredefinedMenuItem::redo(app, Some("Wiederholen"))?)
            .separator()
            .item(&PredefinedMenuItem::cut(app, Some("Ausschneiden"))?)
            .item(&PredefinedMenuItem::copy(app, Some("Kopieren"))?)
            .item(&PredefinedMenuItem::paste(app, Some("Einsetzen"))?)
            .item(&PredefinedMenuItem::select_all(app, Some("Alles auswählen"))?);
    } else {
        // Ctrl+C/V/A must reach the shell; the terminal uses Ctrl+Shift+C/V/A.
        edit = edit
            .item(&i("copy", "Kopieren", "", "Ctrl+Shift+C")?)
            .item(&i("paste", "Einsetzen", "", "Ctrl+Shift+V")?)
            .item(&i("select-all", "Alles auswählen", "", "Ctrl+Shift+A")?);
    }
    let edit = edit.separator().item(&i("find", "Suchen …", "Cmd+F", "Ctrl+Shift+F")?).item(&i(
        "clear",
        "Terminal leeren",
        "Cmd+Shift+K",
        "Ctrl+Shift+L",
    )?);

    let terminal = SubmenuBuilder::new(app, "Terminal")
        .item(&i("split-vertical", "Vertikal teilen", "Cmd+D", "Ctrl+Shift+D")?)
        .item(&i("split-horizontal", "Horizontal teilen", "Cmd+Shift+D", "Ctrl+Shift+E")?)
        .item(&i("split-host", "Daneben mit anderem Host …", "Cmd+Alt+Shift+D", "Ctrl+Shift+H")?)
        .item(&i("close-pane", "Bereich schließen", "Cmd+Shift+W", "Ctrl+Shift+X")?)
        .item(&i("next-pane", "Nächster Bereich", "Cmd+]", "Ctrl+Shift+]")?)
        .item(&i("prev-pane", "Vorheriger Bereich", "Cmd+[", "Ctrl+Shift+[")?)
        .separator()
        .item(&i("broadcast", "Eingabe an alle Bereiche senden", "Cmd+Alt+I", "Ctrl+Shift+I")?)
        .item(&i("snippet-picker", "Snippet einfügen …", "Cmd+Shift+S", "Ctrl+Shift+S")?)
        .item(&i(
            "sftp-current",
            "SFTP für aktuelle Verbindung öffnen",
            "Cmd+Shift+O",
            "Ctrl+Shift+O",
        )?)
        .separator()
        .item(&i("font-up", "Schrift vergrößern", "Cmd+=", "Ctrl+=")?)
        .item(&i("font-down", "Schrift verkleinern", "Cmd+-", "Ctrl+-")?)
        .item(&i("font-reset", "Schriftgröße zurücksetzen", "Cmd+0", "Ctrl+0")?)
        .build()?;

    let nav: [Shortcut; 7] = [
        Shortcut("nav:hosts", "Hosts", "1"),
        Shortcut("nav:keychain", "Schlüsselbund", "2"),
        Shortcut("nav:forwards", "Port-Forwarding", "3"),
        Shortcut("nav:snippets", "Snippets", "4"),
        Shortcut("nav:knownhosts", "Bekannte Hosts", "5"),
        Shortcut("nav:history", "Verlauf", "6"),
        Shortcut("nav:sftp", "SFTP", "7"),
    ];
    let mut view = SubmenuBuilder::new(app, "Darstellung");
    for Shortcut(id, label, n) in nav {
        view = view.item(&item(app, id, label, &format!("Cmd+{n}"), &format!("Alt+{n}"))?);
    }
    let view = view
        .separator()
        .item(&i("toggle-sidebar", "Seitenleiste ein/aus", "Cmd+B", "Ctrl+Shift+B")?)
        .separator()
        .item(&i("next-tab", "Nächster Tab", "Cmd+Shift+]", "Ctrl+Tab")?)
        .item(&i("prev-tab", "Vorheriger Tab", "Cmd+Shift+[", "Ctrl+Shift+Tab")?)
        .build()?;

    let mut menu = MenuBuilder::new(app);
    if mac {
        let app_menu = SubmenuBuilder::new(app, "TerminalPlus")
            .item(&PredefinedMenuItem::about(app, Some("Über TerminalPlus"), None)?)
            .separator()
            .item(&i("settings", "Einstellungen …", "Cmd+,", "")?)
            .separator()
            .item(&PredefinedMenuItem::services(app, Some("Dienste"))?)
            .separator()
            .item(&PredefinedMenuItem::hide(app, Some("TerminalPlus ausblenden"))?)
            .item(&PredefinedMenuItem::hide_others(app, Some("Andere ausblenden"))?)
            .item(&PredefinedMenuItem::show_all(app, Some("Alle einblenden"))?)
            .separator()
            .item(&PredefinedMenuItem::quit(app, Some("TerminalPlus beenden"))?)
            .build()?;
        menu = menu.item(&app_menu);
    }
    let window = SubmenuBuilder::new(app, "Fenster")
        .item(&PredefinedMenuItem::minimize(app, Some("Minimieren"))?)
        .item(&PredefinedMenuItem::maximize(app, Some("Zoomen"))?)
        .item(&PredefinedMenuItem::fullscreen(app, Some("Vollbild"))?)
        .build()?;
    menu.item(&file.build()?)
        .item(&edit.build()?)
        .item(&terminal)
        .item(&view)
        .item(&window)
        .build()
}

/// Background workers for shared vaults: file polling (`vault:changed`, `vault:error`)
/// and the idle auto-lock (`vault:locked`). Plain threads: they do blocking file IO.
fn spawn_vault_workers(app: AppHandle, vaults: Arc<VaultManager>, store: Arc<Store>) {
    let poll_app = app.clone();
    let poll_vaults = vaults.clone();
    std::thread::spawn(move || {
        // Last error per vault, so a persistent problem is reported once.
        let mut last_error: HashMap<String, String> = HashMap::new();
        loop {
            std::thread::sleep(VAULT_POLL_INTERVAL);
            for id in poll_vaults.unlocked_ids() {
                match poll_vaults.poll_file(&id) {
                    Ok(outcome) => {
                        last_error.remove(&id);
                        match outcome {
                            PollOutcome::Unchanged => {}
                            PollOutcome::Changed => {
                                let _ = poll_app.emit("vault:changed", json!({ "id": id }));
                            }
                            PollOutcome::Locked(locked) => commands::emit_locked(&poll_app, vec![locked]),
                        }
                    }
                    Err(e) => {
                        if last_error.insert(id.clone(), e.message.clone()).as_deref() != Some(e.message.as_str()) {
                            let _ = poll_app.emit("vault:error", json!({ "id": id, "message": e.message }));
                        }
                    }
                }
            }
        }
    });

    std::thread::spawn(move || loop {
        std::thread::sleep(VAULT_IDLE_INTERVAL);
        let minutes = u32::try_from(store.settings()["vaultAutoLockMinutes"].as_u64().unwrap_or(15)).unwrap_or(u32::MAX);
        commands::emit_locked(&app, vaults.lock_idle(minutes));
    });
}

/// Quit bookkeeping shared by the window close handler and the app exit handler.
#[derive(Default)]
struct QuitState {
    /// Cleanup has started; the next exit request may go through.
    confirmed: AtomicBool,
    /// The "end sessions?" dialog is open; don't stack a second one.
    asking: AtomicBool,
}

/// Brings the main window to the front (second app instance was started).
fn focus_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// Starts a quit request from the window close button, Cmd+Q, the menu or `app.exit`.
/// Asks for confirmation when sessions are active and `confirmClose` is set.
fn begin_quit(app: &AppHandle) {
    let st = app.state::<AppState>();
    let quit = app.state::<QuitState>();
    if quit.asking.swap(true, Ordering::SeqCst) {
        return;
    }
    let active = st.sessions.count();
    let confirm = st.store.settings()["confirmClose"].as_bool().unwrap_or(true);
    if active > 0 && confirm {
        let h = app.clone();
        app.dialog()
            .message(format!(
                "{active} aktive Sitzung(en) beenden?\n\nAlle offenen Terminals und SSH-Verbindungen werden geschlossen."
            ))
            .title("TerminalPlus beenden")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom("Beenden".into(), "Abbrechen".into()))
            .show(move |ok| {
                if ok {
                    finish_quit(&h);
                } else {
                    h.state::<QuitState>().asking.store(false, Ordering::SeqCst);
                }
            });
    } else {
        finish_quit(app);
    }
}

/// Synchronous part of every exit (quit, update restart): marks the quit as confirmed,
/// locks all vaults (zeroizing their keys), cancels prompts and stops terminals.
pub(crate) fn prepare_exit(app: &AppHandle) {
    app.state::<QuitState>().confirmed.store(true, Ordering::SeqCst);
    let st = app.state::<AppState>();
    commands::emit_locked(app, st.vaults.lock_all(LockReason::Quit));
    st.pending.cancel_all();
    st.sessions.close_all();
}

/// Stops terminals synchronously, closes SFTP and forwards asynchronously (never
/// blocking the event loop), then exits. A timeout guarantees the exit happens.
fn finish_quit(app: &AppHandle) {
    prepare_exit(app);
    let st = app.state::<AppState>();
    let (sftp, fw) = (st.sftp.clone(), st.forwards.clone());
    let h = app.clone();
    tauri::async_runtime::spawn(async move {
        let cleanup = async {
            sftp.close_all().await;
            fw.stop_all().await;
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), cleanup).await;
        h.exit(0);
    });
}

pub fn run() {
    #[cfg(unix)]
    load_login_env();

    let mut builder = tauri::Builder::default();
    // Registered first: a second launch hands over to this instance and exits.
    #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| focus_main_window(app)));
    }
    let app = builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            app.manage(QuitState::default());
            app.manage(crate::update::UpdateState::default());
            // Leftover of a portable self-update.
            crate::update::cleanup_old_exe();
            #[cfg(debug_assertions)]
            crate::update::debug_autorun(app.handle());
            let handle = app.handle().clone();
            let data_dir = app.path().app_data_dir()?;
            let store = Arc::new(Store::open(
                Some(data_dir.join("terminalplus.json")),
                SecretBox::new(Box::new(KeyringSource)),
            ));
            let pending = PendingPrompts::default();
            let prompter: SharedPrompter = Arc::new(TauriPrompter {
                app: handle.clone(),
                pending: pending.clone(),
            });
            // The registry of shared vaults lives in the local settings (key `vaults`).
            let registry: Vec<VaultEntry> = serde_json::from_value(store.settings()["vaults"].clone()).unwrap_or_default();
            let registry_store = store.clone();
            let vaults = Arc::new(
                VaultManager::new(
                    registry,
                    Box::new(KeyringPasswordStore),
                    Box::new(move |entries| {
                        if let Ok(list) = serde_json::to_value(entries) {
                            let _ = registry_store.set_settings(json!({ "vaults": list }));
                        }
                    }),
                )
                .with_backup_dir(data_dir.join("vault-backups")),
            );
            // Earlier versions could remember master passwords in the OS keychain: delete them.
            // Off the main thread, as the keychain may ask for permission.
            {
                let vaults = vaults.clone();
                std::thread::spawn(move || vaults.purge_remembered_passwords());
            }
            let connector = Arc::new(Connector::with_vaults(store.clone(), prompter, vaults.clone()));
            let emit_handle = handle.clone();
            let emit: crate::EmitFn = Arc::new(move |name: &str, payload: serde_json::Value| {
                let _ = emit_handle.emit(name, payload);
            });
            app.manage(AppState {
                sessions: Arc::new(SessionManager::new(store.clone(), connector.clone())),
                sftp: Arc::new(SftpManager::new(connector.clone(), emit.clone())),
                forwards: Arc::new(ForwardManager::new(store.clone(), connector.clone(), emit)),
                store: store.clone(),
                connector,
                vaults: vaults.clone(),
                pending,
                ready_once: std::sync::Once::new(),
            });

            // Auto-lock on OS screen lock (Win+L, macOS screen lock, Linux session lock).
            let screen_vaults = vaults.clone();
            let screen_store = store.clone();
            let screen_app = handle.clone();
            oslock::spawn_monitor(move || {
                if screen_store.settings()["vaultLockOnScreenLock"].as_bool().unwrap_or(true) {
                    commands::emit_locked(&screen_app, screen_vaults.lock_all(LockReason::Screen));
                }
            });
            spawn_vault_workers(handle.clone(), vaults, store);

            let menu = build_menu(&handle)?;
            app.set_menu(menu)?;
            app.on_menu_event(|app, event| {
                let _ = app.emit("menu:action", event.id().0.clone());
            });

            if let Some(win) = app.get_webview_window("main") {
                let app_handle = handle.clone();
                win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        // Closing always goes through the quit flow (dialog + cleanup + exit).
                        api.prevent_close();
                        if !app_handle.state::<QuitState>().confirmed.load(Ordering::SeqCst) {
                            begin_quit(&app_handle);
                        }
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::store_snapshot,
            commands::store_list,
            commands::store_upsert,
            commands::store_remove,
            commands::store_clear_history,
            commands::settings_get,
            commands::settings_set,
            commands::session_local,
            commands::session_ssh,
            commands::session_write,
            commands::session_resize,
            commands::session_close,
            commands::sftp_open,
            commands::sftp_list,
            commands::sftp_mkdir,
            commands::sftp_rename,
            commands::sftp_remove,
            commands::sftp_chmod,
            commands::sftp_read_text,
            commands::sftp_write_text,
            commands::sftp_download,
            commands::sftp_upload,
            commands::sftp_close,
            commands::local_home,
            commands::local_list,
            commands::local_mkdir,
            commands::local_rename,
            commands::local_trash,
            commands::local_reveal,
            commands::local_open,
            commands::forward_start,
            commands::forward_stop,
            commands::forward_status,
            commands::vault_list,
            commands::vault_create,
            commands::vault_add_existing,
            commands::vault_unlock,
            commands::vault_lock,
            commands::vault_lock_all,
            commands::vault_forget,
            commands::vault_snapshot,
            commands::vault_upsert,
            commands::vault_remove,
            commands::vault_rename,
            commands::vault_change_credentials,
            commands::vault_copy_from_local,
            commands::vault_generate_keyfile,
            commands::vault_touch,
            commands::vault_unlock_yubikey,
            commands::vault_unlock_certificate,
            commands::vault_unlock_smartcard,
            commands::vault_add_slot_password,
            commands::vault_add_slot_yubikey,
            commands::vault_add_slot_certificate,
            commands::vault_add_slot_smartcard,
            commands::vault_remove_slot,
            commands::vault_renew_key,
            commands::yubikey_list,
            commands::smartcard_list,
            commands::cert_inspect,
            commands::keys_generate,
            commands::keys_import,
            commands::keys_import_file,
            commands::keys_export_private,
            commands::keys_install_on_host,
            commands::knownhosts_import_system,
            commands::knownhosts_clear,
            commands::sshconfig_preview,
            commands::sshconfig_import,
            commands::dialog_open_files,
            commands::dialog_save_file,
            commands::dialog_choose_dir,
            commands::clipboard_read,
            commands::clipboard_write,
            commands::app_info,
            commands::open_external,
            commands::app_ready,
            commands::update_check,
            commands::update_install,
            commands::prompt_reply,
            commands::selftest_report,
        ])
        .build(tauri::generate_context!())
        .expect("error while building TerminalPlus");

    app.run(|app, event| {
        if let RunEvent::ExitRequested { api, code, .. } = event {
            // Already confirmed (our own app.exit after cleanup) or a restart after an
            // update (which cannot be prevented anyway): let it through.
            if code == Some(tauri::RESTART_EXIT_CODE) || app.state::<QuitState>().confirmed.load(Ordering::SeqCst) {
                return;
            }
            api.prevent_exit();
            begin_quit(app);
        }
    });
}
