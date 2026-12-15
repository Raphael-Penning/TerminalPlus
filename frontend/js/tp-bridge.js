'use strict';
/* global window */
// Implements the `window.tp` API used by the UI on top of Tauri's IPC.
// Terminal output arrives through one tauri Channel per session (ordered,
// raw bytes as base64), everything else through commands and global events.
(function () {
  const T = window.__TAURI__;
  const { invoke, Channel } = T.core;
  const { listen } = T.event;

  async function call(cmd, args) {
    try {
      return await invoke(cmd, args || {});
    } catch (e) {
      const err = new Error(e && e.message ? e.message : String(e));
      if (e && e.code) err.code = e.code;
      throw err;
    }
  }

  function on(event, fn) {
    let un = null;
    let cancelled = false;
    listen(event, (e) => fn(e.payload)).then((u) => { if (cancelled) u(); else un = u; });
    return () => { cancelled = true; if (un) un(); };
  }

  // ---- session events -------------------------------------------------------
  const dataHandlers = new Set();
  const exitHandlers = new Set();
  const statusHandlers = new Set();
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function dispatch(id, msg) {
    if (msg.kind === 'data') { const bytes = b64ToBytes(msg.data); for (const fn of dataHandlers) fn(id, bytes); }
    else if (msg.kind === 'status') { for (const fn of statusHandlers) fn(id, msg.status, msg.detail || null); }
    else if (msg.kind === 'exit') { for (const fn of exitHandlers) fn(id, msg.code); }
  }
  // Creates a channel that buffers messages until the session id is known.
  function sessionChannel() {
    const ch = new Channel();
    let id = null;
    const early = [];
    ch.onmessage = (msg) => { if (id === null) early.push(msg); else dispatch(id, msg); };
    return {
      ch,
      bind(sid) { id = sid; for (const m of early.splice(0)) dispatch(id, m); },
    };
  }

  // Adds vaultId only when given, so local calls keep their exact argument objects.
  function withVault(args, vaultId) {
    if (vaultId) args.vaultId = vaultId;
    return args;
  }

  const platform = (navigator.userAgent.includes('Mac') ? 'macos' : navigator.userAgent.includes('Windows') ? 'windows' : 'linux');

  window.tp = {
    platform,
    store: {
      snapshot: () => call('store_snapshot'),
      list: (collection) => call('store_list', { collection }),
      upsert: (collection, item) => call('store_upsert', { collection, item }),
      remove: (collection, id) => call('store_remove', { collection, id }),
      clearHistory: () => call('store_clear_history'),
    },
    settings: {
      get: () => call('settings_get'),
      set: (patch) => call('settings_set', { patch }),
    },
    session: {
      local: async (opts = {}) => {
        const s = sessionChannel();
        const r = await call('session_local', { cols: opts.cols || 80, rows: opts.rows || 24, cwd: opts.cwd || null, onEvent: s.ch });
        s.bind(r.id);
        return r;
      },
      ssh: async (opts) => {
        const s = sessionChannel();
        const r = await call('session_ssh', { target: opts.target, cols: opts.cols || 80, rows: opts.rows || 24, onEvent: s.ch });
        s.bind(r.id);
        return r;
      },
      write: (id, data) => { call('session_write', { id, data }).catch(() => {}); },
      resize: (id, cols, rows) => { call('session_resize', { id, cols, rows }).catch(() => {}); },
      close: (id) => { call('session_close', { id }).catch(() => {}); },
      onData: (fn) => { dataHandlers.add(fn); return () => dataHandlers.delete(fn); },
      onExit: (fn) => { exitHandlers.add(fn); return () => exitHandlers.delete(fn); },
      onStatus: (fn) => { statusHandlers.add(fn); return () => statusHandlers.delete(fn); },
    },
    sftp: {
      open: (target) => call('sftp_open', { target }),
      list: (id, dir) => call('sftp_list', { id, dir }),
      mkdir: (id, path) => call('sftp_mkdir', { id, path }),
      rename: (id, from, to) => call('sftp_rename', { id, from, to }),
      remove: (id, path, isDir) => call('sftp_remove', { id, path, isDir: !!isDir }),
      chmod: (id, path, mode) => call('sftp_chmod', { id, path, mode }),
      readText: (id, path) => call('sftp_read_text', { id, path }),
      writeText: (id, path, text) => call('sftp_write_text', { id, path, text }),
      download: (id, remote, localDir, isDir) => call('sftp_download', { id, remote, localDir, isDir: !!isDir }),
      upload: (id, localPath, remoteDir) => call('sftp_upload', { id, localPath, remoteDir }),
      close: (id) => call('sftp_close', { id }),
      onTransfer: (fn) => on('sftp:transfer', fn),
      onClosed: (fn) => on('sftp:closed', fn),
    },
    local: {
      home: () => call('local_home'),
      list: (dir) => call('local_list', { dir }),
      mkdir: (dir) => call('local_mkdir', { dir }),
      rename: (from, to) => call('local_rename', { from, to }),
      trash: (path) => call('local_trash', { path }),
      reveal: (path) => call('local_reveal', { path }),
      open: (path) => call('local_open', { path }),
      // File objects from DOM drops carry no path in a webview.
      pathForFile: () => null,
    },
    forward: {
      // vaultId is only sent for forwards that live in a shared vault.
      start: (id, vaultId) => call('forward_start', vaultId ? { id, vaultId } : { id }),
      stop: (id, vaultId) => call('forward_stop', vaultId ? { id, vaultId } : { id }),
      status: () => call('forward_status'),
      onStatus: (fn) => on('forward:status', fn),
      onError: (fn) => on('forward:error', (p) => fn(p.id, p.error)),
    },
    keys: {
      generate: (opts, vaultId) => call('keys_generate', withVault({ opts }, vaultId)),
      import: (opts, vaultId) => call('keys_import', withVault({ opts }, vaultId)),
      // Only reads the file; the caller saves the result with keys.import (vault-aware).
      importFile: () => call('keys_import_file'),
      exportPrivate: (id, vaultId) => call('keys_export_private', withVault({ id }, vaultId)),
      installOnHost: (keyId, hostId, vaultId) => call('keys_install_on_host', withVault({ keyId, hostId }, vaultId)),
    },
    // Shared vaults (.tpvault files). Items live in the vault, the Rust side owns the crypto.
    vault: {
      list: () => call('vault_list'),
      create: (opts) => call('vault_create', { path: opts.path, name: opts.name, password: opts.password, keyfilePath: opts.keyfilePath || null, remember: !!opts.remember }),
      addExisting: (path) => call('vault_add_existing', { path }),
      unlock: (opts) => call('vault_unlock', { id: opts.id, password: opts.password ?? null, keyfilePath: opts.keyfilePath || null, remember: opts.remember == null ? null : !!opts.remember }),
      lock: (id) => call('vault_lock', { id }),
      lockAll: () => call('vault_lock_all'),
      forget: (id) => call('vault_forget', { id }),
      snapshot: (id) => call('vault_snapshot', { id }),
      upsert: (id, collection, item) => call('vault_upsert', { id, collection, item }),
      remove: (id, collection, itemId) => call('vault_remove', { id, collection, itemId }),
      rename: (id, name) => call('vault_rename', { id, name }),
      changeCredentials: (id, password, keyfilePath) => call('vault_change_credentials', { id, password, keyfilePath: keyfilePath || null }),
      copyFromLocal: (id, collection, itemId) => call('vault_copy_from_local', { id, collection, itemId }),
      generateKeyfile: (path) => call('vault_generate_keyfile', { path }),
      touch: () => call('vault_touch'),
      saveFileDialog: (defaultName, filters) => call('dialog_save_file', { defaultName, filters: filters || null }),
      onChanged: (fn) => on('vault:changed', (p) => fn(p)),
      onLocked: (fn) => on('vault:locked', (p) => fn(p)),
      onError: (fn) => on('vault:error', (p) => fn(p)),
      // Key slots (password, YubiKey, certificate file, smartcard).
      unlockYubiKey: (opts) => call('vault_unlock_yubikey', { id: opts.id, password: opts.password || null }),
      unlockCertificate: (opts) => call('vault_unlock_certificate', { id: opts.id, keyPath: opts.keyPath, keyPassword: opts.keyPassword || null, password: opts.password || null, trustNew: !!opts.trustNew }),
      unlockSmartcard: (opts) => call('vault_unlock_smartcard', { id: opts.id, pin: opts.pin, password: opts.password || null, trustNew: !!opts.trustNew }),
      addPasswordSlot: (opts) => call('vault_add_slot_password', { id: opts.id, label: opts.label || '', password: opts.password, keyfilePath: opts.keyfilePath || null }),
      addYubiKeySlot: (opts) => call('vault_add_slot_yubikey', { id: opts.id, label: opts.label || '', serial: opts.serial, slot: opts.slot, password: opts.password || null }),
      addCertificateSlot: (opts) => call('vault_add_slot_certificate', { id: opts.id, label: opts.label || '', certPath: opts.certPath, password: opts.password || null }),
      addSmartcardSlot: (opts) => call('vault_add_slot_smartcard', { id: opts.id, label: opts.label || '', fingerprint: opts.fingerprint, pin: opts.pin, password: opts.password || null }),
      removeSlot: (id, slotId) => call('vault_remove_slot', { id, slotId }),
      renewKey: (id) => call('vault_renew_key', { id }),
      yubikeys: () => call('yubikey_list'),
      smartcards: () => call('smartcard_list'),
      inspectCertificate: (path) => call('cert_inspect', { path }),
      onTouch: (fn) => on('vault:touch', (p) => fn(p)),
    },
    knownHosts: {
      importSystem: () => call('knownhosts_import_system'),
      clear: () => call('knownhosts_clear'),
    },
    sshConfig: {
      preview: (useDialog) => call('sshconfig_preview', { useDialog: !!useDialog }),
      import: (entries) => call('sshconfig_import', { entries }),
    },
    dialog: {
      openFiles: (opts = {}) => call('dialog_open_files', { dirs: !!opts.dirs }),
      chooseDir: () => call('dialog_choose_dir'),
    },
    clipboard: {
      read: () => call('clipboard_read'),
      write: (text) => call('clipboard_write', { text: String(text) }),
    },
    app: {
      info: () => call('app_info'),
      openExternal: (url) => call('open_external', { url }),
      ready: () => call('app_ready'),
      selftestReport: (result) => call('selftest_report', { result }),
    },
    update: {
      check: () => call('update_check'),
      install: () => call('update_install'),
      onProgress: (fn) => on('update:progress', fn),
      onInstalling: (fn) => on('update:installing', fn),
    },
    onPrompt: (fn) => on('prompt:request', fn),
    replyPrompt: (reqId, value) => { call('prompt_reply', { reqId, value: value ?? null }).catch(() => {}); },
    onMenu: (fn) => on('menu:action', fn),
    // Native file drops (macOS/Linux): real file paths plus the drop position in CSS pixels.
    onFileDrop: (fn) => on('tauri://drag-drop', (p) => {
      if (!p || !Array.isArray(p.paths) || !p.paths.length) return;
      const dpr = window.devicePixelRatio || 1;
      const pos = p.position || { x: 0, y: 0 };
      fn(p.paths, pos.x / dpr, pos.y / dpr);
    }),
  };
})();
