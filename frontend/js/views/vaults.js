'use strict';
// Shared vaults: encrypted .tpvault files in a synced folder (iCloud, Dropbox, Nextcloud, ...).
// Lists the known vaults, unlocks them and shows a detail view whose tabs reuse the editors
// of the local views through a data source (same shape as TP.localSource).
(function (TP) {
  const { h, icon, toast } = TP;

  const TABS = [
    { id: 'hosts', label: 'Hosts' },
    { id: 'keys', label: 'Schlüssel' },
    { id: 'identities', label: 'Identitäten' },
    { id: 'snippets', label: 'Snippets' },
    { id: 'forwards', label: 'Forwards' },
  ];
  const COLLECTIONS = ['hosts', 'groups', 'identities', 'keys', 'snippets', 'forwards'];
  const LOCK_REASONS = {
    manual: 'manuell gesperrt',
    idle: 'wegen Inaktivität',
    screen: 'Bildschirm gesperrt',
    quit: 'TerminalPlus wird beendet',
    external: 'Datei wurde mit anderen Zugangsdaten geändert – bitte neu entsperren',
  };
  const COLL_TITLE = { hosts: 'Host', keys: 'Schlüssel', identities: 'Identität', snippets: 'Snippet', forwards: 'Forward-Regel' };
  const LOCAL_LABEL = {
    hosts: (x) => x.label || x.address,
    keys: (x) => x.label,
    identities: (x) => x.label || x.username,
    snippets: (x) => x.name,
    forwards: (x) => x.label || TP.views.forwards.describe(x),
  };
  const MIN_PASSWORD = 8;

  const ui = { vaults: [], loaded: false, loading: false, openId: null, src: null, tab: 'hosts', labels: {} };

  // ---- helpers ------------------------------------------------------------------
  function errCode(e) {
    if (e && e.code) return e.code;
    const m = String((e && e.message) || e || '').match(/(VAULT|YUBIKEY|PIV|CERT)_[A-Z_]+/);
    return m ? m[0] : '';
  }
  function errText(e) {
    switch (errCode(e)) {
      case 'VAULT_BAD_CREDENTIALS': return 'Passwort oder Schlüsseldatei ist falsch.';
      case 'VAULT_NEEDS_PASSWORD': return 'Bitte das Master-Passwort eingeben.';
      case 'VAULT_CORRUPT': return 'Die Vault-Datei ist beschädigt.';
      case 'VAULT_LOCKED': return 'Vault ist gesperrt – bitte entsperren.';
      case 'VAULT_NEEDS_KEYFILE': return 'Dieser Zugang braucht die Schlüsseldatei.';
      default: return (e && e.message) || String(e);
    }
  }
  function fileBase(p) { return String(p || '').split(/[\\/]/).pop().replace(/\.tpvault$/i, ''); }
  function shortPath(p) {
    const parts = String(p || '').split(/[\\/]/);
    return parts.length > 3 ? '…/' + parts.slice(-3).join('/') : parts.join('/');
  }
  const vaultTitle = (v) => v.name || fileBase(v.path);
  const byLabel = (a, b) => String(a.name || a.label || a.address || '').localeCompare(String(b.name || b.label || b.address || ''), 'de', { sensitivity: 'base', numeric: true });
  function autoLockText() {
    const m = Number(TP.state.settings.vaultAutoLockMinutes ?? 15);
    return m > 0 ? `Auto-Lock nach ${m} Min. Inaktivität` : 'Auto-Lock ist aus';
  }
  async function pickFile() {
    const paths = await TP.guard(window.tp.dialog.openFiles({ dirs: false }));
    return paths && paths.length ? paths[0] : null;
  }
  // Runs a backend call that may return nothing; true on success, error toast otherwise.
  async function run(promise, okMsg) {
    try {
      await promise;
      if (okMsg) toast(okMsg, 'success');
      return true;
    } catch (e) {
      toast(errText(e), 'error', 5000);
      return false;
    }
  }
  const toolbar = (...items) => h('div', { class: 'toolbar' }, h('div', { class: 'toolbar-actions' }, items));
  const emptyHint = (text) => h('p', { class: 'muted small pad' }, text);
  function rerender() { if (TP.app.currentView() === 'vaults') TP.app.renderView(); }

  // ---- data source of an unlocked vault -------------------------------------------
  // Same shape as TP.localSource. Writes go through the backend and then re-read the snapshot,
  // because the backend merges with the file and may cascade deletes (host -> forwards).
  function makeSource(vaultId, name) {
    const state = { hosts: [], groups: [], identities: [], keys: [], snippets: [], forwards: [] };
    const src = {
      kind: 'vault',
      vaultId,
      name,
      get state() { return state; },
      byId: (c, id) => TP.store.byIdIn(state, c, id),
      groupPath: (gid) => TP.store.groupPathIn(state, gid),
      hostSubtitle: (x) => TP.store.hostSubtitleIn(state, x),
      save: async (collection, item) => {
        const saved = await window.tp.vault.upsert(vaultId, collection, item);
        await src.refresh();
        return saved;
      },
      remove: async (collection, id) => {
        await window.tp.vault.remove(vaultId, collection, id);
        await src.refresh();
      },
      apply: (snap) => {
        for (const c of COLLECTIONS) state[c] = snap[c] || [];
        src.name = snap.name || src.name;
        // Host and forward labels, for messages that only carry an id (forward errors).
        ui.labels[vaultId] = Object.fromEntries([
          ...state.hosts.map((x) => [x.id, x.label || x.address]),
          ...state.forwards.map((x) => [x.id, x.label || TP.views.forwards.describe(x)]),
        ]);
      },
      refresh: async () => {
        src.apply(await window.tp.vault.snapshot(vaultId));
        if (ui.src === src) TP.app.renderView();
      },
    };
    return src;
  }

  // ---- list, unlock, create ---------------------------------------------------------
  async function loadList() {
    try { ui.vaults = await window.tp.vault.list(); } catch (e) { toast(errText(e), 'error', 5000); }
    ui.loaded = true;
    rerender();
  }

  // ---- unlock ------------------------------------------------------------------------
  const KIND_LABEL = { password: 'Passwort', yubikey: 'YubiKey', certificate: 'Zertifikat' };
  const KIND_ICON = { password: 'key', yubikey: 'bolt', certificate: 'file' };
  const slotsOf = (v, kind) => (v.slots || []).filter((x) => x.kind === kind);

  // Optional per-slot password field (only needed for slots marked "+ Passwort").
  function slotPasswordField(hint) {
    const input = h('input', { class: 'input', type: 'password', autocomplete: 'off', placeholder: 'nur falls der Zugang eines verlangt' });
    return { input, el: h('label', { class: 'field full' }, h('span', null, 'Passwort des Zugangs (optional)'), input, hint ? h('span', { class: 'help' }, hint) : null) };
  }

  // A certificate slot can be created by anyone with the public certificate. On the first
  // unlock on this device the backend asks for a confirmation of the vault's identity.
  async function withTrustPrompt(call) {
    try {
      return await call(false);
    } catch (e) {
      if (errCode(e) !== 'VAULT_CONFIRM_NEW') throw e;
      const ok = await TP.confirmDialog('Neuen Vault bestätigen', `${e.message}.\n\nNur bestätigen, wenn Name und Kennung zu dem Vault passen, den du erwartest. Die Kennung steht bei anderen Mitgliedern unter „Zugänge“.`, { okLabel: 'Vault vertrauen' });
      if (!ok) throw new Error('Nicht bestätigt.');
      return call(true);
    }
  }

  // Listens for "touch your YubiKey" while a call runs and shows it in `status`.
  async function withTouchHint(status, promise) {
    const off = window.tp.vault.onTouch(() => { status.textContent = 'Bitte jetzt den YubiKey berühren …'; });
    try { return await promise; } finally { off(); }
  }

  // Unlock dialog with one tab per available method. Tries the remembered password first.
  async function unlock(v) {
    if (v.remember) {
      try { await window.tp.vault.unlock({ id: v.id }); await loadList(); return true; } catch (_) { /* fall back to the dialog */ }
    }
    const methods = [];
    if (v.format !== 2 || slotsOf(v, 'password').length) methods.push('password');
    if (slotsOf(v, 'yubikey').length) methods.push('yubikey');
    if (slotsOf(v, 'certificate').length) methods.push('certfile', 'smartcard');
    if (!methods.length) methods.push('password');
    const titles = { password: 'Passwort', yubikey: 'YubiKey', certfile: 'Zertifikatsdatei', smartcard: 'Smartcard' };
    const state = { method: methods[0] };
    const err = h('p', { class: 'help err-text', role: 'alert' });
    const status = h('p', { class: 'help', 'aria-live': 'polite' });
    const panes = {};

    // Password
    {
      const pw = h('input', { class: 'input', type: 'password', autocomplete: 'off', autofocus: true });
      const keyPath = { value: v.keyfilePath || '' };
      const keyLabel = h('span', { class: 'mono small' }, keyPath.value ? shortPath(keyPath.value) : (v.hasKeyfile ? 'Schlüsseldatei nicht angegeben' : 'Keine Schlüsseldatei'));
      const remember = h('input', { type: 'checkbox', checked: !!v.remember });
      panes.password = {
        el: h('div', { class: 'form' },
          v.format === 1 ? h('p', { class: 'help warn-text' }, 'Dieser Vault nutzt noch das alte Format. Beim Entsperren wird er auf das neue Format umgestellt (eine Sicherung bleibt lokal). Danach brauchen alle Geräte TerminalPlus 1.3 oder neuer.') : null,
          h('label', { class: 'field full' }, h('span', null, 'Passwort'), pw),
          h('div', { class: 'field full' }, h('span', null, 'Schlüsseldatei (falls der Zugang eine verlangt)'),
            h('div', { class: 'row gap' }, keyLabel,
              h('button', { class: 'btn btn-small', type: 'button', onclick: async () => { const p = await pickFile(); if (p) { keyPath.value = p; keyLabel.textContent = shortPath(p); } } }, 'Wählen …'),
              h('button', { class: 'btn btn-small', type: 'button', onclick: () => { keyPath.value = ''; keyLabel.textContent = 'Keine Schlüsseldatei'; } }, 'Entfernen'))),
          h('label', { class: 'check' }, remember, h('span', null, 'Passwort im Schlüsselbund merken'))),
        submit: async () => {
          if (!pw.value) throw new Error('Bitte das Passwort eingeben.');
          await window.tp.vault.unlock({ id: v.id, password: pw.value, keyfilePath: keyPath.value || null, remember: remember.checked });
        },
      };
    }
    // YubiKey
    {
      const list = h('div', { class: 'slot-hw small muted' }, 'Suche YubiKeys …');
      const extra = slotPasswordField();
      const known = slotsOf(v, 'yubikey').map((x) => `${x.label} (Seriennummer ${x.serial}, Slot ${x.yubikeySlot})`);
      const refresh = async () => {
        try {
          const keys = await window.tp.vault.yubikeys();
          list.textContent = keys.length ? 'Angeschlossen: ' + keys.map((k) => `${k.name} ${k.serial}`).join(', ') : 'Kein YubiKey gefunden. Bitte einstecken.';
        } catch (e) { list.textContent = errText(e); }
      };
      panes.yubikey = {
        el: h('div', { class: 'form' },
          h('p', { class: 'help' }, 'Eingetragene Schlüssel: ' + known.join('; ')),
          h('div', { class: 'row gap' }, list, h('button', { class: 'btn btn-small', type: 'button', onclick: refresh }, icon('refresh', 13), 'Neu suchen')),
          extra.el),
        show: refresh,
        submit: async () => {
          status.textContent = 'YubiKey wird abgefragt …';
          await withTouchHint(status, window.tp.vault.unlockYubiKey({ id: v.id, password: extra.input.value }));
        },
      };
    }
    // Certificate file
    {
      const keyPath = { value: '' };
      const keyLabel = h('span', { class: 'mono small' }, 'Kein privater Schlüssel gewählt');
      const keyPw = h('input', { class: 'input', type: 'password', autocomplete: 'off', placeholder: 'falls die Datei verschlüsselt ist' });
      const extra = slotPasswordField();
      panes.certfile = {
        el: h('div', { class: 'form' },
          h('div', { class: 'field full' }, h('span', null, 'Privater Schlüssel (.pem, .key, .p12, .pfx)'),
            h('div', { class: 'row gap' }, keyLabel,
              h('button', { class: 'btn btn-small', type: 'button', onclick: async () => { const p = await pickFile(); if (p) { keyPath.value = p; keyLabel.textContent = shortPath(p); } } }, 'Wählen …'))),
          h('label', { class: 'field full' }, h('span', null, 'Passwort der Schlüsseldatei'), keyPw),
          extra.el),
        submit: async () => {
          if (!keyPath.value) throw new Error('Bitte den privaten Schlüssel wählen.');
          await withTrustPrompt((trustNew) => window.tp.vault.unlockCertificate({ id: v.id, keyPath: keyPath.value, keyPassword: keyPw.value, password: extra.input.value, trustNew }));
        },
      };
    }
    // Smartcard
    {
      const list = h('div', { class: 'slot-hw small muted' }, 'Suche Smartcards …');
      const pin = h('input', { class: 'input narrow', type: 'password', autocomplete: 'off', inputmode: 'numeric' });
      const extra = slotPasswordField();
      const refresh = async () => {
        try {
          const certs = await window.tp.vault.smartcards();
          const fps = slotsOf(v, 'certificate').map((x) => x.fingerprint);
          const match = certs.filter((c) => fps.includes(c.cert.fingerprint));
          list.textContent = !certs.length ? 'Keine Smartcard gefunden. Bitte Karte oder YubiKey (PIV) einstecken.'
            : match.length ? 'Passende Karte: ' + match.map((c) => `${c.cert.subject || c.cert.algorithm} (${c.reader}, Slot ${c.slot})`).join(', ')
              : 'Karte gefunden, aber ihr Zertifikat ist für diesen Vault nicht eingetragen.';
        } catch (e) { list.textContent = errText(e); }
      };
      panes.smartcard = {
        el: h('div', { class: 'form' },
          h('div', { class: 'row gap' }, list, h('button', { class: 'btn btn-small', type: 'button', onclick: refresh }, icon('refresh', 13), 'Neu suchen')),
          h('label', { class: 'field' }, h('span', null, 'PIN'), pin),
          extra.el),
        show: refresh,
        submit: async () => {
          if (!pin.value) throw new Error('Bitte die PIN eingeben.');
          status.textContent = 'Karte wird abgefragt …';
          await withTrustPrompt((trustNew) => window.tp.vault.unlockSmartcard({ id: v.id, pin: pin.value, password: extra.input.value, trustNew }));
        },
      };
    }

    const holder = h('div');
    const seg = methods.length > 1 ? h('div', { class: 'seg unlock-methods', role: 'tablist' }) : null;
    const select = (m) => {
      state.method = m;
      err.textContent = ''; status.textContent = '';
      TP.clear(holder); holder.append(panes[m].el);
      if (seg) [...seg.children].forEach((b) => { b.classList.toggle('on', b.dataset.m === m); b.setAttribute('aria-selected', String(b.dataset.m === m)); });
      if (panes[m].show) panes[m].show();
      setTimeout(() => { const f = holder.querySelector('input:not([type=checkbox])'); if (f) f.focus(); }, 30);
    };
    if (seg) methods.forEach((m) => seg.append(h('button', { type: 'button', role: 'tab', 'data-m': m, onclick: () => select(m) }, titles[m])));
    select(state.method);

    return new Promise((resolve) => {
      TP.modal({
        title: `Vault „${vaultTitle(v)}“ entsperren`, width: 520,
        body: h('div', null, seg, holder, status, err),
        actions: [{ label: 'Abbrechen', value: null }, {
          label: 'Entsperren', primary: true, onClick: async () => {
            err.textContent = '';
            try {
              await panes[state.method].submit();
              return true;
            } catch (e) {
              status.textContent = '';
              err.textContent = errText(e);
              return false;
            }
          },
        }],
        onClose: async (ok) => {
          if (ok) await loadList();
          resolve(!!ok);
        },
      });
    });
  }

  // Fields for a new master password (with repeat) and an optional keyfile.
  function credentialFields(keyfilePath = '') {
    const pw = h('input', { class: 'input', type: 'password', autocomplete: 'off' });
    const pw2 = h('input', { class: 'input', type: 'password', autocomplete: 'off' });
    const state = { keyfilePath };
    const keyLabel = h('span', { class: 'mono small' }, keyfilePath ? shortPath(keyfilePath) : 'Keine Schlüsseldatei');
    const setKey = (p) => { state.keyfilePath = p || ''; keyLabel.textContent = p ? shortPath(p) : 'Keine Schlüsseldatei'; };
    const el = h('div', { class: 'form' },
      h('label', { class: 'field full' }, h('span', null, 'Master-Passwort'), pw),
      h('label', { class: 'field full' }, h('span', null, 'Passwort wiederholen'), pw2),
      h('div', { class: 'field full' }, h('span', null, 'Schlüsseldatei (optional, zusätzlich zum Passwort)'),
        h('div', { class: 'row gap' }, keyLabel,
          h('button', { class: 'btn btn-small', type: 'button', onclick: async () => { const p = await pickFile(); if (p) setKey(p); } }, 'Wählen …'),
          h('button', {
            class: 'btn btn-small', type: 'button', onclick: async () => {
              const p = await TP.guard(window.tp.vault.saveFileDialog('vault-schluessel.key', [{ name: 'Schlüsseldatei', extensions: ['key'] }]));
              if (!p) return;
              if (await run(window.tp.vault.generateKeyfile(p), 'Schlüsseldatei erzeugt')) setKey(p);
            },
          }, 'Neu erzeugen …'),
          h('button', { class: 'btn btn-small', type: 'button', onclick: () => setKey('') }, 'Entfernen'))));
    return {
      el,
      read: () => ({ password: pw.value, repeat: pw2.value, keyfilePath: state.keyfilePath || null }),
      check: () => {
        if (pw.value.length < MIN_PASSWORD) return `Das Passwort braucht mindestens ${MIN_PASSWORD} Zeichen.`;
        if (pw.value !== pw2.value) return 'Die Passwörter stimmen nicht überein.';
        return null;
      },
    };
  }

  function createVault() {
    const name = h('input', { class: 'input', placeholder: 'Team-Server', autofocus: true, spellcheck: 'false' });
    const cred = credentialFields();
    const remember = h('input', { type: 'checkbox', checked: true });
    const pathState = { path: '' };
    const pathLabel = h('span', { class: 'mono small' }, 'Noch kein Speicherort gewählt');
    const err = h('p', { class: 'help err-text' });
    TP.modal({
      title: 'Neuer Vault', width: 540,
      body: h('div', { class: 'form' },
        h('label', { class: 'field full' }, h('span', null, 'Name'), name),
        h('div', { class: 'field full' }, h('span', null, 'Speicherort (am besten in einem geteilten Ordner)'),
          h('div', { class: 'row gap' }, pathLabel,
            h('button', {
              class: 'btn btn-small', type: 'button', onclick: async () => {
                let p = await TP.guard(window.tp.vault.saveFileDialog(`${name.value.trim() || 'Vault'}.tpvault`, [{ name: 'TerminalPlus-Vault', extensions: ['tpvault'] }]));
                if (!p) return;
                if (!/\.tpvault$/i.test(p)) p += '.tpvault';
                pathState.path = p;
                pathLabel.textContent = shortPath(p);
              },
            }, 'Speicherort wählen …'))),
        cred.el,
        h('label', { class: 'check' }, remember, h('span', null, 'Passwort im Schlüsselbund merken')),
        err),
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Vault anlegen', primary: true, onClick: async () => {
          const v = cred.read();
          if (!name.value.trim()) { err.textContent = 'Bitte einen Namen angeben.'; return false; }
          if (!pathState.path) { err.textContent = 'Bitte einen Speicherort wählen.'; return false; }
          const problem = cred.check();
          if (problem) { err.textContent = problem; return false; }
          try {
            const created = await window.tp.vault.create({ path: pathState.path, name: name.value.trim(), password: v.password, keyfilePath: v.keyfilePath, remember: remember.checked });
            toast('Vault angelegt', 'success');
            await loadList();
            if (!created.locked) openVault(created);
            return true;
          } catch (e) {
            err.textContent = errText(e);
            return false;
          }
        },
      }],
    });
  }

  async function openExisting() {
    const path = await pickFile();
    if (!path) return;
    if (!/\.tpvault$/i.test(path)) { toast('Bitte eine .tpvault-Datei wählen', 'error'); return; }
    try {
      const v = await window.tp.vault.addExisting(path);
      toast('Vault hinzugefügt', 'success');
      await loadList();
      if (v.locked) await openVault(v);
    } catch (e) {
      toast(errText(e), 'error', 5000);
    }
  }

  async function renameVault(v) {
    if (v.locked && !(await unlock(v))) return;
    const name = await TP.promptDialog('Vault umbenennen', { value: vaultTitle(v), label: 'Name' });
    if (!name || !name.trim()) return;
    if (!(await run(window.tp.vault.rename(v.id, name.trim()), 'Umbenannt'))) return;
    await loadList();
    if (ui.src && ui.openId === v.id) await ui.src.refresh().catch(() => {});
  }

  async function changeCredentials(v, done) {
    if (v.locked && !(await unlock(v))) return;
    const cred = credentialFields();
    const err = h('p', { class: 'help err-text' });
    TP.modal({
      title: `Passwort für „${vaultTitle(v)}“ ändern`, width: 540,
      body: h('div', null, h('p', { class: 'help' }, 'Ändert Passwort und Schlüsseldatei des Passwort-Zugangs, mit dem du entsperrt hast. Andere Zugänge bleiben unverändert.'), cred.el, err),
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Ändern', primary: true, onClick: async () => {
          const problem = cred.check();
          if (problem) { err.textContent = problem; return false; }
          const f = cred.read();
          try {
            await window.tp.vault.changeCredentials(v.id, f.password, f.keyfilePath);
            toast('Passwort geändert', 'success');
            await loadList();
            if (done) done();
            return true;
          } catch (e) {
            err.textContent = errText(e);
            return false;
          }
        },
      }],
    });
  }

  // ---- key slots ------------------------------------------------------------------------
  function slotDetails(x) {
    const parts = [];
    if (x.kind === 'yubikey') parts.push(`Seriennummer ${x.serial}, Slot ${x.yubikeySlot}`);
    if (x.kind === 'certificate') {
      parts.push(x.algorithm || 'Zertifikat');
      if (x.subject && x.subject !== x.label) parts.push(x.subject);
      if (x.fingerprint) parts.push('SHA-256 ' + x.fingerprint.slice(0, 16) + '…');
      if (x.notAfter) parts.push('gültig bis ' + String(x.notAfter).slice(0, 10));
    }
    if (x.kind === 'password' && x.keyfile) parts.push('mit Schlüsseldatei');
    if (x.kind !== 'password' && x.password) parts.push('+ eigenes Passwort');
    return parts.join(' · ');
  }

  // Extra password option for YubiKey/certificate slots ("Faktor + Passwort").
  function factorPasswordFields() {
    const on = h('input', { type: 'checkbox' });
    const pw = h('input', { class: 'input', type: 'password', autocomplete: 'off', disabled: true });
    const pw2 = h('input', { class: 'input', type: 'password', autocomplete: 'off', disabled: true });
    on.addEventListener('change', () => { pw.disabled = pw2.disabled = !on.checked; if (on.checked) pw.focus(); });
    return {
      el: h('div', { class: 'form' },
        h('label', { class: 'check' }, on, h('span', null, 'Zusätzlich ein eigenes Passwort verlangen')),
        h('label', { class: 'field' }, h('span', null, 'Passwort'), pw),
        h('label', { class: 'field' }, h('span', null, 'Wiederholen'), pw2)),
      read: () => {
        if (!on.checked) return { password: null };
        if (pw.value.length < MIN_PASSWORD) return { error: `Das Passwort braucht mindestens ${MIN_PASSWORD} Zeichen.` };
        if (pw.value !== pw2.value) return { error: 'Die Passwörter stimmen nicht überein.' };
        return { password: pw.value };
      },
    };
  }

  // Small modal for adding one slot. `body` returns { el, submit(label) }.
  function addSlotDialog(title, intro, part, onDone) {
    const label = h('input', { class: 'input', placeholder: 'z. B. Anna – YubiKey', spellcheck: 'false' });
    const err = h('p', { class: 'help err-text', role: 'alert' });
    const status = h('p', { class: 'help', 'aria-live': 'polite' });
    TP.modal({
      title, width: 540,
      body: h('div', { class: 'form' },
        h('p', { class: 'help' }, intro),
        h('label', { class: 'field full' }, h('span', null, 'Bezeichnung'), label),
        part.el, status, err),
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Hinzufügen', primary: true, onClick: async () => {
          err.textContent = '';
          try {
            await part.submit(label.value.trim(), status);
            toast('Zugang hinzugefügt', 'success');
            return true;
          } catch (e) {
            status.textContent = '';
            err.textContent = errText(e);
            return false;
          }
        },
      }],
      onClose: (ok) => { if (ok) onDone(); },
    });
  }

  function addPasswordSlot(v, done) {
    const cred = credentialFields();
    addSlotDialog('Passwort-Zugang hinzufügen', 'Ein weiteres Passwort (optional mit Schlüsseldatei), z. B. als Notfallzugang oder für eine Person.', {
      el: cred.el,
      submit: async (label) => {
        const problem = cred.check();
        if (problem) throw new Error(problem);
        const f = cred.read();
        await window.tp.vault.addPasswordSlot({ id: v.id, label, password: f.password, keyfilePath: f.keyfilePath });
      },
    }, done);
  }

  function addYubiKeySlot(v, done) {
    const sel = h('select', { class: 'input' }, h('option', { value: '' }, 'Suche YubiKeys …'));
    const slotSel = h('select', { class: 'input narrow' }, h('option', { value: '2', selected: true }, 'Slot 2'), h('option', { value: '1' }, 'Slot 1'));
    const extra = factorPasswordFields();
    const refresh = async () => {
      TP.clear(sel);
      try {
        const keys = await window.tp.vault.yubikeys();
        if (!keys.length) sel.append(h('option', { value: '' }, 'Kein YubiKey gefunden'));
        keys.forEach((k) => sel.append(h('option', { value: String(k.serial) }, `${k.name} – ${k.serial}${k.version ? ' (Firmware ' + k.version + ')' : ''}`)));
      } catch (e) { sel.append(h('option', { value: '' }, errText(e))); }
    };
    refresh();
    addSlotDialog('YubiKey hinzufügen',
      'Nutzt HMAC-SHA1 Challenge-Response wie KeePassXC. Der gewählte Slot muss dafür programmiert sein, z. B. mit „ykman otp chalresp --generate 2“. Der Schlüssel wird zweimal abgefragt: ggf. zweimal berühren.', {
        el: h('div', { class: 'form' },
          h('div', { class: 'row gap' }, h('label', { class: 'field full' }, h('span', null, 'YubiKey'), sel), h('button', { class: 'btn btn-small', type: 'button', onclick: refresh }, icon('refresh', 13), 'Neu suchen')),
          h('label', { class: 'field' }, h('span', null, 'OTP-Slot'), slotSel),
          extra.el),
        submit: async (label, status) => {
          if (!sel.value) throw new Error('Bitte einen YubiKey einstecken und wählen.');
          const x = extra.read();
          if (x.error) throw new Error(x.error);
          status.textContent = 'YubiKey wird abgefragt …';
          await withTouchHint(status, window.tp.vault.addYubiKeySlot({ id: v.id, label, serial: Number(sel.value), slot: Number(slotSel.value), password: x.password }));
        },
      }, done);
  }

  function addCertificateSlot(v, done) {
    const st = { path: '' };
    const info = h('div', { class: 'help' }, 'Noch kein Zertifikat gewählt.');
    const extra = factorPasswordFields();
    addSlotDialog('Zertifikat hinzufügen',
      'Für das Hinzufügen reicht das öffentliche Zertifikat (.pem, .crt, .cer) der Person – sie muss nicht dabei sein. Entsperrt wird später mit dem passenden privaten Schlüssel als Datei oder auf einer Smartcard. Unterstützt: RSA ab 2048 Bit, EC P-256 und P-384.', {
        el: h('div', { class: 'form' },
          h('div', { class: 'row gap' }, h('button', {
            class: 'btn btn-small', type: 'button', onclick: async () => {
              const p = await pickFile();
              if (!p) return;
              try {
                const c = await window.tp.vault.inspectCertificate(p);
                st.path = p;
                info.textContent = `${c.subject || 'Öffentlicher Schlüssel'} · ${c.algorithm} · SHA-256 ${c.fingerprint.slice(0, 16)}…${c.notAfter ? ' · gültig bis ' + String(c.notAfter).slice(0, 10) : ''}`;
              } catch (e) { st.path = ''; info.textContent = errText(e); }
            },
          }, 'Zertifikat wählen …')),
          info, extra.el),
        submit: async (label) => {
          if (!st.path) throw new Error('Bitte ein Zertifikat wählen.');
          const x = extra.read();
          if (x.error) throw new Error(x.error);
          await window.tp.vault.addCertificateSlot({ id: v.id, label, certPath: st.path, password: x.password });
        },
      }, done);
  }

  function addSmartcardSlot(v, done) {
    const sel = h('select', { class: 'input' }, h('option', { value: '' }, 'Suche Smartcards …'));
    const pin = h('input', { class: 'input narrow', type: 'password', autocomplete: 'off', inputmode: 'numeric' });
    const extra = factorPasswordFields();
    const refresh = async () => {
      TP.clear(sel);
      try {
        const certs = await window.tp.vault.smartcards();
        if (!certs.length) sel.append(h('option', { value: '' }, 'Keine Smartcard mit Zertifikat gefunden'));
        certs.forEach((c) => sel.append(h('option', { value: c.cert.fingerprint }, `${c.cert.subject || c.cert.algorithm} – ${c.reader}, Slot ${c.slot}`)));
      } catch (e) { sel.append(h('option', { value: '' }, errText(e))); }
    };
    refresh();
    addSlotDialog('Smartcard hinzufügen',
      'Nutzt das Zertifikat auf einer PIV-Smartcard oder einem YubiKey (PIV, bevorzugt Slot 9D). Zur Kontrolle wird einmal mit der PIN entschlüsselt.', {
        el: h('div', { class: 'form' },
          h('div', { class: 'row gap' }, h('label', { class: 'field full' }, h('span', null, 'Zertifikat auf der Karte'), sel), h('button', { class: 'btn btn-small', type: 'button', onclick: refresh }, icon('refresh', 13), 'Neu suchen')),
          h('label', { class: 'field' }, h('span', null, 'PIN'), pin),
          extra.el),
        submit: async (label, status) => {
          if (!sel.value) throw new Error('Bitte eine Karte einstecken und ein Zertifikat wählen.');
          if (!pin.value) throw new Error('Bitte die PIN eingeben.');
          const x = extra.read();
          if (x.error) throw new Error(x.error);
          status.textContent = 'Karte wird geprüft …';
          await window.tp.vault.addSmartcardSlot({ id: v.id, label, fingerprint: sel.value, pin: pin.value, password: x.password });
        },
      }, done);
  }

  async function removeSlot(v, x, reload) {
    const rest = (v.slots || []).filter((s) => s.id !== x.id);
    const noRecovery = !rest.some((s) => s.kind === 'password');
    const msg = `„${x.label}“ kann den Vault danach nicht mehr öffnen. Wer den Vault damit schon einmal geöffnet hat, kennt aber den Datenbankschlüssel: Um jemanden sicher auszusperren, danach „Schlüssel erneuern“ und die gespeicherten Server-Passwörter ändern.`
      + (noRecovery ? '\n\nAchtung: Danach gibt es keinen Passwort-Zugang mehr. Geht der letzte YubiKey oder Schlüssel verloren, ist der Vault nicht mehr zu öffnen.' : '');
    if (!(await TP.confirmDialog('Zugang entfernen?', msg, { danger: true, okLabel: 'Entfernen' }))) return;
    if (await run(window.tp.vault.removeSlot(v.id, x.id), 'Zugang entfernt')) reload();
  }

  async function renewKey(v, reload) {
    const ok = await TP.confirmDialog('Schlüssel erneuern?',
      'Der Vault bekommt einen neuen Datenbankschlüssel. Danach können alte Kopien der Datei und entfernte Zugänge nichts mehr entschlüsseln. Übernommen werden der Zugang, mit dem du gerade entsperrt hast, und Zertifikat-Zugänge ohne eigenes Passwort. Alle anderen YubiKey- und Passwort-Zugänge werden entfernt und müssen neu hinzugefügt werden. Andere Geräte werden gesperrt und müssen neu entsperren.',
      { danger: true, okLabel: 'Erneuern' });
    if (!ok) return;
    try {
      const r = await window.tp.vault.renewKey(v.id);
      toast(r.dropped.length ? `Schlüssel erneuert. Neu hinzuzufügen: ${r.dropped.map((d) => d.label).join(', ')}` : 'Schlüssel erneuert', 'success', 8000);
      reload();
    } catch (e) { toast(errText(e), 'error', 6000); }
  }

  async function manageSlots(v) {
    if (v.locked && !(await unlock(v))) return;
    const list = h('div', { class: 'slot-list' });
    let current = v;
    const reload = async () => {
      await loadList();
      current = ui.vaults.find((x) => x.id === v.id) || current;
      draw();
    };
    const draw = () => {
      TP.clear(list);
      (current.slots || []).forEach((x) => list.append(h('div', { class: 'slot-row' },
        h('span', { class: 'slot-icon', 'aria-hidden': 'true' }, icon(KIND_ICON[x.kind] || 'key', 16)),
        h('div', { class: 'slot-text' },
          h('div', { class: 'slot-title' }, x.label || KIND_LABEL[x.kind], current.unlockedWith === x.id ? h('span', { class: 'badge-soft' }, 'aktuell genutzt') : null),
          h('div', { class: 'small muted' }, [KIND_LABEL[x.kind], slotDetails(x)].filter(Boolean).join(' · '))),
        x.kind === 'password' && current.unlockedWith === x.id ? h('button', { class: 'btn btn-small', type: 'button', onclick: () => changeCredentials(current, reload) }, 'Passwort ändern') : null,
        h('button', { class: 'icon-btn', type: 'button', title: 'Entfernen', 'aria-label': `Zugang ${x.label} entfernen`, disabled: (current.slots || []).length <= 1, onclick: () => removeSlot(current, x, reload) }, icon('trash', 15)))));
    };
    draw();
    TP.modal({
      title: `Zugänge zu „${vaultTitle(v)}“`, width: 620,
      body: h('div', null,
        h('p', { class: 'help' }, 'Jeder Zugang kann den Vault allein öffnen, außer er verlangt zusätzlich sein eigenes Passwort. Bezeichnung, YubiKey-Seriennummer und Zertifikat-Name sind in der Datei unverschlüsselt sichtbar.'),
        current.code ? h('p', { class: 'help' }, 'Kennung des Vaults: ', h('code', null, current.code), ' – zum Abgleich, wenn jemand den Vault zum ersten Mal mit Zertifikat oder Smartcard öffnet.') : null,
        list,
        h('div', { class: 'slot-add' },
          h('span', { class: 'small muted' }, 'Hinzufügen:'),
          h('button', { class: 'btn btn-small', type: 'button', onclick: () => addPasswordSlot(current, reload) }, icon('key', 13), 'Passwort'),
          h('button', { class: 'btn btn-small', type: 'button', onclick: () => addYubiKeySlot(current, reload) }, icon('bolt', 13), 'YubiKey'),
          h('button', { class: 'btn btn-small', type: 'button', onclick: () => addCertificateSlot(current, reload) }, icon('file', 13), 'Zertifikat'),
          h('button', { class: 'btn btn-small', type: 'button', onclick: () => addSmartcardSlot(current, reload) }, icon('key', 13), 'Smartcard'))),
      actions: [
        { label: 'Schlüssel erneuern …', left: true, onClick: () => { renewKey(current, reload); return false; } },
        { label: 'Fertig', primary: true, value: true },
      ],
    });
  }

  async function lockVault(v) {
    if (!(await run(window.tp.vault.lock(v.id), 'Vault gesperrt'))) return;
    if (ui.openId === v.id) closeDetail();
    await loadList();
  }

  async function forgetVault(v) {
    if (!(await TP.confirmDialog('Aus Liste entfernen?', `„${vaultTitle(v)}“ wird aus TerminalPlus entfernt. Die Datei bleibt erhalten. Ein gemerktes Passwort wird gelöscht.`, { danger: true, okLabel: 'Entfernen' }))) return;
    if (!(await run(window.tp.vault.forget(v.id)))) return;
    if (ui.openId === v.id) closeDetail();
    await loadList();
  }

  function openVault(v) {
    return (async () => {
      if (v.locked && !(await unlock(v))) return;
      try {
        const snap = await window.tp.vault.snapshot(v.id);
        const src = makeSource(v.id, snap.name || vaultTitle(v));
        src.apply(snap);
        ui.openId = v.id;
        ui.src = src;
        ui.tab = 'hosts';
        TP.app.renderView();
      } catch (e) {
        toast(errText(e), 'error', 5000);
      }
    })();
  }

  function closeDetail() {
    ui.openId = null;
    ui.src = null;
    rerender();
  }

  // ---- list view ----------------------------------------------------------------------
  function menu(v, x, y) {
    TP.contextMenu(x, y, [
      v.locked ? { label: 'Entsperren …', icon: 'key', onClick: () => openVault(v) } : { label: 'Öffnen', icon: 'hosts', onClick: () => openVault(v) },
      v.locked ? null : { label: 'Sperren', icon: 'lock', onClick: () => lockVault(v) },
      '-',
      { label: 'Umbenennen …', icon: 'edit', onClick: () => renameVault(v) },
      { label: 'Zugänge verwalten …', icon: 'key', onClick: () => manageSlots(v) },
      '-',
      { label: 'Aus Liste entfernen', icon: 'trash', danger: true, onClick: () => forgetVault(v) },
    ]);
  }

  function vaultCard(v) {
    return h('div', {
      class: 'row-item vault-row', tabindex: '0',
      ondblclick: () => openVault(v),
      onkeydown: (e) => { if (e.key === 'Enter') openVault(v); },
      oncontextmenu: (e) => { e.preventDefault(); menu(v, e.clientX, e.clientY); },
    },
    h('div', { class: 'avatar', style: { background: TP.colorFor(v.id) } }, icon('vault', 18)),
    h('div', { class: 'card-text' },
      h('div', { class: 'card-title' }, vaultTitle(v),
        h('span', { class: 'tag-pill' }, v.locked ? 'gesperrt' : 'entsperrt'),
        v.hasKeyfile ? h('span', { class: 'tag-pill' }, 'Schlüsseldatei') : null,
        v.remember ? h('span', { class: 'tag-pill' }, 'Passwort gemerkt') : null,
        v.error ? h('span', { class: 'tag-pill warn' }, v.error) : null),
      h('div', { class: 'card-sub muted mono small' }, shortPath(v.path))),
    h('div', { class: 'card-actions always' },
      h('button', { class: 'btn btn-small btn-primary', onclick: (e) => { e.stopPropagation(); openVault(v); } }, v.locked ? 'Entsperren' : 'Öffnen'),
      v.locked ? null : h('button', { class: 'icon-btn', title: 'Sperren', onclick: (e) => { e.stopPropagation(); lockVault(v); } }, icon('lock', 16)),
      h('button', { class: 'icon-btn', title: 'Mehr', onclick: (e) => { e.stopPropagation(); menu(v, e.clientX, e.clientY); } }, icon('more', 16))));
  }

  function renderList(root) {
    root.append(
      h('div', { class: 'view-header' }, h('h1', null, 'Vaults'),
        h('p', { class: 'muted' }, 'Verschlüsselte Tresore mit Hosts, Schlüsseln, Identitäten, Snippets und Forwards. Die Datei lässt sich über einen geteilten Ordner mit anderen Geräten teilen.')),
      toolbar(
        h('button', { class: 'btn btn-primary', onclick: () => createVault() }, icon('plus', 15), 'Neuer Vault'),
        h('button', { class: 'btn', onclick: () => openExisting() }, icon('folder', 15), 'Vault öffnen')));
    if (!ui.vaults.length) {
      root.appendChild(h('div', { class: 'empty' }, icon('vault', 40), h('h3', null, 'Noch keine Vaults'),
        h('p', { class: 'muted' }, 'Ein Vault ist eine verschlüsselte Datei (.tpvault). Lege sie in einem geteilten Ordner ab, etwa iCloud, Dropbox oder Nextcloud. Andere Geräte öffnen dieselbe Datei mit dem Master-Passwort.'),
        h('div', { class: 'row gap' },
          h('button', { class: 'btn btn-primary', onclick: () => createVault() }, icon('plus', 15), 'Neuer Vault'),
          h('button', { class: 'btn', onclick: () => openExisting() }, icon('folder', 15), 'Vorhandene Datei öffnen'))));
      return;
    }
    const list = h('div', { class: 'row-list' });
    for (const v of ui.vaults) list.appendChild(vaultCard(v));
    root.appendChild(list);
  }

  // ---- detail view ----------------------------------------------------------------------
  function connect(x, src) { TP.term.openHost(x, { vaultId: src.vaultId }); }
  function openSftp(x, src) { TP.sftp.open({ vaultId: src.vaultId, hostId: x.id }); }

  function hostMenu(x, src, px, py) {
    TP.contextMenu(px, py, [
      { label: 'Verbinden', icon: 'terminal', onClick: () => connect(x, src) },
      { label: 'SFTP öffnen', icon: 'sftp', onClick: () => openSftp(x, src) },
      '-',
      { label: 'Bearbeiten …', icon: 'edit', onClick: () => TP.views.hosts.editHost(x, src) },
      { label: 'Löschen', icon: 'trash', danger: true, onClick: () => TP.views.hosts.deleteHost(x, src) },
    ]);
  }

  function hostsTab(body, src) {
    body.append(toolbar(
      h('button', { class: 'btn btn-primary', onclick: () => TP.views.hosts.editHost(null, src) }, icon('plus', 15), 'Host'),
      h('button', { class: 'btn', onclick: () => TP.views.hosts.editGroup(null, src) }, icon('group', 15), 'Gruppe'),
      copyButton('hosts', src)));
    if (src.state.groups.length) {
      body.append(h('div', { class: 'section-title' }, 'Gruppen'),
        h('div', { class: 'chips' }, [...src.state.groups].sort(byLabel).map((g) => h('button', { class: 'chip', title: 'Gruppe bearbeiten', onclick: () => TP.views.hosts.editGroup(g, src) }, src.groupPath(g.id)))));
    }
    body.append(h('div', { class: 'section-title' }, `Hosts (${src.state.hosts.length})`));
    if (!src.state.hosts.length) { body.append(emptyHint('Noch keine Hosts in diesem Vault.')); return; }
    const list = h('div', { class: 'row-list' });
    for (const x of [...src.state.hosts].sort(byLabel)) {
      const group = x.groupId ? src.groupPath(x.groupId) : '';
      list.appendChild(h('div', {
        class: 'row-item host-row', tabindex: '0',
        ondblclick: () => connect(x, src),
        oncontextmenu: (e) => { e.preventDefault(); hostMenu(x, src, e.clientX, e.clientY); },
      },
      h('div', { class: 'avatar', style: { background: x.color || TP.colorFor(x.address) } }, (x.label || x.address || '?').slice(0, 1).toUpperCase()),
      h('div', { class: 'card-text' },
        h('div', { class: 'card-title' }, x.label || x.address),
        h('div', { class: 'card-sub muted' }, [src.hostSubtitle(x), group].filter(Boolean).join(' · '))),
      h('div', { class: 'card-actions always' },
        h('button', { class: 'icon-btn', title: 'Verbinden', onclick: () => connect(x, src) }, icon('terminal', 16)),
        h('button', { class: 'icon-btn', title: 'SFTP', onclick: () => openSftp(x, src) }, icon('sftp', 16)),
        h('button', { class: 'icon-btn', title: 'Bearbeiten', onclick: () => TP.views.hosts.editHost(x, src) }, icon('edit', 16)))));
    }
    body.append(list);
  }

  function keysTab(body, src) {
    body.append(toolbar(
      h('button', { class: 'btn btn-primary', onclick: () => TP.views.keychain.generateKey(src) }, icon('plus', 15), 'Schlüssel erzeugen'),
      h('button', { class: 'btn', onclick: () => TP.views.keychain.importKey(null, src) }, icon('import', 15), 'Importieren'),
      copyButton('keys', src)));
    TP.views.keychain.renderKeys(body, src);
  }

  function identitiesTab(body, src) {
    body.append(toolbar(
      h('button', { class: 'btn btn-primary', onclick: () => TP.views.keychain.editIdentity(null, src) }, icon('user', 15), 'Identität'),
      copyButton('identities', src)));
    TP.views.keychain.renderIdentities(body, src);
  }

  function snippetsTab(body, src) {
    body.append(toolbar(
      h('button', { class: 'btn btn-primary', onclick: () => TP.views.snippets.edit(null, src) }, icon('plus', 15), 'Snippet'),
      copyButton('snippets', src)));
    if (!src.state.snippets.length) { body.append(emptyHint('Noch keine Snippets in diesem Vault.')); return; }
    const list = h('div', { class: 'row-list' });
    for (const s of [...src.state.snippets].sort(byLabel)) {
      const firstLine = (s.script || '').split('\n').find((l) => l.trim()) || '';
      list.appendChild(h('div', {
        class: 'row-item', tabindex: '0',
        ondblclick: () => TP.views.snippets.edit(s, src),
        oncontextmenu: (e) => {
          e.preventDefault();
          TP.contextMenu(e.clientX, e.clientY, [
            { label: 'Auf Hosts ausführen …', icon: 'hosts', onClick: () => TP.views.snippets.runOnHosts(s, src) },
            { label: 'In Zwischenablage kopieren', icon: 'copy', onClick: () => window.tp.clipboard.write(s.script).then(() => toast('Kopiert', 'success')) },
            { label: 'Bearbeiten …', icon: 'edit', onClick: () => TP.views.snippets.edit(s, src) },
            '-',
            { label: 'Löschen', icon: 'trash', danger: true, onClick: async () => { if (await TP.confirmDialog('Snippet löschen?', `„${s.name}“ wird gelöscht.`, { danger: true, okLabel: 'Löschen' })) src.remove('snippets', s.id); } },
          ]);
        },
      },
      h('div', { class: 'avatar', style: { background: '#2f5d55' } }, icon('snippets', 17)),
      h('div', { class: 'card-text' },
        h('div', { class: 'card-title' }, s.name, ...(s.tags || []).map((t) => h('span', { class: 'tag-pill' }, t))),
        h('div', { class: 'card-sub muted mono small' }, firstLine)),
      h('div', { class: 'card-actions always' },
        h('button', { class: 'icon-btn', title: 'Auf Hosts ausführen', onclick: () => TP.views.snippets.runOnHosts(s, src) }, icon('hosts', 16)),
        h('button', { class: 'icon-btn', title: 'Bearbeiten', onclick: () => TP.views.snippets.edit(s, src) }, icon('edit', 16)))));
    }
    body.append(list);
  }

  function forwardsTab(body, src) {
    body.append(toolbar(
      h('button', { class: 'btn btn-primary', onclick: () => TP.views.forwards.edit(null, src) }, icon('plus', 15), 'Regel'),
      copyButton('forwards', src)));
    if (!src.state.forwards.length) { body.append(emptyHint('Noch keine Forward-Regeln in diesem Vault.')); return; }
    const list = h('div', { class: 'row-list' });
    for (const r of src.state.forwards) {
      const st = TP.views.forwards.statusOf(r, src);
      const state = st ? st.state : 'stopped';
      const host = src.byId('hosts', r.hostId);
      list.appendChild(h('div', { class: 'row-item', tabindex: '0', ondblclick: () => TP.views.forwards.edit(r, src) },
        h('div', { class: `status-dot ${state}` }),
        h('div', { class: 'card-text' },
          h('div', { class: 'card-title' }, r.label || TP.views.forwards.describe(r)),
          h('div', { class: 'card-sub muted' }, `${TP.views.forwards.describe(r)} · über ${host ? host.label || host.address : '⚠ Host fehlt'}`)),
        h('div', { class: 'card-actions always' },
          h('button', { class: 'btn btn-small' + (state === 'running' ? '' : ' btn-primary'), disabled: state === 'connecting', onclick: () => TP.views.forwards.toggle(r, state, src) }, icon(state === 'stopped' ? 'play' : 'stop', 13), state === 'connecting' ? 'Verbinde …' : state === 'running' ? 'Stoppen' : 'Starten'),
          h('button', { class: 'icon-btn', title: 'Bearbeiten', onclick: () => TP.views.forwards.edit(r, src) }, icon('edit', 16)))));
    }
    body.append(list);
  }

  // Picks one local entry and copies it, with its referenced items, into the open vault.
  function copyButton(collection, src) {
    return h('button', { class: 'btn', onclick: () => copyPicker(collection, src) }, icon('copy', 15), 'Aus lokal kopieren …');
  }
  function copyPicker(collection, src) {
    const items = TP.state[collection] || [];
    if (!items.length) { toast('Keine lokalen Einträge in dieser Kategorie', 'info'); return; }
    const dialog = TP.modal({
      title: `${COLL_TITLE[collection]} aus lokal kopieren`, width: 520,
      body: h('div', { class: 'import-list' }, [...items].sort(byLabel).map((x) => h('button', {
        class: 'row-item', type: 'button', onclick: async () => {
          if (!(await run(window.tp.vault.copyFromLocal(src.vaultId, collection, x.id)))) return;
          dialog.close(true);
          await src.refresh();
          toast('Aus lokal kopiert', 'success');
        },
      }, h('strong', null, LOCAL_LABEL[collection](x))))),
      actions: [{ label: 'Schließen', value: null }],
    });
  }

  function renderDetail(root) {
    const src = ui.src;
    const tabs = h('div', { class: 'seg vault-tabs' }, TABS.map((t) => h('button', {
      class: ui.tab === t.id ? 'on' : '', type: 'button', onclick: () => { ui.tab = t.id; TP.app.renderView(); },
    }, t.label)));
    const v = { id: src.vaultId, name: src.name, locked: false };
    const body = h('div', { class: 'vault-body' });
    root.append(
      h('div', { class: 'view-header' },
        h('div', { class: 'row gap' }, icon('vault', 22), h('h1', { style: { margin: '0' } }, src.name)),
        h('p', { class: 'muted' }, `${autoLockText()}. Laufende SSH-Sitzungen und Forwards bleiben beim Sperren bestehen.`)),
      toolbar(
        h('button', { class: 'btn', onclick: () => closeDetail() }, 'Alle Vaults'),
        h('div', { class: 'toolbar-actions' },
          h('button', { class: 'btn', onclick: () => manageSlots(ui.vaults.find((x) => x.id === v.id) || v) }, icon('key', 15), 'Zugänge'),
          h('button', { class: 'btn', onclick: () => renameVault(v) }, icon('edit', 15), 'Umbenennen'),
          h('button', { class: 'btn', onclick: () => lockVault(v) }, icon('lock', 15), 'Sperren'))),
      h('div', { class: 'toolbar' }, tabs),
      body);
    const renderers = { hosts: hostsTab, keys: keysTab, identities: identitiesTab, snippets: snippetsTab, forwards: forwardsTab };
    renderers[ui.tab](body, src);
  }

  // ---- view, events, activity ---------------------------------------------------------
  function render(root) {
    TP.clear(root);
    if (ui.openId && ui.src) { renderDetail(root); return; }
    if (!ui.loaded && !ui.loading) {
      ui.loading = true;
      loadList().finally(() => { ui.loading = false; });
    }
    renderList(root);
  }

  // Backend events: changed files reload the open vault, locks close it with the reason.
  function bind() {
    window.tp.vault.onChanged(async (p) => {
      if (ui.src && p && p.id === ui.openId) {
        await ui.src.refresh().catch((e) => toast(errText(e), 'error', 5000));
      } else {
        await loadList();
      }
    });
    window.tp.vault.onLocked((p) => {
      const id = p && p.id;
      const v = ui.vaults.find((x) => x.id === id);
      const name = v ? vaultTitle(v) : id;
      if (ui.openId === id) { ui.openId = null; ui.src = null; }
      loadList();
      if (p && p.reason !== 'manual') toast(`Vault „${name}“ gesperrt: ${LOCK_REASONS[p.reason] || p.reason}`, 'info', 5000);
    });
    window.tp.vault.onError((p) => toast(`Vault: ${(p && p.message) || 'Fehler'}`, 'error', 6000));
    // Any user activity keeps the idle timer alive. Throttled to one call per 30 s.
    let lastTouch = 0;
    const touch = () => {
      const now = Date.now();
      if (now - lastTouch < 30000) return;
      lastTouch = now;
      window.tp.vault.touch().catch(() => {});
    };
    document.addEventListener('keydown', touch, true);
    document.addEventListener('mousedown', touch, true);
  }

  // Label of a vault host for the SFTP tab title (vault hosts are not in TP.state).
  TP.vaults = { labelOf: (vaultId, hostId) => (ui.labels[vaultId] || {})[hostId] || '' };
  TP.views = TP.views || {};
  TP.views.vaults = { render, bind };
})(window.TP);
