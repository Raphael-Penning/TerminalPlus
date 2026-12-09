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
    const m = String((e && e.message) || e || '').match(/VAULT_[A-Z_]+/);
    return m ? m[0] : '';
  }
  function errText(e) {
    switch (errCode(e)) {
      case 'VAULT_BAD_CREDENTIALS': return 'Passwort oder Schlüsseldatei ist falsch.';
      case 'VAULT_NEEDS_PASSWORD': return 'Bitte das Master-Passwort eingeben.';
      case 'VAULT_CORRUPT': return 'Die Vault-Datei ist beschädigt.';
      case 'VAULT_LOCKED': return 'Vault ist gesperrt – bitte entsperren.';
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

  // Unlock dialog. Tries the remembered password from the keychain first.
  async function unlock(v) {
    if (v.remember) {
      try { await window.tp.vault.unlock({ id: v.id }); await loadList(); return true; } catch (_) { /* fall back to the dialog */ }
    }
    return new Promise((resolve) => {
      const pw = h('input', { class: 'input', type: 'password', autocomplete: 'off', autofocus: true });
      const keyPath = { value: v.keyfilePath || '' };
      const keyLabel = h('span', { class: 'mono small' }, keyPath.value ? shortPath(keyPath.value) : (v.hasKeyfile ? 'Schlüsseldatei nicht angegeben' : 'Keine Schlüsseldatei'));
      const remember = h('input', { type: 'checkbox', checked: !!v.remember });
      const err = h('p', { class: 'help err-text' });
      TP.modal({
        title: `Vault „${vaultTitle(v)}“ entsperren`, width: 480,
        body: h('div', { class: 'form' },
          h('label', { class: 'field full' }, h('span', null, 'Master-Passwort'), pw),
          h('div', { class: 'field full' }, h('span', null, 'Schlüsseldatei (optional)'),
            h('div', { class: 'row gap' }, keyLabel,
              h('button', { class: 'btn btn-small', type: 'button', onclick: async () => { const p = await pickFile(); if (p) { keyPath.value = p; keyLabel.textContent = shortPath(p); } } }, 'Wählen …'),
              h('button', { class: 'btn btn-small', type: 'button', onclick: () => { keyPath.value = ''; keyLabel.textContent = 'Keine Schlüsseldatei'; } }, 'Entfernen'))),
          h('label', { class: 'check' }, remember, h('span', null, 'Passwort im Schlüsselbund merken')),
          err),
        actions: [{ label: 'Abbrechen', value: null }, {
          label: 'Entsperren', primary: true, onClick: async () => {
            if (!pw.value) { err.textContent = 'Bitte das Master-Passwort eingeben.'; return false; }
            try {
              await window.tp.vault.unlock({ id: v.id, password: pw.value, keyfilePath: keyPath.value || null, remember: remember.checked });
              return true;
            } catch (e) {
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

  async function changeCredentials(v) {
    if (v.locked && !(await unlock(v))) return;
    const cred = credentialFields();
    const err = h('p', { class: 'help err-text' });
    TP.modal({
      title: `Zugangsdaten für „${vaultTitle(v)}“`, width: 540,
      body: h('div', null, h('p', { class: 'help' }, 'Master-Passwort und Schlüsseldatei werden geändert. Die Datei wird mit einem neuen Salt verschlüsselt.'), cred.el, err),
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Ändern', primary: true, onClick: async () => {
          const problem = cred.check();
          if (problem) { err.textContent = problem; return false; }
          const f = cred.read();
          try {
            await window.tp.vault.changeCredentials(v.id, f.password, f.keyfilePath);
            toast('Zugangsdaten geändert', 'success');
            await loadList();
            return true;
          } catch (e) {
            err.textContent = errText(e);
            return false;
          }
        },
      }],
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
      { label: 'Zugangsdaten ändern …', icon: 'key', onClick: () => changeCredentials(v) },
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
          h('button', { class: 'btn', onclick: () => changeCredentials(v) }, icon('key', 15), 'Zugangsdaten'),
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
