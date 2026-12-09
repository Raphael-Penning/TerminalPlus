'use strict';
// Dual-pane SFTP browser (local ⟷ remote) with transfer queue.
(function (TP) {
  const { h, icon, toast, fmtBytes, fmtDate } = TP;
  const transfers = new Map();
  let transferListeners = new Set();

  function joinPosix(dir, name) { return dir === '/' ? '/' + name : dir.replace(/\/+$/, '') + '/' + name; }
  // Local paths may be POSIX or Windows ("C:\\Users\\x").
  function localSep(dir) { return /^[A-Za-z]:\\|\\/.test(dir) && !dir.startsWith('/') ? '\\' : '/'; }
  function joinLocal(dir, name) { const sep = localSep(dir); return dir.endsWith(sep) ? dir + name : dir + sep + name; }
  function parentLocalPath(dir) {
    const sep = localSep(dir);
    const trimmed = dir.length > 1 && dir.endsWith(sep) && !/^[A-Za-z]:\\$/.test(dir) ? dir.slice(0, -1) : dir;
    if (/^[A-Za-z]:\\?$/.test(trimmed) || trimmed === '/') return sep === '\\' ? trimmed.replace(/\\?$/, '\\') : '/';
    const i = trimmed.lastIndexOf(sep);
    if (i <= 0) return sep === '/' ? '/' : trimmed;
    const parent = trimmed.slice(0, i);
    return /^[A-Za-z]:$/.test(parent) ? parent + '\\' : parent;
  }
  function parentPosix(dir) { if (dir === '/' || !dir) return '/'; const p = dir.replace(/\/+$/, '').split('/'); p.pop(); return p.join('/') || '/'; }

  // A file panel backed by either the local fs or an sftp session.
  function createPanel({ title, side, api, onTransfer, getOtherDir, refreshOther }) {
    const state = { dir: '', items: [], selected: new Set(), sort: { key: 'name', asc: true }, filter: '' };
    const pathInput = h('input', { class: 'input path-input', spellcheck: 'false' });
    const filterInput = h('input', { class: 'input filter-input', placeholder: 'Filter', spellcheck: 'false' });
    const tbody = h('tbody');
    const status = h('div', { class: 'panel-status muted' });
    const header = h('div', { class: 'panel-header' },
      h('div', { class: 'panel-title' }, icon(side === 'local' ? 'home' : 'hosts', 15), h('span', null, title)),
      h('div', { class: 'panel-tools' },
        h('button', { class: 'icon-btn', title: 'Übergeordneter Ordner', onclick: () => go(side === 'local' ? parentLocal(state.dir) : parentPosix(state.dir)) }, icon('up', 15)),
        h('button', { class: 'icon-btn', title: 'Aktualisieren', onclick: () => load() }, icon('refresh', 15)),
        h('button', { class: 'icon-btn', title: 'Neuer Ordner', onclick: () => mkdir() }, icon('folder', 15)),
        h('button', { class: 'icon-btn', title: side === 'local' ? 'Auswahl hochladen' : 'Auswahl herunterladen', onclick: () => transferSelected() }, icon(side === 'local' ? 'upload' : 'download', 15))));
    const table = h('table', { class: 'file-table' },
      h('thead', null, h('tr', null,
        th('Name', 'name'), th('Größe', 'size'), th('Geändert', 'mtime'), th('Rechte', 'perms'))),
      tbody);
    const el = h('div', { class: 'file-panel', tabindex: '0' }, header, h('div', { class: 'panel-path' }, pathInput, filterInput), h('div', { class: 'table-wrap' }, table), status);

    function th(label, key) {
      return h('th', { class: 'sortable', onclick: () => { state.sort = { key, asc: state.sort.key === key ? !state.sort.asc : true }; render(); } }, label);
    }
    const parentLocal = parentLocalPath;
    function full(name) { return side === 'local' ? joinLocal(state.dir, name) : joinPosix(state.dir, name); }

    pathInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(pathInput.value.trim()); });
    filterInput.addEventListener('input', () => { state.filter = filterInput.value.toLowerCase(); render(); });

    let loadSeq = 0;
    async function go(dir) {
      const prev = state.dir;
      state.dir = dir;
      state.items = [];
      state.selected.clear();
      const ok = await load();
      if (!ok && prev) { state.dir = prev; pathInput.value = prev; load(); }
    }

    async function load() {
      pathInput.value = state.dir;
      status.textContent = 'Lade …';
      const seq = ++loadSeq;
      const dir = state.dir;
      try {
        const items = (await api.list(dir)).filter((i) => i.name !== '.' && i.name !== '..');
        if (seq !== loadSeq || dir !== state.dir) return true; // a newer navigation superseded this one
        state.items = items;
        render();
        return true;
      } catch (e) {
        if (seq !== loadSeq) return true;
        status.textContent = e.message;
        toast(e.message, 'error');
        return false;
      }
    }

    function sorted() {
      const showHidden = !!TP.state.settings.sftpShowHidden;
      const { key, asc } = state.sort;
      return state.items
        .filter((i) => showHidden || !i.name.startsWith('.'))
        .filter((i) => !state.filter || i.name.toLowerCase().includes(state.filter))
        .sort((a, b) => {
          if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
          let r;
          if (key === 'name' || key === 'perms') r = String(a[key]).localeCompare(String(b[key]), 'de', { numeric: true, sensitivity: 'base' });
          else r = (a[key] || 0) - (b[key] || 0);
          return asc ? r : -r;
        });
    }

    function render() {
      TP.clear(tbody);
      const list = sorted();
      for (const it of list) {
        const tr = h('tr', {
          class: state.selected.has(it.name) ? 'selected' : '',
          draggable: 'true',
          onclick: (e) => select(it, e),
          ondblclick: () => open(it),
          oncontextmenu: (e) => { e.preventDefault(); if (!state.selected.has(it.name)) select(it, {}); menu(it, e.clientX, e.clientY); },
        },
        h('td', { class: 'name' }, icon(it.isDir ? 'folder' : it.isLink ? 'link' : 'file', 15), h('span', null, it.name)),
        h('td', { class: 'num' }, it.isDir ? '—' : fmtBytes(it.size)),
        h('td', null, fmtDate(it.mtime)),
        h('td', { class: 'mono small' }, it.perms));
        tr.addEventListener('dragstart', (e) => {
          const names = state.selected.has(it.name) ? [...state.selected] : [it.name];
          e.dataTransfer.setData('text/tp-files', JSON.stringify({ side, dir: state.dir, items: names.map((n) => state.items.find((x) => x.name === n)).filter(Boolean) }));
        });
        tbody.appendChild(tr);
      }
      const hidden = state.items.length - list.length;
      status.textContent = `${list.length} Einträge${hidden > 0 ? ` (${hidden} ausgeblendet)` : ''}${state.selected.size ? ` · ${state.selected.size} ausgewählt` : ''}`;
    }

    let lastClicked = null;
    function select(it, e) {
      if (e.metaKey) { state.selected.has(it.name) ? state.selected.delete(it.name) : state.selected.add(it.name); }
      else if (e.shiftKey && lastClicked) {
        const list = sorted().map((x) => x.name);
        const a = list.indexOf(lastClicked); const b = list.indexOf(it.name);
        for (let i = Math.min(a, b); i <= Math.max(a, b); i++) state.selected.add(list[i]);
      } else { state.selected.clear(); state.selected.add(it.name); }
      lastClicked = it.name;
      render();
    }

    // Only items visible under the current filter / hidden-file setting count as selected.
    function selectedItems() { const visible = new Set(sorted().map((i) => i.name)); return state.items.filter((i) => state.selected.has(i.name) && visible.has(i.name)); }

    async function open(it) {
      if (it.isDir) return go(full(it.name));
      if (side === 'local') return TP.guard(window.tp.local.open(full(it.name)));
      return editRemote(full(it.name));
    }

    async function editRemote(file) {
      const text = await TP.guard(api.readText(file));
      if (text === undefined) return;
      const ta = h('textarea', { class: 'input mono editor', spellcheck: 'false' });
      ta.value = text;
      ta.addEventListener('keydown', (e) => {
        if (e.key === 'Tab') { e.preventDefault(); const s = ta.selectionStart; ta.setRangeText('\t', s, ta.selectionEnd, 'end'); }
        if (e.key === 's' && e.metaKey) { e.preventDefault(); save(); }
      });
      const save = async () => { const ok = await TP.guard(api.writeText(file, ta.value), 'Gespeichert'); if (ok !== undefined) load(); return ok !== undefined; };
      TP.modal({ title: file, width: '80vw', className: 'editor-modal', body: ta, actions: [{ label: 'Abbrechen', value: null }, { label: 'Speichern (⌘S)', primary: true, onClick: async () => ((await save()) ? undefined : false) }] });
    }

    async function mkdir() {
      const name = await TP.promptDialog('Neuer Ordner', { placeholder: 'Ordnername' });
      if (!name) return;
      if (await TP.guard(api.mkdir(full(name)))) load();
    }

    async function rename(it) {
      const name = await TP.promptDialog('Umbenennen', { value: it.name });
      if (!name || name === it.name) return;
      if (await TP.guard(api.rename(full(it.name), full(name)))) load();
    }

    async function remove() {
      const items = selectedItems();
      if (!items.length) return;
      const targets = items.map((it) => ({ path: full(it.name), isDir: it.isDir })); // fixed before any await
      const ok = await TP.confirmDialog('Löschen?', side === 'local'
        ? `${items.length} Element(e) in den Papierkorb legen?`
        : `${items.length} Element(e) auf dem Server endgültig löschen? Das kann nicht rückgängig gemacht werden.`, { danger: true, okLabel: side === 'local' ? 'In den Papierkorb' : 'Endgültig löschen' });
      if (!ok) return;
      for (const t of targets) await TP.guard(api.remove(t.path, t.isDir));
      load();
    }

    async function chmod(it) {
      const v = await TP.promptDialog('Berechtigungen ändern', { value: (it.mode & 0o777).toString(8).padStart(3, '0'), label: 'Oktal (z. B. 644, 755)', help: it.perms });
      if (!v) return;
      if (!/^[0-7]{3,4}$/.test(v)) { toast('Ungültiger Oktalwert', 'error'); return; }
      if (await TP.guard(api.chmod(full(it.name), parseInt(v, 8)))) load();
    }

    function transferSelected(items = selectedItems()) {
      if (!items.length) { toast('Nichts ausgewählt', 'info'); return; }
      onTransfer(items.map((i) => ({ path: full(i.name), isDir: i.isDir, name: i.name })), getOtherDir());
    }

    function menu(it, x, y) {
      const items = [
        { label: it.isDir ? 'Öffnen' : side === 'local' ? 'Mit Standard-App öffnen' : 'Bearbeiten', icon: it.isDir ? 'folder' : 'edit', onClick: () => open(it) },
        { label: side === 'local' ? 'Hochladen →' : '← Herunterladen', icon: side === 'local' ? 'upload' : 'download', onClick: () => transferSelected() },
        '-',
        { label: 'Umbenennen …', onClick: () => rename(it) },
        api.chmod ? { label: 'Berechtigungen …', onClick: () => chmod(it) } : null,
        side === 'local' ? { label: 'Im Finder zeigen', onClick: () => window.tp.local.reveal(full(it.name)) } : null,
        { label: 'Pfad kopieren', icon: 'copy', onClick: () => window.tp.clipboard.write(full(it.name)) },
        '-',
        { label: side === 'local' ? 'In den Papierkorb' : 'Löschen', icon: 'trash', danger: true, onClick: () => remove() },
      ];
      TP.contextMenu(x, y, items);
    }

    // Native OS drop (paths) onto the remote panel → upload; onto the local panel → ignored.
    el._tpDropPaths = (paths) => {
      if (side !== 'remote') return;
      refreshOther.transferInto(paths.map((p) => ({ path: p, name: p.split(/[\\/]/).pop() })), state.dir);
    };
    // Drop target: files from the other panel or from Finder.
    el.addEventListener('dragover', (e) => { e.preventDefault(); el.classList.add('drop'); });
    el.addEventListener('dragleave', (e) => { if (!el.contains(e.relatedTarget)) el.classList.remove('drop'); });
    el.addEventListener('drop', (e) => {
      e.preventDefault();
      el.classList.remove('drop');
      const data = e.dataTransfer.getData('text/tp-files');
      if (data) {
        const d = JSON.parse(data);
        if (d.side === side) return;
        const join = d.side === 'local' ? (n) => joinLocal(d.dir, n) : (n) => joinPosix(d.dir, n);
        refreshOther.transferInto(d.items.map((i) => ({ path: join(i.name), isDir: i.isDir, name: i.name })), state.dir);
        return;
      }
      if (side === 'remote' && e.dataTransfer.files.length) {
        const paths = [...e.dataTransfer.files].map((f) => window.tp.local.pathForFile(f)).filter(Boolean);
        if (!paths.length) {
          // On macOS/Linux the native drop event delivers the paths; on Windows point to the alternatives.
          if (TP.platform === 'windows') toast('Dateien aus dem Explorer bitte über die lokale Spalte (Ziehen nach rechts) oder den Upload-Knopf übertragen', 'info', 4500);
          return;
        }
        refreshOther.transferInto(paths.map((p) => ({ path: p, name: p.split(/[\\/]/).pop() })), state.dir);
      }
    });
    el.addEventListener('keydown', (e) => {
      if (e.target.tagName === 'INPUT') return;
      if (e.key === 'Backspace' && e.metaKey) { e.preventDefault(); remove(); }
      if (e.key === 'Enter') { const [it] = selectedItems(); if (it) open(it); }
      if (e.key === 'ArrowUp' && e.metaKey) go(side === 'local' ? parentLocal(state.dir) : parentPosix(state.dir));
    });

    return { el, go, load, render, get dir() { return state.dir; } };
  }

  // ---- transfer list ---------------------------------------------------------------
  window.tp.sftp.onTransfer((t) => {
    const cur = transfers.get(t.id) || {};
    transfers.set(t.id, { ...cur, ...t });
    for (const fn of transferListeners) fn();
  });

  function renderTransfers(container) {
    TP.clear(container);
    const list = [...transfers.values()].slice(-30).reverse();
    if (!list.length) { container.appendChild(h('div', { class: 'muted small pad' }, 'Keine Übertragungen')); return; }
    for (const t of list) {
      const pct = t.total ? Math.round((t.transferred / t.total) * 100) : t.state === 'done' ? 100 : 0;
      container.appendChild(h('div', { class: 'transfer ' + t.state },
        icon(t.direction === 'up' ? 'upload' : 'download', 14),
        h('span', { class: 'transfer-name' }, t.name),
        h('div', { class: 'progress' }, h('div', { class: 'bar', style: { width: pct + '%' } })),
        h('span', { class: 'small muted' }, t.state === 'error' ? 'Fehler: ' + (t.error || '') : t.state === 'done' ? 'Fertig' : `${pct}% · ${fmtBytes(t.transferred || 0)}`)));
    }
  }

  // ---- open a browser tab ---------------------------------------------------------------
  async function open(target) {
    // Vault hosts are not in the local state; their labels come from the vault cache.
    const label = target.vaultId ? TP.vaults.labelOf(target.vaultId, target.hostId) : target.hostId ? (TP.store.byId('hosts', target.hostId) || {}).label : target.label || target.address;
    const el = h('div', { class: 'workspace sftp-ws' }, h('div', { class: 'sftp-connecting' }, h('div', { class: 'spinner' }), `Verbinde SFTP mit ${label || ''} …`));
    const tab = { id: 's' + Date.now().toString(36), kind: 'sftp', title: `SFTP · ${label || ''}`, el, panes: [] };
    TP.term.addTab(tab);
    let session;
    try {
      session = await window.tp.sftp.open(target);
    } catch (e) {
      TP.clear(el).appendChild(h('div', { class: 'sftp-connecting error' }, `SFTP-Verbindung fehlgeschlagen: ${e.message}`,
        h('button', { class: 'btn', onclick: () => { TP.term.removeTab(tab); open(target); } }, 'Erneut versuchen')));
      return;
    }
    const sid = session.id;
    const remoteApi = {
      list: (d) => window.tp.sftp.list(sid, d),
      mkdir: (p) => window.tp.sftp.mkdir(sid, p),
      rename: (a, b) => window.tp.sftp.rename(sid, a, b),
      remove: (p, isDir) => window.tp.sftp.remove(sid, p, isDir),
      chmod: (p, m) => window.tp.sftp.chmod(sid, p, m),
      readText: (p) => window.tp.sftp.readText(sid, p),
      writeText: (p, t) => window.tp.sftp.writeText(sid, p, t),
    };
    const localApi = {
      list: (d) => window.tp.local.list(d),
      mkdir: (p) => window.tp.local.mkdir(p),
      rename: (a, b) => window.tp.local.rename(a, b),
      remove: (p) => window.tp.local.trash(p),
    };
    const upload = async (items, remoteDir) => {
      for (const it of items) await TP.guard(window.tp.sftp.upload(sid, it.path, remoteDir));
      remotePanel.load();
    };
    const download = async (items, localDir) => {
      for (const it of items) await TP.guard(window.tp.sftp.download(sid, it.path, localDir, it.isDir));
      localPanel.load();
    };
    const localBridge = { transferInto: (items, dir) => download(items, dir) };
    const remoteBridge = { transferInto: (items, dir) => upload(items, dir) };
    const localPanel = createPanel({ title: 'Lokal', side: 'local', api: localApi, onTransfer: upload, getOtherDir: () => remotePanel.dir, refreshOther: localBridge });
    const remotePanel = createPanel({ title: session.label, side: 'remote', api: remoteApi, onTransfer: download, getOtherDir: () => localPanel.dir, refreshOther: remoteBridge });
    // Drops on the local panel coming from remote are downloads; on the remote panel uploads.
    const transfersEl = h('div', { class: 'transfer-list' });
    const listener = () => renderTransfers(transfersEl);
    transferListeners.add(listener);
    TP.clear(el).append(h('div', { class: 'sftp-panels' }, localPanel.el, remotePanel.el), h('div', { class: 'transfers' }, h('div', { class: 'transfers-title' }, 'Übertragungen'), transfersEl));
    renderTransfers(transfersEl);
    const home = await window.tp.local.home();
    localPanel.go(home);
    remotePanel.go(session.home || '/');
    const offClosed = window.tp.sftp.onClosed((id) => { if (id === sid) toast(`SFTP-Verbindung zu ${session.label} getrennt`, 'error'); });
    tab.dispose = () => { transferListeners.delete(listener); offClosed(); window.tp.sftp.close(sid); };
    tab.onShow = () => { localPanel.render(); remotePanel.render(); };
  }

  TP.sftp = { open };
})(window.TP);
