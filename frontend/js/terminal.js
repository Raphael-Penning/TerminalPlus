'use strict';
/* global Terminal, FitAddon, SearchAddon, WebLinksAddon, Unicode11Addon */
// Tabs, split panes and xterm.js terminals bound to local or SSH sessions.
(function (TP) {
  const { h, icon, toast } = TP;
  const tabs = [];
  const panesBySession = new Map();
  let activeTabId = null; // null => "Home" (views)
  let paneSeq = 0;
  const MAX_PANES = 16; // sessions per tab in the split view

  function roomFor(tab, extra = 1) {
    if (tab.panes.length + extra <= MAX_PANES) return true;
    toast(`Höchstens ${MAX_PANES} Sitzungen pro Tab`, 'info');
    return false;
  }

  const els = {};
  function initDom() {
    els.tabs = document.getElementById('tabs');
    els.workspaces = document.getElementById('workspaces');
    els.views = document.getElementById('views');
  }

  // ---- terminal options --------------------------------------------------------
  function termOptions() {
    const s = TP.state.settings;
    return {
      theme: TP.themes[s.terminalTheme] || TP.themes.Nachtblau,
      fontFamily: s.fontFamily || 'Menlo, monospace',
      fontSize: Number(s.fontSize) || 13,
      lineHeight: Number(s.lineHeight) || 1.15,
      letterSpacing: Number(s.letterSpacing) || 0,
      cursorStyle: s.cursorStyle || 'block',
      cursorBlink: !!s.cursorBlink,
      scrollback: Number(s.scrollback) || 10000,
      allowProposedApi: true,
      macOptionIsMeta: true,
      macOptionClickForcesSelection: true,
      rightClickSelectsWord: !s.rightClickPaste,
      drawBoldTextInBrightColors: true,
      minimumContrastRatio: 1,
    };
  }

  function applySettingsToAll() {
    const o = termOptions();
    for (const t of tabs) {
      for (const p of t.panes) {
        if (!p.term) continue;
        for (const k of ['theme', 'fontFamily', 'fontSize', 'lineHeight', 'letterSpacing', 'cursorStyle', 'cursorBlink', 'scrollback']) p.term.options[k] = o[k];
        p.el.style.background = o.theme.background;
        safeFit(p);
      }
    }
  }

  // ---- tab strip -----------------------------------------------------------------
  function renderTabs() {
    TP.clear(els.tabs);
    els.tabs.appendChild(h('div', { class: 'tab home' + (activeTabId === null ? ' active' : ''), onclick: () => activate(null), title: 'Übersicht' }, icon('home', 15), h('span', null, 'Übersicht')));
    tabs.forEach((t, idx) => {
      const status = t.kind === 'sftp' ? '' : tabStatus(t);
      const el = h('div', {
        class: 'tab' + (t.id === activeTabId ? ' active' : '') + (t.broadcast ? ' broadcast' : ''),
        draggable: 'true',
        title: t.title,
        onclick: () => activate(t.id),
        onauxclick: (e) => { if (e.button === 1) closeTab(t.id); },
        oncontextmenu: (e) => {
          e.preventDefault();
          TP.contextMenu(e.clientX, e.clientY, [
            { label: 'Umbenennen …', icon: 'edit', onClick: async () => { const v = await TP.promptDialog('Tab umbenennen', { value: t.title }); if (v) { t.title = v; t.customTitle = true; renderTabs(); } } },
            t.kind === 'terminal' ? { label: 'Duplizieren', icon: 'copy', onClick: () => duplicateTab(t) } : null,
            t.kind === 'terminal' ? { label: t.broadcast ? 'Broadcast beenden' : 'Eingabe an alle Bereiche senden', icon: 'broadcast', onClick: () => toggleBroadcast(t) } : null,
            '-',
            { label: 'Andere Tabs schließen', onClick: () => tabs.filter((x) => x !== t).forEach((x) => closeTab(x.id, true)) },
            { label: 'Tab schließen', icon: 'close', hint: '⌘W', onClick: () => closeTab(t.id) },
          ]);
        },
      },
      h('span', { class: 'tab-dot ' + status }),
      icon(t.kind === 'sftp' ? 'sftp' : 'terminal', 14),
      h('span', { class: 'tab-title' }, t.title),
      t.broadcast ? icon('broadcast', 13) : null,
      h('button', { class: 'tab-close', title: 'Schließen', onclick: (e) => { e.stopPropagation(); closeTab(t.id); } }, icon('close', 12)));
      el.addEventListener('dragstart', (e) => { e.dataTransfer.setData('text/tp-tab', String(idx)); });
      el.addEventListener('dragover', (e) => { if (e.dataTransfer.types.includes('text/tp-tab')) e.preventDefault(); });
      el.addEventListener('drop', (e) => {
        const from = Number(e.dataTransfer.getData('text/tp-tab'));
        if (Number.isNaN(from) || from === idx) return;
        const [m] = tabs.splice(from, 1);
        tabs.splice(idx, 0, m);
        renderTabs();
      });
      els.tabs.appendChild(el);
    });
  }

  function tabStatus(t) {
    if (t.panes.some((p) => p.status === 'error')) return 'error';
    if (t.panes.some((p) => p.status === 'connecting')) return 'connecting';
    if (t.panes.every((p) => p.status === 'closed')) return 'closed';
    return 'ok';
  }

  function activate(tabId) {
    activeTabId = tabId;
    for (const t of tabs) t.el.classList.toggle('hidden', t.id !== tabId);
    els.views.classList.toggle('hidden', tabId !== null);
    els.workspaces.classList.toggle('hidden', tabId === null);
    renderTabs();
    const t = currentTab();
    if (t && t.kind === 'terminal') {
      requestAnimationFrame(() => { t.panes.forEach(safeFit); focusPane(t.activePane || t.panes[0]); });
    } else if (t && t.onShow) t.onShow();
    TP.app && TP.app.onTabChanged && TP.app.onTabChanged();
  }

  function currentTab() { return tabs.find((t) => t.id === activeTabId) || null; }
  function currentPane() { const t = currentTab(); return t && t.kind === 'terminal' ? t.activePane : null; }

  function addTab(tab) {
    tabs.push(tab);
    els.workspaces.appendChild(tab.el);
    activate(tab.id);
    return tab;
  }

  // ---- panes -----------------------------------------------------------------------
  function createPane(tab, spec) {
    const id = 'p' + (++paneSeq);
    const o = termOptions();
    const el = h('div', { class: 'pane', style: { background: o.theme.background } });
    const termHost = h('div', { class: 'term-host' });
    const banner = h('div', { class: 'pane-banner hidden' });
    el.append(termHost, banner);
    const pane = { id, tab, spec, el, termHost, banner, term: null, fit: null, search: null, sessionId: null, status: 'connecting', title: spec.title || '' };

    const term = new Terminal(o);
    const fit = new FitAddon.FitAddon();
    const search = new SearchAddon.SearchAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    term.loadAddon(new WebLinksAddon.WebLinksAddon((e, uri) => { if (e.metaKey) window.tp.app.openExternal(uri); }));
    try { const u = new Unicode11Addon.Unicode11Addon(); term.loadAddon(u); term.unicode.activeVersion = '11'; } catch (_) { /* optional */ }
    pane.term = term; pane.fit = fit; pane.search = search;

    term.onData((data) => {
      if (TP.state.settings.backspace === 'ctrl-h') data = data.replace(/\x7f/g, '\x08');
      if (pane.status === 'closed' || pane.status === 'error') {
        if (data === '\r') reconnect(pane);
        return;
      }
      if (tab.broadcast) {
        for (const p of tab.panes) if (p.sessionId && p.status === 'connected') window.tp.session.write(p.sessionId, data);
      } else if (pane.sessionId) window.tp.session.write(pane.sessionId, data);
    });
    term.onResize(({ cols, rows }) => { if (pane.sessionId) window.tp.session.resize(pane.sessionId, cols, rows); });
    term.onTitleChange((title) => {
      pane.title = title;
      if (!tab.customTitle && tab.activePane === pane && title) { tab.title = title; renderTabs(); }
    });
    term.onBell(() => {
      const mode = TP.state.settings.bell;
      if (mode === 'visual') { el.classList.add('bell'); setTimeout(() => el.classList.remove('bell'), 180); }
    });
    term.onSelectionChange(() => {
      if (TP.state.settings.copyOnSelect && term.hasSelection()) window.tp.clipboard.write(term.getSelection());
    });
    term.attachCustomKeyEventHandler((e) => {
      if (TP.platform === 'macos') {
        // Let the app menu handle ⌘-shortcuts.
        return !(e.metaKey && !e.ctrlKey);
      }
      // Windows/Linux: Ctrl+Shift+… belongs to the app (copy/paste handled here
      // so it also works while the menu bar is hidden); plain Ctrl+… goes to the shell.
      if (e.ctrlKey && e.shiftKey && !e.altKey) {
        if (e.type === 'keydown') {
          const k = e.key.toLowerCase();
          if (k === 'c') copyFrom(pane);
          else if (k === 'v') pasteInto(pane);
        }
        return false;
      }
      return true;
    });
    el.addEventListener('mousedown', () => setActivePane(pane), true);
    el.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      if (TP.state.settings.rightClickPaste) { pasteInto(pane); return; }
      paneContextMenu(pane, e.clientX, e.clientY);
    });
    // Native drop (paths from the OS): type the quoted paths into the session.
    el._tpDropPaths = (paths) => {
      if (pane.sessionId) window.tp.session.write(pane.sessionId, paths.map((p) => (TP.platform === 'windows' ? `"${p}"` : `'${p.replace(/'/g, "'\\''")}'`)).join(' ') + ' ');
    };
    termHost.addEventListener('dragover', (e) => e.preventDefault());
    termHost.addEventListener('drop', (e) => {
      e.preventDefault();
      const paths = [...e.dataTransfer.files].map((f) => window.tp.local.pathForFile(f)).filter(Boolean);
      if (paths.length && pane.sessionId) window.tp.session.write(pane.sessionId, paths.map((p) => `'${p.replace(/'/g, "'\\''")}'`).join(' ') + ' ');
    });
    pane.resizeObserver = new ResizeObserver(() => safeFit(pane));
    pane.resizeObserver.observe(el);
    tab.panes.push(pane);
    return pane;
  }

  function openPane(pane) {
    pane.term.open(pane.termHost);
    safeFit(pane);
    startSession(pane);
  }

  function paneContextMenu(pane, x, y) {
    const t = pane.tab;
    TP.contextMenu(x, y, [
      { label: 'Kopieren', icon: 'copy', hint: '⌘C', disabled: !pane.term.hasSelection(), onClick: () => copyFrom(pane) },
      { label: 'Einsetzen', hint: '⌘V', onClick: () => pasteInto(pane) },
      { label: 'Alles auswählen', hint: '⌘A', onClick: () => pane.term.selectAll() },
      '-',
      { label: 'Vertikal teilen', icon: 'split', hint: '⌘D', onClick: () => split(pane, 'row') },
      { label: 'Horizontal teilen', icon: 'splitH', hint: '⇧⌘D', onClick: () => split(pane, 'col') },
      { label: 'Daneben mit anderem Host …', icon: 'hosts', hint: '⇧⌥⌘D', onClick: () => splitWithHost(pane, 'row') },
      { label: 'Darunter mit anderem Host …', icon: 'hosts', onClick: () => splitWithHost(pane, 'col') },
      t.panes.length > 2 ? { label: 'Im Raster anordnen', icon: 'grid', onClick: () => arrangeGrid(t) } : null,
      { label: t.broadcast ? 'Broadcast beenden' : 'Eingabe an alle Bereiche', icon: 'broadcast', onClick: () => toggleBroadcast(t) },
      '-',
      { label: 'Snippet einfügen …', icon: 'snippets', onClick: () => TP.app.snippetPicker() },
      pane.spec.kind === 'ssh' ? { label: 'SFTP öffnen', icon: 'sftp', onClick: () => TP.sftp.open(pane.spec.target) } : null,
      { label: 'Suchen …', icon: 'search', hint: '⌘F', onClick: () => toggleSearch(pane) },
      { label: 'Leeren', hint: '⇧⌘K', onClick: () => pane.term.clear() },
      (pane.status === 'closed' || pane.status === 'error') ? { label: 'Erneut verbinden', icon: 'refresh', onClick: () => reconnect(pane) } : null,
      '-',
      { label: 'Bereich schließen', icon: 'close', danger: true, onClick: () => closePane(pane) },
    ]);
  }

  async function startSession(pane) {
    const { cols, rows } = pane.term;
    setStatus(pane, 'connecting');
    try {
      let r;
      if (pane.spec.kind === 'local') r = await window.tp.session.local({ cols, rows, cwd: pane.spec.cwd });
      else r = await window.tp.session.ssh({ target: pane.spec.target, cols, rows });
      pane.sessionId = r.id;
      panesBySession.set(r.id, pane);
      flushEarly(r.id);
      if (pane.spec.kind === 'local') setStatus(pane, 'connected');
    } catch (e) {
      setStatus(pane, 'error', e.message);
      pane.term.write(`\r\n\x1b[31m${e.message}\x1b[0m\r\n`);
    }
  }

  function reconnect(pane) {
    if (pane.sessionId) { window.tp.session.close(pane.sessionId); panesBySession.delete(pane.sessionId); pane.sessionId = null; }
    pane.term.write('\r\n\x1b[2m— Verbinde erneut —\x1b[0m\r\n');
    startSession(pane);
  }

  function setStatus(pane, status, detail) {
    pane.status = status;
    if (status === 'connected') {
      pane.wasConnected = true;
      clearTimeout(pane.stableTimer);
      pane.stableTimer = setTimeout(() => { pane.reconnectAttempts = 0; }, 30000); // only a stable connection resets the retry budget
    } else clearTimeout(pane.stableTimer);
    const b = pane.banner;
    TP.clear(b);
    if (status === 'error' || status === 'closed') {
      b.classList.remove('hidden');
      b.append(
        h('span', null, status === 'error' ? `Verbindung fehlgeschlagen${detail ? ': ' + detail : ''}` : 'Sitzung beendet'),
        h('button', { class: 'btn btn-small btn-primary', onclick: () => reconnect(pane) }, icon('refresh', 13), 'Erneut verbinden'),
        h('button', { class: 'btn btn-small', onclick: () => closePane(pane) }, 'Schließen'),
        h('small', { class: 'muted' }, '↵ Enter verbindet erneut'));
    } else {
      b.classList.add('hidden');
    }
    renderTabs();
  }

  function safeFit(pane) {
    if (!pane.term || !pane.term.element || pane.el.offsetParent === null) return;
    try { pane.fit.fit(); } catch (_) { /* not visible */ }
  }

  function setActivePane(pane) {
    const t = pane.tab;
    if (t.activePane === pane) return;
    t.activePane = pane;
    for (const p of t.panes) p.el.classList.toggle('active', p === pane);
    if (!t.customTitle && pane.title) { t.title = pane.title; renderTabs(); }
  }

  function focusPane(pane) {
    if (!pane) return;
    setActivePane(pane);
    pane.term.focus();
  }

  // Replace pane element by a split container holding [pane, newPane].
  // Without `spec` the new pane connects to the same target as `pane`.
  function split(pane, dir, spec = { ...pane.spec }) {
    const tab = pane.tab;
    if (!roomFor(tab)) return;
    const newPane = createPane(tab, spec);
    const parent = pane.el.parentElement;
    const container = h('div', { class: `split split-${dir}` });
    parent.replaceChild(container, pane.el);
    const divider = h('div', { class: 'divider' });
    container.style.flex = pane.el.style.flex || '1 1 100%';
    pane.el.style.flex = '1 1 50%';
    newPane.el.style.flex = '1 1 50%';
    container.append(pane.el, divider, newPane.el);
    makeDivider(divider, dir);
    if (tab.panes.length > 1) tab.el.classList.add('multi');
    openPane(newPane);
    focusPane(newPane);
    renderTabs();
  }

  // Splits `pane` and connects the new half to a host chosen from a picker, so
  // sessions to different servers run side by side in one tab.
  function splitWithHost(pane, dir) {
    if (!pane || !roomFor(pane.tab)) return;
    TP.palette.open({
      placeholder: 'Host für den neuen Bereich suchen oder benutzer@host:port eingeben …',
      items: [
        ...TP.state.hosts.map((x) => ({ label: x.label || x.address, detail: TP.store.hostSubtitle(x), icon: 'hosts', run: () => split(pane, dir, hostSpec(x)) })),
        { label: 'Lokales Terminal', icon: 'terminal', run: () => split(pane, dir, { kind: 'local', title: 'Lokal' }) },
      ],
      onEnterFree: (q) => { const t = TP.store.parseQuick(q); if (t) split(pane, dir, adhocSpec(t)); },
    });
  }

  // Works for containers with any number of children (grid rows): sizes become
  // flex-grow weights, and only the two neighbours of the divider change.
  function makeDivider(divider, dir) {
    divider.addEventListener('mousedown', (e) => {
      e.preventDefault();
      const container = divider.parentElement;
      const a = divider.previousElementSibling;
      const b = divider.nextElementSibling;
      const size = (el) => { const r = el.getBoundingClientRect(); return dir === 'row' ? r.width : r.height; };
      for (const k of container.children) if (!k.classList.contains('divider')) k.style.flex = `${size(k)} 1 0px`;
      const sum = size(a) + size(b);
      const start = dir === 'row' ? a.getBoundingClientRect().left : a.getBoundingClientRect().top;
      const min = Math.min(sum / 2, dir === 'row' ? 80 : 60);
      document.body.classList.add(dir === 'row' ? 'resizing-col' : 'resizing-row');
      const move = (ev) => {
        const na = Math.min(sum - min, Math.max(min, (dir === 'row' ? ev.clientX : ev.clientY) - start));
        a.style.flex = `${na} 1 0px`;
        b.style.flex = `${sum - na} 1 0px`;
      };
      const up = () => {
        document.removeEventListener('mousemove', move);
        document.removeEventListener('mouseup', up);
        document.body.classList.remove('resizing-col', 'resizing-row');
      };
      document.addEventListener('mousemove', move);
      document.addEventListener('mouseup', up);
    });
  }

  // Lays the panes of a tab out as an even grid (up to 4 x 4 for 16 sessions).
  function arrangeGrid(tab) {
    const panes = tab.panes;
    const n = panes.length;
    const cols = Math.ceil(Math.sqrt(n));
    const rows = Math.ceil(n / cols);
    const root = h('div', { class: 'split split-col' });
    for (let r = 0; r < rows; r++) {
      const row = h('div', { class: 'split split-row', style: { flex: '1 1 0px' } });
      panes.slice(r * cols, (r + 1) * cols).forEach((p, i) => {
        if (i) { const d = h('div', { class: 'divider' }); row.appendChild(d); makeDivider(d, 'row'); }
        p.el.style.flex = '1 1 0px';
        row.appendChild(p.el);
      });
      if (r) { const d = h('div', { class: 'divider' }); root.appendChild(d); makeDivider(d, 'col'); }
      root.appendChild(row);
    }
    TP.clear(tab.el);
    if (n === 1) { panes[0].el.style.flex = '1 1 100%'; tab.el.appendChild(panes[0].el); } else tab.el.appendChild(root);
    tab.el.classList.toggle('multi', n > 1);
    requestAnimationFrame(() => panes.forEach(safeFit));
  }

  // Opens up to 16 sessions side by side in one new tab.
  function openGrid(specs, title) {
    if (!specs.length) { toast('Keine Hosts zum Öffnen', 'info'); return null; }
    if (specs.length > MAX_PANES) toast(`Es werden nur die ersten ${MAX_PANES} Sitzungen geöffnet`, 'info');
    specs = specs.slice(0, MAX_PANES);
    const id = 't' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const el = h('div', { class: 'workspace terminal-ws' });
    const tab = { id, kind: 'terminal', title: specs.length > 1 ? (title || `${specs.length} Sitzungen`) : (specs[0].title || 'Terminal'), customTitle: specs.length > 1, el, panes: [], activePane: null, broadcast: false };
    specs.forEach((spec) => createPane(tab, spec));
    arrangeGrid(tab);
    addTab(tab);
    tab.panes.forEach(openPane);
    focusPane(tab.panes[0]);
    return tab;
  }

  // Dialog: pick up to 16 hosts and open them together in one split view.
  function pickHostsForGrid() {
    const hosts = TP.state.hosts;
    if (!hosts.length) { toast('Noch keine Hosts angelegt', 'info'); return; }
    const count = h('span', { class: 'muted small' });
    const checks = hosts.map((x) => ({ x, cb: h('input', { type: 'checkbox', onchange: update }) }));
    function update() {
      const n = checks.filter((c) => c.cb.checked).length;
      count.textContent = `${n} von höchstens ${MAX_PANES} ausgewählt`;
      for (const c of checks) c.cb.disabled = !c.cb.checked && n >= MAX_PANES;
    }
    update();
    TP.modal({
      title: 'Mehrere Hosts im Split-View öffnen', width: 560,
      body: h('div', null,
        h('p', { class: 'help' }, `Alle gewählten Hosts werden in einem Tab nebeneinander geöffnet (bis zu ${MAX_PANES}).`),
        h('div', { class: 'import-list' }, checks.map((c) => h('label', { class: 'import-row' }, c.cb, h('strong', null, c.x.label || c.x.address), h('span', { class: 'muted' }, TP.store.hostSubtitle(c.x))))),
        count),
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Öffnen', primary: true, onClick: () => {
          const sel = checks.filter((c) => c.cb.checked).map((c) => hostSpec(c.x));
          if (!sel.length) return false;
          openGrid(sel);
          return true;
        },
      }],
    });
  }

  function closePane(pane) {
    const tab = pane.tab;
    if (pane.sessionId) { window.tp.session.close(pane.sessionId); panesBySession.delete(pane.sessionId); }
    pane.resizeObserver.disconnect();
    pane.term.dispose();
    tab.panes = tab.panes.filter((p) => p !== pane);
    if (!tab.panes.length) { removeTab(tab); return; }
    removeFromLayout(pane.el);
    if (tab.panes.length === 1) { tab.el.classList.remove('multi'); tab.broadcast = false; }
    focusPane(tab.panes[tab.panes.length - 1]);
    tab.panes.forEach(safeFit);
    renderTabs();
  }

  // Removes an element from its split container together with one neighbouring
  // divider; a container left with a single child collapses into it.
  function removeFromLayout(node) {
    const parent = node.parentElement;
    if (!parent) return;
    if (!parent.classList.contains('split')) { node.remove(); return; }
    const prev = node.previousElementSibling;
    const next = node.nextElementSibling;
    if (prev && prev.classList.contains('divider')) prev.remove();
    else if (next && next.classList.contains('divider')) next.remove();
    node.remove();
    const kids = [...parent.children].filter((k) => !k.classList.contains('divider'));
    if (kids.length === 1) {
      kids[0].style.flex = parent.style.flex || '1 1 100%';
      parent.parentElement.replaceChild(kids[0], parent);
    } else if (!kids.length) {
      removeFromLayout(parent);
    }
  }

  function removeTab(tab) {
    const idx = tabs.indexOf(tab);
    if (idx >= 0) tabs.splice(idx, 1);
    tab.el.remove();
    if (activeTabId === tab.id) {
      const next = tabs[Math.min(idx, tabs.length - 1)];
      activate(next ? next.id : null);
    } else renderTabs();
  }

  async function closeTab(tabId, force = false) {
    const tab = tabs.find((t) => t.id === tabId);
    if (!tab) return;
    if (tab.kind === 'sftp') { tab.dispose && tab.dispose(); removeTab(tab); return; }
    const live = tab.panes.filter((p) => p.status === 'connected').length;
    if (!force && live && TP.state.settings.confirmClose && tab.panes.some((p) => p.spec.kind === 'ssh' && p.status === 'connected')) {
      const ok = await TP.confirmDialog('Tab schließen?', `${live} aktive Sitzung(en) in diesem Tab werden beendet.`, { okLabel: 'Schließen', danger: true });
      if (!ok) return;
    }
    for (const p of [...tab.panes]) {
      if (p.sessionId) { window.tp.session.close(p.sessionId); panesBySession.delete(p.sessionId); }
      p.resizeObserver.disconnect();
      p.term.dispose();
    }
    tab.panes = [];
    removeTab(tab);
  }

  function toggleBroadcast(tab) {
    if (!tab || tab.kind !== 'terminal') return;
    if (tab.panes.length < 2 && !tab.broadcast) { toast('Broadcast benötigt mindestens zwei Bereiche (⌘D zum Teilen)', 'info'); return; }
    tab.broadcast = !tab.broadcast;
    tab.el.classList.toggle('broadcasting', tab.broadcast);
    toast(tab.broadcast ? 'Eingaben werden an alle Bereiche gesendet' : 'Broadcast beendet', 'info');
    renderTabs();
  }

  // ---- opening sessions ---------------------------------------------------------
  function openTerminal(spec) {
    const id = 't' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const el = h('div', { class: 'workspace terminal-ws' });
    const tab = { id, kind: 'terminal', title: spec.title || 'Terminal', el, panes: [], activePane: null, broadcast: false };
    const pane = createPane(tab, spec);
    el.appendChild(pane.el);
    addTab(tab);
    openPane(pane);
    focusPane(pane);
    return tab;
  }

  function openLocal(cwd) { return openTerminal({ kind: 'local', title: 'Lokal', cwd }); }

  // opts.vaultId: the host lives in a shared vault, resolved by the backend in that vault's store.
  function hostSpec(host, opts = {}) {
    const target = opts.vaultId ? { vaultId: opts.vaultId, hostId: host.id } : { hostId: host.id };
    return { kind: 'ssh', title: host.label || host.address, target, hostId: host.id };
  }
  function adhocSpec(target) { return { kind: 'ssh', title: target.label || target.address, target }; }

  function openHost(host, opts = {}) { return openTerminal(hostSpec(host, opts)); }
  function openAdhoc(target) { return openTerminal(adhocSpec(target)); }

  function duplicateTab(tab) {
    const p = tab.activePane || tab.panes[0];
    if (p) openTerminal({ ...p.spec });
  }

  // ---- clipboard & search ----------------------------------------------------------
  function copyFrom(pane) {
    if (pane && pane.term.hasSelection()) window.tp.clipboard.write(pane.term.getSelection());
  }
  async function pasteInto(pane) {
    if (!pane) return;
    const text = await window.tp.clipboard.read();
    if (text) pane.term.paste(text);
  }

  function toggleSearch(pane) {
    if (!pane) return;
    let bar = pane.el.querySelector('.search-bar');
    if (bar) { bar.remove(); pane.search.clearDecorations(); pane.term.focus(); return; }
    const input = h('input', { class: 'input', placeholder: 'Suchen …', spellcheck: 'false' });
    const opts = { decorations: { matchOverviewRuler: '#888', activeMatchColorOverviewRuler: '#ffb000', matchBackground: '#3a4a70', activeMatchBackground: '#a0702a' } };
    const next = () => pane.search.findNext(input.value, opts);
    const prev = () => pane.search.findPrevious(input.value, opts);
    bar = h('div', { class: 'search-bar' }, input,
      h('button', { class: 'icon-btn', title: 'Vorheriger', onclick: prev }, icon('up', 14)),
      h('button', { class: 'icon-btn flip', title: 'Nächster', onclick: next }, icon('up', 14)),
      h('button', { class: 'icon-btn', title: 'Schließen', onclick: () => toggleSearch(pane) }, icon('close', 14)));
    input.addEventListener('input', () => pane.search.findNext(input.value, { ...opts, incremental: true }));
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); (e.shiftKey ? prev : next)(); }
      if (e.key === 'Escape') { e.preventDefault(); toggleSearch(pane); }
    });
    pane.el.appendChild(bar);
    input.focus();
  }

  function cyclePane(delta) {
    const t = currentTab();
    if (!t || t.kind !== 'terminal' || t.panes.length < 2) return;
    const i = t.panes.indexOf(t.activePane);
    focusPane(t.panes[(i + delta + t.panes.length) % t.panes.length]);
  }

  function cycleTab(delta) {
    const order = [null, ...tabs.map((t) => t.id)];
    const i = order.indexOf(activeTabId);
    activate(order[(i + delta + order.length) % order.length]);
  }

  function writeToActive(text) {
    const p = currentPane();
    if (!p || !p.sessionId) { toast('Kein aktives Terminal', 'info'); return false; }
    const t = p.tab;
    const targets = t.broadcast ? t.panes.filter((x) => x.sessionId) : [p];
    for (const x of targets) window.tp.session.write(x.sessionId, text);
    p.term.focus();
    return true;
  }

  // ---- events from main --------------------------------------------------------------
  // Events can arrive before the invoke() that created the session resolves;
  // buffer them per session id until the pane registers.
  const early = new Map();
  function deferIfUnknown(id, replay) {
    if (panesBySession.has(id)) return false;
    if (!early.has(id)) { early.set(id, []); setTimeout(() => early.delete(id), 30000); }
    early.get(id).push(replay);
    return true;
  }
  function flushEarly(id) {
    const list = early.get(id);
    early.delete(id);
    if (list) for (const fn of list) fn();
  }
  function maybeAutoReconnect(p) {
    if (!TP.state.settings.autoReconnect || p.spec.kind !== 'ssh' || !p.wasConnected) return;
    p.reconnectAttempts = (p.reconnectAttempts || 0) + 1;
    if (p.reconnectAttempts > 5) { p.term.write('\x1b[2mAutomatisches Neuverbinden aufgegeben.\x1b[0m\r\n'); return; }
    const delay = Math.min(30, 2 ** p.reconnectAttempts);
    p.term.write(`\x1b[2mNeuer Verbindungsversuch in ${delay} s (Versuch ${p.reconnectAttempts}/5) …\x1b[0m\r\n`);
    clearTimeout(p.reconnectTimer);
    p.reconnectTimer = setTimeout(() => { if (p.status === 'closed' && p.tab.panes.includes(p)) reconnect(p); }, delay * 1000);
  }
  function bindSessionEvents() {
    const onData = (id, data) => {
      if (deferIfUnknown(id, () => onData(id, data))) return;
      const p = panesBySession.get(id);
      if (p) p.term.write(data);
    };
    window.tp.session.onData(onData);
    const onStatus = (id, status, detail) => {
      if (deferIfUnknown(id, () => onStatus(id, status, detail))) return;
      const p = panesBySession.get(id);
      if (!p) return;
      if (status === 'connected' || status === 'error') TP.store.refresh();
      if (status === 'connected' && detail && !p.tab.customTitle) { p.title = detail; if (p.tab.activePane === p) p.tab.title = detail; }
      setStatus(p, status, detail);
    };
    window.tp.session.onStatus(onStatus);
    const onExit = (id) => {
      if (deferIfUnknown(id, () => onExit(id))) return;
      const p = panesBySession.get(id);
      if (!p) return;
      panesBySession.delete(id);
      p.sessionId = null;
      if (p.spec.kind === 'local' && TP.state.settings.closeLocalOnExit !== false) { closePane(p); return; }
      p.term.write('\r\n\x1b[2m— Sitzung beendet —\x1b[0m\r\n');
      setStatus(p, 'closed');
      maybeAutoReconnect(p);
    };
    window.tp.session.onExit(onExit);
  }

  TP.term = {
    initDom, bindSessionEvents, renderTabs, activate, addTab, removeTab, currentTab, currentPane, openLocal, openHost, openAdhoc, openTerminal,
    split: (dir) => { const p = currentPane(); if (p) split(p, dir); }, splitWithHost: (dir) => splitWithHost(currentPane(), dir),
    openGrid, pickHostsForGrid, hostSpec, arrangeGrid: () => { const t = currentTab(); if (t && t.kind === 'terminal') arrangeGrid(t); }, MAX_PANES,
    closePane: () => { const p = currentPane(); if (p) closePane(p); },
    closeTab: () => { if (activeTabId) closeTab(activeTabId); }, toggleBroadcast: () => toggleBroadcast(currentTab()),
    copy: () => copyFrom(currentPane()), paste: () => pasteInto(currentPane()), selectAll: () => { const p = currentPane(); if (p) p.term.selectAll(); },
    clear: () => { const p = currentPane(); if (p) p.term.clear(); }, find: () => toggleSearch(currentPane()),
    cyclePane, cycleTab, writeToActive, applySettingsToAll, get tabs() { return tabs; }, get activeTabId() { return activeTabId; },
  };
})(window.TP);
