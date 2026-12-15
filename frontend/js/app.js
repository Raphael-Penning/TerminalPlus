'use strict';
// App bootstrap: navigation, menu actions, authentication prompts, theming.
(function (TP) {
  const { h, icon, toast } = TP;
  const NAV = [
    { id: 'hosts', label: 'Hosts', icon: 'hosts' },
    { id: 'keychain', label: 'Schlüsselbund', icon: 'keychain' },
    { id: 'forwards', label: 'Port-Forwarding', icon: 'forwards' },
    { id: 'snippets', label: 'Snippets', icon: 'snippets' },
    { id: 'knownhosts', label: 'Bekannte Hosts', icon: 'knownhosts' },
    { id: 'vaults', label: 'Vaults', icon: 'vault' },
    { id: 'history', label: 'Verlauf', icon: 'history' },
  ];
  let currentView = 'hosts';

  function renderNav() {
    const nav = document.getElementById('nav');
    TP.clear(nav);
    for (const n of NAV) {
      const count = n.id === 'forwards' ? Object.values(TP.state.forwardStatus).filter((s) => s.state === 'running').length : 0;
      nav.appendChild(h('button', { class: 'nav-item' + (currentView === n.id && TP.term.activeTabId === null ? ' active' : ''), onclick: () => navigate(n.id) },
        icon(n.icon, 18), h('span', null, n.label), count ? h('span', { class: 'badge' }, count) : null));
    }
    nav.appendChild(h('div', { class: 'nav-sep' }));
    nav.appendChild(h('button', { class: 'nav-item', onclick: () => TP.palette.quickConnect() }, icon('sftp', 18), h('span', null, 'SFTP …')));
    nav.appendChild(h('button', { class: 'nav-item', onclick: () => TP.term.openLocal() }, icon('terminal', 18), h('span', null, 'Lokales Terminal')));
    const st = document.getElementById('nav-settings');
    TP.clear(st).append(icon('settings', 18), h('span', null, 'Einstellungen'));
    st.classList.toggle('active', currentView === 'settings' && TP.term.activeTabId === null);
    st.onclick = () => navigate('settings');
  }

  function navigate(view) {
    if (view === 'sftp') { sftpPicker(); return; }
    currentView = view;
    if (TP.term.activeTabId !== null) TP.term.activate(null);
    renderView();
  }

  function renderView() {
    const root = document.getElementById('views');
    const scroll = root.scrollTop;
    const v = TP.views[currentView];
    // Keep focus and scroll when re-rendering the same view due to data updates.
    const active = document.activeElement;
    const activeVal = active && root.contains(active) && active.tagName === 'INPUT' ? { ph: active.placeholder, val: active.value, pos: active.selectionStart } : null;
    if (v) v.render(root);
    root.scrollTop = scroll;
    if (activeVal) {
      const el = [...root.querySelectorAll('input')].find((i) => i.placeholder === activeVal.ph);
      if (el) { el.value = activeVal.val; el.focus(); try { el.setSelectionRange(activeVal.pos, activeVal.pos); } catch (_) { /* number inputs */ } }
    }
    renderNav();
  }

  function sftpPicker() {
    if (!TP.state.hosts.length) { toast('Lege zuerst einen Host an', 'info'); return; }
    TP.palette.open({
      placeholder: 'SFTP – Host wählen …',
      items: TP.state.hosts.map((x) => ({ label: x.label || x.address, detail: TP.store.hostSubtitle(x), icon: 'sftp', run: () => TP.sftp.open({ hostId: x.id }) })),
    });
  }

  function applyAppTheme() {
    const s = TP.state.settings;
    const dark = s.appTheme === 'system' ? window.matchMedia('(prefers-color-scheme: dark)').matches : s.appTheme !== 'light';
    document.body.classList.toggle('theme-dark', dark);
    document.body.classList.toggle('theme-light', !dark);
  }

  // ---- menu ----------------------------------------------------------------------
  function isTextField(el) { return el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable) && !el.classList.contains('xterm-helper-textarea'); }

  function onMenu(action) {
    const term = TP.term;
    const inField = isTextField(document.activeElement);
    switch (action) {
      case 'new-local': term.openLocal(); break;
      case 'new-host': TP.views.hosts.editHost(); break;
      case 'quick-connect': TP.palette.quickConnect(); break;
      case 'palette': TP.palette.commands(); break;
      case 'import-ssh-config': TP.views.hosts.importSshConfig(); break;
      case 'close-tab': term.closeTab(); break;
      case 'settings': navigate('settings'); break;
      case 'copy': if (inField || !term.currentPane()) document.execCommand('copy'); else term.copy(); break;
      case 'paste': if (inField || !term.currentPane()) document.execCommand('paste'); else term.paste(); break;
      case 'select-all': if (inField || !term.currentPane()) document.execCommand('selectAll'); else term.selectAll(); break;
      case 'find': term.find(); break;
      case 'clear': term.clear(); break;
      case 'split-vertical': term.split('row'); break;
      case 'split-horizontal': term.split('col'); break;
      case 'split-host': term.splitWithHost('row'); break;
      case 'close-pane': term.closePane(); break;
      case 'next-pane': term.cyclePane(1); break;
      case 'prev-pane': term.cyclePane(-1); break;
      case 'next-tab': term.cycleTab(1); break;
      case 'prev-tab': term.cycleTab(-1); break;
      case 'broadcast': term.toggleBroadcast(); break;
      case 'snippet-picker': TP.views.snippets.picker(); break;
      case 'sftp-current': {
        const p = term.currentPane();
        if (p && p.spec.kind === 'ssh') TP.sftp.open(p.spec.target); else sftpPicker();
        break;
      }
      case 'font-up': TP.store.setSettings({ fontSize: Math.min(32, (TP.state.settings.fontSize || 13) + 1) }); break;
      case 'font-down': TP.store.setSettings({ fontSize: Math.max(8, (TP.state.settings.fontSize || 13) - 1) }); break;
      case 'font-reset': TP.store.setSettings({ fontSize: 13 }); break;
      case 'toggle-sidebar': document.getElementById('app').classList.toggle('no-sidebar'); setTimeout(() => term.applySettingsToAll(), 50); break;
      default:
        if (action.startsWith('nav:')) navigate(action.slice(4));
    }
  }

  // ---- authentication / host key prompts -------------------------------------------------
  function onPrompt(req) {
    const reply = (v) => window.tp.replyPrompt(req.reqId, v);
    if (req.kind === 'hostkey') {
      const changed = !!req.previousFingerprint;
      TP.modal({
        title: changed ? '⚠ Hostschlüssel hat sich geändert' : 'Unbekannter Host',
        width: 560,
        className: changed ? 'danger-modal' : '',
        noEnterDefault: true, // trusting a host key always requires an explicit click
        body: h('div', { class: 'form' },
          h('p', null, changed
            ? `Der Schlüssel von ${req.host} stimmt nicht mehr mit dem gespeicherten überein. Das kann auf einen Man-in-the-Middle-Angriff hindeuten – oder der Server wurde neu installiert.`
            : `Die Echtheit von ${req.host} kann nicht bestätigt werden. Prüfe den Fingerprint, bevor du fortfährst.`),
          h('div', { class: 'kv' }, h('span', null, 'Schlüsseltyp'), h('strong', null, req.keyType)),
          changed ? h('div', { class: 'kv' }, h('span', null, 'Bisher'), h('code', null, req.previousFingerprint)) : null,
          h('div', { class: 'kv' }, h('span', null, changed ? 'Neu' : 'Fingerprint'), h('code', null, req.fingerprint))),
        actions: [{ label: 'Abbrechen', value: null }, { label: changed ? 'Neuen Schlüssel akzeptieren' : 'Vertrauen & verbinden', primary: !changed, danger: changed, value: { accept: true } }],
        onClose: (r) => reply(r || { accept: false }),
      });
      return;
    }
    if (req.kind === 'password' || req.kind === 'text') {
      const input = h('input', { class: 'input', type: req.kind === 'password' ? 'password' : 'text', placeholder: req.placeholder || '', autofocus: true });
      TP.modal({
        title: req.title || 'Eingabe erforderlich', width: 440, body: h('div', { class: 'form' }, input),
        actions: [{ label: 'Abbrechen', value: null }, { label: 'OK', primary: true, onClick: () => ({ value: input.value }) }],
        onClose: (r) => reply(r),
      });
      return;
    }
    if (req.kind === 'keyboard-interactive') {
      const inputs = req.prompts.map((p) => h('input', { class: 'input', type: p.echo ? 'text' : 'password' }));
      TP.modal({
        title: req.title || 'Anmeldung', width: 460,
        body: h('div', { class: 'form' }, req.instructions ? h('p', { class: 'muted' }, req.instructions) : null, req.prompts.map((p, i) => h('label', { class: 'field full' }, h('span', null, p.prompt.trim()), inputs[i]))),
        actions: [{ label: 'Abbrechen', value: null }, { label: 'Senden', primary: true, onClick: () => ({ values: inputs.map((x) => x.value) }) }],
        onClose: (r) => reply(r),
      });
      return;
    }
    reply(null);
  }

  // ---- bootstrap -------------------------------------------------------------------------
  async function init() {
    TP.term.initDom();
    TP.term.bindSessionEvents();
    document.getElementById('tab-add').appendChild(icon('plus', 16));
    document.getElementById('tab-add').onclick = () => TP.term.openLocal();
    TP.app = { navigate, renderView, currentView: () => currentView, onTabChanged: renderNav, snippetPicker: () => TP.views.snippets.picker() };

    TP.state.info = await window.tp.app.info();
    await TP.store.refresh();
    TP.state.forwardStatus = await window.tp.forward.status();
    applyAppTheme();

    let lastSettings = JSON.stringify(TP.state.settings);
    TP.store.subscribe(() => {
      const now = JSON.stringify(TP.state.settings);
      if (now !== lastSettings) { lastSettings = now; applyAppTheme(); TP.term.applySettingsToAll(); }
      if (TP.term.activeTabId === null) renderView(); else renderNav();
    });
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyAppTheme);

    window.tp.onMenu(onMenu);
    window.tp.onFileDrop((paths, x, y) => {
      let el = document.elementFromPoint(x, y);
      while (el && !el._tpDropPaths) el = el.parentElement;
      if (el) el._tpDropPaths(paths);
    });
    window.tp.onPrompt(onPrompt);
    TP.views.vaults.bind();
    window.tp.forward.onStatus((st) => { TP.state.forwardStatus = st; TP.store.emit(); });
    window.tp.forward.onError((id, err) => {
      // Shared-vault rules are keyed "vaultId:ruleId" (see forward_key in forwards.rs).
      const sep = id.indexOf(':');
      const label = sep > 0
        ? TP.vaults.labelOf(id.slice(0, sep), id.slice(sep + 1)) || id.slice(sep + 1)
        : (TP.store.byId('forwards', id)?.label || id);
      toast(`Tunnel „${label}“: ${err}`, 'error', 5000);
    });

    TP.term.renderTabs();
    TP.term.activate(null);
    renderView();
    if (TP.state.settings.openLocalOnStart) TP.term.openLocal();
    window.tp.app.ready().catch(() => {});
    TP.updater.init();
    if (TP.state.info.selftest) setTimeout(() => TP.selftest.run(TP.state.info), 800);
  }

  window.addEventListener('DOMContentLoaded', () => {
    init().catch((e) => { console.error(e); window.tp.app.ready().catch(() => {}); toast('Startfehler: ' + e.message, 'error', 10000); });
  });
})(window.TP);
