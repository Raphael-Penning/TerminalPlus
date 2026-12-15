'use strict';
// Command palette (⇧⌘P) and quick connect (⌘K): fuzzy list of actions.
(function (TP) {
  const { h, icon } = TP;

  function score(q, text) {
    q = q.toLowerCase(); text = text.toLowerCase();
    if (!q) return 1;
    if (text.includes(q)) return 100 - text.indexOf(q);
    let ti = 0;
    for (const c of q) { ti = text.indexOf(c, ti); if (ti < 0) return 0; ti++; }
    return 10;
  }

  function open({ placeholder = 'Befehl oder Host …', items, onEnterFree }) {
    const input = h('input', { class: 'input palette-input', placeholder, spellcheck: 'false' });
    const list = h('div', { class: 'palette-list' });
    let sel = 0;
    let shown = [];
    const m = TP.modal({ title: '', width: 620, className: 'palette', body: h('div', null, input, list), actions: [] });
    m.box.querySelector('.modal-header').remove();
    m.footer.remove();
    function renderList() {
      const q = input.value.trim();
      shown = items.map((it) => ({ it, s: Math.max(score(q, it.label), score(q, it.detail || '') * 0.5) })).filter((x) => x.s > 0).sort((a, b) => b.s - a.s).slice(0, 50).map((x) => x.it);
      if (onEnterFree && q) shown.push({ label: `Verbinden mit „${q}“`, icon: 'bolt', run: () => onEnterFree(q) });
      sel = Math.min(sel, Math.max(0, shown.length - 1));
      TP.clear(list);
      shown.forEach((it, i) => list.appendChild(h('div', { class: 'palette-item' + (i === sel ? ' on' : ''), onmousemove: () => { if (sel !== i) { sel = i; renderList(); } }, onclick: () => run(it) },
        icon(it.icon || 'bolt', 16), h('span', { class: 'p-label' }, it.label), it.detail ? h('span', { class: 'p-detail muted' }, it.detail) : null, it.hint ? h('kbd', null, TP.hint(it.hint)) : null)));
      if (!shown.length) list.appendChild(h('div', { class: 'muted pad small' }, 'Keine Treffer'));
      const on = list.querySelector('.on');
      if (on) on.scrollIntoView({ block: 'nearest' });
    }
    function run(it) { m.close(); setTimeout(() => it.run(), 10); }
    input.addEventListener('input', () => { sel = 0; renderList(); });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(shown.length - 1, sel + 1); renderList(); }
      if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, sel - 1); renderList(); }
      if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); if (shown[sel]) run(shown[sel]); }
    });
    renderList();
    setTimeout(() => input.focus(), 20);
  }

  function hostItems() {
    return TP.state.hosts.map((x) => ({ label: x.label || x.address, detail: TP.store.hostSubtitle(x), icon: 'hosts', run: () => TP.term.openHost(x) }));
  }

  function quickConnect() {
    open({
      placeholder: 'Host suchen oder benutzer@host:port eingeben …',
      items: [...hostItems(), ...TP.state.hosts.map((x) => ({ label: `SFTP: ${x.label || x.address}`, detail: TP.store.hostSubtitle(x), icon: 'sftp', run: () => TP.sftp.open({ hostId: x.id }) }))],
      onEnterFree: (q) => { const t = TP.store.parseQuick(q); if (t) TP.term.openAdhoc(t); },
    });
  }

  function commands() {
    const a = TP.app;
    const nav = (v, label, ic) => ({ label: `Gehe zu: ${label}`, icon: ic, run: () => a.navigate(v) });
    open({
      items: [
        { label: 'Neues lokales Terminal', icon: 'terminal', hint: '⌘T', run: () => TP.term.openLocal() },
        { label: 'Neuer Host', icon: 'plus', hint: '⌘N', run: () => TP.views.hosts.editHost() },
        { label: 'Neue Gruppe', icon: 'group', run: () => TP.views.hosts.editGroup() },
        { label: 'Schnellverbindung', icon: 'bolt', hint: '⌘K', run: quickConnect },
        { label: 'Snippet einfügen', icon: 'snippets', hint: '⇧⌘S', run: () => TP.views.snippets.picker() },
        { label: 'Vertikal teilen', icon: 'split', hint: '⌘D', run: () => TP.term.split('row') },
        { label: 'Horizontal teilen', icon: 'splitH', hint: '⇧⌘D', run: () => TP.term.split('col') },
        { label: 'Daneben mit anderem Host öffnen …', icon: 'hosts', hint: '⇧⌥⌘D', run: () => TP.term.splitWithHost('row') },
        { label: 'Darunter mit anderem Host öffnen …', icon: 'hosts', run: () => TP.term.splitWithHost('col') },
        { label: 'Mehrere Hosts im Split-View öffnen …', icon: 'grid', run: () => TP.term.pickHostsForGrid() },
        { label: 'Bereiche im Raster anordnen', icon: 'grid', run: () => TP.term.arrangeGrid() },
        { label: 'Broadcast umschalten', icon: 'broadcast', hint: '⌥⌘I', run: () => TP.term.toggleBroadcast() },
        { label: 'Hosts aus ~/.ssh/config importieren', icon: 'import', run: () => TP.views.hosts.importSshConfig() },
        nav('hosts', 'Hosts', 'hosts'), nav('keychain', 'Schlüsselbund', 'keychain'), nav('forwards', 'Port-Forwarding', 'forwards'),
        nav('snippets', 'Snippets', 'snippets'), nav('knownhosts', 'Bekannte Hosts', 'knownhosts'), nav('history', 'Verlauf', 'history'), nav('settings', 'Einstellungen', 'settings'),
        ...Object.keys(TP.themes).map((t) => ({ label: `Farbschema: ${t}`, icon: 'eye', run: () => TP.store.setSettings({ terminalTheme: t }) })),
        ...hostItems().map((x) => ({ ...x, label: `Verbinden: ${x.label}` })),
        ...TP.state.snippets.map((s) => ({ label: `Snippet: ${s.name}`, detail: s.script.split('\n')[0], icon: 'snippets', run: () => TP.views.snippets.runInActive(s) })),
      ],
    });
  }

  TP.palette = { open, quickConnect, commands };
})(window.TP);
