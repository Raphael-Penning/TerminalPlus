'use strict';
// Snippets: reusable commands, run in the active terminal or on several hosts.
(function (TP) {
  const { h, icon, toast } = TP;
  let query = '';

  // Replace {{name}} placeholders by asking the user for values.
  async function resolveVariables(script) {
    const names = [...new Set([...script.matchAll(/\{\{\s*([\w.-]+)\s*\}\}/g)].map((m) => m[1]))];
    if (!names.length) return script;
    const f = TP.form(names.map((n) => ({ key: n, label: n, full: true })), {});
    const values = await new Promise((resolve) => TP.modal({ title: 'Snippet-Variablen', width: 460, body: f.el, actions: [{ label: 'Abbrechen', value: null }, { label: 'Ausführen', primary: true, onClick: () => f.read() }], onClose: resolve }));
    if (!values) return null;
    return script.replace(/\{\{\s*([\w.-]+)\s*\}\}/g, (m, n) => values[n] ?? '');
  }

  async function runInActive(snippet, execute = true) {
    const text = await resolveVariables(snippet.script);
    if (text === null) return;
    const body = text.replace(/\r?\n/g, '\r');
    if (TP.term.writeToActive(body + (execute ? '\r' : ''))) TP.term.activate(TP.term.activeTabId);
  }

  async function runOnHosts(snippet, src = TP.localSource) {
    if (!src.state.hosts.length) { toast('Keine Hosts vorhanden', 'info'); return; }
    const checks = src.state.hosts.map((x) => ({ x, cb: h('input', { type: 'checkbox' }) }));
    const tagBox = h('div', { class: 'chips' }, [...new Set(src.state.hosts.flatMap((x) => x.tags || []))].map((t) => h('button', { class: 'chip tag', type: 'button', onclick: () => checks.forEach((c) => { if ((c.x.tags || []).includes(t)) c.cb.checked = true; }) }, '#' + t)));
    TP.modal({
      title: `„${snippet.name}“ auf Hosts ausführen`, width: 560,
      body: h('div', null, h('p', { class: 'help' }, 'Für jeden Host wird ein neuer Tab geöffnet und das Snippet nach dem Verbinden ausgeführt.'), tagBox, h('div', { class: 'import-list' }, checks.map((c) => h('label', { class: 'import-row' }, c.cb, h('strong', null, c.x.label || c.x.address), h('span', { class: 'muted' }, src.hostSubtitle(c.x)))))),
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Ausführen', primary: true, onClick: async () => {
          const sel = checks.filter((c) => c.cb.checked).map((c) => c.x);
          if (!sel.length) return false;
          const text = await resolveVariables(snippet.script);
          if (text === null) return false;
          for (const host of sel) {
            const tab = TP.term.openHost(host, { vaultId: src.vaultId });
            const pane = tab.panes[0];
            const off = setInterval(() => {
              if (pane.status === 'connected') { clearInterval(off); setTimeout(() => window.tp.session.write(pane.sessionId, text.replace(/\r?\n/g, '\r') + '\r'), 400); }
              if (pane.status === 'error' || pane.status === 'closed' || !pane.term.element) clearInterval(off);
            }, 300);
          }
          return true;
        },
      }],
    });
  }

  function render(root, src = TP.localSource) {
    TP.clear(root);
    const search = h('input', { class: 'input', placeholder: 'Snippets durchsuchen …', value: query, spellcheck: 'false' });
    const listEl = h('div', { class: 'row-list' });
    search.addEventListener('input', () => { query = search.value; renderList(); });
    root.append(
      h('div', { class: 'view-header' }, h('h1', null, 'Snippets'), h('p', { class: 'muted' }, 'Häufige Befehle speichern. Platzhalter wie {{dienst}} werden beim Ausführen abgefragt.')),
      h('div', { class: 'toolbar' }, h('div', { class: 'quick-wrap' }, icon('search', 16), search), h('div', { class: 'toolbar-actions' }, h('button', { class: 'btn btn-primary', onclick: () => edit(null, src) }, icon('plus', 15), 'Snippet'))),
      listEl);
    function renderList() {
      TP.clear(listEl);
      const q = query.toLowerCase();
      const list = src.state.snippets.filter((s) => !q || s.name.toLowerCase().includes(q) || s.script.toLowerCase().includes(q) || (s.tags || []).some((t) => t.toLowerCase().includes(q)));
      if (!list.length) {
        listEl.appendChild(h('div', { class: 'empty' }, icon('snippets', 40), h('h3', null, src.state.snippets.length ? 'Keine Treffer' : 'Noch keine Snippets'), h('p', { class: 'muted' }, 'Zum Beispiel: sudo systemctl restart {{dienst}}')));
        return;
      }
      for (const s of list.sort((a, b) => a.name.localeCompare(b.name, 'de'))) {
        const firstLine = s.script.split('\n').find((l) => l.trim()) || '';
        listEl.appendChild(h('div', { class: 'row-item', ondblclick: () => runInActive(s), oncontextmenu: (e) => { e.preventDefault(); menu(s, e.clientX, e.clientY, src); } },
          h('div', { class: 'avatar', style: { background: '#2f5d55' } }, icon('snippets', 17)),
          h('div', { class: 'card-text' },
            h('div', { class: 'card-title' }, s.name, ...(s.tags || []).map((t) => h('span', { class: 'tag-pill' }, t))),
            h('div', { class: 'card-sub muted mono small' }, firstLine + (s.script.trim().includes('\n') ? '  …' : ''))),
          h('div', { class: 'card-actions always' },
            h('button', { class: 'btn btn-small btn-primary', title: 'Im aktiven Terminal ausführen', onclick: () => runInActive(s) }, icon('play', 12), 'Ausführen'),
            h('button', { class: 'icon-btn', title: 'Mehr', onclick: (e) => menu(s, e.clientX, e.clientY, src) }, icon('more', 16)))));
      }
    }
    renderList();
  }

  function menu(s, x, y, src = TP.localSource) {
    TP.contextMenu(x, y, [
      { label: 'Im aktiven Terminal ausführen', icon: 'play', onClick: () => runInActive(s) },
      { label: 'Nur einfügen (ohne Enter)', onClick: () => runInActive(s, false) },
      { label: 'Auf Hosts ausführen …', icon: 'hosts', onClick: () => runOnHosts(s, src) },
      { label: 'In Zwischenablage kopieren', icon: 'copy', onClick: () => window.tp.clipboard.write(s.script).then(() => toast('Kopiert', 'success')) },
      { label: 'Bearbeiten …', icon: 'edit', onClick: () => edit(s, src) },
      '-',
      { label: 'Löschen', icon: 'trash', danger: true, onClick: async () => { if (await TP.confirmDialog('Snippet löschen?', `„${s.name}“ wird gelöscht.`, { danger: true, okLabel: 'Löschen' })) src.remove('snippets', s.id); } },
    ]);
  }

  function edit(s, src = TP.localSource) {
    const f = TP.form([
      { key: 'name', label: 'Name', placeholder: 'Dienst neu starten', full: true },
      { key: 'script', label: 'Befehl / Skript', type: 'textarea', rows: 8, full: true, placeholder: 'sudo systemctl restart {{dienst}}' },
      { key: 'tags', label: 'Tags (kommagetrennt)', full: true },
    ], s ? { ...s, tags: (s.tags || []).join(', ') } : {});
    TP.modal({
      title: s ? 'Snippet bearbeiten' : 'Neues Snippet', width: 600, body: f.el,
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Speichern', primary: true, onClick: () => {
          const v = f.read();
          if (!v.name.trim() || !v.script.trim()) { toast('Name und Befehl sind erforderlich', 'error'); return false; }
          return TP.guard(src.save('snippets', { ...(s ? { id: s.id } : {}), name: v.name.trim(), script: v.script.replace(/\s+$/, ''), tags: v.tags.split(',').map((t) => t.trim()).filter(Boolean) }), 'Gespeichert');
        },
      }],
    });
  }

  // Quick picker (⇧⌘S) to insert a snippet into the active terminal.
  function picker() {
    if (!TP.state.snippets.length) { toast('Noch keine Snippets – lege eines unter „Snippets“ an', 'info'); return; }
    TP.palette.open({
      placeholder: 'Snippet suchen …',
      items: TP.state.snippets.map((s) => ({ label: s.name, detail: s.script.split('\n')[0], icon: 'snippets', run: () => runInActive(s) })),
    });
  }

  TP.views.snippets = { render, edit, runOnHosts, picker, runInActive };
})(window.TP);
