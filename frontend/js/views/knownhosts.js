'use strict';
// Known hosts: host keys trusted by TerminalPlus.
(function (TP) {
  const { h, icon, toast } = TP;
  const S = () => TP.state;
  let query = '';

  function render(root) {
    TP.clear(root);
    const search = h('input', { class: 'input', placeholder: 'Host oder Fingerprint suchen …', value: query, spellcheck: 'false' });
    const table = h('div', { class: 'row-list' });
    search.addEventListener('input', () => { query = search.value; renderList(); });
    root.append(
      h('div', { class: 'view-header' }, h('h1', null, 'Bekannte Hosts'), h('p', { class: 'muted' }, 'Hostschlüssel, denen du vertraust. Bei unbekannten oder geänderten Schlüsseln fragt TerminalPlus nach.')),
      h('div', { class: 'toolbar' }, h('div', { class: 'quick-wrap' }, icon('search', 16), search),
        h('div', { class: 'toolbar-actions' },
          h('button', { class: 'btn', onclick: () => importSystem() }, icon('import', 15), '~/.ssh/known_hosts importieren'),
          h('button', { class: 'btn btn-danger', disabled: !S().knownHosts.length, onclick: () => clearAll() }, icon('trash', 15), 'Alle entfernen'))),
      table);
    function renderList() {
      TP.clear(table);
      const q = query.toLowerCase();
      const list = S().knownHosts.filter((k) => !q || k.host.toLowerCase().includes(q) || (k.fingerprint || '').toLowerCase().includes(q));
      if (!list.length) { table.appendChild(h('div', { class: 'empty small' }, icon('knownhosts', 32), h('p', { class: 'muted' }, S().knownHosts.length ? 'Keine Treffer' : 'Noch keine bekannten Hosts. Sie werden beim ersten Verbinden hinzugefügt.'))); return; }
      for (const k of list.sort((a, b) => a.host.localeCompare(b.host))) {
        table.appendChild(h('div', { class: 'row-item' },
          h('div', { class: 'avatar', style: { background: '#36533f' } }, icon('knownhosts', 17)),
          h('div', { class: 'card-text' },
            h('div', { class: 'card-title' }, k.host.startsWith('|1|') ? '(gehashter Hostname)' : k.host, h('span', { class: 'tag-pill' }, k.keyType)),
            h('div', { class: 'card-sub muted mono small' }, k.fingerprint)),
          h('div', { class: 'card-actions always' },
            h('button', { class: 'icon-btn', title: 'Fingerprint kopieren', onclick: () => window.tp.clipboard.write(k.fingerprint).then(() => toast('Kopiert', 'success')) }, icon('copy', 16)),
            h('button', { class: 'icon-btn', title: 'Entfernen', onclick: async () => { if (await TP.confirmDialog('Eintrag entfernen?', `Beim nächsten Verbinden mit ${k.host} wird erneut nach dem Schlüssel gefragt.`, { danger: true, okLabel: 'Entfernen' })) TP.store.remove('knownHosts', k.id); } }, icon('trash', 16)))));
      }
    }
    renderList();
  }

  async function importSystem() {
    const n = await TP.guard(window.tp.knownHosts.importSystem());
    if (n === undefined) return;
    await TP.store.refresh();
    toast(n ? `${n} Einträge importiert` : 'Keine neuen Einträge gefunden', n ? 'success' : 'info');
  }

  async function clearAll() {
    if (!(await TP.confirmDialog('Alle bekannten Hosts entfernen?', `${S().knownHosts.length} Einträge werden entfernt. Beim nächsten Verbinden musst du jeden Hostschlüssel erneut bestätigen.`, { danger: true, okLabel: 'Alle entfernen' }))) return;
    await TP.guard(window.tp.knownHosts.clear());
    await TP.store.refresh();
  }

  TP.views.knownhosts = { render };
})(window.TP);
