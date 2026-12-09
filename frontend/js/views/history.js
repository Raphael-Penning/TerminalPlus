'use strict';
// Connection history.
(function (TP) {
  const { h, icon } = TP;
  const S = () => TP.state;

  function duration(a, b) {
    if (!a || !b) return '';
    const s = Math.max(0, Math.round((new Date(b) - new Date(a)) / 1000));
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min`;
    return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  }

  async function render(root) {
    TP.clear(root);
    const list = h('div', { class: 'row-list' });
    root.append(
      h('div', { class: 'view-header' }, h('h1', null, 'Verlauf'), h('p', { class: 'muted' }, 'Zuletzt hergestellte SSH-Verbindungen.')),
      h('div', { class: 'toolbar' }, h('div', { class: 'toolbar-actions' }, h('button', { class: 'btn', disabled: !S().history.length, onclick: async () => { if (await TP.confirmDialog('Verlauf leeren?', 'Alle Einträge werden entfernt.', { danger: true, okLabel: 'Leeren' })) { await window.tp.store.clearHistory(); await TP.store.refresh(); } } }, icon('trash', 15), 'Verlauf leeren'))),
      list);
    if (!S().history.length) { list.appendChild(h('div', { class: 'empty small' }, icon('history', 32), h('p', { class: 'muted' }, 'Noch keine Verbindungen.'))); return; }
    for (const e of S().history.slice(0, 200)) {
      const host = e.hostId ? TP.store.byId('hosts', e.hostId) : null;
      list.appendChild(h('div', { class: 'row-item', ondblclick: () => reconnect(e, host) },
        h('div', { class: 'status-dot ' + (e.error ? 'error' : e.endedAt ? 'stopped' : 'running') }),
        h('div', { class: 'card-text' },
          h('div', { class: 'card-title' }, e.label),
          h('div', { class: 'card-sub muted' }, [e.address, TP.fmtDate(new Date(e.startedAt).getTime()), e.endedAt ? duration(e.startedAt, e.endedAt) : 'aktiv', e.error ? 'Fehler: ' + e.error : null].filter(Boolean).join(' · '))),
        h('div', { class: 'card-actions always' }, h('button', { class: 'btn btn-small', onclick: () => reconnect(e, host) }, icon('terminal', 13), 'Verbinden'))));
    }
  }

  function reconnect(e, host) {
    // Vault hosts live in the vault, not in the local host list: connect through the vault
    // (a locked vault reports VAULT_LOCKED). Never fall back to an ad-hoc login here.
    if (e.vaultId) {
      if (e.hostId) TP.term.openHost({ id: e.hostId, label: e.label, address: e.address }, { vaultId: e.vaultId });
      return;
    }
    if (host) TP.term.openHost(host);
    else {
      const t = TP.store.parseQuick(e.address);
      if (t) TP.term.openAdhoc(t);
    }
  }

  TP.views.history = { render };
})(window.TP);
