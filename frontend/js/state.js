'use strict';
// Renderer-side cache of the persistent store plus change notifications.
(function (TP) {
  const listeners = new Set();
  const state = {
    hosts: [], groups: [], identities: [], keys: [], snippets: [], forwards: [], knownHosts: [], history: [],
    settings: {}, forwardStatus: {}, info: {},
  };

  async function refresh() {
    const snap = await window.tp.store.snapshot();
    Object.assign(state, snap);
    emit();
  }
  function emit() { for (const fn of listeners) { try { fn(state); } catch (e) { console.error(e); } } }
  function subscribe(fn) { listeners.add(fn); return () => listeners.delete(fn); }

  async function save(collection, item) {
    const saved = await window.tp.store.upsert(collection, item);
    const list = state[collection];
    const i = list.findIndex((x) => x.id === saved.id);
    if (i >= 0) list[i] = saved; else list.push(saved);
    emit();
    return saved;
  }
  async function remove(collection, id) {
    await window.tp.store.remove(collection, id);
    await refresh();
  }
  async function setSettings(patch) {
    state.settings = await window.tp.settings.set(patch);
    emit();
    return state.settings;
  }

  // The *In variants work on any data set with the same shape (local state or a shared vault).
  const byIdIn = (st, collection, id) => (st[collection] || []).find((x) => x.id === id) || null;
  const byId = (collection, id) => byIdIn(state, collection, id);

  function groupPathIn(st, groupId) {
    const names = [];
    const seen = new Set();
    let g = byIdIn(st, 'groups', groupId);
    while (g && !seen.has(g.id)) { seen.add(g.id); names.unshift(g.name); g = byIdIn(st, 'groups', g.parentId); }
    return names.join(' / ');
  }
  const groupPath = (groupId) => groupPathIn(state, groupId);

  function hostSubtitleIn(st, host) {
    const ident = host.identityId ? byIdIn(st, 'identities', host.identityId) : null;
    const user = host.username || (ident && ident.username) || '';
    return `${user ? user + '@' : ''}${host.address}${host.port && Number(host.port) !== 22 ? ':' + host.port : ''}`;
  }
  const hostSubtitle = (host) => hostSubtitleIn(state, host);

  // "user@host:port" → target
  function parseQuick(str) {
    const s = String(str || '').trim().replace(/^ssh\s+/, '');
    if (!s) return null;
    let user = '';
    let rest = s;
    let port = 22;
    const pm = rest.match(/\s-p\s*(\d+)/);
    if (pm) { port = Number(pm[1]); rest = rest.replace(pm[0], ''); }
    rest = rest.trim();
    if (rest.includes('@')) { const i = rest.lastIndexOf('@'); user = rest.slice(0, i); rest = rest.slice(i + 1); }
    const m6 = rest.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (m6) { rest = m6[1]; if (m6[2]) port = Number(m6[2]); }
    else { const m = rest.match(/^([^:]+):(\d+)$/); if (m) { rest = m[1]; port = Number(m[2]); } }
    if (!rest) return null;
    return { address: rest, port, username: user, label: `${user ? user + '@' : ''}${rest}` };
  }

  TP.state = state;
  TP.store = { refresh, subscribe, save, remove, setSettings, byId, byIdIn, groupPath, groupPathIn, hostSubtitle, hostSubtitleIn, parseQuick, emit };

  // Data source for the editors in views/*. The local source wraps the global store;
  // shared vaults provide the same shape (see views/vaults.js).
  TP.localSource = {
    kind: 'local',
    vaultId: null,
    get state() { return state; },
    byId,
    groupPath,
    hostSubtitle,
    save,
    remove,
    refresh,
  };
})(window.TP);
