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

  const byId = (collection, id) => state[collection].find((x) => x.id === id) || null;

  function groupPath(groupId) {
    const names = [];
    const seen = new Set();
    let g = byId('groups', groupId);
    while (g && !seen.has(g.id)) { seen.add(g.id); names.unshift(g.name); g = byId('groups', g.parentId); }
    return names.join(' / ');
  }

  function hostSubtitle(host) {
    const ident = host.identityId ? byId('identities', host.identityId) : null;
    const user = host.username || (ident && ident.username) || '';
    return `${user ? user + '@' : ''}${host.address}${host.port && Number(host.port) !== 22 ? ':' + host.port : ''}`;
  }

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
  TP.store = { refresh, subscribe, save, remove, setSettings, byId, groupPath, hostSubtitle, parseQuick, emit };
})(window.TP);
