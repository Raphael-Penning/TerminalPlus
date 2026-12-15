'use strict';
// Hosts view: groups, tags, search, grid/list, quick connect, host & group editors.
(function (TP) {
  const { h, icon, toast } = TP;
  const S = () => TP.state;
  const ui = { groupId: null, tag: null, query: '' };

  function render(root) {
    TP.clear(root);
    const quick = h('input', { class: 'input quick-input', placeholder: 'Schnellverbindung: benutzer@host:port  oder Hosts durchsuchen …', spellcheck: 'false', value: ui.query });
    quick.addEventListener('input', TP.debounce(() => { ui.query = quick.value; renderList(); }, 80));
    quick.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter') return;
      const matches = filteredHosts();
      if (matches.length === 1 && !quick.value.includes('@')) { TP.term.openHost(matches[0]); return; }
      const t = TP.store.parseQuick(quick.value);
      if (t) { TP.term.openAdhoc(t); quick.value = ''; ui.query = ''; renderList(); }
    });

    const view = S().settings.hostView || 'grid';
    const toolbar = h('div', { class: 'toolbar' },
      h('div', { class: 'quick-wrap' }, icon('bolt', 16), quick),
      h('div', { class: 'toolbar-actions' },
        h('button', { class: 'btn btn-primary', onclick: () => editHost() }, icon('plus', 15), 'Host'),
        h('button', { class: 'btn', onclick: () => editGroup() }, icon('group', 15), 'Gruppe'),
        h('button', { class: 'btn', title: 'Lokales Terminal (⌘T)', onclick: () => TP.term.openLocal() }, icon('terminal', 15), 'Terminal'),
        h('button', { class: 'btn', title: `Bis zu ${TP.term.MAX_PANES} Hosts nebeneinander in einem Tab öffnen`, onclick: () => TP.term.pickHostsForGrid() }, icon('grid', 15), 'Split-View'),
        h('button', { class: 'icon-btn', title: 'Aus ~/.ssh/config importieren', onclick: () => importSshConfig() }, icon('import', 17)),
        h('div', { class: 'seg' },
          h('button', { class: view === 'grid' ? 'on' : '', title: 'Kacheln', onclick: () => TP.store.setSettings({ hostView: 'grid' }) }, icon('grid', 15)),
          h('button', { class: view === 'list' ? 'on' : '', title: 'Liste', onclick: () => TP.store.setSettings({ hostView: 'list' }) }, icon('list', 15)))));

    const body = h('div', { class: 'hosts-body' });
    root.append(h('div', { class: 'view-header' }, h('h1', null, 'Hosts'), h('p', { class: 'muted' }, 'Server verwalten und mit einem Doppelklick verbinden.')), toolbar, body);

    function renderList() {
      TP.clear(body);
      // Filter chips: groups breadcrumb and tags
      const chips = h('div', { class: 'chips' });
      chips.appendChild(h('button', { class: 'chip' + (!ui.groupId && !ui.tag ? ' on' : ''), onclick: () => { ui.groupId = null; ui.tag = null; renderList(); } }, 'Alle'));
      for (const t of allTags()) chips.appendChild(h('button', { class: 'chip tag' + (ui.tag === t ? ' on' : ''), onclick: () => { ui.tag = ui.tag === t ? null : t; renderList(); } }, '#' + t));
      body.appendChild(chips);

      if (ui.groupId) {
        const g = TP.store.byId('groups', ui.groupId);
        body.appendChild(h('div', { class: 'crumbs' },
          h('button', { class: 'link', onclick: () => { ui.groupId = null; renderList(); } }, 'Hosts'),
          ...crumbChain(ui.groupId).map((cg) => [h('span', { class: 'muted' }, ' / '), h('button', { class: 'link', onclick: () => { ui.groupId = cg.id; renderList(); } }, cg.name)]),
          g ? h('button', { class: 'icon-btn', title: 'Gruppe bearbeiten', onclick: () => editGroup(g) }, icon('edit', 14)) : null));
      }

      const searching = !!ui.query || !!ui.tag;
      const groups = searching ? [] : S().groups.filter((g) => (g.parentId || null) === ui.groupId).sort(byName);
      const hosts = filteredHosts();

      if (groups.length) {
        body.appendChild(h('div', { class: 'section-title' }, 'Gruppen'));
        const gWrap = h('div', { class: view === 'grid' ? 'card-grid' : 'row-list' });
        for (const g of groups) gWrap.appendChild(groupCard(g, view));
        body.appendChild(gWrap);
      }
      body.appendChild(h('div', { class: 'section-title' }, searching ? `Treffer (${hosts.length})` : 'Hosts'));
      if (!hosts.length) {
        body.appendChild(emptyState());
        return;
      }
      const wrap = h('div', { class: view === 'grid' ? 'card-grid' : 'row-list' });
      for (const host of hosts) wrap.appendChild(hostCard(host, view));
      body.appendChild(wrap);
    }
    renderList();
    setTimeout(() => quick.focus(), 0);
  }

  function emptyState() {
    const hasAny = S().hosts.length > 0;
    return h('div', { class: 'empty' },
      icon('hosts', 40),
      h('h3', null, hasAny ? 'Keine passenden Hosts' : 'Noch keine Hosts'),
      h('p', { class: 'muted' }, hasAny ? 'Passe Suche oder Filter an.' : 'Lege deinen ersten Server an oder importiere Einträge aus ~/.ssh/config.'),
      hasAny ? null : h('div', { class: 'row gap' },
        h('button', { class: 'btn btn-primary', onclick: () => editHost() }, icon('plus', 15), 'Neuer Host'),
        h('button', { class: 'btn', onclick: () => importSshConfig() }, icon('import', 15), 'SSH-Config importieren')));
  }

  const byName = (a, b) => String(a.name || a.label || a.address).localeCompare(String(b.name || b.label || b.address), 'de', { sensitivity: 'base', numeric: true });

  function crumbChain(gid) {
    const chain = [];
    const seen = new Set();
    let g = TP.store.byId('groups', gid);
    while (g && !seen.has(g.id)) { seen.add(g.id); chain.unshift(g); g = TP.store.byId('groups', g.parentId); }
    return chain;
  }

  function allTags() {
    const set = new Set();
    for (const hst of S().hosts) for (const t of hst.tags || []) set.add(t);
    return [...set].sort();
  }

  function descendantGroupIds(gid, st = S()) {
    const out = new Set([gid]);
    let added = true;
    while (added) {
      added = false;
      for (const g of st.groups) if (g.parentId && out.has(g.parentId) && !out.has(g.id)) { out.add(g.id); added = true; }
    }
    return out;
  }

  function filteredHosts() {
    const q = ui.query.trim().toLowerCase();
    let list = S().hosts;
    if (ui.tag) list = list.filter((x) => (x.tags || []).includes(ui.tag));
    if (q) {
      list = list.filter((x) => [x.label, x.address, x.username, ...(x.tags || []), TP.store.groupPath(x.groupId)].some((v) => String(v || '').toLowerCase().includes(q)));
    } else if (!ui.tag) {
      list = list.filter((x) => (x.groupId || null) === ui.groupId);
    }
    return [...list].sort(byName);
  }

  function hostCard(host, view) {
    const color = host.color || TP.colorFor(host.address);
    const card = h('div', {
      class: view === 'grid' ? 'card host-card' : 'row-item host-row',
      tabindex: '0',
      ondblclick: () => TP.term.openHost(host),
      onkeydown: (e) => { if (e.key === 'Enter') TP.term.openHost(host); },
      oncontextmenu: (e) => { e.preventDefault(); hostMenu(host, e.clientX, e.clientY); },
    },
    h('div', { class: 'avatar', style: { background: color } }, (host.label || host.address || '?').slice(0, 1).toUpperCase()),
    h('div', { class: 'card-text' },
      h('div', { class: 'card-title' }, host.label || host.address),
      h('div', { class: 'card-sub muted' }, TP.store.hostSubtitle(host)),
      (host.tags && host.tags.length) ? h('div', { class: 'tags' }, host.tags.map((t) => h('span', { class: 'tag-pill' }, t))) : null),
    h('div', { class: 'card-actions' },
      h('button', { class: 'icon-btn', title: 'Verbinden', onclick: (e) => { e.stopPropagation(); TP.term.openHost(host); } }, icon('terminal', 16)),
      h('button', { class: 'icon-btn', title: 'SFTP', onclick: (e) => { e.stopPropagation(); TP.sftp.open({ hostId: host.id }); } }, icon('sftp', 16)),
      h('button', { class: 'icon-btn', title: 'Bearbeiten', onclick: (e) => { e.stopPropagation(); editHost(host); } }, icon('edit', 16))));
    return card;
  }

  function groupCard(g, view) {
    const count = S().hosts.filter((x) => descendantGroupIds(g.id).has(x.groupId)).length;
    return h('div', {
      class: view === 'grid' ? 'card group-card' : 'row-item group-row',
      onclick: () => { ui.groupId = g.id; TP.app.renderView(); },
      oncontextmenu: (e) => {
        e.preventDefault();
        TP.contextMenu(e.clientX, e.clientY, [
          { label: 'Öffnen', icon: 'group', onClick: () => { ui.groupId = g.id; TP.app.renderView(); } },
          { label: 'Alle Hosts verbinden', icon: 'terminal', onClick: () => S().hosts.filter((x) => x.groupId === g.id).forEach((x) => TP.term.openHost(x)) },
          { label: 'Alle Hosts im Split-View verbinden', icon: 'grid', onClick: () => TP.term.openGrid(S().hosts.filter((x) => x.groupId === g.id).map((x) => TP.term.hostSpec(x)), g.name) },
          { label: 'Bearbeiten …', icon: 'edit', onClick: () => editGroup(g) },
          '-',
          { label: 'Gruppe löschen', icon: 'trash', danger: true, onClick: () => deleteGroup(g) },
        ]);
      },
    },
    h('div', { class: 'avatar group' }, icon('group', 18)),
    h('div', { class: 'card-text' }, h('div', { class: 'card-title' }, g.name), h('div', { class: 'card-sub muted' }, `${count} Host${count === 1 ? '' : 's'}`)));
  }

  function hostMenu(host, x, y) {
    TP.contextMenu(x, y, [
      { label: 'Verbinden', icon: 'terminal', onClick: () => TP.term.openHost(host) },
      { label: 'SFTP öffnen', icon: 'sftp', onClick: () => TP.sftp.open({ hostId: host.id }) },
      '-',
      { label: 'Bearbeiten …', icon: 'edit', onClick: () => editHost(host) },
      { label: 'Duplizieren', icon: 'copy', onClick: () => duplicateHost(host) },
      { label: 'SSH-Befehl kopieren', onClick: () => window.tp.clipboard.write(`ssh ${host.port && Number(host.port) !== 22 ? '-p ' + host.port + ' ' : ''}${TP.store.hostSubtitle(host).replace(/:\d+$/, '')}`).then(() => toast('Kopiert', 'success')) },
      '-',
      { label: 'Löschen', icon: 'trash', danger: true, onClick: () => deleteHost(host) },
    ]);
  }

  async function duplicateHost(host) {
    const copy = { ...host };
    delete copy.id; delete copy.hasPassword; delete copy.createdAt; delete copy.updatedAt;
    copy.label = (host.label || host.address) + ' (Kopie)';
    await TP.store.save('hosts', copy);
    toast('Host dupliziert (Passwort wurde nicht übernommen)', 'success');
  }

  async function deleteHost(host, src = TP.localSource) {
    if (!(await TP.confirmDialog('Host löschen?', `„${host.label || host.address}“ und zugehörige Port-Forwarding-Regeln werden gelöscht.`, { danger: true, okLabel: 'Löschen' }))) return;
    await src.remove('hosts', host.id);
  }

  async function deleteGroup(g, src = TP.localSource) {
    if (!(await TP.confirmDialog('Gruppe löschen?', `„${g.name}“ wird gelöscht. Enthaltene Hosts und Untergruppen bleiben erhalten und wandern eine Ebene nach oben (in die übergeordnete Gruppe).`, { danger: true, okLabel: 'Löschen' }))) return;
    if (ui.groupId === g.id) ui.groupId = null;
    await src.remove('groups', g.id);
  }

  // ---- editors ---------------------------------------------------------------------
  // All editors take a data source (TP.localSource or a vault source, see views/vaults.js).
  function groupOptions(excludeId, src = TP.localSource) {
    const exclude = excludeId ? descendantGroupIds(excludeId, src.state) : new Set();
    return [{ value: '', label: '— keine —' }, ...src.state.groups.filter((g) => !exclude.has(g.id)).map((g) => ({ value: g.id, label: src.groupPath(g.id) })).sort((a, b) => a.label.localeCompare(b.label))];
  }
  const keyOptions = (src = TP.localSource) => [{ value: '', label: '— keiner —' }, ...src.state.keys.map((k) => ({ value: k.id, label: `${k.label} (${k.type || 'Schlüssel'})` }))];
  const identityOptions = (src = TP.localSource) => [{ value: '', label: '— keine —' }, ...src.state.identities.map((i) => ({ value: i.id, label: `${i.label || i.username}` }))];
  const snippetOptions = (src = TP.localSource) => [{ value: '', label: '— keins —' }, ...src.state.snippets.map((s) => ({ value: s.id, label: s.name }))];

  function envEditor(values) {
    const list = h('div', { class: 'env-list' });
    const addRow = (k = '', v = '') => {
      const row = h('div', { class: 'env-row' },
        h('input', { class: 'input mono', placeholder: 'NAME', value: k }),
        h('input', { class: 'input mono', placeholder: 'Wert', value: v }),
        h('button', { class: 'icon-btn', type: 'button', onclick: () => row.remove() }, icon('close', 14)));
      list.appendChild(row);
    };
    for (const e of values.env || []) addRow(e.key, e.value);
    return h('div', null, list, h('button', { class: 'btn btn-small', type: 'button', onclick: () => addRow() }, icon('plus', 13), 'Variable'));
  }
  function readEnv(el) {
    return [...el.querySelectorAll('.env-row')].map((r) => { const [k, v] = r.querySelectorAll('input'); return { key: k.value.trim(), value: v.value }; }).filter((e) => e.key);
  }

  // Group context of the list view only applies to the local source.
  const defaultGroupId = (src) => (src.vaultId ? '' : ui.groupId || '');

  function editHost(host, src = TP.localSource) {
    const isNew = !host;
    const values = host ? { ...host, tags: (host.tags || []).join(', ') } : { port: 22, groupId: defaultGroupId(src), useAgent: true };
    const otherHosts = () => [{ value: '', label: '— direkt —' }, ...src.state.hosts.filter((x) => !host || x.id !== host.id).map((x) => ({ value: x.id, label: x.label || x.address }))];
    const f = TP.form([
      { type: 'section', label: 'Allgemein' },
      { key: 'label', label: 'Bezeichnung', placeholder: 'Mein Server' },
      { key: 'groupId', label: 'Gruppe', type: 'select', options: () => groupOptions(null, src) },
      { key: 'address', label: 'Adresse (IP oder Hostname)', placeholder: '192.168.1.10', full: false },
      { key: 'port', label: 'Port', type: 'number', placeholder: '22' },
      { key: 'tags', label: 'Tags (kommagetrennt)', placeholder: 'prod, web', full: true },
      { type: 'section', label: 'Anmeldung' },
      { key: 'identityId', label: 'Identität (aus Schlüsselbund)', type: 'select', options: () => identityOptions(src) },
      { key: 'username', label: 'Benutzername', placeholder: 'root' },
      { key: 'password', label: 'Passwort', type: 'password', keepHint: host && host.hasPassword ? '•••••• (gespeichert – leer lassen zum Beibehalten)' : '' },
      { key: 'keyId', label: 'SSH-Schlüssel', type: 'select', options: () => keyOptions(src) },
      { key: 'useAgent', label: 'SSH-Agent verwenden (falls verfügbar)', type: 'checkbox', default: true },
      { key: 'agentForwarding', label: 'Agent-Forwarding', type: 'checkbox' },
      { type: 'section', label: 'Erweitert' },
      { key: 'jumpHostId', label: 'Jump-Host', type: 'select', options: otherHosts },
      { key: 'keepAliveSeconds', label: 'Keep-Alive (Sekunden, leer = Standard)', type: 'number', placeholder: String(S().settings.keepAliveSeconds || 30) },
      { key: 'startupSnippetId', label: 'Startbefehl (Snippet)', type: 'select', options: () => snippetOptions(src) },
      { key: 'color', label: 'Farbe', type: 'color' },
      { type: 'section', label: 'Proxy' },
      { key: 'proxyType', label: 'Proxy-Typ', type: 'select', options: [{ value: '', label: '— kein Proxy —' }, { value: 'socks5', label: 'SOCKS5' }, { value: 'http', label: 'HTTP CONNECT' }] },
      { key: 'proxyHost', label: 'Proxy-Host', placeholder: 'proxy.example.com' },
      { key: 'proxyPort', label: 'Proxy-Port', type: 'number', placeholder: '1080 / 3128' },
      { key: 'proxyUser', label: 'Proxy-Benutzer (optional)' },
      { key: 'proxyPassword', label: 'Proxy-Passwort', type: 'password', keepHint: host && host.hasProxyPassword ? '•••••• (gespeichert)' : '' },
      { key: 'env', label: 'Umgebungsvariablen', type: 'custom', full: true, render: envEditor, read: readEnv, help: 'Der Server muss die Variablen per AcceptEnv erlauben.' },
    ], { ...values, color: values.color || TP.colorFor(values.address || 'x').replace(/hsl\((\d+) (\d+)% (\d+)%\)/, (m, hh, ss, ll) => hslToHex(+hh, +ss, +ll)) });
    if (host && host.hasPassword) {
      const pw = f.inputs.password.el;
      const clearBtn = h('button', { class: 'btn btn-small', type: 'button', onclick: () => { pw.dataset.clear = '1'; pw.placeholder = 'Wird beim Speichern entfernt'; } }, 'Gespeichertes Passwort entfernen');
      pw.parentElement.appendChild(clearBtn);
    }
    const save = async (connect) => {
      const v = f.read();
      if (!v.address || !v.address.trim()) { toast('Bitte eine Adresse angeben', 'error'); return false; }
      if (f.inputs.password.el.dataset.clear === '1' && !f.inputs.password.el.value) v.password = '';
      const item = {
        ...(host ? { id: host.id } : {}),
        label: v.label.trim() || v.address.trim(),
        address: v.address.trim(),
        port: v.port || 22,
        groupId: v.groupId || null,
        tags: v.tags.split(',').map((t) => t.trim()).filter(Boolean),
        identityId: v.identityId || null,
        username: v.username.trim(),
        password: v.password,
        keyId: v.keyId || null,
        useAgent: v.useAgent,
        agentForwarding: v.agentForwarding,
        jumpHostId: v.jumpHostId || null,
        keepAliveSeconds: v.keepAliveSeconds,
        startupSnippetId: v.startupSnippetId || null,
        color: v.color,
        env: v.env,
        proxyType: v.proxyType || '',
        proxyHost: (v.proxyHost || '').trim(),
        proxyPort: v.proxyPort,
        proxyUser: (v.proxyUser || '').trim(),
        proxyPassword: v.proxyPassword,
      };
      const saved = await TP.guard(src.save('hosts', item), isNew ? 'Host angelegt' : 'Gespeichert');
      if (!saved) return false;
      if (connect) TP.term.openHost(saved, { vaultId: src.vaultId });
      return saved;
    };
    const actions = [];
    if (!isNew) actions.push({ label: 'Löschen', danger: true, left: true, onClick: async () => { await deleteHost(host, src); } });
    actions.push({ label: 'Abbrechen', value: null }, { label: 'Speichern & verbinden', onClick: () => save(true) }, { label: 'Speichern', primary: true, onClick: () => save(false) });
    TP.modal({ title: isNew ? 'Neuer Host' : `Host bearbeiten – ${host.label || host.address}`, width: 640, body: f.el, actions });
  }

  function hslToHex(hh, s, l) {
    s /= 100; l /= 100;
    const k = (n) => (n + hh / 30) % 12;
    const a = s * Math.min(l, 1 - l);
    const f = (n) => Math.round(255 * (l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1))))).toString(16).padStart(2, '0');
    return `#${f(0)}${f(8)}${f(4)}`;
  }

  function editGroup(g, src = TP.localSource) {
    const isNew = !g;
    const f = TP.form([
      { key: 'name', label: 'Name', placeholder: 'Produktion', full: true },
      { key: 'parentId', label: 'Übergeordnete Gruppe', type: 'select', options: () => groupOptions(g && g.id, src), full: true },
      { type: 'section', label: 'Standardwerte für Hosts dieser Gruppe' },
      { key: 'username', label: 'Benutzername', placeholder: 'leer = nicht vorgeben' },
      { key: 'port', label: 'Port', type: 'number' },
      { key: 'identityId', label: 'Identität', type: 'select', options: () => identityOptions(src) },
      { key: 'keyId', label: 'SSH-Schlüssel', type: 'select', options: () => keyOptions(src) },
      { key: 'jumpHostId', label: 'Jump-Host', type: 'select', options: () => [{ value: '', label: '— direkt —' }, ...src.state.hosts.map((x) => ({ value: x.id, label: x.label || x.address }))] },
      { key: 'startupSnippetId', label: 'Startbefehl (Snippet)', type: 'select', options: () => snippetOptions(src) },
    ], g || { parentId: defaultGroupId(src) });
    TP.modal({
      title: isNew ? 'Neue Gruppe' : `Gruppe bearbeiten – ${g.name}`,
      width: 560,
      body: h('div', null, f.el, h('p', { class: 'help' }, 'Hosts übernehmen leere Felder aus ihrer Gruppe (und übergeordneten Gruppen).')),
      actions: [
        ...(isNew ? [] : [{ label: 'Löschen', danger: true, left: true, onClick: async () => { await deleteGroup(g, src); } }]),
        { label: 'Abbrechen', value: null },
        {
          label: 'Speichern', primary: true, onClick: async () => {
            const v = f.read();
            if (!v.name.trim()) { toast('Bitte einen Namen angeben', 'error'); return false; }
            return TP.guard(src.save('groups', { ...(g ? { id: g.id } : {}), name: v.name.trim(), parentId: v.parentId || null, username: v.username.trim(), port: v.port, identityId: v.identityId || null, keyId: v.keyId || null, jumpHostId: v.jumpHostId || null, startupSnippetId: v.startupSnippetId || null }), 'Gespeichert');
          },
        },
      ],
    });
  }

  async function importSshConfig(useDialog = false) {
    let entries;
    try { entries = await window.tp.sshConfig.preview(useDialog); } catch (e) { toast(e.message, 'error'); return; }
    if (entries === null) return;
    if (!entries.length) {
      const ok = await TP.confirmDialog('Keine Einträge gefunden', '~/.ssh/config enthält keine importierbaren Hosts. Eine andere Datei wählen?', { okLabel: 'Datei wählen …' });
      if (ok) importSshConfig(true);
      return;
    }
    const existing = new Set(S().hosts.map((x) => `${x.address}:${x.port}:${x.username}`));
    const rows = entries.map((e) => {
      const dup = existing.has(`${e.address}:${e.port}:${e.username}`);
      const cb = h('input', { type: 'checkbox', checked: !dup });
      return { e, cb, el: h('label', { class: 'import-row' }, cb, h('strong', null, e.label), h('span', { class: 'muted' }, `${e.username ? e.username + '@' : ''}${e.address}:${e.port}`), e.identityFile ? h('span', { class: 'tag-pill' }, 'Schlüssel') : null, e.proxyJump ? h('span', { class: 'tag-pill' }, 'Jump') : null, dup ? h('span', { class: 'tag-pill warn' }, 'existiert') : null) };
    });
    TP.modal({
      title: `${entries.length} Hosts aus SSH-Config`,
      width: 620,
      body: h('div', { class: 'import-list' }, rows.map((r) => r.el), h('p', { class: 'help' }, 'Referenzierte IdentityFiles werden in den Schlüsselbund übernommen.')),
      actions: [
        { label: 'Andere Datei …', left: true, onClick: () => { importSshConfig(true); } },
        { label: 'Abbrechen', value: null },
        {
          label: 'Importieren', primary: true, onClick: async () => {
            const sel = rows.filter((r) => r.cb.checked).map((r) => r.e);
            if (!sel.length) return false;
            const n = await TP.guard(window.tp.sshConfig.import(sel));
            if (n !== undefined) { toast(`${n} Host(s) importiert`, 'success'); await TP.store.refresh(); }
            return true;
          },
        },
      ],
    });
  }

  TP.views = TP.views || {};
  TP.views.hosts = { render, editHost, editGroup, deleteHost, deleteGroup, importSshConfig };
})(window.TP);
