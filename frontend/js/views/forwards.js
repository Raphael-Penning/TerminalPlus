'use strict';
// Port forwarding rules: local, remote, dynamic (SOCKS5).
(function (TP) {
  const { h, icon, toast } = TP;
  const S = () => TP.state;
  const TYPES = {
    local: { label: 'Lokal', desc: 'Lokalen Port über den Server zu einem Ziel weiterleiten (ssh -L)' },
    remote: { label: 'Remote', desc: 'Port auf dem Server zu einem Ziel in deinem Netz weiterleiten (ssh -R)' },
    dynamic: { label: 'Dynamisch (SOCKS)', desc: 'Lokaler SOCKS5-Proxy, der über den Server tunnelt (ssh -D)' },
  };

  function describe(r) {
    const bind = `${r.bindAddress || '127.0.0.1'}:${r.bindPort}`;
    if (r.type === 'dynamic') return `SOCKS5 auf ${bind}`;
    if (r.type === 'remote') return `Server ${bind} → ${r.destHost || '127.0.0.1'}:${r.destPort}`;
    return `${bind} → ${r.destHost}:${r.destPort}`;
  }

  // Status of a rule. Rules of a shared vault are keyed as "vaultId:id" when that key is taken.
  function statusOf(r, src = TP.localSource) {
    const all = S().forwardStatus;
    return (src.vaultId && all[src.vaultId + ':' + r.id]) || all[r.id] || null;
  }

  function render(root, src = TP.localSource) {
    TP.clear(root);
    root.append(
      h('div', { class: 'view-header' }, h('h1', null, 'Port-Forwarding'), h('p', { class: 'muted' }, 'SSH-Tunnel anlegen und mit einem Klick starten.')),
      h('div', { class: 'toolbar' }, h('div', { class: 'toolbar-actions' }, h('button', { class: 'btn btn-primary', onclick: () => edit(null, src) }, icon('plus', 15), 'Regel'))));
    if (!src.state.forwards.length) {
      root.appendChild(h('div', { class: 'empty' }, icon('forwards', 40), h('h3', null, 'Keine Regeln'), h('p', { class: 'muted' }, 'Leite z. B. eine entfernte Datenbank auf localhost:5432 weiter.'), h('button', { class: 'btn btn-primary', onclick: () => edit(null, src) }, icon('plus', 15), 'Neue Regel')));
      return;
    }
    const list = h('div', { class: 'row-list' });
    for (const r of src.state.forwards) {
      const st = statusOf(r, src);
      const state = st ? st.state : 'stopped';
      const host = src.byId('hosts', r.hostId);
      list.appendChild(h('div', { class: 'row-item', ondblclick: () => edit(r, src), oncontextmenu: (e) => { e.preventDefault(); TP.contextMenu(e.clientX, e.clientY, [{ label: state === 'stopped' ? 'Starten' : 'Stoppen', icon: state === 'stopped' ? 'play' : 'stop', onClick: () => toggle(r, state, src) }, { label: 'Bearbeiten …', icon: 'edit', onClick: () => edit(r, src) }, { label: 'Duplizieren', icon: 'copy', onClick: () => { const c = { ...r }; delete c.id; c.label = (r.label || '') + ' (Kopie)'; src.save('forwards', c); } }, '-', { label: 'Löschen', icon: 'trash', danger: true, onClick: () => del(r, src) }]); } },
        h('div', { class: `status-dot ${state}` }),
        h('div', { class: 'card-text' },
          h('div', { class: 'card-title' }, r.label || describe(r), h('span', { class: 'tag-pill' }, TYPES[r.type] ? TYPES[r.type].label : r.type), r.autoStart ? h('span', { class: 'tag-pill' }, 'Autostart') : null),
          h('div', { class: 'card-sub muted' }, `${describe(r)} · über ${host ? host.label || host.address : '⚠ Host fehlt'}${st && st.connections ? ` · ${st.connections} Verbindung(en)` : ''}${st && st.error ? ' · ' + st.error : ''}`)),
        h('div', { class: 'card-actions always' },
          h('button', { class: 'btn btn-small' + (state === 'running' ? '' : ' btn-primary'), disabled: state === 'connecting', onclick: () => toggle(r, state, src) }, icon(state === 'stopped' ? 'play' : 'stop', 13), state === 'connecting' ? 'Verbinde …' : state === 'running' ? 'Stoppen' : 'Starten'),
          h('button', { class: 'icon-btn', title: 'Bearbeiten', onclick: () => edit(r, src) }, icon('edit', 16)))));
    }
    root.appendChild(list);
  }

  async function toggle(r, state, src = TP.localSource) {
    if (state === 'stopped') {
      try {
        S().forwardStatus = await window.tp.forward.start(r.id, src.vaultId);
        toast(`Tunnel „${r.label || describe(r)}“ läuft`, 'success');
      } catch (e) { toast(e.message, 'error', 5000); }
    } else {
      S().forwardStatus = await window.tp.forward.stop(r.id, src.vaultId);
    }
    TP.store.emit();
  }

  async function del(r, src = TP.localSource) {
    if (!(await TP.confirmDialog('Regel löschen?', `„${r.label || describe(r)}“ wird gelöscht.`, { danger: true, okLabel: 'Löschen' }))) return;
    await window.tp.forward.stop(r.id, src.vaultId);
    await src.remove('forwards', r.id);
  }

  function edit(r, src = TP.localSource) {
    if (!src.state.hosts.length) { toast('Lege zuerst einen Host an', 'info'); return; }
    const values = r || { type: 'local', bindAddress: '127.0.0.1', destHost: '127.0.0.1' };
    const f = TP.form([
      { key: 'type', label: 'Typ', type: 'select', options: Object.entries(TYPES).map(([value, t]) => ({ value, label: t.label })), full: true },
      { key: 'label', label: 'Bezeichnung', placeholder: 'Datenbank', full: true },
      { key: 'hostId', label: 'SSH-Host', type: 'select', options: () => src.state.hosts.map((x) => ({ value: x.id, label: x.label || x.address })), full: true },
      { key: 'bindAddress', label: 'Bind-Adresse', placeholder: '127.0.0.1' },
      { key: 'bindPort', label: 'Port', type: 'number', placeholder: '8080' },
      { key: 'destHost', label: 'Zielhost', placeholder: '127.0.0.1' },
      { key: 'destPort', label: 'Zielport', type: 'number', placeholder: '80' },
      { key: 'autoStart', label: 'Beim Start von TerminalPlus automatisch starten', type: 'checkbox', full: true },
    ], values);
    const desc = h('p', { class: 'help' });
    const typeSel = f.inputs.type.el;
    const sync = () => {
      const t = typeSel.value;
      desc.textContent = TYPES[t].desc;
      for (const k of ['destHost', 'destPort']) f.inputs[k].el.closest('.field').classList.toggle('hidden', t === 'dynamic');
      f.inputs.bindAddress.el.closest('.field').querySelector('span').textContent = t === 'remote' ? 'Bind-Adresse (auf dem Server)' : 'Bind-Adresse (lokal)';
      f.inputs.bindPort.el.closest('.field').querySelector('span').textContent = t === 'remote' ? 'Port (auf dem Server)' : 'Lokaler Port';
    };
    typeSel.addEventListener('change', sync);
    sync();
    TP.modal({
      title: r ? 'Regel bearbeiten' : 'Neue Port-Forwarding-Regel', width: 560, body: h('div', null, desc, f.el),
      actions: [
        ...(r ? [{ label: 'Löschen', danger: true, left: true, onClick: () => del(r, src) }] : []),
        { label: 'Abbrechen', value: null },
        {
          label: 'Speichern', primary: true, onClick: () => {
            const v = f.read();
            const port = Number(v.bindPort);
            if (!port || port < 1 || port > 65535) { toast('Ungültiger Port', 'error'); return false; }
            if (v.type !== 'dynamic' && (!v.destHost || !Number(v.destPort))) { toast('Zielhost und Zielport angeben', 'error'); return false; }
            return TP.guard(src.save('forwards', { ...(r ? { id: r.id } : {}), ...v, bindPort: port, destPort: v.destPort ? Number(v.destPort) : null, bindAddress: v.bindAddress || '127.0.0.1' }), 'Gespeichert');
          },
        },
      ],
    });
  }

  TP.views.forwards = { render, edit, toggle, del, statusOf, describe };
})(window.TP);
