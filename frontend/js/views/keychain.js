'use strict';
// Keychain view: SSH keys (generate / import / export) and identities.
(function (TP) {
  const { h, icon, toast } = TP;
  // Every function takes a data source as last parameter (TP.localSource or a vault source).
  function render(root, src = TP.localSource) {
    TP.clear(root);
    root.append(
      h('div', { class: 'view-header' }, h('h1', null, 'Schlüsselbund'), h('p', { class: 'muted' }, 'SSH-Schlüssel und wiederverwendbare Identitäten. Geheimnisse werden mit dem macOS-Schlüsselbund verschlüsselt gespeichert.')),
      h('div', { class: 'toolbar' }, h('div', { class: 'toolbar-actions' },
        h('button', { class: 'btn btn-primary', onclick: () => generateKey(src) }, icon('plus', 15), 'Schlüssel erzeugen'),
        h('button', { class: 'btn', onclick: () => importKey(null, src) }, icon('import', 15), 'Schlüssel importieren'),
        h('button', { class: 'btn', onclick: () => editIdentity(null, src) }, icon('user', 15), 'Identität'))));

    const dropZone = h('div', { class: 'drop-hint muted small' }, 'Tipp: Private-Key-Datei hierher ziehen zum Importieren');
    root.appendChild(dropZone);
    root.ondragover = (e) => { e.preventDefault(); dropZone.classList.add('on'); };
    root.ondragleave = () => dropZone.classList.remove('on');
    root.ondrop = async (e) => {
      e.preventDefault();
      dropZone.classList.remove('on');
      const file = e.dataTransfer.files[0];
      if (file) importKey({ name: file.name, privateKey: await file.text() }, src);
    };
    renderKeys(root, src);
    renderIdentities(root, src);
  }

  function renderKeys(root, src = TP.localSource) {
    root.appendChild(h('div', { class: 'section-title' }, `Schlüssel (${src.state.keys.length})`));
    if (!src.state.keys.length) root.appendChild(h('div', { class: 'empty small' }, icon('key', 30), h('p', { class: 'muted' }, 'Noch keine Schlüssel. Erzeuge einen neuen Ed25519-Schlüssel oder importiere einen vorhandenen.')));
    const list = h('div', { class: 'row-list' });
    for (const k of src.state.keys) {
      list.appendChild(h('div', { class: 'row-item', oncontextmenu: (e) => { e.preventDefault(); keyMenu(k, e.clientX, e.clientY, src); }, ondblclick: () => showKey(k, src) },
        h('div', { class: 'avatar', style: { background: '#3f4a6b' } }, icon('key', 18)),
        h('div', { class: 'card-text' },
          h('div', { class: 'card-title' }, k.label, k.encrypted ? h('span', { class: 'tag-pill' }, 'Passphrase') : null),
          h('div', { class: 'card-sub muted mono small' }, `${k.type || ''}  ${k.fingerprint || ''}`)),
        h('div', { class: 'card-actions always' },
          h('button', { class: 'icon-btn', title: 'Öffentlichen Schlüssel kopieren', disabled: !k.publicKey, onclick: () => copyPublic(k) }, icon('copy', 16)),
          h('button', { class: 'icon-btn', title: 'Auf Host installieren', onclick: () => exportToHost(k, src) }, icon('upload', 16)),
          h('button', { class: 'icon-btn', title: 'Details', onclick: () => showKey(k, src) }, icon('eye', 16)),
          h('button', { class: 'icon-btn', title: 'Mehr', onclick: (e) => keyMenu(k, e.clientX, e.clientY, src) }, icon('more', 16)))));
    }
    root.appendChild(list);
  }

  function renderIdentities(root, src = TP.localSource) {
    root.appendChild(h('div', { class: 'section-title' }, `Identitäten (${src.state.identities.length})`));
    if (!src.state.identities.length) root.appendChild(h('p', { class: 'muted small pad' }, 'Eine Identität bündelt Benutzername, Passwort und/oder Schlüssel und kann mehreren Hosts zugewiesen werden.'));
    const ilist = h('div', { class: 'row-list' });
    for (const i of src.state.identities) {
      const key = i.keyId ? src.byId('keys', i.keyId) : null;
      ilist.appendChild(h('div', { class: 'row-item', ondblclick: () => editIdentity(i, src), oncontextmenu: (e) => { e.preventDefault(); TP.contextMenu(e.clientX, e.clientY, [{ label: 'Bearbeiten …', icon: 'edit', onClick: () => editIdentity(i, src) }, '-', { label: 'Löschen', icon: 'trash', danger: true, onClick: () => deleteIdentity(i, src) }]); } },
        h('div', { class: 'avatar', style: { background: TP.colorFor(i.username || i.label) } }, icon('user', 18)),
        h('div', { class: 'card-text' },
          h('div', { class: 'card-title' }, i.label || i.username),
          h('div', { class: 'card-sub muted' }, [i.username, i.hasPassword ? 'Passwort' : null, key ? `Schlüssel: ${key.label}` : null].filter(Boolean).join(' · '))),
        h('div', { class: 'card-actions always' }, h('button', { class: 'icon-btn', title: 'Bearbeiten', onclick: () => editIdentity(i, src) }, icon('edit', 16)))));
    }
    root.appendChild(ilist);
  }

  function keyMenu(k, x, y, src = TP.localSource) {
    TP.contextMenu(x, y, [
      { label: 'Details anzeigen', icon: 'eye', onClick: () => showKey(k, src) },
      { label: 'Öffentlichen Schlüssel kopieren', icon: 'copy', disabled: !k.publicKey, onClick: () => copyPublic(k) },
      { label: 'Auf Host installieren …', icon: 'upload', onClick: () => exportToHost(k, src) },
      { label: 'Privaten Schlüssel exportieren …', icon: 'download', onClick: () => TP.guard(window.tp.keys.exportPrivate(k.id, src.vaultId)) },
      { label: 'Umbenennen …', icon: 'edit', onClick: async () => { const v = await TP.promptDialog('Schlüssel umbenennen', { value: k.label }); if (v) src.save('keys', { id: k.id, label: v }); } },
      '-',
      { label: 'Löschen', icon: 'trash', danger: true, onClick: () => deleteKey(k, src) },
    ]);
  }

  async function copyPublic(k) {
    if (!k.publicKey) return;
    await window.tp.clipboard.write(k.publicKey);
    toast('Öffentlicher Schlüssel kopiert', 'success');
  }

  function showKey(k, src = TP.localSource) {
    const pub = h('textarea', { class: 'input mono', rows: 4, readonly: true });
    pub.value = k.publicKey || '(nicht verfügbar – Schlüssel ist verschlüsselt importiert)';
    const usedBy = src.state.hosts.filter((x) => x.keyId === k.id).map((x) => x.label || x.address);
    TP.modal({
      title: k.label, width: 620,
      body: h('div', { class: 'form' },
        h('div', { class: 'kv' }, h('span', null, 'Typ'), h('strong', null, k.type || '—')),
        h('div', { class: 'kv' }, h('span', null, 'Fingerprint'), h('code', null, k.fingerprint || '—')),
        h('div', { class: 'kv' }, h('span', null, 'Herkunft'), h('span', null, k.sourcePath ? k.sourcePath : k.generated ? 'In TerminalPlus erzeugt' : 'Importiert')),
        h('div', { class: 'kv' }, h('span', null, 'Verwendet von'), h('span', null, usedBy.length ? usedBy.join(', ') : '—')),
        h('label', { class: 'field full' }, h('span', null, 'Öffentlicher Schlüssel'), pub)),
      actions: [{ label: 'Schließen', value: null }, { label: 'Kopieren', primary: true, onClick: () => { copyPublic(k); return false; } }],
    });
  }

  function generateKey(src = TP.localSource) {
    const f = TP.form([
      { key: 'label', label: 'Bezeichnung', placeholder: 'Mein Laptop', full: true },
      { key: 'type', label: 'Typ', type: 'select', options: [{ value: 'ed25519', label: 'Ed25519 (empfohlen)' }, { value: 'ecdsa', label: 'ECDSA' }, { value: 'rsa', label: 'RSA' }] },
      { key: 'bits', label: 'Schlüssellänge', type: 'select', options: [{ value: '', label: 'Standard' }, { value: '2048', label: '2048 (RSA)' }, { value: '3072', label: '3072 (RSA)' }, { value: '4096', label: '4096 (RSA)' }, { value: '256', label: '256 (ECDSA)' }, { value: '384', label: '384 (ECDSA)' }, { value: '521', label: '521 (ECDSA)' }] },
      { key: 'comment', label: 'Kommentar', placeholder: 'benutzer@rechner', full: true },
      { key: 'passphrase', label: 'Passphrase (optional)', type: 'password' },
      { key: 'passphrase2', label: 'Passphrase wiederholen', type: 'password' },
    ], { type: 'ed25519' });
    TP.modal({
      title: 'Neuen SSH-Schlüssel erzeugen', width: 560, body: f.el,
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Erzeugen', primary: true, onClick: async () => {
          const v = f.read();
          if (v.passphrase !== v.passphrase2) { toast('Passphrasen stimmen nicht überein', 'error'); return false; }
          if (v.type === 'rsa' && v.bits && Number(v.bits) < 2048) { toast('RSA benötigt mindestens 2048 Bit', 'error'); return false; }
          if (v.type === 'ecdsa' && v.bits && ![256, 384, 521].includes(Number(v.bits))) { toast('ECDSA unterstützt 256, 384 oder 521 Bit', 'error'); return false; }
          if (v.type === 'ed25519') v.bits = '';
          const k = await TP.guard(window.tp.keys.generate({ label: v.label.trim(), type: v.type, bits: v.bits || undefined, comment: v.comment.trim(), passphrase: v.passphrase }, src.vaultId), 'Schlüssel erzeugt');
          if (!k) return false;
          await src.save('keys', { id: k.id, generated: true });
          showKey({ ...k, generated: true }, src);
          return true;
        },
      }],
    });
  }

  async function importKey(prefill, src = TP.localSource) {
    if (!prefill) {
      const choose = h('button', { class: 'btn', type: 'button' }, icon('folder', 14), 'Datei wählen …');
      prefill = { name: '', privateKey: '' };
      const f = TP.form([
        { key: 'label', label: 'Bezeichnung', placeholder: 'id_ed25519', full: true },
        { key: 'privateKey', label: 'Privater Schlüssel (PEM / OpenSSH)', type: 'textarea', rows: 8, full: true, placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----' },
        { key: 'passphrase', label: 'Passphrase (falls verschlüsselt)', type: 'password', full: true },
      ], {});
      choose.addEventListener('click', async () => {
        const r = await TP.guard(window.tp.keys.importFile());
        if (r) { f.inputs.privateKey.el.value = r.privateKey; if (!f.inputs.label.el.value) f.inputs.label.el.value = r.name; }
      });
      TP.modal({
        title: 'SSH-Schlüssel importieren', width: 600, body: h('div', null, h('div', { class: 'row gap' }, choose), f.el),
        actions: [{ label: 'Abbrechen', value: null }, { label: 'Importieren', primary: true, onClick: () => doImport(f.read(), src) }],
      });
      return;
    }
    // From drag & drop
    const pass = /ENCRYPTED|bcrypt/.test(prefill.privateKey) ? await TP.promptDialog('Passphrase', { type: 'password', label: `Passphrase für ${prefill.name}` }) : '';
    if (pass === null) return;
    doImport({ label: prefill.name, privateKey: prefill.privateKey, passphrase: pass || '' }, src);
  }

  async function doImport(v, src = TP.localSource) {
    if (!v.privateKey || !v.privateKey.includes('PRIVATE KEY')) { toast('Kein gültiger privater Schlüssel', 'error'); return false; }
    try {
      await window.tp.keys.import({ label: v.label.trim(), privateKey: v.privateKey, passphrase: v.passphrase }, src.vaultId);
      await src.refresh();
      toast('Schlüssel importiert', 'success');
      return true;
    } catch (e) {
      toast(e.message, 'error', 5000);
      return false;
    }
  }

  function exportToHost(k, src = TP.localSource) {
    if (!k.publicKey) { toast('Öffentlicher Schlüssel nicht verfügbar', 'error'); return; }
    if (!src.state.hosts.length) { toast('Lege zuerst einen Host an', 'info'); return; }
    const sel = h('select', { class: 'input' }, src.state.hosts.map((x) => h('option', { value: x.id }, `${x.label || x.address} (${src.hostSubtitle(x)})`)));
    TP.modal({
      title: `„${k.label}“ auf Host installieren`, width: 520,
      body: h('div', { class: 'form' }, h('label', { class: 'field full' }, h('span', null, 'Host'), sel), h('p', { class: 'help' }, 'Der öffentliche Schlüssel wird an ~/.ssh/authorized_keys angehängt (sofern noch nicht vorhanden). Die Anmeldung erfolgt mit den aktuell hinterlegten Zugangsdaten.')),
      actions: [{ label: 'Abbrechen', value: null }, {
        label: 'Installieren', primary: true, onClick: async () => {
          const ok = await TP.guard(window.tp.keys.installOnHost(k.id, sel.value, src.vaultId), 'Öffentlicher Schlüssel installiert');
          if (ok && (await TP.confirmDialog('Schlüssel zuweisen?', 'Soll dieser Schlüssel künftig für den Host verwendet werden?', { okLabel: 'Zuweisen' }))) {
            await src.save('hosts', { id: sel.value, keyId: k.id });
          }
          return ok !== undefined;
        },
      }],
    });
  }

  async function deleteKey(k, src = TP.localSource) {
    const used = src.state.hosts.filter((x) => x.keyId === k.id).length;
    if (!(await TP.confirmDialog('Schlüssel löschen?', `„${k.label}“ wird aus TerminalPlus entfernt.${used ? ` ${used} Host(s) verwenden ihn.` : ''} Dateien auf der Festplatte bleiben unberührt.`, { danger: true, okLabel: 'Löschen' }))) return;
    await src.remove('keys', k.id);
  }

  function editIdentity(i, src = TP.localSource) {
    const f = TP.form([
      { key: 'label', label: 'Bezeichnung', placeholder: 'Admin', full: true },
      { key: 'username', label: 'Benutzername', placeholder: 'root' },
      { key: 'password', label: 'Passwort', type: 'password', keepHint: i && i.hasPassword ? '•••••• (gespeichert)' : '' },
      { key: 'keyId', label: 'SSH-Schlüssel', type: 'select', options: () => [{ value: '', label: '— keiner —' }, ...src.state.keys.map((k) => ({ value: k.id, label: k.label }))], full: true },
    ], i || {});
    TP.modal({
      title: i ? 'Identität bearbeiten' : 'Neue Identität', width: 520, body: f.el,
      actions: [
        ...(i ? [{ label: 'Löschen', danger: true, left: true, onClick: () => deleteIdentity(i, src) }] : []),
        { label: 'Abbrechen', value: null },
        {
          label: 'Speichern', primary: true, onClick: () => {
            const v = f.read();
            if (!v.username.trim() && !v.label.trim()) { toast('Bitte Benutzername oder Bezeichnung angeben', 'error'); return false; }
            return TP.guard(src.save('identities', { ...(i ? { id: i.id } : {}), label: v.label.trim() || v.username.trim(), username: v.username.trim(), password: v.password, keyId: v.keyId || null }), 'Gespeichert');
          },
        },
      ],
    });
  }

  async function deleteIdentity(i, src = TP.localSource) {
    if (!(await TP.confirmDialog('Identität löschen?', `„${i.label || i.username}“ wird entfernt. Zugewiesene Hosts verlieren die Zuordnung.`, { danger: true, okLabel: 'Löschen' }))) return false;
    await src.remove('identities', i.id);
    return true;
  }

  TP.views.keychain = { render, renderKeys, renderIdentities, generateKey, importKey, showKey, exportToHost, deleteKey, editIdentity, deleteIdentity };
})(window.TP);
