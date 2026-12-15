'use strict';
// UI self-test. Runs only when the app is started with TP_SELFTEST=1
// (optionally TP_SELFTEST_SSH=host:port:user:password for a test server).
// Drives the real UI, reports the result to the backend and quits.
(function (TP) {
  const errors = [];
  window.addEventListener('error', (e) => errors.push(String(e.message)));
  window.addEventListener('unhandledrejection', (e) => errors.push(String(e.reason && e.reason.message ? e.reason.message : e.reason)));

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  async function until(fn, ms = 8000) {
    const end = Date.now() + ms;
    while (Date.now() < end) { try { if (await fn()) return true; } catch (_) { /* retry */ } await wait(100); }
    return false;
  }
  function buffer(p) { const b = p.term.buffer.active; let s = ''; for (let i = 0; i < b.length; i++) s += b.getLine(i).translateToString(true) + '\n'; return s; }

  async function run(info) {
    const steps = [];
    const step = async (name, fn) => {
      try { const detail = await fn(); steps.push({ name, ok: detail !== false, detail: detail === false ? 'false' : detail ?? null }); }
      catch (e) { steps.push({ name, ok: false, detail: e.message || String(e) }); }
    };
    // Auto-accept prompts (host key) by clicking the primary/danger button of the newest modal.
    const autoAccept = setInterval(() => {
      const btn = document.querySelector('.modal-backdrop:last-child .modal-footer .btn-primary, .modal-backdrop:last-child .modal-footer .btn-danger:not(.left)');
      const title = document.querySelector('.modal-backdrop:last-child .modal h2');
      if (btn && title && /Host|Schlüssel|Tab schließen/.test(title.textContent)) btn.click();
    }, 200);

    await step('views render', async () => {
      for (const v of ['hosts', 'keychain', 'forwards', 'snippets', 'knownhosts', 'history', 'settings', 'hosts']) { TP.app.navigate(v); await wait(80); }
      return `${document.querySelectorAll('.nav-item').length} nav items`;
    });

    await step('local terminal', async () => {
      TP.term.openLocal();
      const p = TP.term.currentPane();
      if (!(await until(() => p.status === 'connected'))) throw new Error('status ' + p.status);
      await wait(800);
      window.tp.session.write(p.sessionId, (info.platform === 'windows' ? 'echo TP_SELF_42' : 'echo TP_SELF_$((6*7))') + '\r');
      if (!(await until(() => /TP_SELF_42/.test(buffer(p).replace(/echo TP_SELF_[^\n]*/g, ''))))) throw new Error('no output: ' + buffer(p).slice(-200));
      return 'echo ok';
    });

    await step('split + broadcast', async () => {
      TP.term.split('row');
      const t = TP.term.currentTab();
      if (!(await until(() => t.panes.length === 2 && t.panes.every((p) => p.status === 'connected')))) throw new Error('panes ' + t.panes.map((p) => p.status));
      TP.term.toggleBroadcast();
      if (!t.broadcast) throw new Error('broadcast off');
      await wait(500);
      TP.term.writeToActive('echo BC_$((1+1))\r');
      const ok = await until(() => t.panes.every((p) => /BC_2/.test(buffer(p).replace(/echo BC_[^\n]*/g, ''))));
      TP.term.toggleBroadcast();
      if (!ok) throw new Error('broadcast output missing');
      TP.term.closeTab();
      return 'both panes';
    });

    await step('split view with 16 sessions', async () => {
      const specs = Array.from({ length: 17 }, (_, i) => ({ kind: 'local', title: `Lokal ${i + 1}` }));
      const t = TP.term.openGrid(specs);
      if (t.panes.length !== 16) throw new Error('panes ' + t.panes.length);
      if (!(await until(() => t.panes.every((p) => p.status === 'connected'), 20000))) throw new Error('status ' + t.panes.map((p) => p.status));
      if (t.el.querySelectorAll('.pane').length !== 16) throw new Error('dom panes');
      TP.term.split('row'); // limit reached: must not add a 17th
      if (t.panes.length !== 16) throw new Error('limit not enforced');
      for (let i = 0; i < 6; i++) TP.term.closePane();
      const left = t.el.querySelectorAll('.pane').length;
      const lonelyDividers = [...t.el.querySelectorAll('.divider')].filter((d) => !d.previousElementSibling || !d.nextElementSibling || d.nextElementSibling.classList.contains('divider'));
      if (t.panes.length !== 10 || left !== 10 || lonelyDividers.length) throw new Error(`after close: ${t.panes.length}/${left}/${lonelyDividers.length}`);
      TP.term.arrangeGrid();
      const rows = t.el.querySelectorAll(':scope > .split-col > .split-row').length;
      if (rows !== 3 || t.el.querySelectorAll('.pane').length !== 10) throw new Error('grid rows ' + rows);
      TP.term.closeTab();
      return '16 panes, limit, close, regrid';
    });

    await step('store + key generation', async () => {
      const k = await window.tp.keys.generate({ label: 'selftest-key', type: 'ed25519', comment: 'selftest' });
      await TP.store.refresh();
      if (!k.fingerprint || 'privateKey' in k) throw new Error('bad key object');
      await TP.store.remove('keys', k.id);
      return k.type;
    });

    if (info.selftestSsh) {
      const [host, port, user, pass] = info.selftestSsh.split(':');
      let hostId = null;
      await step('ssh session (host key prompt, echo, utf-8)', async () => {
        const h = await TP.store.save('hosts', { label: 'selftest', address: host, port: Number(port), username: user, password: pass, useAgent: false });
        hostId = h.id;
        TP.term.openHost(h);
        const p = TP.term.currentPane();
        if (!(await until(() => p.status === 'connected', 15000))) throw new Error('status ' + p.status + ' ' + buffer(p).slice(-200));
        window.tp.session.write(p.sessionId, 'grüße €\r');
        if (!(await until(() => buffer(p).includes('ECHO:grüße €')))) throw new Error(buffer(p).slice(-200));
        TP.term.closeTab();
        await TP.store.refresh();
        return `known hosts: ${TP.state.knownHosts.length}`;
      });
      await step('sftp list', async () => {
        await TP.sftp.open({ hostId });
        if (!(await until(() => document.querySelectorAll('.sftp-ws:not(.hidden) .file-panel:nth-child(2) tbody tr').length > 0, 10000))) throw new Error('no remote rows');
        const n = document.querySelectorAll('.sftp-ws .file-panel:nth-child(2) tbody tr').length;
        TP.term.closeTab();
        return `${n} remote entries`;
      });
      await step('cleanup', async () => {
        if (hostId) await TP.store.remove('hosts', hostId);
        for (const k of [...TP.state.knownHosts]) if (k.host.includes(port)) await TP.store.remove('knownHosts', k.id);
        await window.tp.store.clearHistory();
        return true;
      });
    }
    clearInterval(autoAccept);
    const ok = steps.every((s) => s.ok) && errors.length === 0;
    await window.tp.app.selftestReport({ ok, steps, errors });
  }

  TP.selftest = { run };
})(window.TP);
