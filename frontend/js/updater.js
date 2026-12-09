'use strict';
// Auto-update: checks the latest GitHub release at start and every 6 hours (setting
// `autoUpdateCheck`), shows a card with the release notes, and installs on request.
// Installation and restart happen in the backend (update.rs); installs that would
// need admin rights only get a link to the release page.
(function (TP) {
  const { h, icon } = TP;
  const INTERVAL_MS = 6 * 60 * 60 * 1000;
  const FIRST_CHECK_MS = 8000;

  let last = null;          // last UpdateInfo
  let dismissed = null;     // version hidden with "Später" (until the next start)
  let card = null;
  let installing = false;
  let timer = null;

  const fmtMB = (n) => (n / 1048576).toFixed(1).replace('.', ',') + ' MB';

  async function check({ manual = false } = {}) {
    try {
      last = await window.tp.update.check();
    } catch (e) {
      if (manual) throw e;
      return null; // background checks stay silent (offline, rate limit, ...)
    }
    // While an install runs, its card (with the progress) stays as it is.
    if (last.available && !installing && (manual || last.version !== dismissed)) showCard(last);
    return last;
  }

  function closeCard() {
    if (card) { card.remove(); card = null; }
  }

  function showCard(info) {
    closeCard();
    const progress = h('div', { class: 'update-progress', hidden: true }, h('div', { class: 'update-bar' }, h('i')), h('span', { class: 'small muted' }, ''));
    // Release notes are Markdown; show them as plain text without the emphasis markers.
    const plain = (info.notes || '').replace(/\*\*|`/g, '').trim();
    const notes = plain ? h('details', { class: 'update-notes' }, h('summary', null, 'Neuerungen'), h('div', { class: 'small' }, plain)) : null;
    const errorLine = h('p', { class: 'small update-error', role: 'alert' });
    const actions = h('div', { class: 'update-actions' });
    const later = h('button', { class: 'btn', onclick: () => { dismissed = info.version; closeCard(); } }, 'Später');
    const release = h('button', { class: 'btn', onclick: () => window.tp.app.openExternal(info.releaseUrl) }, 'Release öffnen');
    if (info.mode === 'manual') {
      actions.append(later, h('button', { class: 'btn btn-primary', onclick: () => window.tp.app.openExternal(info.releaseUrl) }, icon('download', 14), ' Herunterladen'));
    } else {
      const go = h('button', { class: 'btn btn-primary', onclick: () => install(go, later, progress, errorLine) }, icon('download', 14), ' Jetzt aktualisieren');
      actions.append(release, later, go);
    }
    card = h('div', { class: 'update-card', role: 'status', 'aria-live': 'polite' },
      h('div', { class: 'update-head' }, icon('download', 16), h('strong', null, `TerminalPlus ${info.version} ist verfügbar`),
        h('button', { class: 'icon-btn update-close', title: 'Schließen', 'aria-label': 'Schließen', onclick: () => { if (installing) return; dismissed = info.version; closeCard(); } }, icon('close', 14))),
      h('div', { class: 'small muted' }, `Installiert: ${info.currentVersion}`),
      info.mode === 'manual' && info.reason ? h('p', { class: 'small update-reason' }, info.reason) : null,
      notes, progress, errorLine, actions);
    document.body.appendChild(card);
  }

  async function install(go, later, progress, errorLine) {
    if (installing) return;
    const ok = await TP.confirmDialog('Update installieren',
      'TerminalPlus lädt das Update, installiert es und startet neu. Offene Terminals und SSH-Verbindungen werden dabei beendet, entsperrte Vaults werden gesperrt.',
      { okLabel: 'Aktualisieren' });
    if (!ok) return;
    installing = true;
    errorLine.textContent = '';
    const closeBtn = card && card.querySelector('.update-close');
    go.disabled = true; later.disabled = true;
    if (closeBtn) closeBtn.disabled = true;
    progress.hidden = false;
    const bar = progress.querySelector('i');
    const label = progress.querySelector('span');
    label.textContent = 'Wird geladen …';
    const offP = window.tp.update.onProgress(({ downloaded, total }) => {
      if (total) { bar.style.width = Math.min(100, (downloaded / total) * 100).toFixed(1) + '%'; label.textContent = `${fmtMB(downloaded)} von ${fmtMB(total)}`; }
      else label.textContent = fmtMB(downloaded);
    });
    const offI = window.tp.update.onInstalling(() => { bar.style.width = '100%'; label.textContent = 'Wird installiert, TerminalPlus startet neu …'; });
    try {
      await window.tp.update.install();
      // The backend restarts the app; nothing else to do here.
    } catch (e) {
      installing = false;
      go.disabled = false; later.disabled = false;
      if (closeBtn) closeBtn.disabled = false;
      progress.hidden = true;
      errorLine.textContent = e.message;
    } finally {
      offP(); offI();
    }
  }

  function schedule() {
    clearInterval(timer);
    timer = null;
    if (TP.state.settings.autoUpdateCheck === false) return;
    timer = setInterval(() => { if (!installing) check(); }, INTERVAL_MS);
  }

  function init() {
    if (TP.state.info.selftest) return;
    setTimeout(() => { if (TP.state.settings.autoUpdateCheck !== false) check(); }, FIRST_CHECK_MS);
    schedule();
  }

  TP.updater = { init, check, schedule, get last() { return last; }, get installing() { return installing; } };
})(window.TP);
