'use strict';
// Settings view with live preview of terminal appearance.
(function (TP) {
  const { h, icon } = TP;
  const FONTS = ['SF Mono, Menlo, Monaco, monospace', 'Menlo, monospace', 'Monaco, monospace', 'Courier New, monospace', 'JetBrains Mono, Menlo, monospace', 'Fira Code, Menlo, monospace', 'Cascadia Code, Menlo, monospace', 'Source Code Pro, Menlo, monospace', 'Ubuntu Mono, Menlo, monospace', 'IBM Plex Mono, Menlo, monospace'];

  function render(root) {
    TP.clear(root);
    const s = TP.state.settings;
    const set = (patch) => TP.store.setSettings(patch);

    const row = (label, control, help) => h('div', { class: 'setting-row' }, h('div', null, h('div', { class: 'setting-label' }, label), help ? h('div', { class: 'help' }, help) : null), control);
    const select = (key, options, cast = (v) => v) => {
      const el = h('select', { class: 'input' }, options.map((o) => h('option', { value: o.value, selected: String(s[key]) === String(o.value) }, o.label)));
      el.addEventListener('change', () => set({ [key]: cast(el.value) }));
      return el;
    };
    const toggle = (key) => {
      const el = h('input', { type: 'checkbox', class: 'switch', checked: !!s[key] });
      el.addEventListener('change', () => set({ [key]: el.checked }));
      return el;
    };
    const number = (key, min, max, step = 1) => {
      const el = h('input', { type: 'number', class: 'input narrow', min, max, step, value: s[key] });
      el.addEventListener('change', () => { const v = Math.min(max, Math.max(min, Number(el.value) || min)); el.value = v; set({ [key]: v }); });
      return el;
    };
    const text = (key, placeholder) => {
      const el = h('input', { class: 'input', value: s[key] || '', placeholder, spellcheck: 'false' });
      el.addEventListener('change', () => set({ [key]: el.value.trim() }));
      return el;
    };

    const updateToggle = () => {
      const el = h('input', { type: 'checkbox', class: 'switch', checked: s.autoUpdateCheck !== false });
      el.addEventListener('change', async () => { await set({ autoUpdateCheck: el.checked }); TP.updater.schedule(); });
      return el;
    };
    const updateCheckButton = () => {
      const status = h('span', { class: 'small muted update-status', 'aria-live': 'polite' });
      const btn = h('button', { class: 'btn' }, icon('refresh', 14), ' Jetzt prüfen');
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        status.className = 'small muted update-status';
        status.textContent = 'Suche nach Updates …';
        try {
          const info = await TP.updater.check({ manual: true });
          status.textContent = info.available ? `Version ${info.version} ist verfügbar.` : 'TerminalPlus ist aktuell.';
          if (!info.available && info.mode === 'manual' && info.reason) status.textContent += ' ' + info.reason;
        } catch (e) {
          status.className = 'small update-status err-text';
          status.textContent = e.message;
        } finally {
          btn.disabled = false;
        }
      });
      return h('div', { class: 'update-check' }, status, btn);
    };

    const fontOptions = [...new Set([s.fontFamily, ...FONTS])].map((f) => ({ value: f, label: f.split(',')[0] }));
    const themeCards = h('div', { class: 'theme-grid' }, Object.entries(TP.themes).map(([name, t]) => h('button', {
      class: 'theme-card' + (s.terminalTheme === name ? ' on' : ''), onclick: () => set({ terminalTheme: name }),
      style: { background: t.background, color: t.foreground },
    }, h('div', { class: 'theme-swatches' }, ['red', 'green', 'yellow', 'blue', 'magenta', 'cyan'].map((c) => h('i', { style: { background: t[c] } }))), h('div', { class: 'theme-sample mono' }, h('span', { style: { color: t.green } }, '➜ '), h('span', { style: { color: t.blue } }, '~ '), 'ls -la'), h('div', { class: 'theme-name' }, name))));

    root.append(
      h('div', { class: 'view-header' }, h('h1', null, 'Einstellungen'), h('p', { class: 'muted' }, 'Änderungen werden sofort übernommen.')),
      h('div', { class: 'settings' },
        h('h3', null, 'Darstellung'),
        row('App-Erscheinungsbild', select('appTheme', [{ value: 'dark', label: 'Dunkel' }, { value: 'light', label: 'Hell' }, { value: 'system', label: 'System' }])),
        row('Terminal-Farbschema', themeCards),
        row('Schriftart', select('fontFamily', fontOptions), 'Nicht installierte Schriften fallen auf Menlo zurück.'),
        row('Schriftgröße', number('fontSize', 8, 32)),
        row('Zeilenhöhe', number('lineHeight', 1, 2, 0.05)),
        row('Zeichenabstand', number('letterSpacing', 0, 5, 0.5)),
        row('Cursor', select('cursorStyle', [{ value: 'block', label: 'Block' }, { value: 'bar', label: 'Strich' }, { value: 'underline', label: 'Unterstrich' }])),
        row('Cursor blinkt', toggle('cursorBlink')),

        h('h3', null, 'Terminal'),
        row('Scrollback (Zeilen)', number('scrollback', 500, 200000, 500)),
        row('Markieren kopiert automatisch', toggle('copyOnSelect')),
        row('Rechtsklick fügt ein', toggle('rightClickPaste'), 'Sonst öffnet ein Rechtsklick das Kontextmenü.'),
        row('Glocke', select('bell', [{ value: 'visual', label: 'Visuell (Aufblitzen)' }, { value: 'none', label: 'Aus' }])),
        row('Backspace sendet', select('backspace', [{ value: 'del', label: 'DEL (^?) – Standard' }, { value: 'ctrl-h', label: 'Ctrl+H (^H)' }]), 'Für ältere Systeme, die ^H erwarten.'),
        row('Lokale Shell', text('defaultShell', 'Standard: ' + 'Login-Shell ($SHELL)'), 'z. B. /bin/zsh, /bin/bash, /opt/homebrew/bin/fish'),
        row('Lokales Terminal beim Start öffnen', toggle('openLocalOnStart')),

        h('h3', null, 'SSH'),
        row('Keep-Alive-Intervall (Sekunden)', number('keepAliveSeconds', 0, 600), '0 = deaktiviert. Kann pro Host überschrieben werden.'),
        row('Automatisch neu verbinden', toggle('autoReconnect'), 'Getrennte SSH-Sitzungen nach kurzer Pause erneut verbinden.'),
        row('Vor dem Schließen aktiver Sitzungen fragen', toggle('confirmClose')),

        h('h3', null, 'SFTP'),
        row('Versteckte Dateien anzeigen', toggle('sftpShowHidden')),

        h('h3', null, 'Vaults'),
        row('Auto-Lock nach Inaktivität (Minuten)', number('vaultAutoLockMinutes', 0, 1440), '0 = aus. Standard: 15 Minuten. Laufende SSH-Sitzungen und Forwards bleiben beim Sperren bestehen.'),
        row('Beim Sperren des Systems sperren', toggle('vaultLockOnScreenLock'), 'Gilt für Windows (Win+L), die macOS-Bildschirmsperre und Linux-Session-Locks.'),

        h('h3', null, 'Updates'),
        row('Automatisch nach Updates suchen', updateToggle(), 'Beim Start und alle 6 Stunden. Updates werden nur nach deiner Bestätigung installiert.'),
        row('Version ' + (TP.state.info.version || ''), updateCheckButton()),

        h('h3', null, 'Daten'),
        row('Speicherort', h('code', { class: 'small' }, TP.state.info.userData || ''), 'Passwörter, Passphrasen und private Schlüssel werden mit dem macOS-Schlüsselbund verschlüsselt.'),
        row('SSH-Agent', h('span', { class: TP.state.info.agent ? 'ok-text' : 'muted' }, TP.state.info.agent ? 'Verfügbar' : 'Nicht gefunden (SSH_AUTH_SOCK)')),
        h('div', { class: 'about muted small' }, icon('terminal', 14), ` TerminalPlus ${TP.state.info.version || ''}`)));
  }

  TP.views.settings = { render };
})(window.TP);
