'use strict';
/* global window, document */
// Shared renderer helpers: DOM builder, icons, modals, forms, toasts, prompts.
window.TP = window.TP || {};

(function (TP) {
  // ---- DOM ---------------------------------------------------------------------
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
        else if (k === 'html') el.innerHTML = v;
        else if (k === 'dataset') Object.assign(el.dataset, v);
        else if (v === true) el.setAttribute(k, '');
        else el.setAttribute(k, v);
      }
    }
    appendAll(el, children);
    return el;
  }
  function appendAll(el, children) {
    for (const c of children.flat(Infinity)) {
      if (c === null || c === undefined || c === false) continue;
      el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function esc(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

  // ---- icons (simple original line icons, 24x24 viewBox) ----------------------
  const ICONS = {
    hosts: '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r=".9" fill="currentColor"/><circle cx="7" cy="17" r=".9" fill="currentColor"/>',
    keychain: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8-8M16 7l2 2M14 9l2 2"/>',
    forwards: '<path d="M4 8h12M12 4l4 4-4 4M20 16H8M12 12l-4 4 4 4"/>',
    snippets: '<path d="M8 6l-5 6 5 6M16 6l5 6-5 6M13.5 4l-3 16"/>',
    knownhosts: '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
    history: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    sftp: '<path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2z"/><path d="M12 10v6M9.5 13.5L12 16l2.5-2.5"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    close: '<path d="M6 6l12 12M18 6L6 18"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M12 15h5"/>',
    folder: '<path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2z"/>',
    file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
    link: '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>',
    edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/>',
    trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
    copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 00-1-1H5a1 1 0 00-1 1v10a1 1 0 001 1h3"/>',
    play: '<path d="M7 5l12 7-12 7z"/>',
    stop: '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
    up: '<path d="M12 19V5M6 11l6-6 6 6"/>',
    refresh: '<path d="M20 11a8 8 0 10-2.3 5.7M20 5v6h-6"/>',
    download: '<path d="M12 4v12M7 11l5 5 5-5M5 20h14"/>',
    upload: '<path d="M12 20V8M7 13l5-5 5 5M5 4h14"/>',
    group: '<path d="M3 6a2 2 0 012-2h4l2 2h8a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2z"/><path d="M8 13h8"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8-8M16 7l2 2"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>',
    split: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M12 4v16"/>',
    splitH: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 12h18"/>',
    broadcast: '<circle cx="12" cy="12" r="2"/><path d="M8 8a5.5 5.5 0 000 8M16 8a5.5 5.5 0 010 8M5 5a9.5 9.5 0 000 14M19 5a9.5 9.5 0 010 14"/>',
    grid: '<rect x="4" y="4" width="7" height="7" rx="1"/><rect x="13" y="4" width="7" height="7" rx="1"/><rect x="4" y="13" width="7" height="7" rx="1"/><rect x="13" y="13" width="7" height="7" rx="1"/>',
    list: '<path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/>',
    import: '<path d="M12 3v12M7 10l5 5 5-5M4 15v4a2 2 0 002 2h12a2 2 0 002-2v-4"/>',
    more: '<circle cx="5" cy="12" r="1.3" fill="currentColor"/><circle cx="12" cy="12" r="1.3" fill="currentColor"/><circle cx="19" cy="12" r="1.3" fill="currentColor"/>',
    bolt: '<path d="M13 3L5 13h6l-1 8 8-10h-6z"/>',
    eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    home: '<path d="M3 11l9-7 9 7v9a1 1 0 01-1 1h-5v-6H9v6H4a1 1 0 01-1-1z"/>',
    vault: '<rect x="3" y="4" width="18" height="16" rx="2.5"/><circle cx="12" cy="12" r="3.6"/><path d="M12 8.4V6.5M12 17.5v-1.9M8.4 12H6.5M17.5 12h-1.9"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
  };
  function icon(name, size = 18) {
    const span = document.createElement('span');
    span.className = 'ico';
    span.innerHTML = `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ''}</svg>`;
    return span;
  }

  // ---- toasts ----------------------------------------------------------------
  function toast(message, kind = 'info', ms = 3200) {
    const root = document.getElementById('toasts');
    const el = h('div', { class: `toast toast-${kind}` }, message);
    root.appendChild(el);
    requestAnimationFrame(() => el.classList.add('show'));
    setTimeout(() => { el.classList.remove('show'); setTimeout(() => el.remove(), 250); }, ms);
  }

  // ---- modal ------------------------------------------------------------------
  const modalStack = [];
  function modal({ title, body, actions = [], width = 520, onClose, className = '', noEnterDefault = false }) {
    const root = document.getElementById('overlay-root');
    const backdrop = h('div', { class: 'modal-backdrop' });
    const footer = h('div', { class: 'modal-footer' });
    const box = h('div', { class: `modal ${className}`, style: { width: typeof width === 'number' ? width + 'px' : width }, role: 'dialog' },
      h('div', { class: 'modal-header' }, h('h2', null, title || ''), h('button', { class: 'icon-btn', onclick: () => close(null) }, icon('close', 16))),
      h('div', { class: 'modal-body' }, body),
      footer);
    let closed = false;
    function close(result) {
      if (closed) return;
      closed = true;
      backdrop.remove();
      const i = modalStack.indexOf(api);
      if (i >= 0) modalStack.splice(i, 1);
      if (onClose) onClose(result);
    }
    // While an async action runs (e.g. a YubiKey or PIN check), further clicks and Enter
    // presses are ignored, so a slow call is never started twice.
    let busy = false;
    for (const a of actions) {
      footer.appendChild(h('button', {
        class: `btn ${a.primary ? 'btn-primary' : ''} ${a.danger ? 'btn-danger' : ''} ${a.left ? 'left' : ''}`,
        onclick: async () => {
          if (busy) return;
          if (a.onClick) {
            busy = true;
            footer.querySelectorAll('button').forEach((b) => { b.disabled = true; });
            let r;
            try { r = await a.onClick(); } finally {
              busy = false;
              footer.querySelectorAll('button').forEach((b) => { b.disabled = false; });
            }
            if (r === false) return;
            close(r === undefined ? a.value : r);
          } else close(a.value);
        },
      }, a.label));
    }
    backdrop.appendChild(box);
    backdrop.addEventListener('mousedown', (e) => { if (e.target === backdrop) close(null); });
    root.appendChild(backdrop);
    const api = { close, box, footer, noEnterDefault };
    modalStack.push(api);
    setTimeout(() => {
      const f = box.querySelector('[autofocus], input:not([type=checkbox]):not([disabled]), textarea, select');
      if (f) f.focus();
    }, 30);
    return api;
  }
  document.addEventListener('keydown', (e) => {
    if (!modalStack.length) return;
    const top = modalStack[modalStack.length - 1];
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); top.close(null); }
    if (e.key === 'Enter' && !top.noEnterDefault && !e.shiftKey && e.target.tagName !== 'TEXTAREA' && e.target.tagName !== 'BUTTON') {
      const primary = top.footer.querySelector('.btn-primary');
      if (primary) { e.preventDefault(); primary.click(); }
    }
  }, true);

  function confirmDialog(title, message, { danger = false, okLabel = 'OK' } = {}) {
    return new Promise((resolve) => {
      modal({
        title, width: 420,
        body: h('p', { class: 'muted' }, message),
        actions: [{ label: 'Abbrechen', value: false }, { label: okLabel, value: true, primary: !danger, danger }],
        onClose: (r) => resolve(!!r),
      });
    });
  }

  function promptDialog(title, { value = '', placeholder = '', label = '', type = 'text', okLabel = 'OK', help = '' } = {}) {
    return new Promise((resolve) => {
      const input = h('input', { type, value, placeholder, class: 'input', autofocus: true, spellcheck: 'false' });
      modal({
        title, width: 440,
        body: h('div', { class: 'form' }, label ? h('label', { class: 'field' }, h('span', null, label), input) : input, help ? h('p', { class: 'help' }, help) : null),
        actions: [{ label: 'Abbrechen', value: null }, { label: okLabel, primary: true, onClick: () => input.value }],
        onClose: (r) => resolve(r),
      });
    });
  }

  // ---- forms ------------------------------------------------------------------
  // Declarative form builder: fields = [{key,label,type,options,placeholder,help,full}]
  function form(fields, values = {}) {
    const inputs = {};
    const root = h('div', { class: 'form grid2' });
    for (const f of fields) {
      if (f.type === 'section') { root.appendChild(h('div', { class: 'form-section' }, f.label)); continue; }
      let input;
      const v = values[f.key];
      if (f.type === 'select') {
        input = h('select', { class: 'input' }, (typeof f.options === 'function' ? f.options() : f.options).map((o) => h('option', { value: o.value ?? '', selected: String(o.value ?? '') === String(v ?? f.default ?? '') }, o.label)));
      } else if (f.type === 'textarea') {
        input = h('textarea', { class: 'input mono', rows: f.rows || 5, placeholder: f.placeholder || '', spellcheck: 'false' });
        input.value = v ?? '';
      } else if (f.type === 'checkbox') {
        input = h('input', { type: 'checkbox', checked: v ?? f.default ?? false });
        const lab = h('label', { class: 'check' + (f.full ? ' full' : '') }, input, h('span', null, f.label));
        inputs[f.key] = { el: input, f };
        root.appendChild(lab);
        continue;
      } else if (f.type === 'custom') {
        input = f.render(values);
        inputs[f.key] = { el: input, f };
        root.appendChild(h('div', { class: 'field' + (f.full ? ' full' : '') }, f.label ? h('span', null, f.label) : null, input));
        continue;
      } else {
        input = h('input', { class: 'input' + (f.mono ? ' mono' : ''), type: f.type || 'text', placeholder: f.placeholder || '', spellcheck: 'false', autocomplete: 'off' });
        input.value = v ?? (f.default ?? '');
        if (f.type === 'password' && f.keepHint) input.placeholder = f.keepHint;
      }
      inputs[f.key] = { el: input, f };
      root.appendChild(h('label', { class: 'field' + (f.full ? ' full' : '') }, h('span', null, f.label), input, f.help ? h('small', { class: 'help' }, f.help) : null));
    }
    function read() {
      const out = {};
      for (const [k, { el, f }] of Object.entries(inputs)) {
        if (f.type === 'checkbox') out[k] = el.checked;
        else if (f.type === 'custom') out[k] = f.read ? f.read(el) : undefined;
        else if (f.type === 'number') out[k] = el.value === '' ? null : Number(el.value);
        else if (f.type === 'password' && f.keepHint && el.value === '') out[k] = null; // keep stored
        else out[k] = el.value;
      }
      return out;
    }
    return { el: root, read, inputs };
  }

  // ---- context menu -------------------------------------------------------------
  function contextMenu(x, y, items) {
    closeContextMenu();
    const menu = h('div', { class: 'ctx-menu', id: 'ctx-menu' });
    for (const it of items) {
      if (!it) continue;
      if (it === '-') { menu.appendChild(h('div', { class: 'ctx-sep' })); continue; }
      menu.appendChild(h('button', { class: 'ctx-item' + (it.danger ? ' danger' : ''), disabled: it.disabled, onclick: () => { closeContextMenu(); it.onClick(); } }, it.icon ? icon(it.icon, 15) : h('span', { class: 'ico' }), h('span', null, it.label), it.hint ? h('kbd', null, hint(it.hint)) : null));
    }
    document.body.appendChild(menu);
    const r = menu.getBoundingClientRect();
    menu.style.left = Math.min(x, window.innerWidth - r.width - 6) + 'px';
    menu.style.top = Math.min(y, window.innerHeight - r.height - 6) + 'px';
  }
  function closeContextMenu() { const m = document.getElementById('ctx-menu'); if (m) m.remove(); }
  document.addEventListener('mousedown', (e) => { if (!e.target.closest('#ctx-menu')) closeContextMenu(); });
  window.addEventListener('blur', closeContextMenu);

  // ---- misc ----------------------------------------------------------------------
  function fmtBytes(n) {
    if (n == null) return '';
    if (n < 1024) return n + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(n < 10 ? 1 : 0) + ' ' + u[i];
  }
  function fmtDate(ms) {
    if (!ms) return '';
    const d = new Date(ms);
    return d.toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric' }) + ' ' + d.toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });
  }
  function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
  function colorFor(str) {
    let hsh = 0;
    for (const c of String(str)) hsh = (hsh * 31 + c.charCodeAt(0)) | 0;
    return `hsl(${Math.abs(hsh) % 360} 55% 50%)`;
  }
  async function guard(promise, okMsg) {
    try {
      const r = await promise;
      if (okMsg) toast(okMsg, 'success');
      return r;
    } catch (e) {
      toast(e.message || String(e), 'error', 5000);
      return undefined;
    }
  }

  // ---- platform & shortcut hints -------------------------------------------
  const platform = (window.tp && window.tp.platform) || 'macos';
  document.body.classList.add('platform-' + platform);
  // On Windows/Linux app shortcuts use Ctrl+Shift so Ctrl+C/D/W/… reach the terminal.
  const HINTS = {
    '⌘T': 'Strg+Umsch+T', '⌘N': 'Strg+Umsch+N', '⌘K': 'Strg+Umsch+K', '⇧⌘P': 'Strg+Umsch+P', '⌘W': 'Strg+Umsch+W',
    '⌘F': 'Strg+Umsch+F', '⇧⌘K': 'Strg+Umsch+L', '⌘D': 'Strg+Umsch+D', '⇧⌘D': 'Strg+Umsch+E', '⇧⌘W': 'Strg+Umsch+X',
    '⌥⌘I': 'Strg+Umsch+I', '⇧⌥⌘D': 'Strg+Umsch+H', '⇧⌘S': 'Strg+Umsch+S', '⌘C': 'Strg+Umsch+C', '⌘V': 'Strg+Umsch+V', '⌘A': 'Strg+Umsch+A',
    '⌘,': 'Strg+,', '⌘B': 'Strg+Umsch+B', '⇧⌘O': 'Strg+Umsch+O',
  };
  function hint(s) {
    if (!s || platform === 'macos') return s;
    return String(s).replace(/[⇧⌥]*⌘./g, (m) => HINTS[m] || m.replace('⇧', 'Umsch+').replace('⌥', 'Alt+').replace('⌘', 'Strg+'));
  }

  Object.assign(TP, { platform, hint, h, clear, esc, icon, toast, modal, confirmDialog, promptDialog, form, contextMenu, closeContextMenu, fmtBytes, fmtDate, debounce, colorFor, guard });
})(window.TP);
