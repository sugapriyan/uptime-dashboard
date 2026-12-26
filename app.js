'use strict';
// Uptime Monitor dashboard.
// Security: all data is end-to-end encrypted (AES-256-GCM, PBKDF2-SHA256 600k).
// No innerHTML anywhere — every value is inserted as text, so page content can't inject script.
// Battery: no background work; refreshes only while the page is visible.
(() => {
  const ITERATIONS = 600000;
  const MIN_ITERATIONS = 100000; // reject files that try to downgrade key strength
  const CONFIG_PATH = 'config/monitors.enc.json';
  const STATUS_PATH = 'data/status.enc.json';
  const WORKFLOW = 'monitor.yml';
  const REFRESH_MS = 10 * 60 * 1000;
  const REMEMBER_DAYS = 30;
  const IDLE_LOCK_MS = 30 * 60 * 1000;
  const MAX_APPS = 50;

  const S = {
    conn: null, token: null, key: null, salt: null, remembered: false,
    config: null, configSha: null, status: null, etags: {},
    tab: 'status', demo: false, lastFetch: 0, timer: null, hiddenAt: null, busy: false,
  };

  const $app = document.getElementById('app');
  const $toast = document.getElementById('toast');
  const te = new TextEncoder();
  const td = new TextDecoder();

  // ---------- DOM helpers (text-only, no HTML parsing) ----------
  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else if (typeof v !== 'string' && k in n) n[k] = v;
      else n.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return n;
  }
  let toastTimer;
  function toast(msg, ms = 3500) {
    $toast.textContent = msg;
    $toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { $toast.hidden = true; }, ms);
  }
  function modal(build) {
    return new Promise((resolve) => {
      const dlg = el('dialog');
      const close = (v) => { dlg.close(); dlg.remove(); resolve(v); };
      dlg.append(build(close));
      dlg.addEventListener('cancel', (e) => { e.preventDefault(); close(null); });
      document.body.append(dlg);
      dlg.showModal();
    });
  }
  function confirmBox(title, text, okLabel = 'OK', danger = false) {
    return modal((close) => el('div', { class: 'stack' },
      el('strong', { text: title }),
      el('div', { class: 'muted', text }),
      el('div', { class: 'dialog-actions' },
        el('button', { type: 'button', text: 'Cancel', onclick: () => close(false) }),
        el('button', { type: 'button', class: danger ? 'primary danger' : 'primary', text: okLabel, onclick: () => close(true) }))));
  }

  // ---------- Formatting ----------
  const istFmt = new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: true });
  const fmtTime = (ms) => istFmt.format(new Date(ms));
  function ago(ms) {
    const m = Math.round((Date.now() - ms) / 60000);
    if (m < 1) return 'just now';
    if (m < 60) return `${m} min ago`;
    const h = Math.floor(m / 60);
    return h < 48 ? `${h} h ago` : `${Math.floor(h / 24)} days ago`;
  }
  function dur(ms) {
    const m = Math.max(1, Math.round(ms / 60000));
    const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60), mm = m % 60;
    return [d && `${d}d`, h && `${h}h`, mm && `${mm}m`].filter(Boolean).join(' ');
  }
  const pct = (v) => (v == null ? '—' : `${v % 1 === 0 ? v : v.toFixed(2)}%`);
  const host = (u) => { try { return new URL(u).host; } catch { return ''; } };
  const STATUS_LABEL = { up: 'Up', degraded: 'Slow', down: 'Down', unknown: 'Pending' };

  // ---------- Encoding & crypto ----------
  function b64e(buf) {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  }
  const b64d = (str) => Uint8Array.from(atob(str.replace(/\s/g, '')), (c) => c.charCodeAt(0));

  async function deriveKey(passphrase, saltB64, iterations) {
    const base = await crypto.subtle.importKey('raw', te.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: b64d(saltB64), iterations },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); // non-extractable
  }
  async function seal(value, kind, key = S.key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(kind) }, key, te.encode(JSON.stringify(value)));
    return { v: 1, kind, alg: 'AES-256-GCM', kdf: { name: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: S.salt }, iv: b64e(iv), data: b64e(ct) };
  }
  async function unseal(env, kind, key = S.key) {
    if (!env || env.v !== 1 || env.kind !== kind || !env.iv || !env.data) throw new Error('Unexpected file format');
    try {
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(env.iv), additionalData: te.encode(kind) }, key, b64d(env.data));
      return JSON.parse(td.decode(pt));
    } catch {
      throw new Error('Wrong passphrase, or the data was tampered with');
    }
  }

  // ---------- Device storage (IndexedDB holds a non-extractable key) ----------
  function idb() {
    return new Promise((res, rej) => {
      const r = indexedDB.open('uptime-monitor', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  }
  async function kv(mode, fn) {
    const db = await idb();
    return new Promise((res, rej) => {
      const req = fn(db.transaction('kv', mode).objectStore('kv'));
      req.onsuccess = () => res(req.result);
      req.onerror = () => rej(req.error);
    });
  }
  const kvGet = (k) => kv('readonly', (s) => s.get(k));
  const kvSet = (k, v) => kv('readwrite', (s) => s.put(v, k));
  const kvDel = (k) => kv('readwrite', (s) => s.delete(k));
  const loadConn = () => { try { return JSON.parse(localStorage.getItem('uptime-conn')) || null; } catch { return null; } };

  // ---------- GitHub API ----------
  const enc = encodeURIComponent;
  const repoPath = () => `/repos/${enc(S.conn.owner)}/${enc(S.conn.repo)}`;
  async function gh(path, { method = 'GET', body, accept = 'application/vnd.github+json', etagKey } = {}) {
    const headers = { Authorization: `Bearer ${S.token}`, Accept: accept, 'X-GitHub-Api-Version': '2022-11-28' };
    if (etagKey && method === 'GET' && S.etags[etagKey]) headers['If-None-Match'] = S.etags[etagKey];
    if (body) headers['Content-Type'] = 'application/json';
    let res;
    try {
      res = await fetch(`https://api.github.com${path}`, {
        method, headers, body: body ? JSON.stringify(body) : undefined,
        cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', mode: 'cors',
      });
    } catch {
      throw new Error('Network error — check your internet connection');
    }
    if (res.status === 304) return { notModified: true };
    if (res.status === 404) return { notFound: true };
    if (res.status === 401) throw new Error('GitHub token is invalid or expired');
    if (res.status === 403 || res.status === 429) throw new Error('GitHub refused the request: token permissions or rate limit');
    if (res.status === 409 || res.status === 422) { const e = new Error('Changed elsewhere — reloaded, please try again'); e.conflict = true; throw e; }
    if (!res.ok) throw new Error(`GitHub error (HTTP ${res.status})`);
    if (etagKey && res.headers.get('etag')) S.etags[etagKey] = res.headers.get('etag');
    return { res };
  }
  async function fetchConfigEnvelope() {
    const r = await gh(`${repoPath()}/contents/${CONFIG_PATH}?ref=${enc(S.conn.branch)}`);
    if (r.notFound) return null;
    const json = await r.res.json();
    S.configSha = json.sha;
    return JSON.parse(td.decode(b64d(json.content)));
  }
  async function loadConfig() {
    const env = await fetchConfigEnvelope();
    S.config = env ? await unseal(env, 'config') : { settings: {}, monitors: [] };
  }
  async function loadStatus() {
    const r = await gh(`${repoPath()}/contents/${STATUS_PATH}?ref=${enc(S.conn.branch)}`, { accept: 'application/vnd.github.raw+json', etagKey: 'status' });
    if (r.notModified) return;
    if (r.notFound) { S.status = null; return; }
    try {
      S.status = await unseal(JSON.parse(await r.res.text()), 'status');
    } catch {
      // Results written with an older key: ignore them, the next check writes fresh ones.
      S.status = null;
      delete S.etags.status;
    }
  }
  async function saveConfig(next, message) {
    if (S.demo) { S.config = next; toast('Demo mode: changes are not saved'); return; }
    const envelope = await seal(next, 'config');
    try {
      const r = await gh(`${repoPath()}/contents/${CONFIG_PATH}`, {
        method: 'PUT',
        body: { message, branch: S.conn.branch, content: b64e(te.encode(JSON.stringify(envelope) + '\n')), ...(S.configSha ? { sha: S.configSha } : {}) },
      });
      const json = await r.res.json();
      S.configSha = json.content.sha;
      S.config = next;
    } catch (err) {
      if (err.conflict) await loadConfig();
      throw err;
    }
  }

  // ---------- Session ----------
  async function startSession() {
    render();
    await refresh(false);
  }
  async function refresh(quiet) {
    if (S.demo || !S.key) return;
    try {
      await Promise.all([loadStatus(), loadConfig()]);
      S.lastFetch = Date.now();
      render();
    } catch (err) {
      if (!quiet) toast(err.message, 5000);
      if (/invalid or expired|Wrong passphrase/.test(err.message)) return lock(err.message);
    }
    schedule();
  }
  function schedule() {
    clearTimeout(S.timer);
    if (document.hidden || (!S.key && !S.demo) || S.demo) return;
    S.timer = setTimeout(() => refresh(true), REFRESH_MS);
  }
  function lock(message) {
    clearTimeout(S.timer);
    Object.assign(S, { token: null, key: null, salt: null, config: null, configSha: null, status: null, etags: {}, demo: false, remembered: false });
    renderUnlock(message);
  }
  async function forgetDevice() {
    const ok = await confirmBox('Forget this device?', 'The saved key and token will be removed from this device. You will need the passphrase and token again.', 'Forget', true);
    if (!ok) return;
    try { await kvDel('device'); } catch { /* ignore */ }
    localStorage.removeItem('uptime-conn');
    lock();
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      clearTimeout(S.timer);
      S.hiddenAt = Date.now();
      return;
    }
    if (S.key && !S.remembered && S.hiddenAt && Date.now() - S.hiddenAt > IDLE_LOCK_MS) return lock('Locked after 30 minutes away');
    if (S.key && Date.now() - S.lastFetch > 5 * 60 * 1000) refresh(true);
    else schedule();
  });

  async function tryAutoUnlock() {
    try {
      const dev = await kvGet('device');
      const conn = loadConn();
      if (!dev || !conn) return false;
      if (Date.now() > dev.expires) { await kvDel('device'); return false; }
      S.conn = conn;
      S.key = dev.key;
      S.salt = dev.salt;
      S.token = await unseal(dev.token, 'token');
      S.remembered = true;
      await startSession();
      return true;
    } catch {
      lock();
      return true;
    }
  }

  async function unlock({ owner, repo, branch, token, passphrase, remember }) {
    S.conn = { owner, repo, branch };
    S.token = token;
    const env = await fetchConfigEnvelope();
    if (!env) {
      const confirmPass = await modal((close) => {
        const input = el('input', { type: 'password', autocomplete: 'new-password', required: true });
        return el('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); close(input.value); } },
          el('strong', { text: 'Create a new encrypted setup' }),
          el('div', { class: 'muted', text: 'No configuration was found in this repository. Type the passphrase again to confirm. It must match the MONITOR_KEY secret in GitHub. If you lose it, the data cannot be recovered.' }),
          el('label', {}, 'Confirm passphrase', input),
          el('div', { class: 'dialog-actions' },
            el('button', { type: 'button', text: 'Cancel', onclick: () => close(null) }),
            el('button', { type: 'submit', class: 'primary', text: 'Create' })));
      });
      if (confirmPass == null) throw new Error('Setup cancelled');
      if (confirmPass !== passphrase) throw new Error('Passphrases do not match');
      S.salt = b64e(crypto.getRandomValues(new Uint8Array(16)));
      S.key = await deriveKey(passphrase, S.salt, ITERATIONS);
      S.configSha = null;
      await saveConfig({ settings: {}, monitors: [] }, 'Create encrypted configuration');
    } else {
      const iterations = Number(env.kdf?.iterations);
      if (!(iterations >= MIN_ITERATIONS)) throw new Error('Rejected: configuration uses weak key settings');
      S.salt = env.kdf.salt;
      S.key = await deriveKey(passphrase, S.salt, iterations);
      S.config = await unseal(env, 'config');
    }
    localStorage.setItem('uptime-conn', JSON.stringify(S.conn));
    if (remember) {
      await kvSet('device', { key: S.key, salt: S.salt, token: await seal(token, 'token'), expires: Date.now() + REMEMBER_DAYS * 86400000 });
      S.remembered = true;
    } else {
      try { await kvDel('device'); } catch { /* ignore */ }
    }
    await startSession();
  }

  // ---------- Unlock screen ----------
  function renderUnlock(message) {
    const conn = loadConn() || {};
    const f = {
      owner: el('input', { required: true, autocomplete: 'off', spellcheck: false, value: conn.owner || '', placeholder: 'your-github-username' }),
      repo: el('input', { required: true, autocomplete: 'off', spellcheck: false, value: conn.repo || '', placeholder: 'app-uptime-monitor' }),
      branch: el('input', { required: true, autocomplete: 'off', spellcheck: false, value: conn.branch || 'main' }),
      token: el('input', { type: 'password', required: true, autocomplete: 'off', spellcheck: false, placeholder: 'github_pat_…' }),
      pass: el('input', { type: 'password', required: true, autocomplete: 'current-password', minLength: 12 }),
      remember: el('input', { type: 'checkbox', checked: true }),
    };
    const err = el('div', { class: 'err', role: 'alert', text: message || '' });
    const submit = el('button', { type: 'submit', class: 'primary', text: 'Unlock' });
    const form = el('form', {
      class: 'stack',
      onsubmit: async (e) => {
        e.preventDefault();
        const v = {
          owner: f.owner.value.trim(), repo: f.repo.value.trim(), branch: f.branch.value.trim(),
          token: f.token.value.trim(), passphrase: f.pass.value, remember: f.remember.checked,
        };
        if (!/^[A-Za-z0-9_.-]{1,100}$/.test(v.owner) || !/^[A-Za-z0-9_.-]{1,100}$/.test(v.repo)) return (err.textContent = 'Owner and repository may contain only letters, numbers, - _ .');
        if (!/^[A-Za-z0-9._/-]{1,100}$/.test(v.branch) || v.branch.includes('..')) return (err.textContent = 'Invalid branch name');
        if (!/^(github_pat_[A-Za-z0-9_]{20,255}|ghp_[A-Za-z0-9]{30,255})$/.test(v.token)) return (err.textContent = 'That does not look like a GitHub token');
        if (v.passphrase.length < 12) return (err.textContent = 'Passphrase must be at least 12 characters');
        err.textContent = '';
        submit.disabled = true;
        submit.textContent = 'Unlocking…';
        try {
          await unlock(v);
        } catch (ex) {
          S.key = null;
          S.token = null;
          err.textContent = ex.message;
          submit.disabled = false;
          submit.textContent = 'Unlock';
        }
        f.pass.value = '';
      },
    },
    el('div', { class: 'two' }, el('label', {}, 'GitHub owner', f.owner), el('label', {}, 'Repository', f.repo)),
    el('label', {}, 'Branch', f.branch),
    el('label', {}, el('span', {}, 'Access token ', el('span', { class: 'hint', text: '(fine-grained, this repo only)' })), f.token),
    el('label', {}, el('span', {}, 'Encryption passphrase ', el('span', { class: 'hint', text: '(same as the MONITOR_KEY secret)' })), f.pass),
    el('label', { class: 'check' }, f.remember, `Remember on this device for ${REMEMBER_DAYS} days`),
    err, submit,
    el('button', { type: 'button', text: 'Preview with sample data', onclick: startDemo }));

    $app.replaceChildren(el('div', { class: 'center' },
      el('img', { class: 'logo', src: 'icons/icon.svg', alt: '' }),
      el('h1', { text: 'Uptime Monitor' }),
      el('p', { class: 'muted', text: 'Unlock to see your applications. Everything is decrypted only on this device.' }),
      el('div', { class: 'card' }, form),
      el('p', { class: 'lock-note' }, '🔒 ', 'AES-256-GCM end-to-end encryption. Your passphrase never leaves this device, and GitHub only stores encrypted data.')));
  }

  // ---------- Main screens ----------
  function render() {
    if (!S.key && !S.demo) return renderUnlock();
    const tabs = [['status', 'Status'], ['apps', 'Apps'], ['settings', 'Settings']];
    const refreshBtn = el('button', { type: 'button', title: 'Refresh', 'aria-label': 'Refresh', onclick: async () => { refreshBtn.disabled = true; await refresh(false); refreshBtn.disabled = false; } }, '↻');
    $app.replaceChildren(...[
      el('div', { class: 'topbar' },
        el('h1', { text: 'Uptime Monitor' }),
        el('div', { class: 'actions' },
          refreshBtn,
          el('button', { type: 'button', class: 'primary', onclick: runNow }, '▶ ', el('span', { class: 'label', text: 'Run check now' })),
          el('button', { type: 'button', title: 'Lock', 'aria-label': 'Lock', onclick: () => lock() }, '🔒'))),
      S.demo ? el('div', { class: 'demo-flag', text: 'Sample data preview — nothing is saved' }) : null,
      el('div', { class: 'tabs', role: 'tablist' }, tabs.map(([id, label]) => el('button', {
        type: 'button', role: 'tab', 'aria-selected': String(S.tab === id), text: label,
        onclick: () => { S.tab = id; render(); },
      }))),
      S.tab === 'status' ? viewStatus() : S.tab === 'apps' ? viewApps() : viewSettings(),
    ].filter(Boolean));
  }

  function viewStatus() {
    const sum = S.status?.summary;
    if (!sum || !sum.monitors?.length) {
      return el('div', { class: 'card empty' },
        S.config?.monitors?.length
          ? 'No results yet. The first check runs within the hour, or tap "Run check now".'
          : 'No apps yet. Open the Apps tab to add your first application.');
    }
    const counts = { up: 0, degraded: 0, down: 0 };
    for (const m of sum.monitors) counts[m.status] = (counts[m.status] || 0) + 1;
    const overall = counts.down ? 'down' : counts.degraded ? 'degraded' : 'up';
    const headline = counts.down ? `${counts.down} app${counts.down > 1 ? 's' : ''} down`
      : counts.degraded ? `${counts.degraded} app${counts.degraded > 1 ? 's' : ''} slow` : 'All systems operational';
    const stale = Date.now() - sum.generatedAt > 2.5 * 3600000;

    return el('div', {},
      el('div', { class: `banner ${overall}` },
        el('span', { class: `dot ${overall}` }),
        el('div', {},
          el('div', { class: 'big', text: headline }),
          el('div', { class: 'muted', text: `${sum.monitors.length} apps · checked ${ago(sum.generatedAt)} (${fmtTime(sum.generatedAt)})` }),
          stale ? el('div', { class: 'reason', text: 'No check for over 2 hours — open the Actions tab in GitHub to see if the workflow is paused.' }) : null)),
      el('div', { class: 'grid' }, sum.monitors.map(card)),
      el('h2', { text: 'Recent incidents' }),
      el('div', { class: 'list' }, sum.incidents?.length
        ? sum.incidents.slice(0, 15).map((i) => el('div', { class: 'row' },
          el('span', { class: `dot ${i.end ? 'up' : 'down'}` }),
          el('div', { class: 'grow' },
            el('div', { text: `${i.name} — ${i.reason}` }),
            el('div', { class: 'muted small', text: `${fmtTime(i.start)} · ${i.end ? `resolved after ${dur(i.end - i.start)}` : `ongoing for ${dur(Date.now() - i.start)}`}` }))))
        : el('div', { class: 'empty', text: 'No incidents recorded. 🎉' })));
  }

  function card(m) {
    const recent = m.recent || [];
    const bars = Array.from({ length: 48 }, (_, i) => {
      const e = recent[recent.length - 48 + i];
      return el('span', { class: e ? `s${e[1]}` : '', title: e ? `${fmtTime(e[0] * 1000)} · ${['Down', 'Up', 'Slow'][e[1]]}${e[2] != null ? ` · ${e[2]} ms` : ''}` : 'No data' });
    });
    const ssl = m.ssl;
    const sslText = !ssl ? '—' : ssl.error && ssl.daysLeft == null ? '!' : `${ssl.daysLeft}d`;
    const sslWarn = ssl && (ssl.error || ssl.daysLeft < 14);
    const metric = (v, k, warn) => el('div', { class: 'metric' }, el('div', { class: warn ? 'v warn' : 'v', text: v }), el('div', { class: 'k', text: k }));
    return el('div', { class: `card ${m.status}` },
      el('div', { class: 'card-head' },
        el('span', { class: `dot ${m.status} offset` }),
        el('div', {}, el('div', { class: 'title', text: m.name }), el('div', { class: 'muted small', text: host(m.url) })),
        el('span', { class: `pill ${m.status}`, text: STATUS_LABEL[m.status] || m.status })),
      m.status === 'down' ? el('div', { class: 'reason', text: `${m.reason || 'Not responding'}${m.downSince ? ` · down for ${dur(Date.now() - m.downSince)}` : ''}` }) : null,
      el('div', { class: 'metrics' },
        metric(m.ms != null ? `${m.ms} ms` : '—', 'Response'),
        metric(pct(m.uptime?.d1), '24 h'),
        metric(pct(m.uptime?.d7), '7 days'),
        metric(sslText, 'SSL', sslWarn)),
      el('div', { class: 'bars', 'aria-label': 'Last 48 checks' }, bars),
      el('div', { class: 'bars-legend muted small' }, el('span', { text: '48 checks ago' }), el('span', { text: 'now' })));
  }

  function viewApps() {
    const apps = S.config?.monitors || [];
    return el('div', {},
      el('div', { class: 'topbar' },
        el('div', { class: 'muted', text: `${apps.length} of ${MAX_APPS} apps` }),
        el('button', { type: 'button', class: 'primary', text: '+ Add app', disabled: apps.length >= MAX_APPS, onclick: () => editApp(null) })),
      el('div', { class: 'list' }, apps.length ? apps.map((a) => {
        const toggle = el('input', {
          type: 'checkbox', checked: a.enabled !== false, 'aria-label': `Monitor ${a.name}`,
          onchange: async () => {
            toggle.disabled = true;
            const next = structuredClone(S.config);
            next.monitors.find((x) => x.id === a.id).enabled = toggle.checked;
            await guarded(() => saveConfig(next, 'Update monitored apps'), toggle.checked ? 'Monitoring resumed' : 'Monitoring paused');
          },
        });
        return el('div', { class: 'row' },
          toggle,
          el('div', { class: 'grow' },
            el('div', { class: 'strong', text: a.name }),
            el('div', { class: 'muted small', text: a.url }),
            a.keyword ? el('div', { class: 'muted small', text: `Must contain: "${a.keyword}"` }) : null),
          el('button', { type: 'button', text: 'Edit', onclick: () => editApp(a) }),
          el('button', {
            type: 'button', class: 'danger', 'aria-label': `Delete ${a.name}`, text: '✕',
            onclick: async () => {
              if (!(await confirmBox('Delete app?', `"${a.name}" and its history will be removed from monitoring.`, 'Delete', true))) return;
              const next = structuredClone(S.config);
              next.monitors = next.monitors.filter((x) => x.id !== a.id);
              await guarded(() => saveConfig(next, 'Update monitored apps'), 'App deleted');
            },
          }));
      }) : el('div', { class: 'empty', text: 'No apps yet. Add your first public application.' })));
  }

  function validateAppUrl(value) {
    let u;
    try { u = new URL(value); } catch { return 'Enter a full URL starting with https://'; }
    if (!['https:', 'http:'].includes(u.protocol)) return 'Only http:// and https:// URLs are allowed';
    if (u.username || u.password) return 'Do not put usernames or passwords in the URL';
    if (/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.)/i.test(u.hostname)) return 'Private or internal addresses cannot be checked from the cloud';
    return null;
  }

  async function editApp(app) {
    const f = {
      name: el('input', { required: true, maxLength: 80, value: app?.name || '', placeholder: 'Citizen Portal' }),
      url: el('input', { required: true, type: 'url', inputMode: 'url', maxLength: 2000, spellcheck: false, value: app?.url || '', placeholder: 'https://portal.example.gov.in/login' }),
      keyword: el('input', { maxLength: 200, value: app?.keyword || '', placeholder: 'e.g. Sign in' }),
      slow: el('input', { type: 'number', min: 1, max: 60, step: 1, required: true, value: String(Math.round((app?.slowMs || 5000) / 1000)) }),
      codes: el('input', { value: (app?.expectedStatus || [200]).join(', '), spellcheck: false }),
    };
    const err = el('div', { class: 'err', role: 'alert' });
    const result = await modal((close) => el('form', {
      class: 'stack',
      onsubmit: (e) => {
        e.preventDefault();
        const name = f.name.value.trim();
        const url = f.url.value.trim();
        const urlErr = validateAppUrl(url);
        const codes = f.codes.value.split(/[\s,]+/).filter(Boolean).map(Number);
        const slow = Number(f.slow.value);
        if (!name) return (err.textContent = 'Enter a name');
        if (urlErr) return (err.textContent = urlErr);
        if (!codes.length || codes.some((c) => !Number.isInteger(c) || c < 100 || c > 599)) return (err.textContent = 'Status codes must be numbers like 200');
        if (!(slow >= 1 && slow <= 60)) return (err.textContent = 'Slow limit must be 1–60 seconds');
        if (S.config.monitors.some((m) => m.url === url && m.id !== app?.id)) return (err.textContent = 'This URL is already monitored');
        close({ name, url, keyword: f.keyword.value.trim(), expectedStatus: codes, slowMs: slow * 1000 });
      },
    },
    el('strong', { text: app ? 'Edit app' : 'Add app' }),
    el('label', {}, 'Name', f.name),
    el('label', {}, 'URL', f.url),
    el('label', {}, el('span', {}, 'Text that must appear on the page ', el('span', { class: 'hint', text: '(optional — catches error pages)' })), f.keyword),
    el('div', { class: 'two' },
      el('label', {}, 'Slow alert after (seconds)', f.slow),
      el('label', {}, 'Expected status codes', f.codes)),
    err,
    el('div', { class: 'dialog-actions' },
      el('button', { type: 'button', text: 'Cancel', onclick: () => close(null) }),
      el('button', { type: 'submit', class: 'primary', text: 'Save' }))));
    if (!result) return;
    const next = structuredClone(S.config);
    if (app) Object.assign(next.monitors.find((m) => m.id === app.id), result);
    else next.monitors.push({ id: crypto.randomUUID().slice(0, 8), enabled: true, ...result });
    await guarded(() => saveConfig(next, 'Update monitored apps'), app ? 'Saved. A check is starting now.' : 'App added. First check is starting now.');
  }

  function viewSettings() {
    const s = { reminderEveryHours: 6, dailySummaryHourIST: 9, retries: 3, includeUrlInAlerts: false, sslWarnDays: [30, 14, 7], ...(S.config?.settings || {}) };
    const f = {
      reminder: el('input', { type: 'number', min: 1, max: 24, required: true, value: String(s.reminderEveryHours) }),
      summary: el('select', {}, el('option', { value: '-1', text: 'Off' }),
        Array.from({ length: 24 }, (_, h) => el('option', { value: String(h), text: `${((h + 11) % 12) + 1}:00 ${h < 12 ? 'am' : 'pm'}` }))),
      retries: el('input', { type: 'number', min: 1, max: 5, required: true, value: String(s.retries) }),
      ssl: el('input', { value: s.sslWarnDays.join(', '), spellcheck: false }),
      urls: el('input', { type: 'checkbox', checked: !!s.includeUrlInAlerts }),
    };
    f.summary.value = String(s.dailySummaryHourIST);
    const err = el('div', { class: 'err', role: 'alert' });
    const save = el('button', { type: 'submit', class: 'primary', text: 'Save settings' });
    const conn = S.conn || { owner: 'demo', repo: 'sample', branch: 'main' };
    return el('div', {},
      el('h2', { text: 'Alerts' }),
      el('form', {
        class: 'card stack',
        onsubmit: async (e) => {
          e.preventDefault();
          const days = f.ssl.value.split(/[\s,]+/).filter(Boolean).map(Number);
          if (days.some((d) => !Number.isInteger(d) || d < 1 || d > 90) || !days.length) return (err.textContent = 'SSL warning days must be numbers between 1 and 90');
          err.textContent = '';
          const next = structuredClone(S.config);
          next.settings = {
            ...next.settings,
            reminderEveryHours: Math.min(Math.max(Number(f.reminder.value) || 6, 1), 24),
            dailySummaryHourIST: Number(f.summary.value),
            retries: Math.min(Math.max(Number(f.retries.value) || 3, 1), 5),
            sslWarnDays: [...new Set(days)].sort((a, b) => b - a),
            includeUrlInAlerts: f.urls.checked,
          };
          save.disabled = true;
          await guarded(() => saveConfig(next, 'Update settings'), 'Settings saved');
        },
      },
      el('div', { class: 'two' },
        el('label', {}, 'Repeat "still down" alert every (hours)', f.reminder),
        el('label', {}, 'Daily summary at (IST)', f.summary)),
      el('div', { class: 'two' },
        el('label', {}, 'Retries before alerting', f.retries),
        el('label', {}, 'SSL expiry warnings (days before)', f.ssl)),
      el('label', { class: 'check' }, f.urls, 'Include app URLs in Telegram/email alerts'),
      el('div', { class: 'muted small', text: 'Telegram and email are encrypted in transit but are not end-to-end encrypted, so URLs are left out of alerts unless you turn this on.' }),
      err, save),
      el('h2', { text: 'Security' }),
      el('div', { class: 'list' },
        el('div', { class: 'row' }, el('div', { class: 'grow' },
          el('div', { text: `${conn.owner}/${conn.repo}` }),
          el('div', { class: 'muted small', text: `Branch ${conn.branch} · ${S.remembered ? `remembered on this device (up to ${REMEMBER_DAYS} days)` : 'not remembered — locks when closed'}` }))),
        el('div', { class: 'row' },
          el('div', { class: 'grow muted small', text: 'Locking clears the key and token from memory.' }),
          el('button', { type: 'button', text: 'Lock now', onclick: () => lock() })),
        el('div', { class: 'row' },
          el('div', { class: 'grow muted small', text: 'Remove the saved key and token from this device.' }),
          el('button', { type: 'button', class: 'danger', text: 'Forget device', disabled: S.demo, onclick: forgetDevice }))),
      el('p', { class: 'muted small', text: 'Data is encrypted with AES-256-GCM using a key derived from your passphrase (PBKDF2-SHA256, 600,000 rounds). GitHub stores only encrypted files.' }));
  }

  async function guarded(fn, okMsg) {
    if (S.busy) return;
    S.busy = true;
    try {
      await fn();
      if (!S.demo) toast(okMsg);
    } catch (err) {
      toast(err.message, 5000);
    } finally {
      S.busy = false;
      render();
    }
  }

  async function runNow() {
    if (S.demo) return toast('Demo mode: checks are not run');
    try {
      await gh(`${repoPath()}/actions/workflows/${WORKFLOW}/dispatches`, { method: 'POST', body: { ref: S.conn.branch } });
      toast('Check started. Results in about 1–2 minutes.', 5000);
      // Two light follow-up refreshes, only if the page is still open and visible.
      for (const delay of [100000, 170000]) setTimeout(() => { if (!document.hidden) refresh(true); }, delay);
    } catch (err) {
      toast(err.message, 5000);
    }
  }

  // ---------- Demo data ----------
  function startDemo() {
    const now = Date.now();
    const mk = (pattern, base) => Array.from({ length: 48 }, (_, i) => {
      const s = pattern(i);
      return [Math.floor((now - (47 - i) * 3600000) / 1000), s, s === 0 ? null : Math.round(base * (0.8 + Math.random() * 0.5) * (s === 2 ? 4 : 1))];
    });
    const monitors = [
      { id: 'd1', name: 'Citizen Services Portal', url: 'https://portal.example.gov.in', status: 'up', code: 200, ms: 412, uptime: { d1: 100, d7: 99.4, d30: 99.86 }, ssl: { daysLeft: 74 }, recent: mk((i) => (i === 20 ? 0 : 1), 420) },
      { id: 'd2', name: 'Online Payment Gateway', url: 'https://pay.example.in', status: 'degraded', code: 200, ms: 6820, uptime: { d1: 100, d7: 100, d30: 99.72 }, ssl: { daysLeft: 11 }, recent: mk((i) => (i > 44 ? 2 : 1), 900) },
      { id: 'd3', name: 'Grievance Management System', url: 'https://grievance.example.org', status: 'down', code: 502, ms: null, reason: 'HTTP 502', downSince: now - 2.3 * 3600000, uptime: { d1: 91.67, d7: 98.8, d30: 99.6 }, ssl: { daysLeft: 190 }, recent: mk((i) => (i > 45 ? 0 : 1), 600) },
    ];
    Object.assign(S, {
      demo: true, tab: 'status',
      config: { settings: {}, monitors: monitors.map(({ id, name, url }) => ({ id, name, url, keyword: '', expectedStatus: [200], slowMs: 5000, enabled: true })) },
      status: { summary: { generatedAt: now - 9 * 60000, monitors, incidents: [
        { id: 'd3', name: 'Grievance Management System', reason: 'HTTP 502', start: now - 2.3 * 3600000, end: null },
        { id: 'd1', name: 'Citizen Services Portal', reason: 'Timed out', start: now - 27 * 3600000, end: now - 26 * 3600000 },
      ] } },
    });
    render();
  }

  // ---------- Boot ----------
  if (!window.isSecureContext || !crypto?.subtle) {
    $app.replaceChildren(el('div', { class: 'center card', text: 'This dashboard must be opened over HTTPS (for example GitHub Pages) so encryption can work.' }));
    return;
  }
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  tryAutoUnlock().then((done) => { if (!done) renderUnlock(); });
})();
