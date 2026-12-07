/* Depot - private portfolio app. (c) 2026 Amir. All data is encrypted; see tools/crypt.py. */
'use strict';
(() => {
  // ---------- tiny DOM helper ----------
  const h = (tag, attrs, ...kids) => {
    const e = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? '' : v);
    }
    for (const k of kids.flat(Infinity)) if (k != null && k !== false) e.append(k instanceof Node ? k : String(k));
    return e;
  };
  const S = { lang: 'fa', i18n: {}, data: null, key: null, range: 252, calc: {}, installEvt: null, proj: false,
    layers: { sma50: false, sma200: true, chan: true, lv: true } };
  try {
    S.lang = localStorage.getItem('depot.lang') || 'fa'; S.proj = localStorage.getItem('depot.proj') === '1';
    Object.assign(S.layers, JSON.parse(localStorage.getItem('depot.layers') || '{}'));
  } catch (e) { /* private mode */ }
  const app = document.getElementById('app');

  // ---------- i18n and formatting ----------
  const t = (k, vars) => {
    const e = S.i18n[k];
    let s = e ? (e[S.lang] || e.en || k) : k;
    if (vars) for (const [a, b] of Object.entries(vars)) s = s.split('{' + a + '}').join(b);
    return s;
  };
  const tx = (o) => (o ? (o[S.lang] || o.en || '') : '');
  const LOC = { fa: 'fa-IR-u-ca-gregory', en: 'en-US', de: 'de-DE' };
  const nf = (n, d = 0) => new Intl.NumberFormat(LOC[S.lang], { minimumFractionDigits: d, maximumFractionDigits: d }).format(n);
  const ok = (n) => n != null && isFinite(n);
  const money = (n, ccy = 'EUR', d = 0) => {
    if (!ok(n)) return '—';
    if (S.lang === 'fa') return nf(n, d) + ' ' + t(ccy === 'USD' ? 'u.usd' : 'u.eur');
    return new Intl.NumberFormat(LOC[S.lang], { style: 'currency', currency: ccy, minimumFractionDigits: d, maximumFractionDigits: d }).format(n);
  };
  const pct = (n, d = 1) => (!ok(n) ? '—' : S.lang === 'en' ? nf(n, d) + '%' : S.lang === 'de' ? nf(n, d) + ' %' : nf(n, d) + '٪');
  const big = (n, ccy = 'USD') => {
    if (!ok(n)) return '—';
    const a = Math.abs(n), tn = a >= 1e12, v = tn ? n / 1e12 : n / 1e9, u = t(tn ? 'u.tn' : 'u.bn');
    if (S.lang === 'en') return (ccy === 'USD' ? '$' : '€') + nf(v, tn ? 2 : 1) + u;
    if (S.lang === 'de') return nf(v, tn ? 2 : 1) + ' ' + u + ' ' + (ccy === 'USD' ? '$' : '€');
    return nf(v, tn ? 2 : 1) + ' ' + u + ' ' + t(ccy === 'USD' ? 'u.usd' : 'u.eur');
  };
  const arrow = (n) => (n > 0.0005 ? '▲ ' : n < -0.0005 ? '▼ ' : '■ ');
  const tone = (n) => (n > 0.0005 ? 'up' : n < -0.0005 ? 'down' : '');
  const chg = (frac, d = 1) => (!ok(frac) ? h('span', { class: 'muted' }, '—') : h('span', { class: 'chg ' + tone(frac) }, arrow(frac) + pct(Math.abs(frac) * 100, d)));
  const chgMoney = (n, ccy = 'EUR') => (!ok(n) ? '—' : h('span', { class: 'chg ' + tone(n) }, arrow(n) + money(Math.abs(n), ccy)));
  const fdate = (iso, opt) => {
    if (!iso) return '—';
    const d = new Date(String(iso).length <= 10 ? iso + 'T12:00:00Z' : iso);
    return new Intl.DateTimeFormat(LOC[S.lang], opt || { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).format(d);
  };
  const fdatetime = (iso) => fdate(iso, { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit', timeZone: 'Europe/Berlin' });
  const months = () => t('mon').split('|');

  // ---------- crypto and storage ----------
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const idb = (mode, fn) => new Promise((res, rej) => {
    const r = indexedDB.open('depot', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onerror = () => rej(r.error);
    r.onsuccess = () => {
      const tr = r.result.transaction('kv', mode), st = tr.objectStore('kv'), q = fn(st);
      tr.oncomplete = () => res(q && q.result);
      tr.onerror = () => rej(tr.error);
    };
  });
  const keyGet = () => idb('readonly', (st) => st.get('key')).catch(() => null);
  const keySet = (k) => idb('readwrite', (st) => st.put(k, 'key')).catch(() => null);
  const keyDel = () => idb('readwrite', (st) => st.delete('key')).catch(() => null);
  async function deriveRaw(pass) {
    const k = await (await fetch('key.json', { cache: 'no-cache' })).json();
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: b64(k.salt), iterations: k.iter, hash: 'SHA-256' }, base, 256));
  }
  const rawToKey = (raw) => crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
  async function deriveKey(pass) { return rawToKey(await deriveRaw(pass)); }

  // ---------- fingerprint / face unlock (WebAuthn) ----------
  // 'prf' mode: the data key is stored only encrypted with a secret that the phone's
  // fingerprint sensor releases. 'gate' mode (older phones without PRF): the key stays
  // on the phone as before, but the app asks for the fingerprint before opening.
  const bioGet = () => idb('readonly', (st) => st.get('bio')).catch(() => null);
  const bioSet = (v) => idb('readwrite', (st) => st.put(v, 'bio')).catch(() => null);
  const bioDel = () => idb('readwrite', (st) => st.delete('bio')).catch(() => null);
  const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
  async function bioAvailable() {
    try { return !!(window.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch (e) { return false; }
  }
  async function bioAssert(id, salt) {
    const a = await navigator.credentials.get({ publicKey: {
      challenge: rnd(32), allowCredentials: [{ type: 'public-key', id }], userVerification: 'required', timeout: 60000,
      extensions: salt ? { prf: { eval: { first: salt } } } : {} } });
    const r = a.getClientExtensionResults && a.getClientExtensionResults();
    return r && r.prf && r.prf.results && r.prf.results.first ? new Uint8Array(r.prf.results.first) : null;
  }
  async function bioSetup(raw) {
    const salt = rnd(32);
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { name: 'Depot' }, user: { id: rnd(16), name: 'depot', displayName: 'Depot' }, challenge: rnd(32),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
      timeout: 60000, extensions: { prf: { eval: { first: salt } } } } });
    const id = new Uint8Array(cred.rawId);
    const ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
    let secret = ext.prf && ext.prf.results && ext.prf.results.first ? new Uint8Array(ext.prf.results.first) : null;
    if (!secret && ext.prf && ext.prf.enabled) secret = await bioAssert(id, salt);
    if (secret) {
      const wk = await crypto.subtle.importKey('raw', secret.slice(0, 32), { name: 'AES-GCM' }, false, ['encrypt']);
      const iv = rnd(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wk, raw));
      await keyDel();
      await bioSet({ mode: 'prf', id, salt, iv, ct });
    } else {
      await keySet(await rawToKey(raw));
      await bioSet({ mode: 'gate', id });
    }
  }
  async function bioUnlock(rec) {
    if (rec.mode === 'prf') {
      const secret = await bioAssert(rec.id, rec.salt);
      if (!secret) throw new Error('noprf');
      const wk = await crypto.subtle.importKey('raw', secret.slice(0, 32), { name: 'AES-GCM' }, false, ['decrypt']);
      const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, wk, rec.ct));
      return rawToKey(raw);
    }
    await bioAssert(rec.id, null);
    const k = await keyGet();
    if (!k) throw new Error('nokey');
    return k;
  }
  async function openEnc(key, file) {
    const r = await fetch(file + '?t=' + Date.now(), { cache: 'no-store' });
    if (!r.ok) throw new TypeError('missing ' + file);
    const env = await r.json();
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(env.iv) }, key, b64(env.ct));
    return JSON.parse(new TextDecoder().decode(pt));
  }
  // live prices (every 30 minutes during market hours) are merged on top of the nightly data
  function mergeLive(d, Q) {
    if (!Q || !Q.q) return;
    for (const [sym, q] of Object.entries(Q.q)) {
      if (!ok(q.p)) continue;
      const sr = d.series[sym];
      if (sr && sr.length && q.d) {
        const last = sr[sr.length - 1];
        if (q.d > last[0]) sr.push([q.d, q.p]); else if (q.d === last[0]) last[1] = q.p;
      }
      if (ok(q.pc)) d.quotes[sym] = { p: q.p, pc: q.pc, t: Q.t };
    }
    d.live = Q.t;
  }
  async function loadData(key) {
    const d = await openEnc(key, 'data.enc');
    try { mergeLive(d, await openEnc(key, 'quotes.enc')); } catch (e) { /* no live prices yet */ }
    return d;
  }

  // ---------- indicators ----------
  const mean = (a) => a.reduce((s, x) => s + x, 0) / a.length;
  function indicators(series) {
    const rows = series.filter((r) => ok(r[1]));
    const n = rows.length, c = rows.map((r) => r[1]);
    const sma = (k) => { const o = new Array(n).fill(null); let s = 0; for (let i = 0; i < n; i++) { s += c[i]; if (i >= k) s -= c[i - k]; if (i >= k - 1) o[i] = s / k; } return o; };
    const ema = (a, k) => { const m = 2 / (k + 1), o = []; a.forEach((x, i) => o.push(i === 0 ? x : x * m + o[i - 1] * (1 - m))); return o; };
    const s50 = sma(50), s200 = sma(200);
    const rsi = new Array(n).fill(null);
    if (n > 15) {
      let ag = 0, al = 0;
      for (let i = 1; i <= 14; i++) { const d = c[i] - c[i - 1]; ag += Math.max(d, 0); al += Math.max(-d, 0); }
      ag /= 14; al /= 14; rsi[14] = al ? 100 - 100 / (1 + ag / al) : 100;
      for (let i = 15; i < n; i++) { const d = c[i] - c[i - 1]; ag = (ag * 13 + Math.max(d, 0)) / 14; al = (al * 13 + Math.max(-d, 0)) / 14; rsi[i] = al ? 100 - 100 / (1 + ag / al) : 100; }
    }
    const e12 = ema(c, 12), e26 = ema(c, 26), macd = c.map((_, i) => e12[i] - e26[i]), sig = ema(macd, 9);
    return rows.map((r, i) => {
      let pk = 0; for (let j = Math.max(0, i - 251); j <= i; j++) pk = Math.max(pk, c[j]);
      return { date: r[0], t: new Date(r[0] + 'T00:00:00Z'), close: c[i], sma50: s50[i], sma200: s200[i], rsi: rsi[i],
        macd: i >= 25 ? macd[i] : null, sig: i >= 33 ? sig[i] : null, dd: (c[i] / pk - 1) * 100 };
    });
  }
  function fxAt(date) {
    const fx = S.data.series['EURUSD=X'] || [];
    let lo = 0, hi = fx.length - 1, best = null;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (fx[m][0] <= date) { best = fx[m][1]; lo = m + 1; } else hi = m - 1; }
    return best;
  }
  const ip = (x, pts) => {
    if (!ok(x)) return null;
    if (x <= pts[0][0]) return pts[0][1];
    for (let i = 1; i < pts.length; i++) if (x <= pts[i][0]) { const [x0, y0] = pts[i - 1], [x1, y1] = pts[i]; return y0 + (y1 - y0) * (x - x0) / (x1 - x0); }
    return pts[pts.length - 1][1];
  };
  const toneOf = (s, kind) => (kind === 'risk' ? (s >= 6.5 ? 'bad' : s >= 3.5 ? 'warn' : 'ok') : (s >= 6.5 ? 'ok' : s >= 3.5 ? 'warn' : 'bad'));
  const wordOf = (s, kind) => t(kind === 'risk' ? (s >= 6.5 ? 'w.high' : s >= 3.5 ? 'w.medium' : 'w.low') : (s >= 6.5 ? 'w.strong' : s >= 3.5 ? 'w.medium' : 'w.weak'));

  function compute() {
    const D = S.data;
    S.calc = {};
    let total = 0, totalPrev = 0, invested = 0;
    for (const H of D.holdings) {
      const rows = indicators(D.series[H.chart] || []);
      const n = rows.length, L = rows[n - 1], P = rows[n - 2];
      const year = rows.slice(-252);
      let hi = year[0]; for (const r of year) if (r.close > hi.close) hi = r;
      const lr = []; for (let i = 1; i < n; i++) lr.push(Math.log(rows[i].close / rows[i - 1].close));
      const sd = (a) => { const m = mean(a); return Math.sqrt(mean(a.map((x) => (x - m) ** 2))); };
      const f = D.facts[H.h] || {};
      const m = {
        rows, last: L, prev: P, high: hi, below: (1 - L.close / hi.close) * 100,
        vs200: (L.close / L.sma200 - 1) * 100, s50v200: (L.sma50 / L.sma200 - 1) * 100, p50: (L.close / L.sma50 - 1) * 100,
        ret1m: (L.close / rows[Math.max(0, n - 22)].close - 1) * 100, rsi: L.rsi, macdGap: L.macd - L.sig,
        vol1y: sd(lr.slice(-252)) * Math.sqrt(252) * 100, vol20: sd(lr.slice(-20)) * Math.sqrt(252) * 100,
      };
      // euro prices for periods and sparkline
      const eur = rows.map((r) => [r.date, H.ccy === 'EUR' ? r.close : (fxAt(r.date) ? r.close / fxAt(r.date) : null)]).filter((r) => ok(r[1]));
      const q = D.quotes[H.eur] || {};
      const now = ok(q.p) ? q.p : eur[eur.length - 1][1];
      const back = (k) => (eur.length > k ? eur[eur.length - 1 - k][1] : null);
      m.eur = eur;
      m.pos = { value: H.shares * now, prevValue: ok(q.pc) ? H.shares * q.pc : null, now, quoteTime: q.t,
        r1d: ok(q.pc) ? now / q.pc - 1 : null, r1w: back(5) ? now / back(5) - 1 : null, r1m: back(21) ? now / back(21) - 1 : null,
        w1: back(5) ? H.shares * back(5) : null, m1: back(21) ? H.shares * back(21) : null };
      m.pos.pl = m.pos.value - H.invested; m.pos.plPct = m.pos.value / H.invested - 1;
      total += m.pos.value; totalPrev += m.pos.prevValue || m.pos.value; invested += H.invested;
      // returns in the chart currency
      const jan1 = L.date.slice(0, 4) + '-01-01';
      let ytd = null; for (const r of rows) if (r.date < jan1) ytd = r;
      m.returns = [['p.1w', rows[n - 6]], ['p.1m', rows[n - 22]], ['p.3m', rows[n - 64]], ['p.6m', rows[n - 127]], ['p.ytd', ytd], ['p.1y', rows[n - 253]]]
        .filter((x) => x[1]).map(([k, r]) => ({ k, from: r.close, ret: L.close / r.close - 1 }));
      // signals
      const sig = [];
      const add = (id, g, val, unit, score, note, next) => { if (ok(score)) sig.push({ id, g, val, unit, score: Math.round(score * 10) / 10, note, next }); };
      const r = m.rsi;
      const rk = r < 30 ? 'lt30' : r < 45 ? 'lt45' : r <= 70 ? 'mid' : 'gt70';
      add('rsi', 'short', r, 'num1', ip(r, [[0, 2], [30, 3], [45, 5], [55, 7], [65, 8], [75, 6], [100, 4]]), 'n.rsi.' + rk, 'x.rsi.' + rk);
      add('macd', 'short', m.macdGap, 'macd', ip(m.macdGap / L.close * 100, [[-3, 0], [0, 5], [3, 10]]), m.macdGap < 0 ? 'n.macd.neg' : 'n.macd.pos', m.macdGap < 0 ? 'x.macd.neg' : 'x.macd.pos');
      add('p50', 'short', m.p50, 'hilo', ip(m.p50, [[-15, 0], [0, 5], [15, 10]]), m.p50 < 0 ? 'n.p50.neg' : 'n.p50.pos', m.p50 < 0 ? 'x.p50.neg' : 'x.p50.pos');
      const rm = m.ret1m;
      add('ret1m', 'short', rm, 'spct', ip(rm, [[-15, 0], [0, 5], [15, 10]]), 'n.ret1m.' + (rm < -10 ? 'bigdown' : rm < 0 ? 'down' : rm < 10 ? 'up' : 'bigup'), 'x.ret1m.' + (rm < -10 ? 'bigdown' : rm < 10 ? 'normal' : 'bigup'));
      add('vs200', 'long', m.vs200, 'hilo', ip(m.vs200, [[-30, 0], [0, 5], [30, 10]]), m.vs200 < 0 ? 'n.vs200.neg' : 'n.vs200.pos', m.vs200 < 0 ? 'x.vs200.neg' : 'x.vs200.pos');
      const sk = m.s50v200 < 0 ? 'death' : m.vs200 < 0 ? 'warn' : 'ok';
      add('s50v200', 'long', m.s50v200, 'hilo', ip(m.s50v200, [[-15, 0], [0, 5], [15, 10]]), 'n.s50.' + sk, 'x.s50.' + sk);
      const hk = m.below >= 20 ? 'bear' : m.below >= 10 ? 'corr' : 'near';
      add('high', 'long', m.below, 'pct', ip(-m.below, [[-50, 0], [0, 10]]), 'n.high.' + hk, 'x.high.' + hk);
      if (H.type === 'stock') {
        const gr = f.revenue_growth;
        const gk = gr >= 20 ? 'fast' : gr >= 0 ? 'slow' : 'neg';
        add('growth', 'long', gr, 'pct', ip(gr, [[-10, 0], [0, 3], [20, 7], [40, 10]]), 'n.growth.' + gk, 'x.growth.' + gk);
        const er = D.earnings[H.h] || [];
        const beats = er.filter((e) => e[2] > e[1]).length;
        add('beats', 'long', beats, 'beats', er.length ? beats / er.length * 10 : null, beats >= 3 ? 'n.beats.good' : beats >= 2 ? 'n.beats.mixed' : 'n.beats.bad', beats >= 3 ? 'x.beats.good' : 'x.beats.mixed');
        const fpe = f.forward_pe;
        const fk = fpe < 20 ? 'cheap' : fpe <= 35 ? 'fair' : 'rich';
        add('fpe', 'long', fpe, 'x', ip(fpe, [[10, 10], [20, 7], [30, 4], [50, 1], [80, 0]]), 'n.fpe.' + fk, 'x.fpe.' + fk);
      }
      const vk = m.vol1y >= 35 ? 'high' : m.vol1y >= 20 ? 'mid' : 'low';
      add('vol', 'risk', m.vol1y, 'pct', ip(m.vol1y, [[10, 1], [20, 3], [35, 6], [60, 9], [80, 10]]), 'n.vol.' + vk, { k: 'x.vol', v: { v: nfRaw(m.vol1y / 16) } });
      const ratio = m.vol20 / m.vol1y, rk2 = ratio > 1.5 ? 'high' : ratio > 1.15 ? 'mid' : 'ok';
      add('vol20', 'risk', ratio, 'ratio', ip(ratio, [[0.8, 2], [1, 3], [1.5, 7], [2, 10]]), 'n.vol20.' + rk2, 'x.vol20.' + rk2);
      const beta = ok(f.beta) ? f.beta : 1;
      add('beta', 'risk', beta, 'num2', ip(beta, [[0.5, 1], [1, 3], [1.5, 5], [2, 8], [2.5, 10]]), beta >= 1.5 ? 'n.beta.high' : beta > 1.05 ? 'n.beta.mid' : 'n.beta.low', { k: 'x.beta', v: { v: nfRaw(beta * 10) } });
      const single = H.type === 'stock';
      add('single', 'risk', single, 'yesno', single ? 8 : 2, single ? 'n.single.yes' : 'n.single.no', single ? 'x.single.yes' : 'x.single.no');
      if (H.type === 'stock' && ok(f.trailing_pe)) {
        const tk = f.trailing_pe > 50 ? 'rich' : f.trailing_pe > 25 ? 'mid' : 'ok';
        add('tpe', 'risk', f.trailing_pe, 'x', ip(f.trailing_pe, [[10, 1], [20, 3], [30, 5], [50, 7], [90, 10]]), 'n.tpe.' + tk, 'x.tpe.' + tk);
      }
      m.signals = sig;
      const avg = (g, ids) => { const a = sig.filter((s) => s.g === g && (!ids || ids.includes(s.id))).map((s) => s.score); return a.length ? mean(a) : null; };
      const sc = { short: avg('short'), trend: avg('long', ['vs200', 's50v200', 'high']), biz: avg('long', ['growth', 'beats', 'fpe']), risk: avg('risk') };
      sc.long = ok(sc.biz) ? (sc.trend + sc.biz) / 2 : sc.trend;
      sc.why = (sc.short < 3.5 && ok(sc.biz) && sc.biz >= 6.5 ? 'why.pressure_biz' : sc.short < 3.5 ? 'why.pressure' : sc.short >= 6.5 && sc.long >= 6.5 ? 'why.good' : 'why.mixed');
      sc.whyRisk = sc.risk >= 6.5 ? 'why.risky' : sc.risk < 5 ? 'why.calm' : null;
      m.scores = sc;
      // two 12-month views: technical-led and fundamental-led
      const A = D.analysts[H.h] || {};
      const tech = 0.08 + 0.06 * ((sc.short + sc.trend) / 2 - 5) / 5;
      let fund;
      if (H.type === 'etf' && A.strat && A.strat.length && A.index) {
        const tg = A.strat.map((x) => x[1]).sort((a, b) => a - b), med = tg[Math.floor(tg.length / 2)];
        const yrs = Math.max(0.25, (Date.UTC(2027, 11, 31) - Date.parse(A.index_date)) / 31557600000);
        fund = 0.5 * (0.5 * (Math.pow(med / A.index, 1 / yrs) - 1)) + 0.5 * 0.08;
      } else {
        const biz = ok(sc.biz) ? 0.08 + 0.06 * (sc.biz - 5) / 5 : 0.08;
        fund = ok(A.tm) ? 0.5 * (0.5 * (A.tm / L.close - 1)) + 0.5 * biz : biz;
      }
      const fcT = 0.65 * tech + 0.35 * fund, fcF = 0.35 * tech + 0.65 * fund, gap = Math.abs(tech - fund) * 100;
      m.fc = { tech, fund, fcT, fcF, gap, agree: Math.max(0, Math.min(10, 10 - gap / 2)), agreeKey: gap < 5 ? 'high' : gap <= 12 ? 'mid' : 'low' };
      // 12-month range (chart currency) and for the position (euros)
      const vol = m.vol1y / 100, mu = (fcT + fcF) / 2, proj = [];
      const y0 = +L.date.slice(0, 4), mo = +L.date.slice(5, 7) - 1, d0 = Math.min(+L.date.slice(8, 10), 28);
      for (let i = 0; i <= 12; i++) {
        const tt = i / 12, mid = L.close * Math.pow(1 + mu, tt), w = vol * Math.sqrt(tt);
        const dt = i === 0 ? L.date : new Date(Date.UTC(y0, mo + i, d0)).toISOString().slice(0, 10);
        proj.push({ date: dt, t: new Date(dt + 'T00:00:00Z'), mid, low: mid * Math.exp(-w), high: mid * Math.exp(w), a: L.close * Math.pow(1 + fcT, tt), b: L.close * Math.pow(1 + fcF, tt) });
      }
      m.proj = proj;
      const e12 = proj[12];
      m.posRange = { low: m.pos.value * e12.low / L.close, mid: m.pos.value * e12.mid / L.close, high: m.pos.value * e12.high / L.close };
      m.ta = ta(rows);
      S.calc[H.h] = m;
    }
    S.total = { value: total, prev: totalPrev, invested, pl: total - invested };
    let w1 = 0, m1 = 0, okw = true, okm = true;
    for (const H of D.holdings) { const p = S.calc[H.h].pos; if (ok(p.w1)) w1 += p.w1; else okw = false; if (ok(p.m1)) m1 += p.m1; else okm = false; }
    S.total.r1d = total / totalPrev - 1;
    S.total.r1w = okw ? total / w1 - 1 : null;
    S.total.r1m = okm ? total / m1 - 1 : null;
    for (const H of D.holdings) S.calc[H.h].pos.weight = S.calc[H.h].pos.value / total;
    // whole portfolio as one price line: today's shares valued in euros on each past day
    const at = (sr, d) => { let lo = 0, hi = sr.length - 1, best = null; while (lo <= hi) { const k = (lo + hi) >> 1; if (sr[k][0] <= d) { best = sr[k][1]; lo = k + 1; } else hi = k - 1; } return best; };
    const base = D.series[(D.holdings.find((H) => H.ccy === 'EUR') || D.holdings[0]).chart] || [];
    const tot = [];
    for (const [d] of base) {
      let v = 0, okd = true;
      for (const H of D.holdings) { const c = at(D.series[H.chart] || [], d); const fx = H.ccy === 'EUR' ? 1 : fxAt(d); if (!ok(c) || !ok(fx)) { okd = false; break; } v += H.shares * c / fx; }
      if (okd) tot.push([d, v]);
    }
    if (tot.length > 60) {
      const rows = indicators(tot), n = rows.length, L = rows[n - 1];
      const year = rows.slice(-252); let hi = year[0]; for (const r of year) if (r.close > hi.close) hi = r;
      S.totalTA = { rows, last: L, high: hi, ta: ta(rows), proj: null, ret1m: L.close / rows[Math.max(0, n - 22)].close - 1, ret1y: L.close / rows[Math.max(0, n - 253)].close - 1 };
    } else S.totalTA = null;
    S.watch = (D.watch || []).map((W) => {
      const sr = D.series[W.sym];
      if (!sr || sr.length < 60) return { W, rows: null };
      const rows = indicators(sr), n = rows.length, L = rows[n - 1];
      const year = rows.slice(-252); let hi = year[0]; for (const r of year) if (r.close > hi.close) hi = r;
      const base = rows[Math.max(0, n - 253)];
      return { W, rows, last: L, high: hi, ta: ta(rows), ret1y: L.close / base.close - 1, ret1m: L.close / rows[Math.max(0, n - 22)].close - 1, proj: null };
    });
  }
  function nfRaw(n) { return nf(n, 0); }
  const fmtUnit = (u, v, ccy) => {
    switch (u) {
      case 'num1': return nf(v, 1);
      case 'num2': return nf(v, 2);
      case 'pct': return pct(v);
      case 'spct': return h('span', { class: tone(v / 100) }, arrow(v / 100) + pct(Math.abs(v)));
      case 'hilo': return pct(Math.abs(v)) + ' ' + t(v >= 0 ? 'u.higher' : 'u.lower');
      case 'macd': return money(Math.abs(v), ccy, 2) + ' ' + t(v < 0 ? 'u.below_sig' : 'u.above_sig');
      case 'ratio': return nf(v, 1) + ' ' + t('u.x_normal');
      case 'beats': return nf(v, 0) + ' ' + t('u.of4');
      case 'x': return nf(v, 1) + (S.lang === 'fa' ? ' ' : '') + t('u.times');
      case 'yesno': return t(v ? 'u.yes' : 'u.no');
      default: return String(v);
    }
  };
  const textOf = (k) => (typeof k === 'string' ? t(k) : t(k.k, k.v));

  // ---------- small widgets ----------
  const lamps = (score, kind, bigger) => {
    const on = Math.round(score), tn = toneOf(score, kind);
    return h('span', { class: 'lamps' + (bigger ? ' big' : ''), role: 'img', 'aria-label': nf(score, 1) + ' ' + t('of10') },
      Array.from({ length: 10 }, (_, i) => h('i', { class: 'lamp' + (i < on ? ' ' + tn : '') })));
  };
  const scoreTxt = (score, kind) => h('span', { class: 'score ' + toneOf(score, kind) }, nf(score, 1) + ' ' + t('of10'));
  const card = (title, ...kids) => h('section', { class: 'card' }, title ? h('h2', null, title) : null, ...kids);
  const colorOf = (i) => getComputedStyle(document.documentElement).getPropertyValue('--c' + i).trim() || '#0f5c5e';
  const hcolor = (hid) => colorOf(Math.max(0, S.data.holdings.findIndex((x) => x.h === hid)));

  // ---------- shell ----------
  function setLang(l) {
    S.lang = l;
    try { localStorage.setItem('depot.lang', l); } catch (e) { /* ignore */ }
    document.documentElement.lang = l;
    document.documentElement.dir = l === 'fa' ? 'rtl' : 'ltr';
    route();
  }
  const langBtns = () => h('span', { class: 'langs', role: 'group' }, [['fa', 'فا'], ['en', 'EN'], ['de', 'DE']].map(([l, lab]) =>
    h('button', { type: 'button', 'aria-pressed': S.lang === l ? 'true' : 'false', onclick: () => setLang(l) }, lab)));
  function topbar() {
    const menu = h('div', { class: 'menu hidden', role: 'menu' },
      h('button', { type: 'button', onclick: () => { menu.classList.add('hidden'); pullRefresh(); } }, t('mn.reload')),
      S.installEvt ? h('button', { type: 'button', onclick: async () => { menu.classList.add('hidden'); S.installEvt.prompt(); S.installEvt = null; } }, t('mn.install')) : null,
      h('button', { type: 'button', onclick: () => { menu.classList.add('hidden'); location.hash = '#/about'; } }, t('mn.about')),
      h('button', { type: 'button', onclick: async () => {
        const rec = await bioGet(); S.key = null; S.data = null; location.hash = '#/';
        if (rec) renderBioLock(rec, ''); else { await keyDel(); renderLock(); } } }, t('mn.lock')),
      h('button', { type: 'button', onclick: async () => { await bioDel(); await keyDel(); S.key = null; S.data = null; location.hash = '#/'; renderLock(); } }, t('mn.forget')));
    return h('header', { class: 'top' }, h('div', { class: 'wrap' },
      h('a', { class: 'brand', href: '#/' }, h('img', { src: 'icons/icon-192.png', alt: '' }), h('span', null, t('app.title'))),
      langBtns(),
      h('button', { type: 'button', class: 'iconbtn', 'aria-label': 'menu', onclick: () => menu.classList.toggle('hidden') }, '⋮'), menu));
  }
  function footer() {
    const D = S.data;
    return h('p', { class: 'foot' }, t('ft.updated') + ': ' + fdatetime(D.updated) + ' · ' + t('ft.news') + ': ' + fdate(D.news_checked) + '. ' + t('ft.note'));
  }

  // ---------- install prompt ----------
  function isInstalled() {
    return window.navigator.standalone === true || (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches);
  }
  function installBox() {
    if (isInstalled()) return null;
    const ua = navigator.userAgent;
    const ios = /iphone|ipad|ipod/i.test(ua) || (/macintosh/i.test(ua) && navigator.maxTouchPoints > 1);
    const box = h('div', { class: 'card install' },
      h('h3', null, t('in.title')), h('p', { class: 'small muted' }, t('in.text')));
    if (S.installEvt) {
      box.append(h('button', { type: 'button', class: 'btn block', onclick: async () => {
        const ev = S.installEvt; S.installEvt = null;
        try { ev.prompt(); await ev.userChoice; } catch (e) { /* ignore */ }
        refreshInstall();
      } }, t('in.btn')));
    } else {
      box.append(h('p', { class: 'small' }, t(ios ? 'in.ios' : 'in.android')));
    }
    return box;
  }
  function refreshInstall() {
    document.querySelectorAll('.install').forEach((el) => { const n = installBox(); if (n) el.replaceWith(n); else el.remove(); });
  }

  // ---------- lock screen ----------
  function renderLock(msg) {
    document.documentElement.dir = S.lang === 'fa' ? 'rtl' : 'ltr';
    const inp = h('input', { type: 'password', autocomplete: 'current-password', placeholder: t('lk.pass'), 'aria-label': t('lk.pass') });
    const rem = h('input', { type: 'checkbox', checked: true });
    const bio = h('input', { type: 'checkbox', checked: true });
    const bioRow = h('label', { class: 'hidden' }, bio, t('bio.use'));
    bioAvailable().then((ok) => { if (ok) bioRow.classList.remove('hidden'); });
    const err = h('p', { class: 'err', role: 'alert' }, msg || '');
    const btn = h('button', { type: 'submit', class: 'btn block' }, t('lk.open'));
    const form = h('form', { onsubmit: async (e) => {
      e.preventDefault();
      if (!inp.value) return;
      btn.disabled = true; err.textContent = t('lk.wait');
      try {
        const raw = await deriveRaw(inp.value.trim());
        const key = await rawToKey(raw);
        let data;
        try { data = await loadData(key); } catch (e2) { err.textContent = e2 instanceof DOMException || e2.name === 'OperationError' ? t('lk.wrong') : t('lk.offline'); btn.disabled = false; return; }
        S.key = key; S.data = data;
        let bioDone = false;
        if (!bioRow.classList.contains('hidden') && bio.checked) {
          try { await bioSetup(raw); bioDone = true; } catch (e4) { bioDone = false; }
        }
        if (!bioDone && rem.checked) await keySet(key);
        start();
      } catch (e3) { err.textContent = t('lk.offline'); btn.disabled = false; }
    } }, inp, h('label', null, rem, t('lk.remember')), bioRow, btn, err);
    app.replaceChildren(h('div', { class: 'wrap' }, h('div', { class: 'lock' },
      h('div', { class: 'row', style: null }, langBtns()),
      h('img', { src: 'icons/icon-192.png', alt: '' }), h('h1', null, t('app.title')), h('p', { class: 'muted' }, t('lk.text')), form,
      installBox())));
    setTimeout(() => inp.focus(), 50);
  }

  function renderBioLock(rec, msg) {
    document.documentElement.dir = S.lang === 'fa' ? 'rtl' : 'ltr';
    const err = h('p', { class: 'err', role: 'alert' }, msg || '');
    const go = async () => {
      btn.disabled = true; err.textContent = '';
      try {
        const key = await bioUnlock(rec);
        S.key = key; S.data = await loadData(key); start();
      } catch (e) {
        btn.disabled = false;
        err.textContent = e && e.name === 'OperationError' ? t('bio.broken') : (e && e.name === 'TypeError' ? t('lk.offline') : t('bio.fail'));
      }
    };
    const btn = h('button', { type: 'button', class: 'btn block', onclick: go }, t('bio.open'));
    app.replaceChildren(h('div', { class: 'wrap' }, h('div', { class: 'lock' },
      h('div', { class: 'row', style: null }, langBtns()),
      h('img', { src: 'icons/icon-192.png', alt: '' }), h('h1', null, t('app.title')),
      h('p', { class: 'muted' }, t('bio.text')), btn, err,
      h('p', null, h('a', { href: '#', onclick: async (e) => { e.preventDefault(); await bioDel(); await keyDel(); renderLock(); } }, t('bio.pass'))),
      installBox())));
    if (!/iphone|ipad|ipod/i.test(navigator.userAgent)) setTimeout(go, 300);
  }

  // ---------- overview ----------
  function overview() {
    const D = S.data, T = S.total;
    const view = h('main', { class: 'wrap' });
    const plFrac = T.pl / T.invested;
    const ib = installBox();
    if (ib) view.append(ib);
    view.append(card(null,
      h('div', { class: 'muted small' }, t('ov.value')),
      h('div', { class: 'big' }, money(T.value, 'EUR', 2)),
      h('p', null, t('ov.lead', { v: money(T.value, 'EUR', 0) }), ' ', chgMoney(T.pl), ' (', chg(plFrac), ')'),
      h('p', { class: 'small muted' }, t('ft.updated') + ': ' + fdatetime(D.live && D.live > D.updated ? D.live : D.updated) + (D.live && D.live > D.updated ? ' · ' + t('ov.live') : '')),
      h('p', { class: 'small muted pullhint' }, t('pr.hint')),
      S.totalTA ? h('a', { class: 'btn ghost', href: '#/total', role: 'button' }, h('span', { class: 'varrow sm ' + vTone(S.totalTA.ta.verdict) }, vArrow(S.totalTA.ta.verdict)), ' ' + t('tot.open') + ' ', h('span', { class: 'flipx' }, '→')) : null,
      h('div', { class: 'kpis' },
        h('div', { class: 'kpi' }, h('div', { class: 'l' }, t('ov.invested')), h('div', { class: 'v' }, money(T.invested, 'EUR', 2))),
        h('div', { class: 'kpi' }, h('div', { class: 'l' }, t('ov.pl')), h('div', { class: 'v' }, chgMoney(T.pl), ' ', chg(plFrac))),
        h('div', { class: 'kpi' }, h('div', { class: 'l' }, t('ov.today')), h('div', { class: 'v' }, chgMoney(T.value - T.prev), ' ', chg(T.r1d))))));
    // ups and downs
    const rows = D.holdings.map((H) => { const p = S.calc[H.h].pos; return h('tr', null, h('td', null, h('a', { href: '#/h/' + H.h }, H.short)), h('td', { class: 'n' }, chg(p.r1d)), h('td', { class: 'n' }, chg(p.r1w)), h('td', { class: 'n' }, chg(p.r1m)), h('td', { class: 'n' }, chg(p.plPct))); });
    rows.push(h('tr', { class: 'total' }, h('td', null, t('mv.total')), h('td', { class: 'n' }, chg(T.r1d)), h('td', { class: 'n' }, chg(T.r1w)), h('td', { class: 'n' }, chg(T.r1m)), h('td', { class: 'n' }, chg(plFrac))));
    view.append(card(t('ov.moves'), h('div', { class: 'scroll' }, h('table', { class: 'mv' },
      h('thead', null, h('tr', null, h('th', null, ''), h('th', { class: 'n' }, t('mv.today')), h('th', { class: 'n' }, t('mv.1w')), h('th', { class: 'n' }, t('mv.1m')), h('th', { class: 'n' }, t('mv.since')))),
      h('tbody', null, rows))), h('p', { class: 'small muted' }, t('mv.note'))));
    // holding cards
    view.append(h('h2', null, t('ov.holdings')));
    for (const H of D.holdings) view.append(holdingCard(H));
    view.append(watchCard());
    // allocation
    const singles = D.holdings.filter((H) => H.type === 'stock').reduce((s, H) => s + S.calc[H.h].pos.weight, 0);
    view.append(card(t('ov.alloc'),
      h('div', { class: 'alloc' }, D.holdings.map((H) => { const s = h('span'); s.style.width = (S.calc[H.h].pos.weight * 100).toFixed(2) + '%'; s.style.background = hcolor(H.h); return s; })),
      h('div', { class: 'legend' }, D.holdings.map((H) => { const i = h('i'); i.style.background = hcolor(H.h); return h('span', null, i, H.short + ' ' + pct(S.calc[H.h].pos.weight * 100, 0)); })),
      h('p', null, t('ov.single') + ': ', h('b', { class: singles > 0.2 ? 'down' : 'up' }, pct(singles * 100, 0)), '. ', h('span', { class: 'muted' }, t('ov.single_note')))));
    view.append(fold(t('sl.title'), ...sellParts()));
    const lt = longTermCard();
    view.append(fold(t('lt.title'), ...[...lt.childNodes].slice(1)));
    // overall suggestions
    view.append(fold(t('ov.advice'), h('ol', { class: 'list' }, (D.views.all || []).map((o) => h('li', null, tx(o))))));
    view.append(footer());
    return view;
  }
  function holdingCard(H) {
    const m = S.calc[H.h], p = m.pos, v = (S.data.views[H.h] || {}), T = m.ta;
    return h('a', { class: 'card hcard link', href: '#/h/' + H.h },
      h('div', { class: 'head' }, h('span', { class: 'name' }, H.short), h('span', { class: 'muted small' }, pct(p.weight * 100, 0) + ' · ' + money(p.value, 'EUR', 0))),
      h('div', { class: 'row' }, h('span', null, t('mv.today') + ' ', chg(p.r1d)), h('span', null, t('mv.since') + ' ', chg(p.plPct))),
      sparkline(m.eur.slice(-63)),
      h('div', { class: 'vline' }, h('span', { class: 'varrow sm ' + vTone(T.verdict) }, vArrow(T.verdict)), h('b', null, t('ta.v.' + T.verdict)), h('span', { class: 'muted small' }, ' · ' + t('ta.next_s'))),
      h('p', { class: 'small' }, rTxt(T.reasons[0])),
      v.tag ? h('div', { class: 'suggest' }, h('span', { class: 'chip ' + v.tag }, t('tag.' + v.tag))) : null);
  }
  function rng(seed) { return () => { seed |= 0; seed = (seed + 0x6D2B79F5) | 0; let z = Math.imul(seed ^ (seed >>> 15), 1 | seed); z = (z + Math.imul(z ^ (z >>> 7), 61 | z)) ^ z; return ((z ^ (z >>> 14)) >>> 0) / 4294967296; }; }
  function simulate(monthly) {
    const D = S.data, LT = D.longterm || { mu: 0.07, market_vol: 0.16, world: { beta: 0.95, vol: 0.15 }, paths: 3000 };
    const N = LT.paths, M = 240, sm = LT.market_vol, mu = LT.mu, r = rng(20261126);
    const gauss = () => { let u = 0; while (u === 0) u = r(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * r()); };
    const assets = D.holdings.map((H) => { const lt = H.lt || { beta: 1, vol: 0.17 }; return { v0: S.calc[H.h].pos.value, beta: lt.beta, vol: lt.vol }; });
    const W = LT.world;
    const par = (a) => ({ drift: (Math.log(1 + mu) - a.vol * a.vol / 2) / 12, bm: a.beta * sm / Math.sqrt(12), id: Math.sqrt(Math.max(0, a.vol * a.vol - (a.beta * sm) ** 2)) / Math.sqrt(12) });
    const P = assets.map(par), PW = par(W);
    const HZ = [60, 120, 240];
    const keep = {}, world = {}, netK = {}, netW = {}, taxK = {};
    for (const z of HZ) { keep[z] = []; world[z] = []; netK[z] = []; netW[z] = []; taxK[z] = []; }
    const isStock = D.holdings.map((H) => H.type === 'stock');
    const basisS = D.holdings.reduce((a, H) => a + (H.type === 'stock' ? H.invested : 0), 0), basisE0 = D.holdings.reduce((a, H) => a + (H.type === 'stock' ? 0 : H.invested), 0);
    const nPos = D.holdings.length + (monthly > 0 ? 1 : 0);
    // German tax on selling everything in that year: 25 % + 5.5 % solidarity surcharge, 1,000 € allowance,
    // equity ETFs 30 % tax-free (Teilfreistellung), stock losses only against stock gains; up to 0.90 € order fee per position.
    const TAX = 0.26375, ALLOW = 1000, FEE = 0.9;
    const taxOf = (stockV, etfV, etfBasis) => {
      const sg = stockV - basisS, eg = 0.7 * (etfV - etfBasis);
      let base = sg < 0 ? Math.max(0, eg) : eg < 0 ? Math.max(0, sg + eg) : sg + eg;
      return Math.max(0, base - ALLOW) * TAX;
    };
    const band = Array.from({ length: 21 }, () => ({ k: [], w: [] }));
    const start = assets.reduce((s, a) => s + a.v0, 0);
    for (let n = 0; n < N; n++) {
      const v = assets.map((a) => a.v0);
      let extra = 0, wv = start;
      for (let mth = 1; mth <= M; mth++) {
        const zm = gauss();
        for (let i = 0; i < v.length; i++) v[i] *= Math.exp(P[i].drift + P[i].bm * zm + P[i].id * gauss());
        const gw = Math.exp(PW.drift + PW.bm * zm + PW.id * gauss());
        extra = extra * gw + monthly; wv = wv * gw + monthly;
        if (mth % 12 === 0) {
          const tot = v.reduce((s, x) => s + x, 0) + extra; band[mth / 12].k.push(tot); band[mth / 12].w.push(wv);
          if (HZ.includes(mth)) {
            let sv = 0, ev = extra; v.forEach((x, i) => { if (isStock[i]) sv += x; else ev += x; });
            const paidM = monthly * mth, tk = taxOf(sv, ev, basisE0 + paidM);
            const tw = Math.max(0, 0.7 * (wv - (basisS + basisE0 + paidM)) - ALLOW) * TAX;
            keep[mth].push(tot); world[mth].push(wv); netK[mth].push(tot - tk - nPos * FEE); netW[mth].push(wv - tw - FEE); taxK[mth].push(tk);
          }
        }
      }
    }
    const q = (a, p) => { const s = a.slice().sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };
    const inv = (yrs) => S.total.invested + monthly * 12 * yrs;
    const out = { start, band: band.map((b, i) => (i === 0 ? { y: 0, k: [start, start, start], w: [start, start, start] } : { y: i, k: [q(b.k, 0.1), q(b.k, 0.5), q(b.k, 0.9)], w: [q(b.w, 0.1), q(b.w, 0.5), q(b.w, 0.9)] })) };
    const q3 = (a) => [q(a, 0.1), q(a, 0.5), q(a, 0.9)];
    for (const mth of HZ) out[mth] = { keep: q3(keep[mth]), world: q3(world[mth]), netK: q3(netK[mth]), netW: q3(netW[mth]), taxMid: q(taxK[mth], 0.5),
      lossK: keep[mth].filter((x) => x < inv(mth / 12)).length / N, lossW: world[mth].filter((x) => x < inv(mth / 12)).length / N, paid: inv(mth / 12) };
    return out;
  }
  function longTermCard() {
    const box = card(t('lt.title'), h('p', { class: 'small muted' }, t('lt.x')));
    const body = h('div');
    const opts = [0, 100, 130, 250, 500];
    if (S.monthly == null) S.monthly = 0;
    const btns = h('div', { class: 'ranges', role: 'group', 'aria-label': t('lt.monthly') }, opts.map((v) => h('button', { type: 'button', 'aria-pressed': S.monthly === v ? 'true' : 'false',
      onclick: (e) => { S.monthly = v; for (const b of btns.children) b.setAttribute('aria-pressed', b === e.currentTarget ? 'true' : 'false'); draw(); } }, v === 0 ? t('lt.none') : money(v))));
    const chartEl = h('div', { class: 'chart' });
    box.append(h('div', { class: 'small' }, t('lt.monthly') + ':'), btns, body, chartEl, h('p', { class: 'small muted' }, t('lt.infl')), h('details', null, h('summary', null, t('lt.taxhow')), h('ul', { class: 'list small' }, ['lt.t1', 'lt.t2', 'lt.t3', 'lt.t4', 'lt.t5'].map((k) => h('li', null, t(k))))));
    const draw = () => {
      const R = simulate(S.monthly);
      // phone-friendly: a short label column and three number columns; the two choices are group rows
      const tr = (lab, a, strong) => h('tr', strong ? { class: 'net' } : null, h('td', { class: 'sub' }, lab), ...a.map((x) => h('td', { class: 'n' }, strong ? h('b', null, money(x)) : money(x))));
      const grp = (k, ci) => { const i = h('i'); i.style.background = colorOf(ci); return h('tr', { class: 'gh' }, h('td', { colspan: 4 }, i, t(k))); };
      body.replaceChildren(...[60, 120, 240].map((mth) => h('div', null,
        h('h3', null, t('lt.years', { n: nf(mth / 12, 0) })),
        h('div', { class: 'scroll' }, h('table', { class: 'lt' }, h('thead', null, h('tr', null, h('th', null, ''), h('th', { class: 'n' }, t('lt.bad')), h('th', { class: 'n' }, t('lt.mid')), h('th', { class: 'n' }, t('lt.good')))),
          h('tbody', null, grp('lt.keep', 0), tr(t('lt.pre'), R[mth].keep), tr(t('lt.net'), R[mth].netK, true),
            grp('lt.world', 1), tr(t('lt.pre'), R[mth].world), tr(t('lt.net'), R[mth].netW, true)))),
        h('p', { class: 'small' }, t('lt.taxmid', { v: money(R[mth].taxMid) })),
        h('p', { class: 'small' }, t('lt.paid', { n: nf(mth / 12, 0), v: money(R[mth].paid) }) + ' ' + t('lt.loss', { n: nf(mth / 12, 0), a: pct(R[mth].lossK * 100, 0), b: pct(R[mth].lossW * 100, 0) })))),
        R[240].keep[1] < R[240].world[1] ? h('p', { class: 'now' }, t('lt.lesson')) : null);
      fanChart(chartEl, R);
    };
    S.redraw = draw;
    requestAnimationFrame(draw);
    return box;
  }
  function fanChart(el, R) {
    const vals = [0]; for (const b of R.band) vals.push(...b.k, ...b.w);
    const fmtK = (v) => (Math.abs(v) >= 1000 ? nf(v / 1000, 0) + (S.lang === 'fa' ? ' هزار' : 'k') : nf(v, 0));
    const ck = colorOf(0), cw = colorOf(1), end = R.band[R.band.length - 1];
    const yrs = (v) => (v === 0 ? t('mv.today') : t('lt.years', { n: nf(v, 0) }));
    const F = frame(el, 230, vals, fmtK, [0, 20], t('lt.chart'), { linear: true, xTicks: [0, 5, 10, 15, 20], xFmt: yrs, tagTexts: [fmtK(end.k[1]), fmtK(end.w[1])] });
    const { svg, x, y } = F;
    for (const [key, col] of [['w', cw], ['k', ck]]) {
      svg.append('path').datum(R.band).attr('d', d3.area().x((b) => x(b.y)).y0((b) => y(b[key][0])).y1((b) => y(b[key][2]))).style('fill', col).style('fill-opacity', 0.13);
      svg.append('path').datum(R.band).attr('d', d3.line().x((b) => x(b.y)).y((b) => y(b[key][1]))).style('fill', 'none').style('stroke', col).style('stroke-width', 2);
    }
    tags(F, [{ v: end.k[1], text: fmtK(end.k[1]), col: ck, fill: true }, { v: end.w[1], text: fmtK(end.w[1]), col: cw, fill: true }]);
    const at = (b) => ({ t: b.y, title: yrs(b.y), items: [[t('lt.keep'), money(b.k[1]) + ' (' + fmtK(b.k[0]) + ' – ' + fmtK(b.k[2]) + ')', ck, true], [t('lt.world'), money(b.w[1]) + ' (' + fmtK(b.w[0]) + ' – ' + fmtK(b.w[2]) + ')', cw]], dots: [[b.k[1], ck], [b.w[1], cw]] });
    F.ro.set(at(end));
    scrub(F, (v) => at(R.band[Math.max(0, Math.min(R.band.length - 1, Math.round(v)))]));
    const lg = h('div', { class: 'clegend' }, [['lt.keep', ck], ['lt.world', cw]].map(([k, col]) => { const i = h('i'); i.style.borderTopColor = col; return h('span', null, i, t(k)); }), h('span', null, t('lt.chart')));
    el.append(lg);
  }
  function watchCard() {
    const list = S.watch || [];
    const box = card(t('w.title'), h('p', { class: 'small muted' }, t('w.intro')));
    for (const cat of ['gold', 'region', 'sector', 'stock']) {
      const items = list.filter((w) => w.W.cat === cat);
      if (!items.length) continue;
      box.append(h('h3', null, t('w.c.' + cat)));
      for (const w of items) {
        const W = w.W;
        if (!w.rows) { box.append(h('div', { class: 'witem off' }, h('span', { class: 'nm' }, W.name), h('span', { class: 'small muted' }, t('w.nodata')))); continue; }
        box.append(h('a', { class: 'witem', href: '#/w/' + W.id },
          h('span', { class: 'varrow sm ' + vTone(w.ta.verdict), title: t('ta.v.' + w.ta.verdict) }, vArrow(w.ta.verdict)),
          h('span', { class: 'nm' }, W.name, h('span', { class: 'small muted' }, ' · ' + tx(W.short))),
          h('span', { class: 'n small' }, t('w.1y') + ' ', chg(w.ret1y, 0))));
      }
    }
    box.append(h('p', { class: 'small muted' }, t('w.legend')));
    return box;
  }
  function ideasCard() {
    const D = S.data, T = S.total;
    const usNow = D.holdings.reduce((sum, H) => sum + S.calc[H.h].pos.value * (H.us == null ? 1 : H.us), 0) / T.value;
    const box = card(t('id.title'), h('p', null, t('id.intro', { us: pct(usNow * 100, 0) })));
    for (const I of D.ideas || []) {
      const after = I.us == null ? null : (usNow * T.value + 1000 * I.us) / (T.value + 1000);
      box.append(h('div', { class: 'sig' },
        h('div', { class: 't' }, h('span', { class: 'nm' }, I.name), h('span', { class: 'vl small muted', dir: 'ltr' }, I.ticker + ' · ' + I.isin)),
        h('div', null, h('b', null, t('id.what') + ': '), tx(I.what)),
        h('div', null, h('b', null, t('id.why') + ': '), tx(I.why)),
        h('div', { class: 'small' }, t('id.cost') + ': ' + pct(I.ter, 2) + (after != null ? ' · ' + t('id.effect', { a: pct(usNow * 100, 0), b: pct(after * 100, 0) }) : ''),
          ' · ', h('a', { href: I.src, target: '_blank', rel: 'noopener noreferrer' }, 'justETF'))));
    }
    box.append(h('p', { class: 'small muted' }, t('id.check')));
    return box;
  }
  // ---------- selling now: rough result after German tax and N26 fees ----------
  const SELL_FEE = 0.9; // N26: 0.90 € per order since 2 Sept 2026 (Go: 3, Metal: 10 free orders a month)
  function taxOn(stockGain, etfGain, allow, church) {
    // 25 % (+ 5.5 % Soli, + church tax if any) on the gain above the yearly allowance;
    // equity ETFs count 70 % (Teilfreistellung); stock losses offset only stock gains.
    const eg = 0.7 * etfGain;
    let base, sLoss = 0, gLoss = 0;
    if (stockGain < 0) { sLoss = -stockGain; base = Math.max(0, eg); if (eg < 0) gLoss = -eg; }
    else if (eg < 0) { base = Math.max(0, stockGain + eg); if (stockGain + eg < 0) gLoss = -(stockGain + eg); }
    else base = stockGain + eg;
    const used = Math.min(Math.max(0, allow), base), kest = (base - used) / (4 + church);
    return { tax: kest * (1 + 0.055 + church), used, sLoss, gLoss, base };
  }
  function sellParts() {
    const D = S.data;
    if (!S.sell) S.sell = { who: 'all', frac: 1 };
    const cfg = { allow: 1000, church: 0 };
    try { Object.assign(cfg, JSON.parse(localStorage.getItem('depot.tax') || '{}')); } catch (e) { /* ignore */ }
    const save = () => { try { localStorage.setItem('depot.tax', JSON.stringify(cfg)); } catch (e) { /* ignore */ } };
    const out = h('div', { class: 'sellout', 'aria-live': 'polite' });
    const pick = (list, cur, cls, onPick) => {
      const g = h('div', { class: cls, role: 'group' }, list.map(([v, lab]) => h('button', { type: 'button', 'aria-pressed': cur() === v ? 'true' : 'false',
        onclick: (e) => { onPick(v); for (const b of g.children) b.setAttribute('aria-pressed', b === e.currentTarget ? 'true' : 'false'); calc(); } }, lab)));
      return g;
    };
    const who = pick(D.holdings.map((H) => [H.h, H.short]).concat([['all', t('sl.all')]]), () => S.sell.who, 'ranges', (v) => { S.sell.who = v; });
    const frac = pick([[0.25, pct(25, 0)], [0.5, pct(50, 0)], [0.75, pct(75, 0)], [1, pct(100, 0)]], () => S.sell.frac, 'seg', (v) => { S.sell.frac = v; });
    const allowIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', max: '2000', step: '50', value: String(cfg.allow), class: 'num', 'aria-label': t('sl.allow') });
    allowIn.addEventListener('input', () => { const v = parseFloat(allowIn.value); cfg.allow = ok(v) ? Math.max(0, Math.min(2000, v)) : 0; save(); calc(); });
    const church = pick([[0, t('sl.none')], [0.08, pct(8, 0)], [0.09, pct(9, 0)]], () => cfg.church, 'seg', (v) => { cfg.church = v; save(); });
    const eur2 = (n) => money(n, 'EUR', 2);
    const signed = (n) => h('span', { class: 'chg ' + tone(n) }, arrow(n) + eur2(Math.abs(n)));
    function calc() {
      const list = D.holdings.filter((H) => S.sell.who === 'all' || H.h === S.sell.who), f = S.sell.frac;
      let get = 0, paid = 0, sg = 0, eg = 0;
      const per = list.map((H) => {
        const g1 = S.calc[H.h].pos.value * f, b1 = H.invested * f;
        get += g1; paid += b1;
        if (H.type === 'stock') sg += g1 - b1; else eg += g1 - b1;
        return { H, n: H.shares * f, get: g1, gain: g1 - b1 };
      });
      const T = taxOn(sg, eg, cfg.allow, cfg.church), fee = SELL_FEE * list.length, net = get - T.tax - fee, res = net - paid;
      const row = (k, v, cls) => h('tr', cls ? { class: cls } : null, h('td', null, t(k)), h('td', { class: 'n' }, v));
      const minus = (v) => (v > 0.005 ? '− ' + eur2(v) : eur2(0));
      const notes = [];
      if (T.base > 0 && T.used >= T.base - 0.005) notes.push(t('sl.n.free'));
      else if (T.used > 0) notes.push(t('sl.n.allow', { a: eur2(T.used) }));
      if (T.sLoss > 0) notes.push(t('sl.n.sloss', { a: eur2(T.sLoss) }));
      if (T.gLoss > 0) notes.push(t('sl.n.gloss', { a: eur2(T.gLoss) }));
      if (list.some((H) => H.type !== 'stock') && Math.abs(eg) > 0.005) notes.push(t('sl.n.etf'));
      notes.push(t('sl.n.time'), t('sl.n.approx'));
      out.replaceChildren(
        list.length === 1 ? h('p', { class: 'small muted' }, t('sl.shares') + ': ' + new Intl.NumberFormat(LOC[S.lang], { maximumFractionDigits: 3 }).format(per[0].n))
          : h('div', { class: 'scroll' }, h('table', { class: 'mv' }, h('thead', null, h('tr', null, h('th', null, ''), h('th', { class: 'n' }, t('sl.c.get')), h('th', { class: 'n' }, t('sl.c.gain')))),
            h('tbody', null, per.map((p) => h('tr', null, h('td', null, p.H.short), h('td', { class: 'n' }, eur2(p.get)), h('td', { class: 'n' }, signed(p.gain))))))),
        h('table', { class: 'sell' }, h('tbody', null,
          row('sl.get', eur2(get)), row('sl.paid', eur2(paid)), row('sl.gain', signed(get - paid)),
          row('sl.tax', minus(T.tax)), row('sl.fee', minus(fee)),
          row('sl.net', eur2(net), 'total'), row('sl.res', [signed(res), ' ', chg(paid ? res / paid : null)], 'total'))),
        h('ul', { class: 'list small' }, notes.map((x) => h('li', null, x))));
    }
    calc();
    return [h('p', { class: 'small muted' }, t('sl.x')),
      h('div', { class: 'small' }, t('sl.what') + ':'), who,
      h('div', { class: 'small' }, t('sl.how') + ':'), frac, out,
      h('details', null, h('summary', null, t('sl.set')),
        h('label', { class: 'small fld' }, t('sl.allow'), allowIn), h('p', { class: 'small muted' }, t('sl.allow_x')),
        h('div', { class: 'small' }, t('sl.church') + ':'), church, h('p', { class: 'small muted' }, t('sl.feex')))];
  }
  function sparkline(eur) {
    const W = 320, H = 46, div = h('div', { class: 'spark' });
    if (!eur.length) return div;
    const x = d3.scaleLinear().domain([0, eur.length - 1]).range([2, W - 2]);
    const y = d3.scaleLinear().domain(d3.extent(eur, (r) => r[1])).nice().range([H - 3, 3]);
    const ret = eur[eur.length - 1][1] / eur[0][1] - 1, col = getComputedStyle(document.documentElement).getPropertyValue(ret >= 0 ? '--up' : '--down').trim();
    const s = d3.select(div).append('svg').attr('viewBox', `0 0 ${W} ${H}`).attr('preserveAspectRatio', 'none').attr('width', '100%').attr('height', H).attr('aria-hidden', 'true');
    s.append('path').datum(eur).attr('d', d3.area().x((_, i) => x(i)).y0(H).y1((r) => y(r[1]))).style('fill', col).style('fill-opacity', 0.1);
    s.append('path').datum(eur).attr('d', d3.line().x((_, i) => x(i)).y((r) => y(r[1]))).attr('fill', 'none').attr('stroke-width', 2).attr('vector-effect', 'non-scaling-stroke').style('stroke', col);
    // say what the little line covers
    return h('div', null, div, h('div', { class: 'spcap small muted' }, t('p.3m') + ': ', chg(ret)));
  }

  // ---------- chart analysis (technical) ----------
  function ta(rows) {
    const n = rows.length, L = rows[n - 1];
    const N = Math.min(120, n), seg = rows.slice(-N);
    let sx = 0, sy = 0, sxx = 0, sxy = 0;
    seg.forEach((r, i) => { const y = Math.log(r.close); sx += i; sy += y; sxx += i * i; sxy += i * y; });
    const b = (N * sxy - sx * sy) / (N * sxx - sx * sx), a = (sy - b * sx) / N;
    const s = Math.sqrt(mean(seg.map((r, i) => (Math.log(r.close) - (a + b * i)) ** 2)));
    const k = 1.6;
    const chan = seg.map((r, i) => ({ t: r.t, mid: Math.exp(a + b * i), lo: Math.exp(a + b * i - k * s), hi: Math.exp(a + b * i + k * s) }));
    const fut = [];
    for (let j = 0; j <= 42; j += 3) { const i = N - 1 + j; fut.push({ t: new Date(L.t.getTime() + j * 1.45 * 86400000), mid: Math.exp(a + b * i), lo: Math.exp(a + b * i - k * s), hi: Math.exp(a + b * i + k * s) }); }
    const slopeYr = Math.exp(b * 252) - 1;
    // swing highs and lows of the last year, grouped into price levels
    const yr = rows.slice(-260), W = 8, piv = [];
    for (let i = W; i < yr.length - W; i++) {
      const win = yr.slice(i - W, i + W + 1).map((r) => r.close), c = yr[i].close;
      if (c === Math.max(...win) || c === Math.min(...win)) piv.push(c);
    }
    piv.push(Math.max(...yr.map((r) => r.close)), Math.min(...yr.map((r) => r.close)));
    piv.sort((x, y) => x - y);
    const lv = [];
    for (const p of piv) { const g = lv[lv.length - 1]; if (g && p / g.p < 1.03) { g.p = (g.p * g.n + p) / (g.n + 1); g.n++; } else lv.push({ p, n: 1 }); }
    const px = L.close;
    const sup = lv.filter((x) => x.p < px * 0.99).sort((x, y) => y.p - x.p).slice(0, 2).map((x) => x.p);
    const res = lv.filter((x) => x.p > px * 1.01).sort((x, y) => x.p - y.p).slice(0, 2).map((x) => x.p);
    // verdict
    const R = [];
    let sc = 0;
    if (ok(L.sma200)) { const d = (px / L.sma200 - 1) * 100; sc += d >= 0 ? 1 : -1; R.push({ k: d >= 0 ? 'ta.r.above200' : 'ta.r.below200', v: { p: Math.abs(d) }, w: 3 }); }
    if (ok(L.sma50) && ok(L.sma200)) { const g = L.sma50 >= L.sma200; sc += g ? 1 : -1; R.push({ k: g ? 'ta.r.golden' : 'ta.r.death', w: 2 }); }
    const sy2 = slopeYr * 100;
    if (sy2 > 5) { sc += 1; R.push({ k: 'ta.r.up', v: { p: sy2 }, w: 2.5 }); } else if (sy2 < -5) { sc -= 1; R.push({ k: 'ta.r.down', v: { p: -sy2 }, w: 2.5 }); } else R.push({ k: 'ta.r.flat', w: 1 });
    if (ok(L.macd) && ok(L.sig)) { const u = L.macd >= L.sig; sc += u ? 0.5 : -0.5; R.push({ k: u ? 'ta.r.macdup' : 'ta.r.macddn', w: 1.5 }); }
    if (ok(L.rsi) && L.rsi < 30) { sc += 0.5; R.push({ k: 'ta.r.oversold', w: 4 }); }
    if (ok(L.rsi) && L.rsi > 70) { sc -= 0.5; R.push({ k: 'ta.r.overbought', w: 4 }); }
    const verdict = sc >= 1.5 ? 'up' : sc <= -1.5 ? 'down' : 'side';
    const reasons = R.sort((x, y) => y.w - x.w).slice(0, 3);
    const z = (Math.log(px) - (a + b * (N - 1))) / s;
    return { chan, fut, slopeYr, sup, res, sc, verdict, reasons, z };
  }
  const rTxt = (r) => t(r.k, r.v ? { p: pct(r.v.p, 0) } : undefined);
  const vArrow = (v) => (v === 'up' ? '↗' : v === 'down' ? '↘' : '→');
  const vTone = (v) => (v === 'up' ? 'up' : v === 'down' ? 'down' : 'warn');
  function verdictCard(ccy, T) {
    const lv = [];
    if (T.sup.length) lv.push(t(T.sup[1] ? 'ta.lv.sup' : 'ta.lv.sup1', { a: money(T.sup[0], ccy), b: T.sup[1] ? money(T.sup[1], ccy) : '' }));
    if (T.res.length) lv.push(t(T.res[1] ? 'ta.lv.res' : 'ta.lv.res1', { a: money(T.res[0], ccy), b: T.res[1] ? money(T.res[1], ccy) : '' }));
    return h('section', { class: 'card verdict ' + vTone(T.verdict) },
      h('div', { class: 'vhead' }, h('span', { class: 'varrow ' + vTone(T.verdict), 'aria-hidden': 'true' }, vArrow(T.verdict)),
        h('div', null, h('div', { class: 'small muted' }, t('ta.next')), h('div', { class: 'vword' }, t('ta.v.' + T.verdict)))),
      h('ul', { class: 'list' }, T.reasons.map((r) => h('li', null, rTxt(r)))),
      lv.length ? h('div', { class: 'levels' }, lv.map((x) => h('p', null, x))) : null,
      h('p', { class: 'small muted' }, t('ta.note')));
  }

  // ---------- detail ----------
  function fold(title, ...kids) {
    const d = h('details', { class: 'card fold' }, h('summary', null, h('span', { class: 'ftitle' }, title)), ...kids);
    d.addEventListener('toggle', () => { if (d.open && S.redraw) requestAnimationFrame(S.redraw); });
    return d;
  }
  function chartCard(H, m, extra) {
    const chartEl = h('div', { class: 'chart' });
    const redraw = () => S.redraw && S.redraw();
    // time range: one compact segmented row
    const seg = h('div', { class: 'seg', role: 'group', 'aria-label': t('d.range') }, [[63, 'd.3mo'], [126, 'd.6mo'], [252, 'd.1y'], [600, 'd.2y']].map(([n, k]) =>
      h('button', { type: 'button', 'aria-pressed': S.range === n ? 'true' : 'false', onclick: (e) => { S.range = n; for (const b of seg.children) b.setAttribute('aria-pressed', b === e.currentTarget ? 'true' : 'false'); redraw(); } }, t(k))));
    // the legend doubles as switches: tap a line to show or hide it (remembered on this phone)
    const sw = (col, dash) => { const e = h('i', { class: dash ? 'dash' : null }); e.style.borderTopColor = col; return e; };
    const chip = (label, sws, on, flip) => {
      const b = h('button', { type: 'button', 'aria-pressed': on ? 'true' : 'false' }, sws, label);
      b.addEventListener('click', () => { b.setAttribute('aria-pressed', flip() ? 'true' : 'false'); redraw(); });
      return b;
    };
    const lay = (k) => () => { S.layers[k] = !S.layers[k]; try { localStorage.setItem('depot.layers', JSON.stringify(S.layers)); } catch (e) { /* ignore */ } return S.layers[k]; };
    const chips = h('div', { class: 'chips', role: 'group', 'aria-label': t('lg.show') },
      h('span', { class: 'fixed' }, sw(colorOf(0)), t('lg.close')),
      chip(t('lg.sma200'), sw(colorOf(2)), S.layers.sma200, lay('sma200')),
      chip(t('lg.sma50'), sw(colorOf(1)), S.layers.sma50, lay('sma50')),
      chip(t('lg.chan'), sw(colorOf(0), true), S.layers.chan, lay('chan')),
      chip(t('lg.levels'), [sw(cssv('--up'), true), sw(cssv('--down'), true)], S.layers.lv, lay('lv')),
      m.proj ? chip(t('lg.fcst'), sw(colorOf(2), true), S.proj, () => { S.proj = !S.proj; try { localStorage.setItem('depot.proj', S.proj ? '1' : '0'); } catch (e) { /* ignore */ } return S.proj; }) : null);
    const box = h('section', { class: 'card' }, h('h2', null, t('ta.chart')), seg, chartEl, chips,
      h('p', { class: 'small muted hint' }, t('c.hint')), extra || null,
      h('details', null, h('summary', null, t('ta.howto')), h('ul', { class: 'list small' }, ['ta.h1', 'ta.h2', 'ta.h3', 'ta.h4', 'ta.h5'].map((k) => h('li', null, t(k))))));
    return { box, el: chartEl };
  }
  function detail(hid) {
    const D = S.data, H = D.holdings.find((x) => x.h === hid);
    if (!H) { location.hash = '#/'; return h('main'); }
    const m = S.calc[hid], p = m.pos, v = D.views[hid] || {};
    const view = h('main', { class: 'wrap' });
    view.append(h('a', { class: 'btn ghost back', href: '#/', role: 'button' }, h('span', { class: 'flipx' }, '←'), ' ' + t('nav.back')));
    view.append(h('h1', null, H.name));
    view.append(h('p', { class: 'lead' }, h('b', null, money(m.last.close, H.ccy, 2)), ' · ', t('mv.today') + ' ', chg(p.r1d), ' · ', t('mv.since') + ' ', chg(p.plPct)));
    view.append(verdictCard(H.ccy, m.ta));
    const cc = chartCard(H, m);
    view.append(cc.box);
    view.append(card(t('d.position'),
      h('div', { class: 'kpis' },
        h('div', { class: 'kpi' }, h('div', { class: 'l' }, t('d.pos_value')), h('div', { class: 'v' }, money(p.value, 'EUR', 2))),
        h('div', { class: 'kpi' }, h('div', { class: 'l' }, t('d.pos_pl')), h('div', { class: 'v' }, chgMoney(p.pl), ' ', chg(p.plPct))),
        h('div', { class: 'kpi' }, h('div', { class: 'l' }, t('card.weight')), h('div', { class: 'v' }, pct(p.weight * 100, 0)))),
      v.suggest ? h('div', { class: 'suggest' }, v.tag ? h('span', { class: 'chip ' + v.tag }, t('tag.' + v.tag)) : null, h('b', null, t('card.suggest') + ': '), tx(v.suggest)) : null));
    // news: latest 3 open, rest folded
    const news = (D.news[hid] || []).slice().sort((a, b) => (a.d < b.d ? 1 : -1));
    const nitem = (n) => h('div', { class: 'news' },
      h('div', { class: 'meta' }, fdate(n.d) + ' · ', /^https?:\/\//.test(n.u) ? h('a', { href: n.u, target: '_blank', rel: 'noopener noreferrer' }, n.s) : n.s),
      h('div', null, h('b', null, tx(n.mn))), h('div', { class: 'ev' }, t('news.label') + ': ' + tx(n.ev)));
    view.append(card(t('d.news'), h('p', { class: 'small muted' }, t('ft.news') + ': ' + fdate(D.news_checked)), news.slice(0, 3).map(nitem),
      news.length > 3 ? h('details', null, h('summary', null, t('d.news_more', { n: nf(news.length - 3, 0) })), news.slice(3).map(nitem)) : null));
    // everything else folded
    const sigBox = h('div');
    for (const g of ['short', 'long', 'risk']) {
      const list = m.signals.filter((s) => s.g === g);
      if (!list.length) continue;
      const kind = g === 'risk' ? 'risk' : 'good';
      sigBox.append(h('div', { class: 'grp' }, t('g.' + g)));
      for (const s of list) sigBox.append(h('div', { class: 'sig' },
        h('div', { class: 't' }, h('span', { class: 'nm' }, t('s.' + s.id)), h('span', { class: 'vl' }, fmtUnit(s.unit, s.val, H.ccy))),
        h('div', { class: 'sc' }, lamps(s.score, kind), scoreTxt(s.score, kind)),
        h('div', null, textOf(s.note)), h('div', { class: 'nx' }, textOf(s.next))));
    }
    const src = sourcesCard(H);
    if (src.tagName === 'SECTION') view.append(fold(t('d.sources'), ...[...src.childNodes].slice(1)));
    const fc = forecastCard(H, m);
    view.append(fold(t('fc.title'), ...[...fc.childNodes].slice(1)));
    const rsiEl = h('div', { class: 'chart' }), ddEl = h('div', { class: 'chart' });
    view.append(fold(t('d.rsi'), h('p', { class: 'small muted' }, t('d.rsi_x')), rsiEl, nowBox(m, ['rsi', 'macd'])));
    view.append(fold(t('d.dd'), h('p', { class: 'small muted' }, t('d.dd_x')), ddEl, nowBox(m, ['high'])));
    view.append(fold(t('d.signals'), h('p', { class: 'small muted' }, t('d.signals_x')), sigBox));
    const ins = D.insights[hid] || [];
    view.append(fold(t('d.risks') + ' / ' + t('d.opps'),
      h('h3', null, t('d.risks')), h('ul', { class: 'list' }, ins.filter((i) => i.t === 'risk').map((i) => h('li', null, h('b', null, tx(i.ti) + ': '), tx(i.tx)))),
      h('h3', null, t('d.opps')), h('ul', { class: 'list' }, ins.filter((i) => i.t === 'opp').map((i) => h('li', null, h('b', null, tx(i.ti) + ': '), tx(i.tx))))));
    view.append(moreDetails(H));
    view.append(glossary());
    view.append(footer());
    const drawAll = () => { priceChart(cc.el, H, m); if (rsiEl.isConnected && rsiEl.closest('details').open) smallChart(rsiEl, m, 'rsi'); if (ddEl.isConnected && ddEl.closest('details').open) smallChart(ddEl, m, 'dd'); };
    requestAnimationFrame(drawAll);
    S.redraw = drawAll;
    return view;
  }
  function totalDetail() {
    const w = S.totalTA;
    if (!w) { location.hash = '#/'; return h('main'); }
    const H = { h: 'total', ccy: 'EUR', type: 'total', name: t('tot.title') };
    const view = h('main', { class: 'wrap' });
    view.append(h('a', { class: 'btn ghost back', href: '#/', role: 'button' }, h('span', { class: 'flipx' }, '←'), ' ' + t('nav.back')));
    view.append(h('h1', null, t('tot.title')));
    view.append(h('p', { class: 'lead' }, h('b', null, money(S.total.value, 'EUR', 2)), ' · ', t('w.1m') + ' ', chg(w.ret1m), ' · ', t('w.1y') + ' ', chg(w.ret1y)));
    view.append(verdictCard('EUR', w.ta));
    const cc = chartCard(H, w, h('p', { class: 'small muted' }, t('tot.note')));
    view.append(cc.box);
    view.append(footer());
    const drawAll = () => priceChart(cc.el, H, w);
    requestAnimationFrame(drawAll);
    S.redraw = drawAll;
    return view;
  }
  function watchDetail(id) {
    const w = (S.watch || []).find((x) => x.W.id === id);
    if (!w || !w.rows) { location.hash = '#/'; return h('main'); }
    const W = w.W, H = { h: 'w_' + W.id, ccy: W.ccy, type: 'watch', name: W.name };
    const view = h('main', { class: 'wrap' });
    view.append(h('a', { class: 'btn ghost back', href: '#/', role: 'button' }, h('span', { class: 'flipx' }, '←'), ' ' + t('nav.back')));
    view.append(h('h1', null, W.name));
    view.append(h('p', { class: 'lead' }, h('b', null, money(w.last.close, W.ccy, 2)), ' · ', t('w.1m') + ' ', chg(w.ret1m), ' · ', t('w.1y') + ' ', chg(w.ret1y)));
    view.append(h('p', null, tx(W.what)));
    view.append(verdictCard(W.ccy, w.ta));
    const cc = chartCard(H, w);
    view.append(cc.box);
    view.append(card(t('w.facts'), h('ul', { class: 'list' },
      h('li', null, t('w.cat') + ': ' + t('w.c.' + W.cat)),
      W.isin ? h('li', { dir: 'ltr' }, 'ISIN ' + W.isin + ' · ' + W.ticker) : h('li', { dir: 'ltr' }, W.ticker),
      ok(W.ter) ? h('li', null, t('w.cost') + ' ' + pct(W.ter, 2)) : h('li', null, t('w.single')),
      W.src ? h('li', null, h('a', { href: W.src, target: '_blank', rel: 'noopener noreferrer' }, t('w.more'))) : null),
      h('p', { class: 'small muted' }, t('w.note'))));
    view.append(footer());
    const drawAll = () => priceChart(cc.el, H, w);
    requestAnimationFrame(drawAll);
    S.redraw = drawAll;
    return view;
  }
  function forecastCard(H, m) {
    const f = m.fc, L = m.last;
    const row = (k, r, ci) => { const sw = h('i'); sw.style.borderTopColor = colorOf(ci); return h('div', { class: 'sig' },
      h('div', { class: 't' }, h('span', { class: 'nm' }, h('span', { class: 'clegend' }, sw), t(k)), h('span', { class: 'vl' }, chg(r))),
      h('div', null, t('fc.row', { p: pct(r * 100), v: money(L.close * (1 + r), H.ccy) }))); };
    return card(t('fc.title'), h('p', { class: 'small muted' }, t('fc.x')),
      row('fc.tech', f.fcT, 2), row('fc.fund', f.fcF, 1),
      h('div', { class: 'mini' }, h('span', null, t('fc.agree')), lamps(f.agree, 'good', true), scoreTxt(f.agree, 'good')),
      h('p', null, t('fc.ag.' + f.agreeKey) + ' ' + t('fc.gap', { t: pct(f.tech * 100), f: pct(f.fund * 100), g: nf(f.gap, 1) })),
      h('details', null, h('summary', null, t('fc.how')), h('ul', { class: 'list small' }, ['fc.how1', 'fc.how2', 'fc.how3'].map((k) => h('li', null, t(k))))));
  }
  function nowBox(m, ids) {
    const list = ids.map((id) => m.signals.find((s) => s.id === id)).filter(Boolean);
    return h('div', { class: 'now' }, h('b', null, t('d.now_means')), list.map((s) => h('p', null, textOf(s.note) + ' ' + textOf(s.next))));
  }
  function sourcesCard(H) {
    const A = S.data.analysts[H.h], v = S.data.views[H.h] || {}, m = S.calc[H.h];
    if (!A) return h('span');
    if (H.type === 'etf') {
      const idx = A.index;
      return card(t('d.sources'),
        h('p', null, t('an.idx', { d: fdate(A.index_date), v: nf(idx, 0) })),
        h('h3', null, t('d.strategists')),
        h('table', null, h('tbody', null, (A.strat || []).map(([firm, tg]) => h('tr', null, h('td', null, firm), h('td', { class: 'n' }, nf(tg, 0)), h('td', { class: 'n' }, chg(tg / idx - 1, 0)))))),
        v.sources ? h('p', null, tx(v.sources)) : null,
        h('p', { class: 'small muted' }, t('an.src_etf', { d: fdate(A.asof) })));
    }
    const nowN = A.sb + A.b + A.h + A.s + A.ss, n3 = A.sb3 + A.b3 + A.h3 + A.s3 + A.ss3;
    const buy = A.sb + A.b, buy3 = A.sb3 + A.b3;
    const share = buy / nowN, share3 = buy3 / n3;
    const stack = (sb, b, hh, s, tot) => h('div', { class: 'stack' }, [['sb', sb], ['b', b], ['h', hh], ['s', s]].filter((x) => x[1] > 0).map(([c, n]) => {
      const e = h('span', { class: c, title: String(n) }, n / tot > 0.07 ? nf(n, 0) : ''); e.style.width = (n / tot * 100).toFixed(2) + '%'; return e; }));
    const legend = h('div', { class: 'legend small' }, [['sb', 'r.strong_buy', A.sb], ['b', 'r.buy', A.b], ['h', 'r.hold', A.h], ['s', 'r.sell', A.s + A.ss]].map(([c, k, n]) =>
      h('span', null, h('span', { class: 'stack sw', 'aria-hidden': 'true' }, h('span', { class: c })), t(k) + ': ' + nf(n, 0) + ' ' + t('an.people') + ' (' + pct(n / nowN * 100, 0) + ')')));
    const trendKey = share - share3 > 0.03 ? 'an.more' : share - share3 < -0.03 ? 'an.less' : 'an.same';
    const price = m.last.close;
    return card(t('d.sources'),
      h('p', { class: 'small muted' }, t('an.counts')),
      h('div', { class: 'stackrow' }, h('span', null, t('d.now') + ' (' + nf(nowN, 0) + ')'), stack(A.sb, A.b, A.h, A.s + A.ss, nowN)),
      h('div', { class: 'stackrow' }, h('span', null, t('d.3m') + ' (' + nf(n3, 0) + ')'), stack(A.sb3, A.b3, A.h3, A.s3 + A.ss3, n3)),
      legend,
      h('p', null, t('an.share', { n: nf(nowN, 0), k: nf(buy, 0), p: pct(share * 100, 0) }) + ' ' + t(trendKey, { p: pct(share3 * 100, 0) })),
      ok(A.tm) ? h('p', null, t('an.target', { t: money(A.tm, 'USD'), c: (A.tm >= price ? arrow(1) : arrow(-1)) + pct(Math.abs(A.tm / price - 1) * 100, 0), l: money(A.tl, 'USD'), h: money(A.th, 'USD') })) : null,
      v.sources ? h('p', null, tx(v.sources)) : null,
      h('p', { class: 'small muted' }, t('d.sources_note')),
      h('p', { class: 'small muted' }, t('an.src', { d: fdate(A.asof) })));
  }
  function moreDetails(H) {
    const D = S.data, m = S.calc[H.h], f = D.facts[H.h] || {};
    const ret = h('table', null, h('thead', null, h('tr', null, h('th', null, t('th.period')), h('th', { class: 'n' }, t('th.start')), h('th', { class: 'n' }, t('th.change')))),
      h('tbody', null, m.returns.map((r) => h('tr', null, h('td', null, t(r.k)), h('td', { class: 'n' }, money(r.from, H.ccy, 2)), h('td', { class: 'n' }, chg(r.ret))))));
    const factRows = [];
    const fr = (k, val) => factRows.push(h('tr', null, h('td', null, t('f.' + k)), h('td', { class: 'n' }, val)));
    if (H.type === 'etf') {
      factRows.push(h('tr', null, h('td', { colspan: 2, class: 'grp' }, t('grp.fund'))));
      fr('index', f.index); fr('ter', pct(f.ter, 2)); fr('n_holdings', '~' + nf(f.n_holdings, 0)); fr('policy', t('f.policy_acc')); fr('domicile', t('f.domicile_v'));
    } else {
      factRows.push(h('tr', null, h('td', { colspan: 2, class: 'grp' }, t('grp.biz'))));
      fr('revenue_ttm', big(f.revenue_ttm)); fr('revenue_growth', pct(f.revenue_growth)); fr('operating_margin', pct(f.operating_margin)); fr('profit_margin', pct(f.profit_margin));
      fr('free_cash_flow', big(f.free_cash_flow)); fr('total_cash', big(f.total_cash)); fr('total_debt', big(f.total_debt));
      factRows.push(h('tr', null, h('td', { colspan: 2, class: 'grp' }, t('grp.fc'))));
      fr('q4_revenue_est', big(f.q4_revenue_est)); fr('eps_est_next', money(f.eps_est_next, 'USD', 2)); fr('eps_growth_next', pct(f.eps_growth_next)); fr('revenue_growth_next', pct(f.revenue_growth_next));
      factRows.push(h('tr', null, h('td', { colspan: 2, class: 'grp' }, t('grp.val'))));
      fr('market_cap', big(f.market_cap)); fr('trailing_pe', fmtUnit('x', f.trailing_pe)); fr('forward_pe', fmtUnit('x', f.forward_pe)); fr('beta', nf(f.beta, 2));
    }
    const kids = [h('h3', null, t('d.returns')), h('div', { class: 'scroll' }, ret), h('h3', null, t('d.facts')), h('div', { class: 'scroll' }, h('table', null, h('tbody', null, factRows)))];
    const er = D.earnings[H.h];
    if (er && er.length) kids.push(h('h3', null, t('d.earnings')), h('div', { class: 'scroll' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, t('th.quarter')), h('th', { class: 'n' }, t('th.est')), h('th', { class: 'n' }, t('th.act')), h('th', { class: 'n' }, t('th.diff')))),
      h('tbody', null, er.map(([q, est, act, s]) => h('tr', null, h('td', null, fdate(q, { month: 'short', year: 'numeric', timeZone: 'UTC' })), h('td', { class: 'n' }, money(est, 'USD', 2)), h('td', { class: 'n' }, money(act, 'USD', 2)), h('td', { class: 'n' }, chg(s / 100))))))));
    const ch = D.changes[H.h];
    if (ch && ch.length) kids.push(h('h3', null, t('d.changes')), h('div', { class: 'scroll' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, t('th.date')), h('th', null, t('th.firm')), h('th', null, t('th.rating')), h('th', { class: 'n' }, t('th.target')), h('th', { class: 'n' }, t('th.prior')))),
      h('tbody', null, ch.map(([d, firm, rt, tg, pr]) => h('tr', null, h('td', null, fdate(d, { day: 'numeric', month: 'short', timeZone: 'UTC' })), h('td', null, firm), h('td', { dir: 'ltr' }, rt), h('td', { class: 'n' }, ok(tg) ? money(tg, 'USD') : '—'), h('td', { class: 'n' }, ok(pr) ? money(pr, 'USD') : '—')))))));
    return h('section', { class: 'card' }, h('details', null, h('summary', null, t('d.more')), kids));
  }
  function glossary() {
    const keys = ['gl.ma', 'gl.cross', 'gl.rsi', 'gl.macd', 'gl.vol', 'gl.beta', 'gl.pe', 'gl.eps', 'gl.dd', 'gl.etf', 'gl.trim', 'gl.tax'];
    return h('section', { class: 'card' }, h('details', null, h('summary', null, t('d.glossary')),
      h('dl', null, keys.map((k) => { const [a, b] = t(k).split('|'); return [h('dt', null, a), h('dd', null, b)]; }))));
  }

  // ---------- charts ----------
  // Phone-first: no text inside the plot except a few short reference labels. Values sit in coloured
  // tags on the right-hand axis, and a read-out line above each chart shows the touched day.
  const cssv = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const narrow = (W) => W < 480;
  const fshort = (iso) => fdate(iso, { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
  const isoOf = (d) => d.toISOString().slice(0, 10);
  const sep = () => (S.lang === 'fa' ? '، ' : ' · '); // a middle dot looks like the Persian zero
  function readout(el) {
    const box = h('div', { class: 'readout', dir: S.lang === 'fa' ? 'rtl' : 'ltr', 'aria-live': 'polite' });
    el.append(box);
    let base = null;
    const show = (p) => {
      if (!p) return;
      box.replaceChildren(h('span', { class: 'rd' }, p.title), ...p.items.map(([lab, val, col, strong]) => {
        const sw = col ? h('i') : null;
        if (sw) sw.style.background = col;
        return h('span', { class: 'ri' + (strong ? ' strong' : '') }, sw, lab + ' ', h('b', null, val));
      }));
    };
    return { set: (p) => { base = p; show(p); }, show, reset: () => show(base) };
  }
  const textW = (svg, cls, list) => {
    const g = svg.append('g').attr('class', cls);
    let w = 0;
    for (const s of list) { const n = g.append('text').text(s).node(); w = Math.max(w, n.getComputedTextLength ? n.getComputedTextLength() : s.length * 7); }
    g.remove();
    return w;
  };
  function frame(el, Hh, vals, yFmt, xDomain, label, opt = {}) {
    el.replaceChildren();
    const ro = readout(el);
    const W = el.clientWidth || 340;
    const svg = d3.select(el).append('svg').attr('width', W).attr('height', Hh).attr('role', 'img').attr('aria-label', label);
    const nT = narrow(W) ? 4 : 5;
    const m = { l: 4, r: 0, t: 18, b: 24 };
    const y = d3.scaleLinear().domain(d3.extent(vals)).nice(nT).range([Hh - m.b, m.t]);
    const yt = opt.yTicks || y.ticks(nT);
    m.r = Math.ceil(Math.max(textW(svg, 'axis', yt.map(yFmt)) + 8, textW(svg, 'tag', opt.tagTexts || []) + 13)) + 2;
    const x = (opt.linear ? d3.scaleLinear() : d3.scaleUtc()).domain(xDomain).range([m.l, W - m.r]);
    svg.append('g').attr('class', 'gridl').attr('transform', `translate(${m.l},0)`).call(d3.axisLeft(y).tickValues(yt).tickSize(-(W - m.l - m.r)).tickFormat(''));
    svg.append('g').attr('class', 'axis yax').attr('transform', `translate(${W - m.r},0)`).call(d3.axisRight(y).tickValues(yt).tickSize(0).tickPadding(6).tickFormat(yFmt)).call((g) => g.select('.domain').remove());
    const xa = svg.append('g').attr('class', 'axis').attr('transform', `translate(0,${Hh - m.b})`);
    if (opt.linear) xa.call(d3.axisBottom(x).tickValues(opt.xTicks).tickSizeOuter(0).tickFormat(opt.xFmt));
    else {
      const span = (xDomain[1] - xDomain[0]) / 2629800000, maxT = Math.max(2, Math.floor((W - m.l - m.r) / 58));
      let k = 12; for (const c of [1, 2, 3, 6, 12]) { if (span / c <= maxT) { k = c; break; } }
      const mon = months();
      xa.call(d3.axisBottom(x).tickValues(x.ticks(d3.utcMonth.every(k))).tickSizeOuter(0).tickFormat((d) => (d.getUTCMonth() === 0 ? nf(d.getUTCFullYear(), 0).replace(/[٬,.]/g, '') : mon[d.getUTCMonth()])));
    }
    // keep the outermost date labels inside the chart
    xa.selectAll('.tick').each(function (d) {
      const tx = this.querySelector('text'); if (!tx || !tx.getComputedTextLength) return;
      const w = tx.getComputedTextLength(), cx = x(d);
      if (cx - w / 2 < 0) tx.setAttribute('text-anchor', 'start'); else if (cx + w / 2 > W) tx.setAttribute('text-anchor', 'end');
    });
    return { svg, x, y, m, W, H: Hh, ro };
  }
  const label = (svg, x, y, s, anchor, cls) => svg.append('text').attr('class', 'anno' + (cls ? ' ' + cls : '')).attr('x', x).attr('y', y).attr('text-anchor', anchor || 'middle').text(s);
  // value tags on the right-hand axis; tags that would overlap are pushed apart and keep a thin connector
  function tags(F, list) {
    const { svg, y, m, W, H } = F, lo = 9, hi = H - m.b - 2, gap = 18, x0 = W - m.r + 3;
    const it = list.filter((d) => ok(d.v)).map((d) => {
      const raw = y(d.v), y0 = Math.max(lo, Math.min(hi, raw));
      return Object.assign({}, d, { y0, yy: y0, text: (raw < lo ? '▲ ' : raw > hi ? '▼ ' : '') + d.text });
    }).sort((a, b) => a.y0 - b.y0 || (b.fill ? 1 : 0) - (a.fill ? 1 : 0));
    for (let i = 1; i < it.length; i++) it[i].yy = Math.max(it[i].yy, it[i - 1].yy + gap);
    for (let i = it.length - 1; i >= 0; i--) { const lim = i === it.length - 1 ? hi : it[i + 1].yy - gap; if (it[i].yy > lim) it[i].yy = Math.max(lo, lim); }
    // axis numbers hidden behind a tag would peek out around it: drop them
    svg.selectAll('.yax .tick').each(function (v) { if (it.some((d) => Math.abs(y(v) - d.yy) < 12)) this.style.opacity = 0; });
    for (const d of it) if (Math.abs(d.yy - d.y0) > 2) svg.append('path').attr('d', `M${W - m.r - 2},${d.y0}L${x0},${d.yy}`).style('fill', 'none').style('stroke', d.col).style('stroke-opacity', 0.6);
    const bg = cssv('--panel');
    for (const d of it) {
      const g = svg.append('g').attr('class', 'tag').attr('transform', `translate(${x0},${d.yy})`);
      const r = g.append('rect').attr('y', -8.5).attr('height', 17).attr('rx', 4);
      const tx = g.append('text').attr('x', 5).attr('y', 4).text(d.text);
      r.attr('width', (tx.node().getComputedTextLength ? tx.node().getComputedTextLength() : 30) + 10);
      if (d.fill) { r.style('fill', d.col); tx.style('fill', bg); }
      else { r.style('fill', bg).style('stroke', d.col).style('stroke-width', 1.2).style('stroke-dasharray', d.dash ? '3 2' : null); tx.style('fill', d.col); }
    }
  }
  // touch (or mouse) the chart to read any day; the read-out returns to the latest values afterwards
  function scrub(F, pick) {
    const { svg, m, W, H, ro } = F;
    const rule = svg.append('line').attr('y1', m.t - 6).attr('y2', H - m.b).style('stroke', cssv('--fg')).style('stroke-opacity', 0.35).style('display', 'none');
    const dots = svg.append('g').style('display', 'none');
    let timer = null;
    const hide = () => { clearTimeout(timer); rule.style('display', 'none'); dots.style('display', 'none'); ro.reset(); };
    const at = (ev) => {
      clearTimeout(timer);
      const px = Math.max(m.l, Math.min(W - m.r, d3.pointer(ev, svg.node())[0]));
      const p = pick(F.x.invert(px));
      if (!p) return;
      const cx = F.x(p.t);
      rule.attr('x1', cx).attr('x2', cx).style('display', null);
      dots.selectAll('*').remove();
      for (const [v, col] of p.dots || []) if (ok(v)) dots.append('circle').attr('cx', cx).attr('cy', F.y(v)).attr('r', 4.5).style('fill', col).style('stroke', cssv('--panel')).style('stroke-width', 2);
      dots.style('display', null);
      ro.show(p);
    };
    svg.append('rect').attr('x', m.l).attr('y', 0).attr('width', Math.max(0, W - m.l - m.r)).attr('height', H - m.b).style('fill', 'transparent').style('touch-action', 'pan-y')
      .on('pointerdown', at).on('pointermove', at)
      .on('pointerup', (ev) => { if (ev.pointerType !== 'mouse') { clearTimeout(timer); timer = setTimeout(hide, 2500); } })
      .on('pointerleave', (ev) => { if (ev.pointerType === 'mouse') hide(); })
      .on('pointercancel', hide);
  }
  const fmtP = (v) => nf(v, Math.abs(v) < 20 ? 2 : Math.abs(v) < 200 ? 1 : 0);
  function priceChart(el, H, m) {
    const rows = m.rows.slice(-S.range), last = rows[rows.length - 1], T = m.ta, Ly = S.layers;
    const showProj = S.proj && !!m.proj, proj = m.proj, showCont = Ly.chan && !showProj;
    const A = S.data.analysts[H.h] || {};
    const t0 = rows[0].t, chan = T.chan.filter((c) => c.t >= t0), fut = T.fut, fe = fut[fut.length - 1];
    const c0 = colorOf(0), c50 = colorOf(1), c200 = colorOf(2), cUp = cssv('--up'), cDn = cssv('--down');
    const lo0 = d3.min(rows, (r) => r.close), hi0 = d3.max(rows, (r) => r.close);
    const vals = rows.map((r) => r.close);
    for (const r of rows) { if (Ly.sma50 && ok(r.sma50)) vals.push(r.sma50); if (Ly.sma200 && ok(r.sma200)) vals.push(r.sma200); }
    if (Ly.chan) for (const c of chan.concat(showCont ? fut : [])) vals.push(c.lo, c.hi);
    const levels = Ly.lv ? T.sup.map((p) => ['sup', p]).concat(T.res.map((p) => ['res', p])).filter(([, p]) => p > lo0 * 0.8 && p < hi0 * 1.25) : [];
    for (const [, p] of levels) vals.push(p);
    if (showProj) for (const p of proj) vals.push(p.low, p.high, p.a, p.b);
    const tgt = showProj && H.type === 'stock' && ok(A.tm) ? A.tm : null;
    if (tgt && tgt <= d3.max(vals) * 1.15 && tgt >= d3.min(vals) * 0.85) vals.push(tgt);
    // tags: latest price (filled), support / resistance, where the trend leads, forecast ends, analyst target
    const tg = [{ v: last.close, text: fmtP(last.close), col: c0, fill: true }];
    if (!showProj) for (const [kind, p] of levels) tg.push({ v: p, text: fmtP(p), col: kind === 'sup' ? cUp : cDn });
    if (showCont) tg.push({ v: fe.mid, text: '~' + fmtP(fe.mid), col: c0, dash: true });
    if (showProj) { const e = proj[12]; tg.push({ v: e.a, text: '~' + fmtP(e.a), col: c200, fill: true }, { v: e.b, text: '~' + fmtP(e.b), col: c50, fill: true }); }
    if (tgt) tg.push({ v: tgt, text: '◎ ' + fmtP(tgt), col: cssv('--fg') });
    const xEnd = showProj ? proj[12].t : fut[fut.length - 1].t;
    const W0 = el.clientWidth || 340, Hh = narrow(W0) ? 300 : 360;
    const F = frame(el, Hh, vals, (v) => nf(v, 0), [t0, xEnd], t('d.price'), { tagTexts: tg.map((d) => '▲ ' + d.text) });
    const { svg, x, y, m: mm, W } = F;
    const xr = [mm.l, W - mm.r];
    // trend channel of the last 6 months and, after today, where it leads
    if (Ly.chan) {
      const area = d3.area().x((c) => x(c.t)).y0((c) => y(c.lo)).y1((c) => y(c.hi));
      svg.append('path').datum(chan).attr('d', area).style('fill', c0).style('fill-opacity', 0.07);
      for (const kk of ['lo', 'hi']) svg.append('path').datum(chan).attr('d', d3.line().x((c) => x(c.t)).y((c) => y(c[kk]))).style('fill', 'none').style('stroke', c0).style('stroke-opacity', 0.35).style('stroke-width', 1);
      if (showCont) {
        svg.append('path').datum(fut).attr('d', area).style('fill', c0).style('fill-opacity', 0.045);
        svg.append('path').datum(fut).attr('d', d3.line().x((c) => x(c.t)).y((c) => y(c.mid))).style('fill', 'none').style('stroke', c0).style('stroke-width', 2).style('stroke-dasharray', '6 5');
      }
    }
    for (const [kind, p] of levels) svg.append('line').attr('x1', xr[0]).attr('x2', xr[1]).attr('y1', y(p)).attr('y2', y(p))
      .style('stroke', kind === 'sup' ? cUp : cDn).style('stroke-width', 1.2).style('stroke-opacity', 0.8).style('stroke-dasharray', '5 4');
    if (showProj) {
      svg.append('path').datum(proj).attr('d', d3.area().x((p) => x(p.t)).y0((p) => y(p.low)).y1((p) => y(p.high))).style('fill', c0).style('fill-opacity', 0.07);
      for (const [k, col] of [['a', c200], ['b', c50]]) svg.append('path').datum(proj).attr('d', d3.line().x((p) => x(p.t)).y((p) => y(p[k]))).style('fill', 'none').style('stroke', col).style('stroke-width', 2).style('stroke-dasharray', '6 4');
    }
    svg.append('line').attr('x1', x(last.t)).attr('x2', x(last.t)).attr('y1', mm.t - 2).attr('y2', Hh - mm.b).style('stroke', cssv('--ref')).style('stroke-dasharray', '3 3');
    label(svg, x(last.t), mm.t - 6, t('c.today'), 'middle', 'muted');
    if (Ly.sma200) svg.append('path').datum(rows).attr('d', d3.line().defined((r) => ok(r.sma200)).x((r) => x(r.t)).y((r) => y(r.sma200))).style('fill', 'none').style('stroke', c200).style('stroke-width', 1.6);
    if (Ly.sma50) svg.append('path').datum(rows).attr('d', d3.line().defined((r) => ok(r.sma50)).x((r) => x(r.t)).y((r) => y(r.sma50))).style('fill', 'none').style('stroke', c50).style('stroke-width', 1.4);
    svg.append('path').datum(rows).attr('d', d3.line().x((r) => x(r.t)).y((r) => y(r.close))).style('fill', 'none').style('stroke', c0).style('stroke-width', 2).style('stroke-linejoin', 'round');
    // thin guide from the latest price to its tag
    svg.append('line').attr('x1', x(last.t)).attr('x2', xr[1]).attr('y1', y(last.close)).attr('y2', y(last.close)).style('stroke', c0).style('stroke-opacity', 0.55).style('stroke-dasharray', '1 3');
    svg.append('circle').attr('cx', x(last.t)).attr('cy', y(last.close)).attr('r', 4.5).style('fill', c0).style('stroke', cssv('--panel')).style('stroke-width', 2);
    tags(F, tg);
    label(svg, W - mm.r + 6, Hh - 5, H.ccy === 'USD' ? t('u.usd') : H.ccy === 'EUR' ? t('u.eur') : H.ccy, 'start', 'muted');
    if (showProj) {
      const sw = (col, dash) => { const e = h('i', { class: dash ? 'dash' : null }); e.style.borderTopColor = col; return e; };
      const band = h('i', { class: 'box' }); band.style.background = c0;
      el.append(h('div', { class: 'clegend' }, h('span', null, sw(c200, true), t('lg.tech')), h('span', null, sw(c50, true), t('lg.fund')), h('span', null, band, t('lg.band')),
        tgt ? h('span', null, '◎ ' + t('c.target')) : null));
    }
    // read-out: latest values, or the touched day
    const items = (r) => [[t('lg.close'), money(r.close, H.ccy, 2), c0, true], Ly.sma50 && ok(r.sma50) ? [t('lg.sma50'), money(r.sma50, H.ccy, 2), c50] : null,
      Ly.sma200 && ok(r.sma200) ? [t('lg.sma200'), money(r.sma200, H.ccy, 2), c200] : null].filter(Boolean);
    const dayAt = (r) => ({ t: r.t, title: fshort(r.date), items: items(r), dots: [[r.close, c0]] });
    F.ro.set({ t: last.t, title: fshort(last.date) + sep() + t('c.last'), items: items(last) });
    const bh = d3.bisector((r) => r.t).center, bp = d3.bisector((p) => p.t).center;
    scrub(F, (tt) => {
      if (tt <= last.t) return dayAt(rows[bh(rows, tt)]);
      if (showProj) { const p = proj[bp(proj, tt)]; return { t: p.t, title: fshort(p.date) + sep() + t('c.approx'), items: [[t('fc.tech'), money(p.a, H.ccy), c200], [t('fc.fund'), money(p.b, H.ccy), c50], [t('lg.band'), money(p.low, H.ccy) + ' – ' + money(p.high, H.ccy)]], dots: [[p.a, c200], [p.b, c50]] }; }
      if (showCont) { const c = fut[bp(fut, tt)]; return { t: c.t, title: fshort(isoOf(c.t)) + sep() + t('c.approx'), items: [[t('lg.cont'), money(c.mid, H.ccy), c0], [t('lg.chan'), money(c.lo, H.ccy) + ' – ' + money(c.hi, H.ccy)]], dots: [[c.mid, c0]] }; }
      return dayAt(last);
    });
  }
  function smallChart(el, m, kind) {
    const rsi = kind === 'rsi', field = rsi ? 'rsi' : 'dd';
    const rows = m.rows.slice(-S.range).filter((r) => ok(r[field])), last = rows[rows.length - 1];
    const vals = rows.map((r) => r[field]).concat(rsi ? [0, 100] : [0, -25]);
    const yFmt = rsi ? (v) => nf(v, 0) : (v) => pct(v, 0);
    const tagTxt = rsi ? nf(last.rsi, 0) : pct(last.dd, 0);
    const W0 = el.clientWidth || 340;
    const F = frame(el, narrow(W0) ? 200 : 220, vals, yFmt, [rows[0].t, last.t], t(rsi ? 'd.rsi' : 'd.dd'), { tagTexts: [tagTxt], yTicks: rsi ? [0, 30, 50, 70, 100] : null });
    const { svg, x, y, m: mm, W } = F;
    const c0 = colorOf(0);
    if (!rsi) svg.append('path').datum(rows).attr('d', d3.area().x((r) => x(r.t)).y0(y(0)).y1((r) => y(r.dd))).style('fill', c0).style('fill-opacity', 0.15);
    for (const [v, k] of rsi ? [[70, 'c.ob'], [30, 'c.os']] : [[-10, 'c.corr'], [-20, 'c.bear']]) {
      svg.append('line').attr('x1', mm.l).attr('x2', W - mm.r).attr('y1', y(v)).attr('y2', y(v)).style('stroke', cssv('--ref')).style('stroke-dasharray', '4 3');
      label(svg, mm.l + 4, y(v) - 4, t(k), 'start', 'muted');
    }
    svg.append('path').datum(rows).attr('d', d3.line().x((r) => x(r.t)).y((r) => y(r[field]))).style('fill', 'none').style('stroke', c0).style('stroke-width', 1.7);
    svg.append('circle').attr('cx', x(last.t)).attr('cy', y(last[field])).attr('r', 4).style('fill', c0).style('stroke', cssv('--panel')).style('stroke-width', 2);
    tags(F, [{ v: last[field], text: tagTxt, col: c0, fill: true }]);
    const item = (r) => [rsi ? 'RSI' : t('c.below_high'), rsi ? nf(r.rsi, 0) : pct(Math.abs(r.dd), 1), c0, true];
    F.ro.set({ t: last.t, title: fshort(last.date) + sep() + t('c.last'), items: [item(last)] });
    const bh = d3.bisector((r) => r.t).center;
    scrub(F, (tt) => { const r = rows[bh(rows, tt)]; return { t: r.t, title: fshort(r.date), items: [item(r)], dots: [[r[field], c0]] }; });
  }

  // ---------- about ----------
  function about() {
    return h('main', { class: 'wrap' }, h('a', { class: 'btn ghost back', href: '#/', role: 'button' }, h('span', { class: 'flipx' }, '←'), ' ' + t('nav.back')),
      card(t('mn.about'), h('p', null, t('ab.text'))), footer());
  }

  // ---------- routing ----------
  function route() {
    if (!S.data) { renderLock(); return; }
    document.documentElement.lang = S.lang;
    document.documentElement.dir = S.lang === 'fa' ? 'rtl' : 'ltr';
    const hash = location.hash || '#/';
    let view;
    S.redraw = null;
    if (hash.startsWith('#/h/')) view = detail(hash.slice(4));
    else if (hash.startsWith('#/w/')) view = watchDetail(hash.slice(4));
    else if (hash === '#/total') view = totalDetail();
    else if (hash === '#/about') view = about();
    else view = overview();
    app.replaceChildren(topbar(), view);
    window.scrollTo(0, 0);
  }
  function start() { compute(); route(); }
  async function reload() {
    try { if (S.key) { S.data = await loadData(S.key); start(); } } catch (e) { alert(t('lk.offline')); }
  }
  // An installed app stays in memory for days: fetch fresh data whenever it comes back to the screen.
  let lastLoad = Date.now();
  async function refreshIfStale() {
    if (!S.key || Date.now() - lastLoad < 10 * 60 * 1000) return;
    try {
      const d = await loadData(S.key); lastLoad = Date.now();
      if (!S.data || d.updated !== S.data.updated || d.live !== S.data.live) { S.data = d; start(); }
    } catch (e) { /* offline: keep what is shown */ }
  }
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') refreshIfStale(); });
  window.addEventListener('pageshow', refreshIfStale);
  window.addEventListener('focus', refreshIfStale);
  // pull down at the top of the page to refresh
  const ptr = h('div', { class: 'ptr', 'aria-live': 'polite' });
  document.body.append(ptr);
  let pY = null, pD = 0, busy = false;
  async function pullRefresh() {
    if (!S.key || busy) return;
    busy = true; ptr.textContent = t('pr.busy'); ptr.classList.add('on');
    const keep = location.hash, sy = window.scrollY;
    try { S.data = await loadData(S.key); lastLoad = Date.now(); compute(); route(); if (location.hash === keep) window.scrollTo(0, sy); ptr.textContent = t('pr.done') + ' · ' + fdatetime(S.data.live && S.data.live > S.data.updated ? S.data.live : S.data.updated); }
    catch (e) { ptr.textContent = t('lk.offline'); }
    setTimeout(() => { ptr.classList.remove('on'); ptr.style.height = ''; busy = false; }, 1600);
  }
  window.addEventListener('touchstart', (e) => { pY = window.scrollY <= 0 && S.data ? e.touches[0].clientY : null; pD = 0; }, { passive: true });
  window.addEventListener('touchmove', (e) => {
    if (pY == null || busy) return;
    pD = e.touches[0].clientY - pY;
    if (pD > 10) { ptr.classList.add('on'); ptr.style.height = Math.min(70, pD / 2) + 'px'; ptr.textContent = t(pD > 120 ? 'pr.release' : 'pr.pull'); }
  }, { passive: true });
  window.addEventListener('touchend', () => { if (pY != null && !busy) { if (pD > 120) pullRefresh(); else { ptr.classList.remove('on'); ptr.style.height = ''; } } pY = null; });
  window.addEventListener('hashchange', route);
  let rt = null;
  window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => S.redraw && S.redraw(), 150); });
  window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); S.installEvt = e; refreshInstall(); });
  window.addEventListener('appinstalled', () => { S.installEvt = null; refreshInstall(); });
  document.addEventListener('click', (e) => { const m = document.querySelector('.menu'); if (m && !m.classList.contains('hidden') && !e.target.closest('.menu') && !e.target.closest('.iconbtn')) m.classList.add('hidden'); });

  async function boot() {
    try { S.i18n = await (await fetch('i18n.json', { cache: 'no-cache' })).json(); } catch (e) { S.i18n = {}; }
    document.title = t('app.title');
    const rec = await bioGet();
    if (rec) { renderBioLock(rec); return; }
    const key = await keyGet();
    if (key) {
      try { S.key = key; S.data = await loadData(key); start(); return; } catch (e) {
        if (e && e.name === 'OperationError') await keyDel();
        S.key = null; S.data = null;
        renderLock(e && e.name === 'OperationError' ? '' : t('lk.offline'));
        return;
      }
    }
    renderLock();
  }
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  window.__depot = { S, compute, overview, detail, route, t };
  boot();
})();
