'use strict';
const crypto = require('crypto');
const { request, fetchFollow, fetchPinned, tlsInfo, F, hostOf, mask, ipIsPrivate, hostLooksInternal, pinHost, clearPins, WEIGHTS, CAPS, MAX_JS_FILES, MAX_JS_BYTES } = require('./lib');
const { checkHeaders, checkCookies, checkMixed, detectLibs, scanTextForSecrets, scriptUrls } = require('./t1');
const t2 = require('./t2');
const t3 = require('./t3');

const SELF_HOSTS = []; // filled at runtime from the request host
const BUDGET = 9000;

/* ---------- pacing limits ---------- */
const RL = (globalThis.__rl = globalThis.__rl || { ips: new Map(), hourStart: Date.now(), hourCount: 0 });
const HOURLY_CAP = 60;

/* the hourly ceiling lives in durable storage when the runtime offers it,
   so it survives cold starts and is shared by every instance */
let __store, __storeTried = false;
function store() {
  if (__storeTried) return __store;
  __storeTried = true;
  try {
    const blobs = require('@netlify/blobs');
    __store = blobs.getStore({ name: 'secscan-pacing', consistency: 'strong' });
  } catch (e) { __store = null; }
  return __store;
}

async function hourCount(inc) {
  const s = store();
  if (!s) return { durable: false, count: null };
  const key = 'hour-' + Math.floor(Date.now() / 3600000);
  try {
    const cur = (await s.get(key, { type: 'json' })) || { n: 0 };
    if (!inc) return { durable: true, count: cur.n || 0 };
    cur.n = (cur.n || 0) + 1;
    await s.setJSON(key, cur);
    return { durable: true, count: cur.n };
  } catch (e) { return { durable: false, count: null }; }
}

function ipOf(req) {
  const xf = req.headers['x-forwarded-for'];
  if (xf) return String(xf).split(',')[0].trim();
  return req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : 'unknown';
}

async function rateLimit(ip, minGap) {
  const gap = minGap || 20000;
  const now = Date.now();
  if (now - RL.hourStart > 3600000) { RL.hourStart = now; RL.hourCount = 0; }
  const seen = await hourCount(false);
  const used = seen.durable ? seen.count : RL.hourCount;
  if (used >= HOURLY_CAP) {
    return { ok: false, reason: 'global', retry: Math.max(1, 3600 - Math.floor((now % 3600000) / 1000)), used, durable: seen.durable };
  }
  const last = RL.ips.get(ip) || 0;
  if (now - last < gap) return { ok: false, reason: 'ip', retry: Math.ceil((gap - (now - last)) / 1000), used, durable: seen.durable };
  RL.ips.set(ip, now);
  const inc = await hourCount(true);
  const used2 = inc.durable ? inc.count : (++RL.hourCount);
  return { ok: true, used: used2, durable: inc.durable };
}

/* ---------- /api/verify has its own budget ---------- */
const VR = (globalThis.__vr = globalThis.__vr || { m: new Map() });
function verifyLimit(ip) {
  const now = Date.now();
  const rec = VR.m.get(ip) || { start: now, n: 0 };
  if (now - rec.start > 600000) { rec.start = now; rec.n = 0; }
  if (rec.n >= 8) return { ok: false, retry: Math.ceil((rec.start + 600000 - now) / 1000) };
  rec.n++;
  VR.m.set(ip, rec);
  return { ok: true };
}

/* ---------- ownership proof ---------- */
function canonHost(host) {
  return String(host || '').toLowerCase().trim().replace(/\.$/, '').replace(/^www\./, '');
}

/* the host must resolve to public addresses only: this is the SSRF guard for every fetch we make */
async function hostIsPublic(host) {
  if (hostLooksInternal(host)) return { ok: false, reason: 'internal-address' };
  const a = await t2.dnsQuery(host, 'A');
  const aaaa = await t2.dnsQuery(host, 'AAAA');
  const ips = [].concat(a.answers || [], aaaa.answers || [])
    .filter((x) => /^[0-9a-f.:]+$/i.test(String(x).trim()))
    .map((x) => String(x).trim());
  if (!ips.length) return { ok: false, reason: 'does-not-resolve' };
  const bad = ips.filter((ip) => ipIsPrivate(ip));
  if (bad.length) return { ok: false, reason: 'private-address' };
  return { ok: true, ips };
}

/* every hop and every script URL passes the same guard before we connect */
const GUARD = (globalThis.__guard = globalThis.__guard || new Map());
async function guardHost(host) {
  const h = canonHost(host);
  if (GUARD.has(h)) return GUARD.get(h);
  const g = await hostIsPublic(h);
  if (g.ok) { pinHost(h, g.ips); GUARD.set(h, g); }
  return g;
}

async function guardedFetch(url, opts) {
  let u;
  try { u = new URL(url); } catch (e) { return { error: 'bad-url' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { error: 'refused', reason: 'scheme', host: u.hostname };
  const g = await guardHost(u.hostname);
  if (!g.ok) return { error: 'refused', reason: g.reason, host: u.hostname };
  return await request(u.toString(), opts);
}

async function guardedFollow(url, opts) {
  let current = url, res = null;
  for (let i = 0; i < 4; i++) {
    res = await guardedFetch(current, opts);
    if (res.error) return res;
    if (res.status >= 300 && res.status < 400 && res.location) {
      let next;
      try { next = new URL(res.location, current).toString(); } catch (e) { break; }
      current = next;
      continue;
    }
    res.finalUrl = current;
    return res;
  }
  if (res && !res.error) res.finalUrl = current;
  return res || { error: 'redirect-loop' };
}

/* re-read the owner's record on every gated call; nothing is carried forward */
async function verifyRecord(host, visitorToken) {
  if (!/^[a-f0-9]{16,64}$/i.test(String(visitorToken || ''))) return { verified: false, reason: 'token-format' };
  const guard = await hostIsPublic(host);
  if (!guard.ok) return { verified: false, reason: guard.reason };
  pinHost(host, guard.ips);
  const dns = await t2.dnsQuery('_secscan-verify.' + host, 'TXT');
  if ((dns.answers || []).some((a) => String(a).includes(visitorToken))) return { verified: true, method: 'dns' };
  const r = await request('https://' + host + '/.well-known/secscan-verify.txt', { timeout: 6000, maxBytes: 4096 });
  if (r.error) return { verified: false, reason: 'fetch-failed' };
  if (r.status >= 300 && r.status < 400) return { verified: false, reason: 'record-path-redirects' };
  if (r.status === 200 && String(r.body || '').includes('secscan-verify=' + visitorToken)) return { verified: true, method: 'file' };
  return { verified: false, reason: 'record-not-found' };
}

/* ---------- scoring ---------- */
function scoreOf(findings) {
  const per = {};
  for (const f of findings) {
    const w = WEIGHTS[f.sev] || 0;
    per[f.area] = (per[f.area] || 0) + w;
  }
  let total = 0;
  for (const area of Object.keys(per)) total += Math.min(per[area], CAPS[area] || 20);
  return Math.max(0, Math.round(100 - total));
}

function countsOf(findings) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  findings.forEach((f) => { if (c[f.sev] !== undefined) c[f.sev]++; });
  return c;
}

function strip(findings, tier) {
  return findings.map((f) => ({ id: f.id, sev: f.sev, area: f.area, tier: tier }));
}

/* ---------- tier 1 ---------- */
async function runTier1(host, origin) {
  const started = Date.now();
  const findings = [];
  const facts = { tls: null, page: null, scripts: [], files: [], requests: 0 };

  const t = await tlsInfo(host);
  facts.tls = t;
  if (!t.ok) {
    findings.push(F('tls-fail', 'critical', 'tls',
      ['تعذّر إنشاء اتصال TLS سليم', 'لم يكتمل الاتصال الآمن بالنطاق: ' + (t.error || 'سبب غير معروف') + '. الزائر يرى تحذيرًا أو لا يصل أصلًا.'],
      ['No working TLS connection', 'The secure connection to the domain did not complete: ' + (t.error || 'unknown reason') + '. The visitor sees a warning or cannot connect at all.'],
      'تحقق من الشهادة وتواريخها واسم النطاق، ومن أن المنفذ 443 يستجيب.',
      'Check the certificate, its dates and hostname, and that port 443 answers.'));
  } else {
    if (t.authorized === false) {
      findings.push(F('tls-invalid', 'critical', 'tls',
        ['شهادة غير موثوقة', 'المتصفح لا يثق بهذه الشهادة (' + (t.authError || 'سبب غير معروف') + '). كل زائر يرى صفحة تحذير حمراء قبل أن يصل إلى موقعك.'],
        ['Certificate is not trusted', 'The browser does not trust this certificate (' + (t.authError || 'unknown reason') + '). Every visitor meets a red warning page before reaching the site.'],
        'أعد إصدار الشهادة من جهة موثوقة، وتأكد أن اسم النطاق داخل الشهادة وأن سلسلة الوسيطة كاملة.',
        'Reissue the certificate from a trusted authority, make sure the hostname is inside it, and serve the full intermediate chain.', t.authError || ''));
    }
    if (typeof t.daysLeft === 'number' && t.daysLeft < 0) {
      findings.push(F('tls-expired', 'critical', 'tls',
        ['الشهادة منتهية', 'انتهت صلاحية الشهادة منذ ' + Math.abs(t.daysLeft) + ' يوم.'],
        ['Certificate expired', 'The certificate expired ' + Math.abs(t.daysLeft) + ' days ago.'],
        'جدّد الشهادة الآن، وفعّل التجديد التلقائي.',
        'Renew now and turn on automatic renewal.', t.validTo || ''));
    } else if (typeof t.daysLeft === 'number' && t.daysLeft < 15) {
      findings.push(F('tls-expiring', 'medium', 'tls',
        ['الشهادة تنتهي قريبًا', 'باقٍ ' + t.daysLeft + ' يوم على انتهاء الشهادة. إن لم يتجدد تلقائيًا سيتوقف الموقع للزوار.'],
        ['Certificate expires soon', t.daysLeft + ' days left. Without automatic renewal the site breaks for visitors.'],
        'فعّل التجديد التلقائي أو جدّد يدويًا قبل الانتهاء.',
        'Enable automatic renewal or renew manually before it expires.', t.validTo || ''));
    }
    if (t.protocol && /TLSv1(\.[01])?$/.test(t.protocol)) {
      findings.push(F('tls-version', 'high', 'tls',
        ['إصدار TLS قديم (' + t.protocol + ')', 'TLS 1.0 و 1.1 مكسوران عمليًا ومسموحان فقط لأجهزة قديمة جدًا.'],
        ['Old TLS version (' + t.protocol + ')', 'TLS 1.0 and 1.1 are broken in practice and only kept for very old devices.'],
        'اقصر الدعم على TLS 1.2 و 1.3 فقط في إعداد السيرفر.',
        'Allow only TLS 1.2 and 1.3 in the server configuration.', t.protocol));
    }
    const weakCipher = /RC4|3DES|DES_|EXPORT|NULL|_CBC_SHA(?!\d)|_CBC_SHA$/i.test(t.cipher || '');
    if (weakCipher) {
      findings.push(F('tls-cipher', 'high', 'tls',
        ['خوارزمية تشفير ضعيفة (' + t.cipher + ')', 'هذه الخوارزمية قديمة وقابلة للكسر أو للهجوم على طريقة التشفير.'],
        ['Weak cipher (' + t.cipher + ')', 'This cipher suite is old and open to known attacks.'],
        'احذف الخوارزميات الضعيفة من قائمة السيرفر، واترك GCM و CHACHA20 فقط.',
        'Remove weak suites from the server list and keep GCM and CHACHA20 only.', t.cipher));
    }
  }

  /* http to https */
  const plain = await request('http://' + host + '/', { readBody: false, timeout: 5000 });
  facts.requests++;
  if (!plain.error && plain.status === 200) {
    findings.push(F('no-https-redirect', 'high', 'tls',
      ['الموقع يعمل بدون تشفير', 'http://' + host + ' يرد بصفحة كاملة دون تحويل إلى HTTPS. أول زيارة من شبكة عامة تُقرأ كما هي.'],
      ['Site answers over plain HTTP', 'http://' + host + ' returns a full page instead of redirecting to HTTPS. The first visit on a public network is readable by anyone.'],
      'حوّل كل طلبات HTTP إلى HTTPS بحالة 301، وأضف HSTS.',
      'Redirect all HTTP requests to HTTPS with a 301, and add HSTS.'));
  }

  /* the page */
  const page = await guardedFollow(origin + '/', { maxBytes: 1200000, timeout: 8000 });
  facts.requests++;
  if (page.error === 'refused') {
    findings.push(F('page-refused', 'medium', 'tls',
      ['الصفحة تحوّل إلى عنوان غير عام', 'أول طلب عادي للصفحة يُحوَّل إلى عنوان داخلي أو خاص (' + (page.host || '') + ')، فتوقف الفحص هناك. هذه ليست ثغرة في موقعك، لكنها إعداد تحويل غير متوقع.'],
      ['Page redirects to a non-public address', 'The first ordinary request for the page is redirected to an internal or private address (' + (page.host || '') + '), so the scan stopped there. Not a vulnerability in your site, but an unexpected redirect.'],
      'راجع قواعد التحويل في السيرفر أو الـ CDN وتأكد أنها لا تشير إلى شبكة داخلية.',
      'Review the redirect rules on the server or CDN and make sure none point at an internal network.', 'redirect → ' + (page.host || '')));
    facts.ms = Date.now() - started;
    return { findings: dedupeInfo(findings), facts };
  }
  if (page.error) {
    findings.push(F('page-fail', 'high', 'tls',
      ['تعذّر تحميل الصفحة', 'الطلب العادي للصفحة فشل: ' + page.error + '.'],
      ['Page could not be loaded', 'An ordinary request for the page failed: ' + page.error + '.'],
      'تحقق من أن الموقع يستجيب للطلبات العادية من الشبكات العامة.',
      'Make sure the site answers ordinary requests from public networks.'));
    return { findings, facts };
  }
  facts.page = { status: page.status, finalUrl: page.finalUrl, bytes: page.bytes, ms: page.ms };
  const html = page.body || '';
  const headers = page.headers || {};
  const finalOrigin = (function () { try { const u = new URL(page.finalUrl || origin); return u.protocol + '//' + u.host; } catch (e) { return origin; } })();

  findings.push(...checkHeaders(headers, finalOrigin));
  findings.push(...checkCookies(page.setCookie));
  findings.push(...checkMixed(html, finalOrigin));
  findings.push(...detectLibs(html));

  /* secrets: inline first, then the scripts the page already loads */
  const seen = new Set();
  scanTextForSecrets(html, page.finalUrl || origin, findings, seen);
  const scripts = scriptUrls(html, page.finalUrl || origin);
  const isLib = (u) => /jquery|vue|bootstrap|angular|lodash|moment|react|vee-validate|html5shiv|respond/i.test(u);
  const libs = scripts.filter(isLib);
  const sameOrigin = scripts.filter((s) => s.startsWith(finalOrigin) && !isLib(s));
  const others = scripts.filter((s) => !s.startsWith(finalOrigin) && !isLib(s));
  const toFetch = libs.concat(sameOrigin, others).slice(0, MAX_JS_FILES);
  for (const s of toFetch) {
    if (Date.now() - started > BUDGET) break;
    const r = await guardedFetch(s, { timeout: 5000, maxBytes: MAX_JS_BYTES, headers: { accept: '*/*' } });
    facts.requests++;
    if (r.error || r.status !== 200 || !r.body) continue;
    facts.scripts.push({ url: s, bytes: r.bytes || r.body.length });
    scanTextForSecrets(r.body, s, findings, seen);
    for (const lf of detectLibs(r.body)) {
      if (!findings.some((x) => x.id === lf.id)) findings.push(lf);
    }
  }

  /* fixed list of four well-known paths */
  const checks = [
    { path: '/robots.txt', id: 'robots' },
    { path: '/.well-known/security.txt', id: 'securitytxt' },
    { path: '/.git/HEAD', id: 'git' },
    { path: '/.env', id: 'env' }
  ];
  for (const c of checks) {
    const r = await guardedFetch(finalOrigin + c.path, { timeout: 5000, maxBytes: 40000 });
    facts.requests++;
    const status = r.error ? 0 : r.status;
    const body = (r.body || '').trim();
    facts.files.push({ path: c.path, status });
    if (c.id === 'git' && status === 200 && /^ref:\s+refs\//.test(body)) {
      findings.push(F('git-exposed', 'critical', 'files',
        ['مجلد .git منشور', 'ملف /.git/HEAD متاح للعامة. هذا يعني أن تاريخ الكود كامل قد يكون قابلًا للاستخراج: كل نسخة قديمة، وربما أسرار كانت في الكود.'],
        ['The .git directory is published', '/.git/HEAD is public. That usually means the full repository history can be rebuilt: every old version, and any secret that was ever committed.'],
        'امنع الوصول إلى المسارات التي تبدأ بنقطة في السيرفر أو الـ proxy، وامسح تاريخ الكود من أي سر دخل إليه.',
        'Block dot-paths at the server or proxy, and purge any secret that ever entered the repository history.', '/.git/HEAD → 200'));
    }
    if (c.id === 'env' && status === 200 && /^[A-Z0-9_]{2,}\s*=/m.test(body) && !/^\s*</.test(body)) {
      const keys = body.split('\n').filter((l) => /^[A-Z0-9_]{2,}\s*=/.test(l)).length;
      findings.push(F('env-exposed', 'critical', 'files',
        ['ملف .env منشور', 'ملف الإعدادات متاح للعامة وفيه ' + keys + ' متغيرًا. عادة يحمل مفاتيح قاعدة البيانات والبريد والدفع.'],
        ['The .env file is published', 'The config file is public and holds ' + keys + ' variables. It usually carries database, mail and payment keys.'],
        'احذف الملف من الويب فورًا، وبدّل كل مفتاح كان داخله، واحفظ الأسرار خارج جذر الموقع.',
        'Remove it from the web root now, rotate every key inside it, and keep secrets outside the web root.', '/.env → 200'));
    }
    if (c.id === 'securitytxt' && status === 200 && /contact:/i.test(body)) {
      findings.push(F('securitytxt-ok', 'info', 'files',
        ['security.txt موجود', 'يوجد مسار تواصل للباحثين الأمنيين، وهذه علامة نضج.'],
        ['security.txt present', 'There is a contact path for security researchers, which is a maturity signal.'],
        'أبقِ الملف محدثًا وتأكد أن Expires لم ينتهِ.',
        'Keep it current and make sure Expires has not passed.', '/.well-known/security.txt → 200'));
    }
  }

  facts.ms = Date.now() - started;
  return { findings: dedupeInfo(findings), facts };
}

/* informational findings of the same kind collapse into one line with a count */
function dedupeInfo(findings) {
  const out = [];
  const seen = new Map();
  for (const f of findings) {
    if (f.sev !== 'info') { out.push(f); continue; }
    if (seen.has(f.id)) {
      const first = seen.get(f.id);
      first.ev = (first.ev ? first.ev + ' · ' : '') + (f.ev || '');
      continue;
    }
    seen.set(f.id, f);
    out.push(f);
  }
  return out;
}

/* ---------- response helpers ---------- */
function json(res, code, obj) {
  res.statusCode = code;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(obj));
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  return await new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 20000) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch (e) { resolve({}); } });
    req.on('error', () => resolve({}));
  });
}

module.exports = async function handler(req, res) {
  const url = new URL(req.url, 'https://' + (req.headers.host || 'localhost'));
  const selfHost = (req.headers.host || '').split(':')[0];

  /* self verification file, so the scanner can be scanned like any other site */

  if (url.pathname === '/api/verify') {
    const host = canonHost(url.searchParams.get('host'));
    const visitorToken = String(url.searchParams.get('token') || '');
    if (!host) return json(res, 400, { ok: false, error: 'host required' });
    const vr = verifyLimit(ipOf(req));
    if (!vr.ok) { res.setHeader('retry-after', String(vr.retry)); return json(res, 429, { ok: false, error: 'too many verification checks', retryAfter: vr.retry }); }
    const v = await verifyRecord(host, visitorToken);
    return json(res, 200, { ok: true, host, verified: !!v.verified, method: v.method || null, reason: v.reason || null });
  }

  if (url.pathname !== '/api/scan') return json(res, 404, { ok: false, error: 'not found' });

  const body = await readBody(req);
  const target = hostOf(body.url || url.searchParams.get('url'));
  if (!target) return json(res, 400, { ok: false, error: 'bad url' });

  const ip = ipOf(req);
  const tierEarly = Number(body.tier || 1);
  clearPins(); GUARD.clear();
  const rl = await rateLimit(ip, tierEarly === 1 ? 20000 : 1500);
  const limits = { hourlyCap: HOURLY_CAP, usedInHour: rl.used, durable: !!rl.durable };
  if (!rl.ok) {
    res.setHeader('retry-after', String(rl.retry));
    return json(res, 429, { ok: false, error: rl.reason === 'global' ? 'hourly cap reached, try later' : 'one scan at a time', retryAfter: rl.retry, limits });
  }

  const tier = Number(body.tier || 1);
  const host = canonHost(target.host);
  const guard = await hostIsPublic(host);
  if (!guard.ok) return json(res, 400, { ok: false, error: 'refused: ' + guard.reason, host });
  pinHost(host, guard.ips);
  const origin = target.origin;
  const verifyToken = String(body.verifyToken || '');
  let verified = false;
  let verifyMethod = null;
  const started = Date.now();

  try {
    if (tier === 1) {
      if (/^[a-f0-9]{16,64}$/i.test(verifyToken)) {
        const rec1 = await verifyRecord(host, verifyToken);
        verified = !!rec1.verified;
        verifyMethod = rec1.method || null;
      }
      const { findings, facts } = await runTier1(host, origin);
      const score = scoreOf(findings);
      return json(res, 200, {
        ok: true, tier: 1, host, origin,
        score, counts: countsOf(findings), locked: !verified, verified,
        findings: verified ? findings : strip(findings, 1),
        facts: verified ? facts : { requests: facts.requests, ms: facts.ms },
        limits, checkedAt: new Date().toISOString(), ms: Date.now() - started
      });
    }

    const rec = await verifyRecord(host, verifyToken);
    verified = !!rec.verified;
    verifyMethod = rec.method || null;
    if (!verified) {
      return json(res, 403, { ok: false, error: 'ownership not verified for ' + host, reason: rec.reason || 'record-not-found' });
    }

    if (tier === 2) {
      const step = String(body.step || 'dns');
      let findings = [], facts = {};
      if (step === 'dns') {
        const r = await t2.mailAuth(host);
        findings = r.findings; facts = r.facts;
      } else if (step === 'files') {
        const home = await fetchPinned(origin + '/', host, { maxBytes: 200000, timeout: 6000 });
        if (home.crossHostRedirect) return json(res, 409, { ok: false, error: 'refused: the site redirects to another host (' + home.crossHostRedirect + ')', host });
        const r = await t2.backupFiles(origin, home.body);
        findings = r.findings; facts = r.facts;
      } else if (step === 'subs') {
        const r = await t2.subdomains(host);
        findings = r.findings; facts = r.facts;
      } else if (step === 'cve') {
        const home = await fetchPinned(origin + '/', host, { maxBytes: 400000, timeout: 6000 });
        if (home.crossHostRedirect) return json(res, 409, { ok: false, error: 'refused: the site redirects to another host (' + home.crossHostRedirect + ')', host });
        const stack = t2.detectStack(home.body || '', home.headers || {});
        const products = t2.cpeFor(stack);
        const r = await t2.nvdLookup(products);
        findings = r.findings; facts = { stack, products: r.facts };
      }
      return json(res, 200, {
        ok: true, tier: 2, step, host, score: scoreOf(findings), counts: countsOf(findings),
        findings, facts, verified: true, limits, checkedAt: new Date().toISOString(), ms: Date.now() - started
      });
    }

    if (tier === 3) {
      const perm = body.permission || {};
      const okPerm = perm.accepted === true && String(perm.name || '').trim().length > 1 && /@/.test(String(perm.email || '')) && /^\d{4}-\d{2}-\d{2}/.test(String(perm.date || ''));
      if (!okPerm) return json(res, 403, { ok: false, error: 'written permission record required', host });
      const home = await fetchPinned(origin + '/', host, { maxBytes: 300000, timeout: 6000 });
      if (home.crossHostRedirect) return json(res, 409, { ok: false, error: 'refused: the site redirects to another host (' + home.crossHostRedirect + ')', host });
      const { findings, facts } = await t3.tier3(origin, host, home.body);
      const scanId = crypto.randomBytes(8).toString('hex');
      const at = new Date().toISOString();
      const receipt = crypto.createHash('sha256')
        .update([host, scanId, at, perm.name, perm.email, perm.date, verifyMethod || 'record'].join('|'))
        .digest('hex').slice(0, 24);
      const logEntry = {
        kind: 'tier3-scan', host, at, ip, scanId, receipt,
        verifiedBy: verifyMethod || 'record',
        permission: { name: perm.name, email: perm.email, date: perm.date, accepted: true, statement: 'Owner confirms ownership and authorises this passive scan' }
      };
      /* the run log is the record of the declaration: written to the function log,
         and to durable storage when the runtime offers it */
      console.log('TIER3 ' + JSON.stringify(logEntry));
      const s3 = store();
      let recorded = 'function-log';
      if (s3) {
        try { await s3.setJSON('perm-' + scanId, logEntry); recorded = 'durable'; } catch (e) { recorded = 'function-log'; }
      }
      const log = (globalThis.__t3log = globalThis.__t3log || []);
      log.push(logEntry);
      if (log.length > 200) log.shift();
      return json(res, 200, {
        ok: true, tier: 3, host, score: scoreOf(findings), counts: countsOf(findings),
        findings, facts, verified: true,
        logId: crypto.createHash('sha1').update(JSON.stringify(logEntry)).digest('hex').slice(0, 12),
        permission: Object.assign({}, logEntry.permission, { scanId, receipt, recorded }),
        limits, checkedAt: at, ms: Date.now() - started
      });
    }

    return json(res, 400, { ok: false, error: 'unknown tier' });
  } catch (e) {
    console.log('ERR ' + (e && e.stack ? e.stack : e));
    return json(res, 500, { ok: false, error: 'scan failed', detail: String(e && e.message || e) });
  }
};

/* ---------- Netlify adapter (same handler, different envelope) ---------- */
async function netlifyInvoke(event) {
  const headers = {};
  for (const k of Object.keys(event.headers || {})) headers[k.toLowerCase()] = event.headers[k];
  let body = {};
  if (event.body) { try { body = JSON.parse(event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body); } catch (e) { body = {}; } }
  const req = { method: event.httpMethod, url: (event.path || '/') + (event.rawQuery ? '?' + event.rawQuery : ''), headers, body, socket: {} };
  const out = { statusCode: 200, headers: {}, body: '' };
  const res = {
    set statusCode(v) { out.statusCode = v; }, get statusCode() { return out.statusCode; },
    setHeader(k, v) { out.headers[k] = v; },
    end(b) { out.body = b == null ? '' : String(b); }
  };
  await module.exports(req, res);
  return out;
}
module.exports.handler = netlifyInvoke;
