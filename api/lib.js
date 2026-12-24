'use strict';
/* Passive website security scanner - shared engine.
   Every request made here is an ordinary GET that a normal browser visit would make. */

const tls = require('tls');
const http = require('http');
const https = require('https');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const REQ_TIMEOUT = 6000;
const MAX_HTML = 1200000;
const MAX_JS_FILES = 8;
const MAX_JS_BYTES = 350000;

const WEIGHTS = { critical: 25, high: 12, medium: 6, low: 2, info: 0 };
const CAPS = { tls: 30, headers: 38, cookies: 12, mixed: 12, libs: 12, files: 30, secrets: 45 };

/* host -> addresses that already passed the public-IP guard.
   Requests to a pinned host connect to that address, so DNS cannot be swapped
   between the guard and the connection (rebinding). */
const PINS = new Map();
function pinHost(host, ips) { if (host && ips && ips.length) PINS.set(String(host).toLowerCase(), ips.map(String)); }
function clearPins() { PINS.clear(); }

function request(url, opts) {
  opts = opts || {};
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch (e) { return resolve({ error: 'bad-url' }); }
    const mod = u.protocol === 'http:' ? http : https;
    const started = Date.now();
    const pin = PINS.get(String(u.hostname).toLowerCase());
    const connectHost = (pin && pin.length) ? pin[0] : u.hostname;
    const maxBytes = opts.maxBytes || MAX_HTML;
    let req;
    try {
      req = mod.request({
        protocol: u.protocol,
        hostname: connectHost,
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        path: u.pathname + u.search,
        method: opts.method || 'GET',
        servername: u.hostname,
        timeout: opts.timeout || REQ_TIMEOUT,
        headers: Object.assign({
          host: u.host,
          'user-agent': UA,
          accept: opts.accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
          'accept-language': 'en-US,en;q=0.9,ar;q=0.8',
          'accept-encoding': 'identity',
          'cache-control': 'no-cache'
        }, opts.headers || {})
      }, (res) => {
        const chunks = [];
        let size = 0;
        if (opts.readBody === false) {
          res.resume();
          return resolve({ status: res.statusCode, headers: res.headers, setCookie: res.headers['set-cookie'] || [], location: res.headers.location, ms: Date.now() - started, body: '' });
        }
        res.on('data', (c) => { size += c.length; if (size <= maxBytes) chunks.push(c); });
        res.on('end', () => resolve({
          status: res.statusCode, headers: res.headers, setCookie: res.headers['set-cookie'] || [],
          location: res.headers.location, body: Buffer.concat(chunks).toString('utf8'),
          truncated: size > maxBytes, bytes: size, ms: Date.now() - started
        }));
      });
    } catch (e) { return resolve({ error: e.message }); }
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => resolve({ error: e.message, ms: Date.now() - started }));
    req.end();
  });
}

async function fetchFollow(url, opts) {
  let current = url;
  let res = null;
  for (let i = 0; i < 4; i++) {
    res = await request(current, opts);
    if (res.error) return res;
    if (res.status >= 300 && res.status < 400 && res.location) {
      try { current = new URL(res.location, current).toString(); } catch (e) { return res; }
      continue;
    }
    res.finalUrl = current;
    return res;
  }
  res.finalUrl = current;
  return res;
}

function tlsInfo(host) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    let sock;
    try {
      sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: REQ_TIMEOUT }, () => {
        const cert = sock.getPeerCertificate() || {};
        const cipher = (sock.getCipher && sock.getCipher()) || {};
        const out = {
          ok: true,
          authorized: sock.authorized === true,
          authError: sock.authorizationError ? String(sock.authorizationError) : null,
          protocol: sock.getProtocol ? sock.getProtocol() : null,
          cipher: cipher.name || null,
          cipherVersion: cipher.version || null,
          issuer: cert.issuer ? (cert.issuer.O || cert.issuer.CN || '') : '',
          issuerCN: cert.issuer ? cert.issuer.CN || '' : '',
          subject: cert.subject ? cert.subject.CN || '' : '',
          validFrom: cert.valid_from || null,
          validTo: cert.valid_to || null,
          altNames: cert.subjectaltname || ''
        };
        if (cert.valid_to) {
          const end = new Date(cert.valid_to).getTime();
          out.daysLeft = Math.round((end - Date.now()) / 86400000);
        }
        sock.end();
        finish(out);
      });
      sock.on('timeout', () => { try { sock.destroy(); } catch (e) {} finish({ ok: false, error: 'timeout' }); });
      sock.on('error', (e) => finish({ ok: false, error: e.message }));
    } catch (e) { finish({ ok: false, error: e.message }); }
  });
}

/* ---------- helpers ---------- */

function F(id, sev, area, ar, en, fixAr, fixEn, ev) {
  return { id, sev, area, title: ar[0], titleEn: en[0], what: ar[1], whatEn: en[1], fix: fixAr, fixEn, ev: ev || null };
}

function hostOf(input) {
  let s = String(input || '').trim();
  if (!s) return null;
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try { u = new URL(s); } catch (e) { return null; }
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(u.hostname)) return null;
  return { host: u.hostname.toLowerCase(), origin: u.protocol + '//' + u.hostname, href: u.toString() };
}

function decodeJwt(tok) {
  try {
    const p = tok.split('.')[1];
    if (!p) return null;
    const json = Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return JSON.parse(json);
  } catch (e) { return null; }
}

function mask(s) {
  if (!s) return '';
  if (s.length <= 12) return s.slice(0, 2) + '****';
  return s.slice(0, 4) + '\u2026' + s.slice(-4);
}

module.exports = { request, fetchFollow, tlsInfo, F, hostOf, decodeJwt, mask, UA, WEIGHTS, CAPS, MAX_JS_FILES, MAX_JS_BYTES };

/* ---------- SSRF guards and redirect pinning ---------- */
function ipIsPrivate(ip) {
  if (!ip) return true;
  const v = String(ip).trim().toLowerCase();
  if (v.includes(':')) {
    if (v === '::1' || v === '::') return true;
    if (v.startsWith('fc') || v.startsWith('fd')) return true;
    if (/^fe[89ab]/.test(v)) return true;
    if (v.startsWith('::ffff:')) return ipIsPrivate(v.slice(7));
    return false;
  }
  const p = v.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const a = p[0], b = p[1];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function hostLooksInternal(host) {
  const h = String(host || '').toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') ||
    h.endsWith('.internal') || h.endsWith('.home.arpa') || h === 'metadata.google.internal' ||
    h === 'instance-data' || /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(':');
}

/* follows redirects only while they stay on the same canonical host */
async function fetchPinned(url, host, opts) {
  let current = url;
  let res = null;
  for (let i = 0; i < 4; i++) {
    res = await request(current, opts);
    if (res.error) return res;
    if (res.status >= 300 && res.status < 400 && res.location) {
      let next;
      try { next = new URL(res.location, current); } catch (e) { return res; }
      const nextHost = next.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
      if (nextHost !== host) { res.crossHostRedirect = next.hostname; return res; }
      current = next.toString();
      continue;
    }
    res.finalUrl = current;
    return res;
  }
  res.finalUrl = current;
  return res;
}

module.exports.fetchPinned = fetchPinned;
module.exports.pinHost = pinHost;
module.exports.clearPins = clearPins;
module.exports.ipIsPrivate = ipIsPrivate;
module.exports.hostLooksInternal = hostLooksInternal;
