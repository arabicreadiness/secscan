'use strict';
const { request, fetchFollow, F, mask } = require('./lib');

const DOH = 'https://cloudflare-dns.com/dns-query';
const DOH2 = 'https://dns.google/resolve';

async function dnsQuery(name, type) {
  const url = DOH + '?name=' + encodeURIComponent(name) + '&type=' + type;
  let r = await request(url, { headers: { accept: 'application/dns-json' }, timeout: 5000, maxBytes: 200000 });
  let data = null;
  try { data = JSON.parse(r.body || '{}'); } catch (e) { data = null; }
  if (!data || typeof data.Status !== 'number') {
    const url2 = DOH2 + '?name=' + encodeURIComponent(name) + '&type=' + type;
    const r2 = await request(url2, { timeout: 5000, maxBytes: 200000 });
    try { data = JSON.parse(r2.body || '{}'); } catch (e) { data = null; }
  }
  if (!data) return { ok: false, answers: [] };
  const answers = (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, '').replace(/"/g, ''));
  return { ok: data.Status === 0, status: data.Status, answers };
}

/* ---------- SPF / DMARC / DKIM ---------- */
async function mailAuth(domain) {
  const out = [];
  const facts = {};
  const deadline = Date.now() + 6000;
  const txt = await dnsQuery(domain, 'TXT');
  const spf = (txt.answers || []).find((t) => /^v=spf1/i.test(t));
  if (!spf) {
    out.push(F('spf-missing', 'high', 'dns',
      ['لا يوجد سجل SPF', 'أي شخص يستطيع إرسال بريد يدّعي أنه من ' + domain + '. المستقبِل لا يملك طريقة يتحقق بها أن الرسالة منك. هذا مدخل التصيّد بانتحال اسم شركتك.'],
      ['No SPF record', 'Anyone can send mail claiming to be from ' + domain + '. Receivers have no way to check the message really came from you, which is how invoice and CEO fraud start.'],
      'أضف سجل TXT: v=spf1 include:<مزوّد بريدك> -all (واحرص ألا يزيد عن عشرة استعلامات DNS).',
      'Add a TXT record: v=spf1 include:<your mail provider> -all (keep it under ten DNS lookups).'));
  } else {
    facts.spf = spf;
    if (/[?~]all\s*$/i.test(spf) || !/[-~?]all/i.test(spf)) {
      out.push(F('spf-soft', 'medium', 'dns',
        ['SPF لا يرفض المرسل المنتحل', 'السجل ينتهي بـ ~all أو ?all، أي "علّم الرسالة" بدل "ارفضها". التصيّد يمر إلى صندوق الوارد.'],
        ['SPF does not reject spoofed senders', 'The record ends in ~all or ?all, which marks suspicious mail instead of rejecting it. Phishing still reaches the inbox.'],
        'أنهِ السجل بـ -all بعد التأكد من كل المرسلين الشرعيين.',
        'End the record with -all once every legitimate sender is listed.', spf));
    }
  }

  const dmarc = await dnsQuery('_dmarc.' + domain, 'TXT');
  const rec = (dmarc.answers || []).find((t) => /^v=DMARC1/i.test(t));
  if (!rec) {
    out.push(F('dmarc-missing', 'high', 'dns',
      ['لا يوجد سجل DMARC', 'بدون DMARC لا توجد سياسة تخبر Gmail و Outlook بما يفعله بريدك المنتحل، ولا تقرير يخبرك أن أحدًا يحاول انتحال نطاقك.'],
      ['No DMARC record', 'Without DMARC there is no policy telling Gmail and Outlook what to do with mail spoofing your domain, and no report telling you it is happening.'],
      'أضف TXT على _dmarc: v=DMARC1; p=none; rua=mailto:dmarc@' + domain + ' ثم انتقل إلى p=quarantine بعد أسبوعين من المراقبة.',
      'Add a TXT record on _dmarc: v=DMARC1; p=none; rua=mailto:dmarc@' + domain + ', then move to p=quarantine after two weeks of monitoring.'));
  } else {
    facts.dmarc = rec;
    const p = /p\s*=\s*([a-z]+)/i.exec(rec);
    if (p && p[1].toLowerCase() === 'none') {
      out.push(F('dmarc-none', 'medium', 'dns',
        ['DMARC في وضع المراقبة فقط', 'السياسة p=none لا توقف شيئًا، تجمع تقارير فقط. الانتحال ما زال يصل.'],
        ['DMARC is monitor-only', 'p=none blocks nothing, it only collects reports. Spoofed mail still lands.'],
        'بعد مراجعة التقارير، ارفع السياسة إلى p=quarantine ثم p=reject.',
        'After reviewing the reports, raise the policy to p=quarantine then p=reject.', rec));
    }
  }

  const selectors = ['default', 'google', 'selector1', 'selector2'];
  let dkimFound = null;
  for (const s of selectors) {
    if (Date.now() > deadline) break;
    const r = await dnsQuery(s + '._domainkey.' + domain, 'TXT');
    const hit = (r.answers || []).find((t) => /(v=DKIM1|k=rsa|p=[A-Za-z0-9+/]{20,})/i.test(t));
    if (hit) { dkimFound = s; break; }
  }
  facts.dkim = dkimFound;
  if (!dkimFound) {
    out.push(F('dkim-unknown', 'info', 'dns',
      ['لم أجد سجل DKIM في المحددات الشائعة', 'المحدد (selector) قد يكون باسم مخصص من مزوّدك، فغيابه هنا لا يعني غيابه فعلًا.'],
      ['No DKIM record under common selectors', 'The selector may be a custom name from your mail provider, so its absence here does not prove it is missing.'],
      'تحقق من لوحة مزوّد البريد، وتأكد من تفعيل DKIM للنطاق.',
      'Check your mail provider console and make sure DKIM signing is on for the domain.'));
  }
  return { findings: out, facts };
}

/* ---------- backup / config files ---------- */
const BACKUP_PATHS = ['/backup.zip', '/backup.sql', '/.env.bak', '/config.php.bak', '/wp-config.php.bak', '/db.sql'];

async function backupFiles(origin, homeBody) {
  const out = [];
  const homeStart = (homeBody || '').replace(/\s+/g, ' ').slice(0, 400);
  const found = [];
  for (const p of BACKUP_PATHS) {
    const r = await request(origin + p, { timeout: 5000, maxBytes: 60000 });
    if (r.error || r.status !== 200) continue;
    const body = r.body || '';
    const ct = String((r.headers && r.headers['content-type']) || '');
    const looksHtml = /text\/html/i.test(ct) || /^<!doctype html/i.test(body.trim().slice(0, 60));
    const sameAsHome = homeStart && body.replace(/\s+/g, ' ').slice(0, 400) === homeStart;
    if (looksHtml || sameAsHome) continue;
    found.push({ path: p, bytes: r.bytes || body.length, type: ct || 'unknown' });
  }
  if (found.length) {
    out.push(F('backup-exposed', 'critical', 'files',
      ['ملفات نسخ احتياطي متاحة للتنزيل (' + found.length + ')', 'نسخة كاملة من الموقع أو قاعدة البيانات يستطيع أي زائر تنزيلها. من يحصل عليها يرى كل شيء: العملاء، الطلبات، وأحيانًا كلمات المرور.'],
      ['Backup files downloadable (' + found.length + ')', 'A full copy of the site or database that any visitor can download. Whoever gets it sees everything: customers, orders, sometimes passwords.'],
      'احذف الملف من السيرفر الآن، وألغِ أي نسخة احتياطية من الويب (النسخ مكانها مجلد خارج جذر الموقع)، وبدّل كلمات المرور التي كانت داخل الملف.',
      'Delete the file from the server now, keep backups outside the web root, and rotate every password that was inside it.',
      found.map((f) => f.path + ' (' + Math.round(f.bytes / 1024) + ' KB, ' + f.type + ')').join(', ')));
  }
  return { findings: out, facts: { found } };
}

/* ---------- CMS / framework detection ---------- */
function detectStack(html, headers) {
  const found = [];
  const h = headers || {};
  const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(html || '');
  if (gen) found.push({ raw: gen[1], from: 'meta generator' });
  const server = h.server || '';
  if (server) found.push({ raw: server, from: 'Server header' });
  if (h['x-powered-by']) found.push({ raw: h['x-powered-by'], from: 'X-Powered-By header' });
  if (h['x-aspnet-version']) found.push({ raw: 'ASP.NET ' + h['x-aspnet-version'], from: 'X-AspNet-Version header' });
  if (/wp-content\/|wp-includes\//i.test(html || '')) found.push({ raw: 'WordPress (paths in markup)', from: 'HTML paths' });
  if (/\/_next\/static\//i.test(html || '')) found.push({ raw: 'Next.js', from: 'HTML paths' });
  if (/cdn\.shopify\.com|Shopify\.theme/i.test(html || '')) found.push({ raw: 'Shopify', from: 'HTML paths' });
  if (/sites\/default\/files|Drupal\.settings/i.test(html || '')) found.push({ raw: 'Drupal', from: 'HTML paths' });
  return found;
}

const CPE_MAP = [
  { re: /wordpress\s*([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:wordpress:wordpress:' + v + ':*:*:*:*:*:*:*', label: 'WordPress' },
  { re: /drupal\s*([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:drupal:drupal:' + v + ':*:*:*:*:*:*:*', label: 'Drupal' },
  { re: /joomla!?\s*([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:joomla:joomla\\!:' + v + ':*:*:*:*:*:*:*', label: 'Joomla' },
  { re: /nginx\/?([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:f5:nginx:' + v + ':*:*:*:*:*:*:*', label: 'nginx' },
  { re: /apache\/?([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:apache:http_server:' + v + ':*:*:*:*:*:*:*', label: 'Apache HTTP Server' },
  { re: /php\/?([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:php:php:' + v + ':*:*:*:*:*:*:*', label: 'PHP' },
  { re: /jquery[\/ v-]*([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:jquery:jquery:' + v + ':*:*:*:*:*:*:*', label: 'jQuery' },
  { re: /asp\.net\s*([\d.]+)/i, cpe: (v) => 'cpe:2.3:a:microsoft:asp.net:' + v + ':*:*:*:*:*:*:*', label: 'ASP.NET' }
];

function cpeFor(found) {
  const out = [];
  const seen = new Set();
  for (const f of found) {
    for (const m of CPE_MAP) {
      const hit = m.re.exec(f.raw);
      if (!hit) continue;
      const v = hit[1].replace(/\.$/, '');
      if (!/^\d+\.\d+/.test(v)) continue;
      const key = m.label + v;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ label: m.label, version: v, cpe: m.cpe(v) });
    }
  }
  return out.slice(0, 3);
}

const NVD_CACHE = (globalThis.__nvdCache = globalThis.__nvdCache || new Map());

async function nvdLookup(products) {
  const out = [];
  const facts = [];
  for (const p of products) {
    const key = p.cpe;
    let entry = NVD_CACHE.get(key);
    if (!entry || Date.now() - entry.at > 86400000) {
      const url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=' + encodeURIComponent(p.cpe) + '&resultsPerPage=200';
      const r = await request(url, { timeout: 15000, maxBytes: 3000000, headers: { accept: 'application/json' } });
      let data = null;
      try { data = JSON.parse(r.body || '{}'); } catch (e) {}
      const vulns = (data && data.vulnerabilities) ? data.vulnerabilities : null;
      if (!vulns) { entry = { at: Date.now(), failed: true, cves: [] }; }
      else {
        const cves = vulns.map((v) => {
          const c = v.cve || {};
          const metrics = c.metrics || {};
          const m = (metrics.cvssMetricV31 && metrics.cvssMetricV31[0]) || (metrics.cvssMetricV30 && metrics.cvssMetricV30[0]) || (metrics.cvssMetricV2 && metrics.cvssMetricV2[0]) || null;
          const score = m && m.cvssData ? m.cvssData.baseScore : null;
          const sev = m && (m.cvssData.severity || (m.baseSeverity)) ? String(m.cvssData.severity || m.baseSeverity).toLowerCase() : null;
          const desc = (c.descriptions || []).find((d) => d.lang === 'en');
          return { id: c.id, score, severity: sev, desc: desc ? desc.value : '', published: c.published };
        }).filter((c) => c.id);
        const recent = cves.filter((c) => {
          const y = c.published ? Number(String(c.published).slice(0, 4)) : 0;
          return y >= new Date().getFullYear() - 6;
        });
        const pool = recent.length ? recent : cves;
        pool.sort((a, b) => ((b.score || 0) - (a.score || 0)) || String(b.published || '').localeCompare(String(a.published || '')));
        entry = { at: Date.now(), failed: false, cves };
      }
      NVD_CACHE.set(key, entry);
      await new Promise((res) => setTimeout(res, 1200)); // NVD allows 5 requests per 30s without a key
    }
    facts.push({ product: p.label, version: p.version, checked: !entry.failed, count: entry.cves.length });
    if (entry.failed) continue;
    const recentAll = entry.cves.filter((c) => {
      const y = c.published ? Number(String(c.published).slice(0, 4)) : 0;
      return y >= new Date().getFullYear() - 6;
    });
    const base = recentAll.length ? recentAll : entry.cves;
    const serious = base.filter((c) => (c.score || 0) >= 7 || c.severity === 'high' || c.severity === 'critical');
    if (base.length) {
      const top = (serious.length ? serious : base).slice(0, 3);
      const sev = top.some((c) => (c.score || 0) >= 9) ? 'critical' : (top.length ? 'high' : 'medium');
      out.push(F('cve-' + p.label + '-' + p.version, sev, 'stack',
        [p.label + ' ' + p.version + ': ' + entry.cves.length + ' ثغرة معروفة', 'قاعدة NVD تسجل ' + entry.cves.length + ' ثغرة تنطبق على هذا الإصدار بالذات. أعلاها: ' + top.map((c) => c.id + (c.score ? ' (' + c.score + '/10)' : '')).join(', ') + '.'],
        [p.label + ' ' + p.version + ': ' + entry.cves.length + ' known vulnerabilities', 'The NVD database lists ' + entry.cves.length + ' CVEs that apply to this exact version. Highest: ' + top.map((c) => c.id + (c.score ? ' (' + c.score + '/10)' : '')).join(', ') + '.'],
        'حدّث ' + p.label + ' إلى آخر إصدار مدعوم، وأعد الاختبار بعد التحديث. إن كان التحديث غير ممكن، ابحث عن بديل مدعوم.',
        'Update ' + p.label + ' to the latest supported release and re-test after the update. If it cannot be updated, plan a supported replacement.',
        top.map((c) => c.id).join(', ')));
    }
  }
  return { findings: out, facts };
}

/* ---------- certificate transparency subdomains ---------- */
async function subdomains(domain) {
  const out = [];
  const url = 'https://crt.sh/?q=' + encodeURIComponent('%.' + domain) + '&output=json';
  const r = await request(url, { timeout: 15000, maxBytes: 3000000, headers: { accept: 'application/json' } });
  let list = [];
  try { list = JSON.parse(r.body || '[]'); } catch (e) { list = []; }
  if (!Array.isArray(list) || !list.length) {
    return { findings: out, facts: { available: false, subdomains: [] } };
  }
  const names = new Set();
  for (const row of list) {
    const nv = String(row.name_value || row.common_name || '');
    nv.split(/\n/).forEach((n) => {
      const clean = n.trim().toLowerCase().replace(/^\*\./, '');
      if (clean && clean.endsWith(domain) && clean !== domain && /^[a-z0-9.-]+$/.test(clean)) names.add(clean);
    });
  }
  const subs = [...names].sort().slice(0, 12);
  const live = [];
  for (const s of subs) {
    const rr = await request('https://' + s + '/', { method: 'GET', readBody: false, timeout: 4000 });
    if (!rr.error && rr.status && rr.status < 500) live.push({ host: s, status: rr.status });
  }
  if (live.length) {
    out.push(F('subdomains', 'info', 'surface',
      ['نطاقات فرعية عامة (' + live.length + ' من ' + subs.length + ' استجاب)', 'سجلات الشفافية العامة تُظهر نطاقات فرعية لم تعد في الاستخدام أو لم تُحدّث. كل نطاق حي هو مدخل إضافي يجب أن يحمل نفس مستوى الحماية.'],
      ['Public subdomains (' + live.length + ' of ' + subs.length + ' responded)', 'Public certificate logs show subdomains that may be forgotten or out of date. Every live one is another door that should carry the same protection.'],
      'راجع القائمة، وأغلق ما لم يعد مستخدمًا، ووحّد الترويسات والشهادة على الباقي.',
      'Review the list, retire what is no longer used, and apply the same headers and certificate policy to the rest.',
      live.map((l) => l.host + ' (' + l.status + ')').join(', ')));
  }
  return { findings: out, facts: { available: true, subdomains: live } };
}

module.exports = { mailAuth, backupFiles, detectStack, cpeFor, nvdLookup, subdomains, dnsQuery };
