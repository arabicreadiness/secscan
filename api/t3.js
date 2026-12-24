'use strict';
const { request, fetchFollow, F, mask } = require('./lib');

const PATHS = ['/wp-login.php', '/wp-admin/', '/phpmyadmin/', '/server-status', '/admin', '/backup/', '/.well-known/security.txt', '/robots.txt', '/sitemap.xml'];
const DEFAULT_PAGE_MARKERS = [
  { re: /It works!|Apache2 (?:Ubuntu|Debian) Default Page|Test Page for the Apache/i, label: 'Apache default page' },
  { re: /Welcome to nginx/i, label: 'nginx default page' },
  { re: /WordPress\s*&rsaquo;\s*Installation|WordPress › Installation/i, label: 'WordPress setup screen' },
  { re: /IIS Windows Server|Internet Information Services/i, label: 'IIS default page' },
  { re: /Congratulations! You have successfully installed/i, label: 'application installer page' }
];

function titleOf(html) {
  const m = /<title[^>]*>([^<]{0,120})/i.exec(html || '');
  return m ? m[1].trim() : '';
}

async function portBanner(host, port, secure) {
  const url = (secure ? 'https://' : 'http://') + host + ':' + port + '/';
  const r = await request(url, { readBody: false, timeout: 4000 });
  if (r.error) return { port, open: false };
  return { port, open: true, status: r.status, server: (r.headers && r.headers.server) || null, powered: (r.headers && r.headers['x-powered-by']) || null };
}

async function tier3(origin, host, homeBody) {
  const findings = [];
  const facts = { paths: [], ports: [], options: null, login: null, defaultPages: [] };

  /* 1. non-standard web ports only: 80 and 443 are the site itself, and tier 1 already covers their banners */
  for (const p of [{ port: 8080, secure: false }, { port: 8443, secure: true }]) {
    const b = await portBanner(host, p.port, p.secure);
    facts.ports.push(b);
    if (b.open && (b.server || b.powered)) {
      findings.push(F('banner-' + p.port, 'low', 'banners',
        ['خدمة تعمل على المنفذ ' + p.port + ' وتعلن نفسها', 'المنفذ ' + p.port + ' يستجيب ويكشف: ' + [b.server, b.powered].filter(Boolean).join(' / ') + '. كل منفذ مفتوح يجب أن يكون مقصودًا ومحميًا.'],
        ['Service listening on port ' + p.port + ' and identifying itself', 'Port ' + p.port + ' answers and reveals: ' + [b.server, b.powered].filter(Boolean).join(' / ') + '. Every open port should be intentional and protected.'],
        'أغلق المنفذ إن لم يكن مستخدمًا، أو ضعه خلف مصادقة، وأخفِ ترويسات الإصدار.',
        'Close the port if it is not used, put authentication in front of it, and hide version headers.',
        [b.server, b.powered].filter(Boolean).join(' / ')));
    }
  }

  /* 2. fixed list of known sensitive paths, GET only */
  let loginCandidate = null;
  for (const p of PATHS) {
    const r = await request(origin + p, { timeout: 5000, maxBytes: 120000 });
    const status = r.error ? 0 : r.status;
    const title = status === 200 ? titleOf(r.body) : '';
    facts.paths.push({ path: p, status, title });
    if (status === 200 && !r.error) {
      const body = r.body || '';
      for (const d of DEFAULT_PAGE_MARKERS) {
        if (d.re.test(body)) facts.defaultPages.push({ path: p, label: d.label });
      }
      if (['/wp-login.php', '/wp-admin/', '/phpmyadmin/', '/admin', '/server-status', '/backup/'].includes(p)) {
        if (!loginCandidate) loginCandidate = p;
      }
    }
  }
  const exposed = facts.paths.filter((p) => p.status === 200 && ['/wp-login.php', '/wp-admin/', '/phpmyadmin/', '/admin', '/server-status', '/backup/'].includes(p.path));
  if (exposed.length) {
    findings.push(F('admin-exposed', 'high', 'surface',
      ['مسارات إدارة مفتوحة للعامة (' + exposed.length + ')', 'هذه المسارات تستجيب لأي زائر: ' + exposed.map((e) => e.path).join(', ') + '. كل واحد منها باب لتجربة كلمات مرور، و/أو كشف حالة السيرفر.'],
      ['Admin surfaces open to the public (' + exposed.length + ')', 'These paths answer any visitor: ' + exposed.map((e) => e.path).join(', ') + '. Each one is a door for password guessing, or leaks server state.'],
      'قيّد هذه المسارات بعنوان IP أو شهادة عميل أو حماية على مستوى الـ VPN، واحذف ما لا تستخدمه.',
      'Restrict these paths by IP, client certificate or VPN-level protection, and remove the ones you do not use.',
      exposed.map((e) => e.path + ' → ' + e.status).join(', ')));
  }
  const robots = facts.paths.find((p) => p.path === '/robots.txt');
  const secTxt = facts.paths.find((p) => p.path === '/.well-known/security.txt');
  if (secTxt && secTxt.status !== 200) {
    findings.push(F('security-txt-missing', 'info', 'surface',
      ['لا يوجد security.txt', 'لا توجد صفحة تخبر الباحث الأمني كيف يبلغك عن ثغرة بشكل خاص.'],
      ['No security.txt', 'Nothing tells a security researcher how to report a vulnerability to you privately.'],
      'أضف /.well-known/security.txt فيه Contact و Expires.',
      'Add /.well-known/security.txt with Contact and Expires fields.'));
  }
  if (facts.defaultPages.length) {
    findings.push(F('default-page', 'medium', 'surface',
      ['صفحة افتراضية متروكة', 'الصفحة الافتراضية للسيرفر أو التطبيق ما زالت منشورة: ' + facts.defaultPages.map((d) => d.path + ' (' + d.label + ')').join(', ') + '. هذه الصفحات تكشف التقنية والإصدار.'],
      ['Default page left in place', 'A server or installer default page is still published: ' + facts.defaultPages.map((d) => d.path + ' (' + d.label + ')').join(', ') + '. These pages leak the technology and version.'],
      'احذف الصفحة الافتراضية أو استبدلها بمحتوى الموقع الحقيقي.',
      'Delete the default page or replace it with real site content.'));
  }

  /* 3. methods advertised by OPTIONS */
  const opt = await request(origin + '/', { method: 'OPTIONS', timeout: 5000, maxBytes: 20000 });
  const allow = opt.headers && (opt.headers.allow || opt.headers['access-control-allow-methods']);
  facts.options = { status: opt.error ? 0 : opt.status, allow: allow || null };
  if (allow) {
    const verbs = String(allow).toUpperCase();
    const risky = ['PUT', 'DELETE', 'TRACE', 'PATCH', 'CONNECT'].filter((v) => new RegExp('\\b' + v + '\\b').test(verbs));
    if (risky.length) {
      findings.push(F('options-verbs', 'high', 'surface',
        ['طرق كتابة معلنة عبر OPTIONS', 'الموقع يعلن أنه يقبل: ' + risky.join(', ') + '. الطرق التي تعدّل أو تحذف يجب ألا تكون متاحة على واجهة عامة.'],
        ['Write methods advertised by OPTIONS', 'The site advertises that it accepts: ' + risky.join(', ') + '. Methods that change or delete data should not be available on a public surface.'],
        'أغلق PUT و DELETE و TRACE على الطبقة العامة (الـ reverse proxy أو إعداد السيرفر)، واترك GET و HEAD و POST فقط عند الحاجة.',
        'Disable PUT, DELETE and TRACE at the public layer (reverse proxy or server config) and leave only GET, HEAD and POST where needed.', String(allow)));
    }
  }

  /* 4. login form and its visible rate limiting: at most three requests, spaced */
  if (loginCandidate) {
    const loginUrl = origin + loginCandidate;
    const first = await request(loginUrl, { timeout: 5000, maxBytes: 120000 });
    const cookies = first.setCookie || [];
    const hasForm = /<form[\s\S]{0,4000}?(password|passwd|pwd)/i.test(first.body || '');
    const attempts = [{ status: first.status, allow: first.headers && first.headers['retry-after'] }];
    let throttled = false;
    for (let i = 0; i < 2; i++) {
      await new Promise((r) => setTimeout(r, 1400));
      const rr = await request(loginUrl, { timeout: 5000, maxBytes: 60000 });
      attempts.push({ status: rr.error ? 0 : rr.status, retryAfter: rr.headers && rr.headers['retry-after'] });
      if (rr.status === 429 || (rr.headers && rr.headers['retry-after'])) { throttled = true; break; }
    }
    facts.login = { path: loginCandidate, hasForm, attempts, cookies: cookies.length };
    if (hasForm && !throttled) {
      findings.push(F('login-nolimit', 'medium', 'login',
        ['لا حد واضح لمحاولات الدخول', 'ثلاث زيارات متتالية لصفحة الدخول لم تُقابل بـ 429 أو Retry-After. هذا يقيس الحماية الظاهرة على الصفحة فقط، وقد يكون التقييد موجودًا داخل منطق تسجيل الدخول.'],
        ['No visible limit on login attempts', 'Three spaced visits to the login page were not answered with 429 or Retry-After. This measures page-level protection only; throttling may still exist inside the login logic.'],
        'أضف تقييدًا على مستوى الصفحة (429 مع Retry-After) فوق تقييد المحاولات داخل منطق الدخول، واعرض CAPTCHA بعد عدد محاولات فاشلة.',
        'Add page-level throttling (429 with Retry-After) on top of per-account attempt limits, and require a CAPTCHA after repeated failures.',
        attempts.map((a) => a.status).join(' → ')));
    }
    if (cookies.length) {
      const flagged = cookies.every((c) => /;\s*secure/i.test(c) && /;\s*httponly/i.test(c));
      if (!flagged) {
        findings.push(F('login-cookie', 'medium', 'login',
          ['كوكي صفحة الدخول ناقص الحماية', 'الكوكي الذي تضبطه صفحة الدخول لا يحمل Secure و HttpOnly معًا، فيمكن قراءته من سكربت أو إرساله عبر HTTP.'],
          ['Login page cookie is under-protected', 'The cookie set by the login page lacks Secure and HttpOnly, so a script can read it or it can travel over plain HTTP.'],
          'اضبط Secure و HttpOnly و SameSite=Lax على كل كوكي جلسة.',
          'Set Secure, HttpOnly and SameSite=Lax on every session cookie.'));
      }
    }
  }

  return { findings, facts };
}

module.exports = { tier3, PATHS };
