'use strict';
const { request, fetchFollow, tlsInfo, F, hostOf, decodeJwt, mask, WEIGHTS, CAPS, MAX_JS_FILES, MAX_JS_BYTES } = require('./lib');

const BUDGET = 8500;

/* ---------------- security headers ---------------- */
function checkHeaders(h, origin) {
  const out = [];
  const H = (n) => h[n.toLowerCase()];
  const hsts = H('strict-transport-security');
  if (!hsts) {
    out.push(F('hsts-missing', 'high', 'headers',
      ['HSTS غير مفعّل', 'الموقع لا يخبر المتصفح أن يستخدم HTTPS دائمًا. أول زيارة على شبكة واي فاي عامة يمكن اختطافها قبل التحويل إلى HTTPS.'],
      ['HSTS is not enabled', 'The site does not tell the browser to always use HTTPS. The first visit on a public network can be intercepted before the redirect to HTTPS happens.'],
      'أضف الترويسة: Strict-Transport-Security: max-age=31536000; includeSubDomains',
      'Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains'));
  } else {
    const m = /max-age\s*=\s*(\d+)/i.exec(hsts);
    const age = m ? parseInt(m[1], 10) : 0;
    if (age < 15552000) {
      out.push(F('hsts-weak', 'low', 'headers',
        ['HSTS بمدة قصيرة', 'مدة HSTS أقصر من ستة أشهر، فتغطية الحماية تنتهي بسرعة إن توقف الموقع عن إرسال الترويسة.'],
        ['HSTS max-age is short', 'The HSTS window is shorter than six months, so protection lapses quickly if the header stops being sent.'],
        'ارفع المدة إلى max-age=31536000 وأضف includeSubDomains.',
        'Raise it to max-age=31536000 and add includeSubDomains.', hsts));
    }
    if (!/includeSubDomains/i.test(hsts)) {
      out.push(F('hsts-nosub', 'info', 'headers',
        ['HSTS لا يشمل النطاقات الفرعية', 'النطاقات الفرعية تبقى قابلة للوصول عبر HTTP.'],
        ['HSTS does not cover subdomains', 'Subdomains remain reachable over plain HTTP.'],
        'أضف includeSubDomains إن كانت كل النطاقات الفرعية تدعم HTTPS.',
        'Add includeSubDomains if every subdomain supports HTTPS.', hsts));
    }
  }

  const csp = H('content-security-policy');
  const xfo = H('x-frame-options');
  if (!csp && !xfo) {
    out.push(F('clickjack', 'high', 'headers',
      ['لا حماية من التأطير (Clickjacking)', 'أي موقع آخر يستطيع وضع موقعك داخل إطار شفاف ويخدع الزائر بالضغط على أزرارك.'],
      ['No clickjacking protection', 'Any other site can place yours in a transparent frame and trick visitors into clicking your buttons.'],
      "أضف Content-Security-Policy: frame-ancestors 'self' أو X-Frame-Options: SAMEORIGIN.",
      "Add Content-Security-Policy: frame-ancestors 'self' or X-Frame-Options: SAMEORIGIN."));
  } else if (csp && !/frame-ancestors/i.test(csp) && !xfo) {
    out.push(F('clickjack-partial', 'low', 'headers',
      ['CSP بدون frame-ancestors', 'سياسة المحتوى موجودة لكنها لا تحدد من يستطيع تأطير الصفحة.'],
      ['CSP without frame-ancestors', 'A content policy exists but it does not say who may frame the page.'],
      "أضف frame-ancestors 'self' إلى سياسة CSP.",
      "Add frame-ancestors 'self' to the CSP."));
  }

  if (!csp) {
    out.push(F('csp-missing', 'high', 'headers',
      ['لا توجد سياسة أمان للمحتوى (CSP)', 'بدون CSP، أي ثغرة إدخال واحدة تتحول إلى تنفيذ كود في متصفح الزائر. CSP هي الحاجز الثاني.'],
      ['No Content-Security-Policy', 'Without CSP, a single injection bug becomes code running in the visitor browser. CSP is the second wall.'],
      "ابدأ بسياسة مراقبة: Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp-report ثم شدّدها.",
      "Start with a report-only policy: Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp-report then tighten it."));
  } else {
    const weak = [];
    if (/unsafe-inline/i.test(csp)) weak.push("'unsafe-inline'");
    if (/unsafe-eval/i.test(csp)) weak.push("'unsafe-eval'");
    if (/(^|[\s;])\*([\s;]|$)/.test(csp) || /default-src[^;]*\*/.test(csp) || /script-src[^;]*\*/.test(csp)) weak.push('wildcard *');
    if (/http:/i.test(csp) && !/https:/i.test(csp)) weak.push('http:');
    if (weak.length) {
      out.push(F('csp-weak', 'low', 'headers',
        ['سياسة CSP ضعيفة', 'السياسة موجودة لكنها تسمح بما يلغي فائدتها: ' + weak.join(', ') + '.'],
        ['CSP present but weak', 'The policy exists but allows what cancels its value: ' + weak.join(', ') + '.'],
        "استبدل 'unsafe-inline' بتجزئة (hash) أو nonce لكل سكربت، واحذف * و unsafe-eval.",
        "Replace 'unsafe-inline' with a hash or nonce per script, and drop * and unsafe-eval.", weak.join(', ')));
    }
  }

  if (!H('x-content-type-options')) {
    out.push(F('xcto', 'low', 'headers',
      ['MIME sniffing مفتوح', 'المتصفح قد يخمّن نوع الملف بدلًا من احترام Content-Type، وهو ما يُستخدم لتحويل ملف مرفوع إلى سكربت.'],
      ['MIME sniffing allowed', 'Browsers may guess a file type instead of trusting Content-Type, which turns an uploaded file into a script.'],
      'أضف X-Content-Type-Options: nosniff.',
      'Add X-Content-Type-Options: nosniff.'));
  }

  const rp = H('referrer-policy');
  if (!rp) {
    out.push(F('referrer-missing', 'low', 'headers',
      ['لا سياسة Referrer', 'المتصفح يرسل الرابط الكامل للصفحة إلى كل موقع خارجي، وقد يتضمن معرّفات أو توكنات في الرابط.'],
      ['No Referrer-Policy', 'The browser sends the full page URL to every external site, which can include ids or tokens in the query string.'],
      'أضف Referrer-Policy: strict-origin-when-cross-origin.',
      'Add Referrer-Policy: strict-origin-when-cross-origin.'));
  } else if (/unsafe-url|no-referrer-when-downgrade/i.test(rp)) {
    out.push(F('referrer-weak', 'low', 'headers',
      ['سياسة Referrer ضعيفة', 'القيمة الحالية ترسل الرابط الكامل للمواقع الخارجية.'],
      ['Weak Referrer-Policy', 'The current value leaks full URLs to external sites.'],
      'استخدم strict-origin-when-cross-origin أو no-referrer.',
      'Use strict-origin-when-cross-origin or no-referrer.', rp));
  }

  if (!H('permissions-policy')) {
    out.push(F('permissions-missing', 'info', 'headers',
      ['لا سياسة Permissions', 'الكاميرا والموقع والمايك تبقى متاحة لأي كود يعمل داخل الصفحة أو داخل إطار.'],
      ['No Permissions-Policy', 'Camera, location and microphone stay available to any code on the page or in a frame.'],
      'أضف Permissions-Policy: camera=(), microphone=(), geolocation=().',
      'Add Permissions-Policy: camera=(), microphone=(), geolocation=().'));
  }

  const server = H('server');
  const xpb = H('x-powered-by');
  if (server && /\d/.test(server)) {
    out.push(F('banner-server', 'low', 'headers',
      ['ترويسة Server تكشف الإصدار', 'اسم وإصدار السيرفر يساعد المهاجم على اختيار ثغرة معروفة بدلًا من التخمين.'],
      ['Server header leaks a version', 'The server name and version help an attacker pick a known exploit instead of guessing.'],
      'أخفِ الترويسة: server_tokens off في nginx، أو ServerTokens Prod في Apache.',
      'Hide it: server_tokens off in nginx, or ServerTokens Prod in Apache.', server));
  }
  if (xpb) {
    out.push(F('banner-xpb', 'low', 'headers',
      ['ترويسة X-Powered-By', 'تعلن التقنية والإصدار لكل زائر، وهي معلومة لا يحتاجها أحد.'],
      ['X-Powered-By header', 'It announces the technology and version to every visitor, information nobody needs.'],
      'احذف الترويسة من إعدادات التطبيق أو السيرفر.',
      'Remove the header in the app or server config.', xpb));
  }
  if (!H('x-frame-options') && csp && /frame-ancestors/i.test(csp)) {
    /* covered by CSP, no finding */
  }
  return out;
}

/* ---------------- cookies ---------------- */
function checkCookies(setCookie) {
  const out = [];
  (setCookie || []).forEach((raw) => {
    const first = raw.split(';')[0];
    const name = first.split('=')[0].trim();
    if (!name) return;
    const low = raw.toLowerCase();
    const secure = /;\s*secure/.test(low);
    const httpOnly = /;\s*httponly/.test(low);
    const sameSite = /samesite\s*=\s*([a-z]+)/i.exec(raw);
    const ss = sameSite ? sameSite[1].toLowerCase() : null;
    const sessionish = /sess|sid|token|auth|login|jwt|remember/i.test(name);
    if (!secure) {
      out.push(F('cookie-secure:' + name, sessionish ? 'high' : 'medium', 'cookies',
        ['كوكي بدون Secure: ' + name, 'هذا الكوكي يُرسل عبر HTTP أيضًا، فأي شبكة غير آمنة تستطيع قراءته.'],
        ['Cookie without Secure: ' + name, 'This cookie is also sent over plain HTTP, so any unsecured network can read it.'],
        'أضف السمة Secure إلى الكوكي.',
        'Add the Secure flag to the cookie.', name));
    }
    if (!httpOnly && sessionish) {
      out.push(F('cookie-httponly:' + name, 'medium', 'cookies',
        ['كوكي جلسة بدون HttpOnly: ' + name, 'أي سكربت يعمل في الصفحة يستطيع قراءة الكوكي وسرقة الجلسة.'],
        ['Session cookie without HttpOnly: ' + name, 'Any script on the page can read the cookie and steal the session.'],
        'أضف HttpOnly لكل كوكي جلسة.',
        'Add HttpOnly to every session cookie.', name));
    }
    if (!ss) {
      out.push(F('cookie-samesite:' + name, sessionish ? 'medium' : 'low', 'cookies',
        ['كوكي بدون SameSite: ' + name, 'بدون SameSite يستطيع موقع آخر إرسال طلبات باسم المستخدم (CSRF).'],
        ['Cookie without SameSite: ' + name, 'Without SameSite another site can send requests as the user (CSRF).'],
        'أضف SameSite=Lax، أو Strict لكوكي الجلسة.',
        'Add SameSite=Lax, or Strict for session cookies.', name));
    } else if (ss === 'none' && !secure) {
      out.push(F('cookie-none:' + name, 'high', 'cookies',
        ['SameSite=None بدون Secure: ' + name, 'المتصفح يرفض هذه التركيبة، والكوكي قد لا يعمل أصلًا.'],
        ['SameSite=None without Secure: ' + name, 'Browsers reject this combination, and the cookie may not work at all.'],
        'أضف Secure مع SameSite=None.',
        'Add Secure together with SameSite=None.', name));
    }
  });
  return out;
}

/* ---------------- mixed content ---------------- */
function checkMixed(html, base) {
  const out = [];
  const hits = [];
  const re = /<(script|img|iframe|link|source|video|audio|form)\b[^>]*?(?:src|href|action)\s*=\s*["'](http:\/\/[^"'\s>]+)["']/gi;
  let m;
  while ((m = re.exec(html)) && hits.length < 40) {
    const tag = m[1].toLowerCase();
    if (tag === 'link' && !/stylesheet|preload|icon/i.test(m[0])) continue;
    hits.push({ tag, url: m[2] });
  }
  if (hits.length) {
    const sample = hits.slice(0, 3).map((h) => h.tag + ': ' + h.url).join(' | ');
    out.push(F('mixed', 'medium', 'mixed',
      ['محتوى غير مشفّر داخل صفحة HTTPS (' + hits.length + ')', 'الصفحة تُحمّل ملفات عبر HTTP، فيستطيع من يعترض الشبكة تغييرها. والمتصفح قد يمنعها فتتعطل الصفحة.'],
      ['Mixed content on an HTTPS page (' + hits.length + ')', 'The page loads files over HTTP, so anyone on the network can replace them, and modern browsers may block them and break the page.'],
      'حوّل كل روابط الموارد إلى https:// أو استخدم روابط نسبية، وأضف upgrade-insecure-requests إلى CSP.',
      'Switch every resource URL to https:// or a relative path, and add upgrade-insecure-requests to the CSP.', sample));
  }
  return out;
}

/* ---------------- outdated libraries ---------------- */
const V = '(\\d+)\\.(\\d+)\\.(\\d+)';
const libRe = (n) => new RegExp(n + '(?:\\.js)?[/@.\\-_\\s]?v?' + V, 'i');

const LIBS = [
  { name: 'jQuery', re: libRe('jquery'), safe: [3, 5, 0], cve: 'jQuery < 3.5 has known XSS issues (CVE-2020-11022/11023)' },
  { name: 'Bootstrap', re: libRe('bootstrap'), safe: [5, 3, 0], cve: 'Bootstrap < 4.3.1 / < 3.4.1 XSS in tooltip and data-target (CVE-2019-8331)' },
  { name: 'AngularJS', re: libRe('angular'), safe: [1, 8, 10], cve: 'AngularJS 1.x is end of life since Jan 2022 and no longer gets security fixes' },
  { name: 'React', re: libRe('react'), safe: [18, 0, 0], cve: 'React < 16.4.2 has a known XSS in server-side rendering (CVE-2018-6341)' },
  { name: 'Lodash', re: libRe('lodash'), safe: [4, 17, 21], cve: 'Lodash < 4.17.21 has prototype pollution (CVE-2021-23337)' },
  { name: 'Moment.js', re: libRe('moment'), safe: [2, 30, 0], cve: 'Moment is in maintenance mode and no longer recommended for new code' },
  { name: 'Vue', re: libRe('vue'), safe: [3, 0, 0], cve: 'Vue 2 is end of life since Dec 2023' },
  { name: 'vee-validate', re: libRe('vee-validate'), safe: [4, 0, 0], cve: 'vee-validate 2 is unmaintained and its validation rules had bypass reports' }
];

const POLYFILLS = [
  { re: libRe('html5shiv'), name: 'html5shiv', ar: 'سكربت توافق مع Internet Explorer 8', en: 'An Internet Explorer 8 compatibility shim' },
  { re: libRe('respond'), name: 'respond.js', ar: 'سكربت توافق مع Internet Explorer 8', en: 'An Internet Explorer 8 compatibility shim' }
];

function cmp(a, b) {
  for (let i = 0; i < 3; i++) {
    if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
  }
  return 0;
}

function detectLibs(html) {
  const out = [];
  const seen = new Set();
  for (const pf of POLYFILLS) {
    if (pf.re.test(html)) {
      out.push(F('polyfill-' + pf.name, 'info', 'libs',
        [pf.name + ' ما زال محمّلًا', pf.ar + ' مات مع Internet Explorer، وبقاؤه يضيف طلبًا وبايتات بلا فائدة.'],
        [pf.name + ' still loaded', pf.en + ' died with Internet Explorer; keeping it adds a request and bytes for nothing.'],
        'احذف السكربت من الصفحة.',
        'Remove the script from the page.', pf.name));
    }
  }
  const beta = /(?:\/|[.-])(?:alpha|beta|rc)[.\-]?\d/i.exec(html);
  if (beta) {
    out.push(F('beta-build', 'low', 'libs',
      ['إصدار تجريبي (beta) في الإنتاج', 'الصفحة تحمّل مكتبة بإصدار ما قبل النشر (' + beta[0].replace(/^[\/.\-]/, '') + '). الإصدارات التجريبية تتغير بلا إشعار وقد تحمل أخطاء معروفة.'],
      ['Beta build in production', 'The page loads a pre-release library version (' + beta[0].replace(/^[\/.\-]/, '') + '). Pre-releases change without notice and can carry known bugs.'],
      'ثبّت إصدارًا مستقرًا في ملفاتك، ولا تعتمد على رابط إصدار تجريبي.',
      'Pin a stable release in your own files instead of loading a pre-release build.', beta[0]));
  }
  for (const lib of LIBS) {
    const m = lib.re.exec(html);
    if (!m) continue;
    let v = [m[1], m[2], m[3]].filter((x) => x !== undefined).map(Number);
    if (v.length < 3 || v.some(isNaN)) {
      v = [m[4], m[5], m[6]].filter((x) => x !== undefined).map(Number);
    }
    if (v.length < 3 || v.some(isNaN)) continue;
    const key = lib.name + v.join('.');
    if (seen.has(key)) continue;
    seen.add(key);
    const behind = cmp(v, lib.safe) < 0;
    if (behind) {
      out.push(F('lib-' + lib.name, 'medium', 'libs',
        [lib.name + ' إصدار قديم (' + v.join('.') + ')', 'المكتبة المستخدمة أقدم من الإصدار الآمن ' + lib.safe.join('.') + '. ' + lib.cve],
        ['Outdated ' + lib.name + ' (' + v.join('.') + ')', 'The library is older than the safe version ' + lib.safe.join('.') + '. ' + lib.cve],
        'حدّث ' + lib.name + ' إلى ' + lib.safe.join('.') + ' أو أحدث، وأعد بناء الصفحة.',
        'Update ' + lib.name + ' to ' + lib.safe.join('.') + ' or newer and rebuild.', lib.name + ' ' + v.join('.')));
    }
  }
  return out;
}

/* ---------------- secrets in public bundles ---------------- */

/* Shannon entropy per character. A generated credential sits well above 4;
   words, class names and English phrases sit below it. */
function entropy(s) {
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const v of counts.values()) { const p = v / s.length; h -= p * Math.log2(p); }
  return h;
}

/* A credential body is a long random run, not a phrase: it carries digits and
   upper and lower case, it is not built from hyphen-separated words, and its
   character mix is too varied to be a class name. */
function looksGenerated(s, minLen, opts) {
  opts = opts || {};
  if (!s || s.length < minLen) return false;
  if (s.includes('__')) return false;
  if ((s.match(/-/g) || []).length > 2) return false;
  if (opts.needDigit !== false && !/[0-9]/.test(s)) return false;
  if (opts.needUpper !== false && !/[A-Z]/.test(s)) return false;
  if (opts.needLower !== false && !/[a-z]/.test(s)) return false;
  return entropy(s) >= (opts.minEntropy || 4.0);
}

const PATTERNS = [
  { id: 'stripe_live_secret', name: 'Stripe secret key (live)', sev: 'critical', re: /\bsk_live_[0-9a-zA-Z]{16,}\b/g, check: (m) => looksGenerated(m.slice(8), 16), what: 'مفتاح Stripe السري الحقيقي. من يحصل عليه يستطيع تحويل الأموال واسترداد المدفوعات وقراءة بيانات العملاء.' },
  { id: 'stripe_test_secret', name: 'Stripe secret key (test)', sev: 'high', re: /\bsk_test_[0-9a-zA-Z]{16,}\b/g, check: (m) => looksGenerated(m.slice(8), 16), what: 'مفتاح Stripe السري لوضع الاختبار. لا يحوّل أموالًا لكنه يكشف حساب الاختبار كاملًا.' },
  { id: 'stripe_restricted', name: 'Stripe restricted key', sev: 'critical', re: /\brk_live_[0-9a-zA-Z]{16,}\b/g, check: (m) => looksGenerated(m.slice(8), 16), what: 'مفتاح Stripe مقيّد لكنه حقيقي، وصلاحياته تحدد حجم الضرر.' },
  { id: 'aws_key', name: 'AWS access key id', sev: 'critical', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, check: (m) => looksGenerated(m.slice(4), 16, { needLower: false, minEntropy: 3.4 }), what: 'معرّف مفتاح AWS. مع المفتاح السري المقابل يفتح حساب السحابة: بيانات، فواتير، وخوادم.' },
  { id: 'github_token', name: 'GitHub token', sev: 'critical', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, check: (m) => looksGenerated(m.replace(/^github_pat_/, '').slice(4), 22, { minEntropy: 3.8 }), what: 'توكن GitHub يفتح المستودعات باسم صاحب التوكن، وقد يسمح بالدفع إلى الفرع الرئيسي.' },
  { id: 'openai_key', name: 'OpenAI API key', sev: 'critical', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g, check: (m) => { const x = /^sk-(proj-|svcacct-|admin-)?(.+)$/.exec(m); return !!x && looksGenerated(x[2], x[1] ? 20 : 32); }, what: 'مفتاح OpenAI يُستخدم على حساب صاحبه بلا سقف واضح، والفاتورة تصل إليه.' },
  { id: 'sendgrid', name: 'SendGrid API key', sev: 'critical', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, check: (m) => looksGenerated(m.slice(3).replace('.', ''), 40, { minEntropy: 3.8 }), what: 'مفتاح إرسال بريد. من يحصل عليه يستطيع إرسال بريد باسم النطاق وحرق سمعته.' },
  { id: 'mailgun', name: 'Mailgun API key', sev: 'critical', re: /\bkey-[0-9a-zA-Z]{32}\b/g, check: (m) => looksGenerated(m.slice(4), 32), what: 'مفتاح Mailgun يسمح بإرسال بريد باسم النطاق.' },
  { id: 'twilio', name: 'Twilio API key', sev: 'critical', re: /\bSK[0-9a-f]{32}\b/g, check: (m) => looksGenerated(m.slice(2), 32, { needUpper: false, minEntropy: 3.4 }), what: 'مفتاح Twilio يسمح بإرسال رسائل واتصالات على حسابك، والفاتورة عليك.' },
  { id: 'slack_token', name: 'Slack token', sev: 'critical', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, check: (m) => looksGenerated(m.slice(5), 10, { needUpper: false, minEntropy: 3.5 }), what: 'توكن Slack يفتح مساحة العمل: الرسائل والقنوات وأحيانًا الملفات.' },
  { id: 'google_oauth_secret', name: 'Google OAuth client secret', sev: 'critical', re: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g, what: 'سر عميل Google OAuth، يُستخدم لانتحال تطبيقك في شاشة تسجيل الدخول.' },
  { id: 'private_key', name: 'Private key block', sev: 'critical', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, what: 'مفتاح خاص كامل داخل ملف عام. أي شيء يحمي هذا المفتاح صار مكشوفًا.' },
  { id: 'firebase_db_secret', name: 'Firebase legacy database secret', sev: 'critical', re: /"?(?:databaseSecret|db_secret)"?\s*[:=]\s*"?([A-Za-z0-9_-]{20,})/g, what: 'سر قاعدة Firebase القديم، يتجاوز قواعد الأمان بالكامل.' },
  { id: 'supabase_jwt', name: 'Supabase JWT', sev: 'check', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, what: '' },
  { id: 'firebase_web', name: 'Firebase web config', sev: 'info', re: /\bAIza[0-9A-Za-z_-]{35}\b/g, what: 'مفتاح Google API عام بطبيعته (Firebase أو Maps). ليس تسريبًا بحد ذاته، لكنه يجب أن يكون مقيّدًا بالنطاق والخدمة.' },
  { id: 'stripe_pub', name: 'Stripe publishable key', sev: 'info', re: /\bpk_(?:live|test)_[0-9a-zA-Z]{16,}\b/g, what: 'مفتاح Stripe العام، مصمم للنشر في المتصفح. طبيعي وجوده، وتأكد فقط أنه ليس مفتاح حساب آخر.' }
];

function scanTextForSecrets(text, fileUrl, out, seen) {
  for (const p of PATTERNS) {
    p.re.lastIndex = 0;
    let m;
    let hits = 0;
    while ((m = p.re.exec(text)) !== null && hits < 3) {
      hits++;
      const raw = m[1] && p.id === 'firebase_db_secret' ? m[1] : m[0];
      if (p.check && !p.check(raw)) continue;
      if (p.id === 'supabase_jwt') {
        const payload = decodeJwt(raw);
        const role = payload && payload.role ? String(payload.role) : '';
        const key = 'supabase:' + fileUrl + ':' + role;
        if (seen.has(key)) continue;
        seen.add(key);
        if (role === 'service_role') {
          out.push(F('supabase_service', 'critical', 'secrets',
            ['مفتاح Supabase بخدمة service_role', 'هذا المفتاح يتجاوز كل قواعد الأمان في قاعدة البيانات: قراءة وكتابة وحذف كل صف.'],
            ['Supabase service_role key', 'This key bypasses every row-level security rule in the database: read, write and delete anything.'],
            'ألغِ المفتاح من لوحة Supabase فورًا، وضع anon key فقط في المتصفح، وابنِ أي عملية حساسة على السيرفر.',
            'Rotate the key in the Supabase dashboard now, ship only the anon key to the browser, and move sensitive work to the server.',
            mask(raw) + ' in ' + fileUrl));
        } else if (role === 'anon') {
          out.push(F('supabase_anon', 'info', 'secrets',
            ['مفتاح Supabase anon عام', 'هذا المفتاح مصمم للنشر في المتصفح. الأمان يعتمد كليًا على سياسات RLS في قاعدة البيانات، فتأكد أنها مفعّلة على كل جدول.'],
            ['Public Supabase anon key', 'This key is meant for the browser. Safety depends entirely on row-level security, so confirm RLS is on for every table.'],
            'راجع سياسات RLS على كل جدول، وفعّل RLS افتراضيًا.',
            'Review RLS policies on every table and default RLS to on.', mask(raw) + ' in ' + fileUrl));
        }
        continue;
      }
      const key = p.id + ':' + raw.slice(0, 12) + ':' + fileUrl;
      if (seen.has(key)) continue;
      seen.add(key);
      const sev = p.sev === 'check' ? 'medium' : p.sev;
      const isPublic = sev === 'info';
      out.push(F(p.id, sev, 'secrets',
        [(isPublic ? 'مفتاح عام: ' : 'مفتاح مكشوف: ') + p.name, p.what],
        [(isPublic ? 'Public key: ' : 'Exposed key: ') + p.name, isPublic ? p.what : ('A working credential for ' + p.name + '. Anyone who opens this file has it, and it is enough to act on the account it belongs to.')],
        isPublic ? 'قيّد المفتاح بالنطاق والخدمة المطلوبة فقط في لوحة المزوّد.'
                 : 'ألغِ المفتاح من لوحة المزوّد الآن، ثم انقل أي استدعاء يحتاجه إلى السيرفر. لا تعتمد على حذف الملف وحده: الملف موجود في نسخ الكاش والأرشيف.',
        isPublic ? 'Restrict the key to this domain and the one API it needs in the provider console.'
                 : 'Rotate the key in the provider console now, then move any call that needs it to the server. Deleting the file is not enough: cached and archived copies exist.',
        mask(raw) + ' in ' + fileUrl));
    }
  }
}

function scriptUrls(html, base) {
  const urls = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const raw = m[1].trim();
    if (/^data:/i.test(raw)) continue;
    try {
      const u = new URL(raw, base);
      if (!/^https?:$/.test(u.protocol)) continue;
      urls.push(u.toString());
    } catch (e) {}
  }
  return [...new Set(urls)];
}

module.exports = { checkHeaders, checkCookies, checkMixed, detectLibs, scanTextForSecrets, scriptUrls, PATTERNS };
