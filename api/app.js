"use strict";
var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};

// api/lib.js
var require_lib = __commonJS({
  "api/lib.js"(exports2, module2) {
    "use strict";
    var tls = require("tls");
    var http = require("http");
    var https = require("https");
    var UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    var REQ_TIMEOUT = 6e3;
    var MAX_HTML = 12e5;
    var MAX_JS_FILES2 = 8;
    var MAX_JS_BYTES2 = 35e4;
    var WEIGHTS2 = { critical: 25, high: 12, medium: 6, low: 2, info: 0 };
    var CAPS2 = { tls: 30, headers: 38, cookies: 12, mixed: 12, libs: 12, files: 30, secrets: 45 };
    function request2(url, opts) {
      opts = opts || {};
      return new Promise((resolve) => {
        let u;
        try {
          u = new URL(url);
        } catch (e) {
          return resolve({ error: "bad-url" });
        }
        const mod = u.protocol === "http:" ? http : https;
        const started = Date.now();
        const maxBytes = opts.maxBytes || MAX_HTML;
        let req;
        try {
          req = mod.request({
            protocol: u.protocol,
            hostname: u.hostname,
            port: u.port || (u.protocol === "http:" ? 80 : 443),
            path: u.pathname + u.search,
            method: opts.method || "GET",
            servername: u.hostname,
            timeout: opts.timeout || REQ_TIMEOUT,
            headers: Object.assign({
              "user-agent": UA,
              accept: opts.accept || "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
              "accept-language": "en-US,en;q=0.9,ar;q=0.8",
              "accept-encoding": "identity",
              "cache-control": "no-cache"
            }, opts.headers || {})
          }, (res) => {
            const chunks = [];
            let size = 0;
            if (opts.readBody === false) {
              res.resume();
              return resolve({ status: res.statusCode, headers: res.headers, setCookie: res.headers["set-cookie"] || [], location: res.headers.location, ms: Date.now() - started, body: "" });
            }
            res.on("data", (c) => {
              size += c.length;
              if (size <= maxBytes) chunks.push(c);
            });
            res.on("end", () => resolve({
              status: res.statusCode,
              headers: res.headers,
              setCookie: res.headers["set-cookie"] || [],
              location: res.headers.location,
              body: Buffer.concat(chunks).toString("utf8"),
              truncated: size > maxBytes,
              bytes: size,
              ms: Date.now() - started
            }));
          });
        } catch (e) {
          return resolve({ error: e.message });
        }
        req.on("timeout", () => req.destroy(new Error("timeout")));
        req.on("error", (e) => resolve({ error: e.message, ms: Date.now() - started }));
        req.end();
      });
    }
    async function fetchFollow2(url, opts) {
      let current = url;
      let res = null;
      for (let i = 0; i < 4; i++) {
        res = await request2(current, opts);
        if (res.error) return res;
        if (res.status >= 300 && res.status < 400 && res.location) {
          try {
            current = new URL(res.location, current).toString();
          } catch (e) {
            return res;
          }
          continue;
        }
        res.finalUrl = current;
        return res;
      }
      res.finalUrl = current;
      return res;
    }
    function tlsInfo2(host) {
      return new Promise((resolve) => {
        let done = false;
        const finish = (v) => {
          if (!done) {
            done = true;
            resolve(v);
          }
        };
        let sock;
        try {
          sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: REQ_TIMEOUT }, () => {
            const cert = sock.getPeerCertificate() || {};
            const cipher = sock.getCipher && sock.getCipher() || {};
            const out = {
              ok: true,
              authorized: sock.authorized === true,
              authError: sock.authorizationError ? String(sock.authorizationError) : null,
              protocol: sock.getProtocol ? sock.getProtocol() : null,
              cipher: cipher.name || null,
              cipherVersion: cipher.version || null,
              issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN || "" : "",
              issuerCN: cert.issuer ? cert.issuer.CN || "" : "",
              subject: cert.subject ? cert.subject.CN || "" : "",
              validFrom: cert.valid_from || null,
              validTo: cert.valid_to || null,
              altNames: cert.subjectaltname || ""
            };
            if (cert.valid_to) {
              const end = new Date(cert.valid_to).getTime();
              out.daysLeft = Math.round((end - Date.now()) / 864e5);
            }
            sock.end();
            finish(out);
          });
          sock.on("timeout", () => {
            try {
              sock.destroy();
            } catch (e) {
            }
            finish({ ok: false, error: "timeout" });
          });
          sock.on("error", (e) => finish({ ok: false, error: e.message }));
        } catch (e) {
          finish({ ok: false, error: e.message });
        }
      });
    }
    function F2(id, sev, area, ar, en, fixAr, fixEn, ev) {
      return { id, sev, area, title: ar[0], titleEn: en[0], what: ar[1], whatEn: en[1], fix: fixAr, fixEn, ev: ev || null };
    }
    function hostOf2(input) {
      let s = String(input || "").trim();
      if (!s) return null;
      if (!/^https?:\/\//i.test(s)) s = "https://" + s;
      let u;
      try {
        u = new URL(s);
      } catch (e) {
        return null;
      }
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(u.hostname)) return null;
      return { host: u.hostname.toLowerCase(), origin: u.protocol + "//" + u.hostname, href: u.toString() };
    }
    function decodeJwt(tok) {
      try {
        const p = tok.split(".")[1];
        if (!p) return null;
        const json2 = Buffer.from(p.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
        return JSON.parse(json2);
      } catch (e) {
        return null;
      }
    }
    function mask2(s) {
      if (!s) return "";
      if (s.length <= 12) return s.slice(0, 2) + "****";
      return s.slice(0, 4) + "\u2026" + s.slice(-4);
    }
    module2.exports = { request: request2, fetchFollow: fetchFollow2, tlsInfo: tlsInfo2, F: F2, hostOf: hostOf2, decodeJwt, mask: mask2, UA, WEIGHTS: WEIGHTS2, CAPS: CAPS2, MAX_JS_FILES: MAX_JS_FILES2, MAX_JS_BYTES: MAX_JS_BYTES2 };
  }
});

// api/t1.js
var require_t1 = __commonJS({
  "api/t1.js"(exports2, module2) {
    "use strict";
    var { request: request2, fetchFollow: fetchFollow2, tlsInfo: tlsInfo2, F: F2, hostOf: hostOf2, decodeJwt, mask: mask2, WEIGHTS: WEIGHTS2, CAPS: CAPS2, MAX_JS_FILES: MAX_JS_FILES2, MAX_JS_BYTES: MAX_JS_BYTES2 } = require_lib();
    function checkHeaders2(h, origin) {
      const out = [];
      const H = (n) => h[n.toLowerCase()];
      const hsts = H("strict-transport-security");
      if (!hsts) {
        out.push(F2(
          "hsts-missing",
          "high",
          "headers",
          ["HSTS \u063A\u064A\u0631 \u0645\u0641\u0639\u0651\u0644", "\u0627\u0644\u0645\u0648\u0642\u0639 \u0644\u0627 \u064A\u062E\u0628\u0631 \u0627\u0644\u0645\u062A\u0635\u0641\u062D \u0623\u0646 \u064A\u0633\u062A\u062E\u062F\u0645 HTTPS \u062F\u0627\u0626\u0645\u064B\u0627. \u0623\u0648\u0644 \u0632\u064A\u0627\u0631\u0629 \u0639\u0644\u0649 \u0634\u0628\u0643\u0629 \u0648\u0627\u064A \u0641\u0627\u064A \u0639\u0627\u0645\u0629 \u064A\u0645\u0643\u0646 \u0627\u062E\u062A\u0637\u0627\u0641\u0647\u0627 \u0642\u0628\u0644 \u0627\u0644\u062A\u062D\u0648\u064A\u0644 \u0625\u0644\u0649 HTTPS."],
          ["HSTS is not enabled", "The site does not tell the browser to always use HTTPS. The first visit on a public network can be intercepted before the redirect to HTTPS happens."],
          "\u0623\u0636\u0641 \u0627\u0644\u062A\u0631\u0648\u064A\u0633\u0629: Strict-Transport-Security: max-age=31536000; includeSubDomains",
          "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains"
        ));
      } else {
        const m = /max-age\s*=\s*(\d+)/i.exec(hsts);
        const age = m ? parseInt(m[1], 10) : 0;
        if (age < 15552e3) {
          out.push(F2(
            "hsts-weak",
            "low",
            "headers",
            ["HSTS \u0628\u0645\u062F\u0629 \u0642\u0635\u064A\u0631\u0629", "\u0645\u062F\u0629 HSTS \u0623\u0642\u0635\u0631 \u0645\u0646 \u0633\u062A\u0629 \u0623\u0634\u0647\u0631\u060C \u0641\u062A\u063A\u0637\u064A\u0629 \u0627\u0644\u062D\u0645\u0627\u064A\u0629 \u062A\u0646\u062A\u0647\u064A \u0628\u0633\u0631\u0639\u0629 \u0625\u0646 \u062A\u0648\u0642\u0641 \u0627\u0644\u0645\u0648\u0642\u0639 \u0639\u0646 \u0625\u0631\u0633\u0627\u0644 \u0627\u0644\u062A\u0631\u0648\u064A\u0633\u0629."],
            ["HSTS max-age is short", "The HSTS window is shorter than six months, so protection lapses quickly if the header stops being sent."],
            "\u0627\u0631\u0641\u0639 \u0627\u0644\u0645\u062F\u0629 \u0625\u0644\u0649 max-age=31536000 \u0648\u0623\u0636\u0641 includeSubDomains.",
            "Raise it to max-age=31536000 and add includeSubDomains.",
            hsts
          ));
        }
        if (!/includeSubDomains/i.test(hsts)) {
          out.push(F2(
            "hsts-nosub",
            "info",
            "headers",
            ["HSTS \u0644\u0627 \u064A\u0634\u0645\u0644 \u0627\u0644\u0646\u0637\u0627\u0642\u0627\u062A \u0627\u0644\u0641\u0631\u0639\u064A\u0629", "\u0627\u0644\u0646\u0637\u0627\u0642\u0627\u062A \u0627\u0644\u0641\u0631\u0639\u064A\u0629 \u062A\u0628\u0642\u0649 \u0642\u0627\u0628\u0644\u0629 \u0644\u0644\u0648\u0635\u0648\u0644 \u0639\u0628\u0631 HTTP."],
            ["HSTS does not cover subdomains", "Subdomains remain reachable over plain HTTP."],
            "\u0623\u0636\u0641 includeSubDomains \u0625\u0646 \u0643\u0627\u0646\u062A \u0643\u0644 \u0627\u0644\u0646\u0637\u0627\u0642\u0627\u062A \u0627\u0644\u0641\u0631\u0639\u064A\u0629 \u062A\u062F\u0639\u0645 HTTPS.",
            "Add includeSubDomains if every subdomain supports HTTPS.",
            hsts
          ));
        }
      }
      const csp = H("content-security-policy");
      const xfo = H("x-frame-options");
      if (!csp && !xfo) {
        out.push(F2(
          "clickjack",
          "high",
          "headers",
          ["\u0644\u0627 \u062D\u0645\u0627\u064A\u0629 \u0645\u0646 \u0627\u0644\u062A\u0623\u0637\u064A\u0631 (Clickjacking)", "\u0623\u064A \u0645\u0648\u0642\u0639 \u0622\u062E\u0631 \u064A\u0633\u062A\u0637\u064A\u0639 \u0648\u0636\u0639 \u0645\u0648\u0642\u0639\u0643 \u062F\u0627\u062E\u0644 \u0625\u0637\u0627\u0631 \u0634\u0641\u0627\u0641 \u0648\u064A\u062E\u062F\u0639 \u0627\u0644\u0632\u0627\u0626\u0631 \u0628\u0627\u0644\u0636\u063A\u0637 \u0639\u0644\u0649 \u0623\u0632\u0631\u0627\u0631\u0643."],
          ["No clickjacking protection", "Any other site can place yours in a transparent frame and trick visitors into clicking your buttons."],
          "\u0623\u0636\u0641 Content-Security-Policy: frame-ancestors 'self' \u0623\u0648 X-Frame-Options: SAMEORIGIN.",
          "Add Content-Security-Policy: frame-ancestors 'self' or X-Frame-Options: SAMEORIGIN."
        ));
      } else if (csp && !/frame-ancestors/i.test(csp) && !xfo) {
        out.push(F2(
          "clickjack-partial",
          "low",
          "headers",
          ["CSP \u0628\u062F\u0648\u0646 frame-ancestors", "\u0633\u064A\u0627\u0633\u0629 \u0627\u0644\u0645\u062D\u062A\u0648\u0649 \u0645\u0648\u062C\u0648\u062F\u0629 \u0644\u0643\u0646\u0647\u0627 \u0644\u0627 \u062A\u062D\u062F\u062F \u0645\u0646 \u064A\u0633\u062A\u0637\u064A\u0639 \u062A\u0623\u0637\u064A\u0631 \u0627\u0644\u0635\u0641\u062D\u0629."],
          ["CSP without frame-ancestors", "A content policy exists but it does not say who may frame the page."],
          "\u0623\u0636\u0641 frame-ancestors 'self' \u0625\u0644\u0649 \u0633\u064A\u0627\u0633\u0629 CSP.",
          "Add frame-ancestors 'self' to the CSP."
        ));
      }
      if (!csp) {
        out.push(F2(
          "csp-missing",
          "high",
          "headers",
          ["\u0644\u0627 \u062A\u0648\u062C\u062F \u0633\u064A\u0627\u0633\u0629 \u0623\u0645\u0627\u0646 \u0644\u0644\u0645\u062D\u062A\u0648\u0649 (CSP)", "\u0628\u062F\u0648\u0646 CSP\u060C \u0623\u064A \u062B\u063A\u0631\u0629 \u0625\u062F\u062E\u0627\u0644 \u0648\u0627\u062D\u062F\u0629 \u062A\u062A\u062D\u0648\u0644 \u0625\u0644\u0649 \u062A\u0646\u0641\u064A\u0630 \u0643\u0648\u062F \u0641\u064A \u0645\u062A\u0635\u0641\u062D \u0627\u0644\u0632\u0627\u0626\u0631. CSP \u0647\u064A \u0627\u0644\u062D\u0627\u062C\u0632 \u0627\u0644\u062B\u0627\u0646\u064A."],
          ["No Content-Security-Policy", "Without CSP, a single injection bug becomes code running in the visitor browser. CSP is the second wall."],
          "\u0627\u0628\u062F\u0623 \u0628\u0633\u064A\u0627\u0633\u0629 \u0645\u0631\u0627\u0642\u0628\u0629: Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp-report \u062B\u0645 \u0634\u062F\u0651\u062F\u0647\u0627.",
          "Start with a report-only policy: Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp-report then tighten it."
        ));
      } else {
        const weak = [];
        if (/unsafe-inline/i.test(csp)) weak.push("'unsafe-inline'");
        if (/unsafe-eval/i.test(csp)) weak.push("'unsafe-eval'");
        if (/(^|[\s;])\*([\s;]|$)/.test(csp) || /default-src[^;]*\*/.test(csp) || /script-src[^;]*\*/.test(csp)) weak.push("wildcard *");
        if (/http:/i.test(csp) && !/https:/i.test(csp)) weak.push("http:");
        if (weak.length) {
          out.push(F2(
            "csp-weak",
            "low",
            "headers",
            ["\u0633\u064A\u0627\u0633\u0629 CSP \u0636\u0639\u064A\u0641\u0629", "\u0627\u0644\u0633\u064A\u0627\u0633\u0629 \u0645\u0648\u062C\u0648\u062F\u0629 \u0644\u0643\u0646\u0647\u0627 \u062A\u0633\u0645\u062D \u0628\u0645\u0627 \u064A\u0644\u063A\u064A \u0641\u0627\u0626\u062F\u062A\u0647\u0627: " + weak.join(", ") + "."],
            ["CSP present but weak", "The policy exists but allows what cancels its value: " + weak.join(", ") + "."],
            "\u0627\u0633\u062A\u0628\u062F\u0644 'unsafe-inline' \u0628\u062A\u062C\u0632\u0626\u0629 (hash) \u0623\u0648 nonce \u0644\u0643\u0644 \u0633\u0643\u0631\u0628\u062A\u060C \u0648\u0627\u062D\u0630\u0641 * \u0648 unsafe-eval.",
            "Replace 'unsafe-inline' with a hash or nonce per script, and drop * and unsafe-eval.",
            weak.join(", ")
          ));
        }
      }
      if (!H("x-content-type-options")) {
        out.push(F2(
          "xcto",
          "low",
          "headers",
          ["MIME sniffing \u0645\u0641\u062A\u0648\u062D", "\u0627\u0644\u0645\u062A\u0635\u0641\u062D \u0642\u062F \u064A\u062E\u0645\u0651\u0646 \u0646\u0648\u0639 \u0627\u0644\u0645\u0644\u0641 \u0628\u062F\u0644\u064B\u0627 \u0645\u0646 \u0627\u062D\u062A\u0631\u0627\u0645 Content-Type\u060C \u0648\u0647\u0648 \u0645\u0627 \u064A\u064F\u0633\u062A\u062E\u062F\u0645 \u0644\u062A\u062D\u0648\u064A\u0644 \u0645\u0644\u0641 \u0645\u0631\u0641\u0648\u0639 \u0625\u0644\u0649 \u0633\u0643\u0631\u0628\u062A."],
          ["MIME sniffing allowed", "Browsers may guess a file type instead of trusting Content-Type, which turns an uploaded file into a script."],
          "\u0623\u0636\u0641 X-Content-Type-Options: nosniff.",
          "Add X-Content-Type-Options: nosniff."
        ));
      }
      const rp = H("referrer-policy");
      if (!rp) {
        out.push(F2(
          "referrer-missing",
          "low",
          "headers",
          ["\u0644\u0627 \u0633\u064A\u0627\u0633\u0629 Referrer", "\u0627\u0644\u0645\u062A\u0635\u0641\u062D \u064A\u0631\u0633\u0644 \u0627\u0644\u0631\u0627\u0628\u0637 \u0627\u0644\u0643\u0627\u0645\u0644 \u0644\u0644\u0635\u0641\u062D\u0629 \u0625\u0644\u0649 \u0643\u0644 \u0645\u0648\u0642\u0639 \u062E\u0627\u0631\u062C\u064A\u060C \u0648\u0642\u062F \u064A\u062A\u0636\u0645\u0646 \u0645\u0639\u0631\u0651\u0641\u0627\u062A \u0623\u0648 \u062A\u0648\u0643\u0646\u0627\u062A \u0641\u064A \u0627\u0644\u0631\u0627\u0628\u0637."],
          ["No Referrer-Policy", "The browser sends the full page URL to every external site, which can include ids or tokens in the query string."],
          "\u0623\u0636\u0641 Referrer-Policy: strict-origin-when-cross-origin.",
          "Add Referrer-Policy: strict-origin-when-cross-origin."
        ));
      } else if (/unsafe-url|no-referrer-when-downgrade/i.test(rp)) {
        out.push(F2(
          "referrer-weak",
          "low",
          "headers",
          ["\u0633\u064A\u0627\u0633\u0629 Referrer \u0636\u0639\u064A\u0641\u0629", "\u0627\u0644\u0642\u064A\u0645\u0629 \u0627\u0644\u062D\u0627\u0644\u064A\u0629 \u062A\u0631\u0633\u0644 \u0627\u0644\u0631\u0627\u0628\u0637 \u0627\u0644\u0643\u0627\u0645\u0644 \u0644\u0644\u0645\u0648\u0627\u0642\u0639 \u0627\u0644\u062E\u0627\u0631\u062C\u064A\u0629."],
          ["Weak Referrer-Policy", "The current value leaks full URLs to external sites."],
          "\u0627\u0633\u062A\u062E\u062F\u0645 strict-origin-when-cross-origin \u0623\u0648 no-referrer.",
          "Use strict-origin-when-cross-origin or no-referrer.",
          rp
        ));
      }
      if (!H("permissions-policy")) {
        out.push(F2(
          "permissions-missing",
          "info",
          "headers",
          ["\u0644\u0627 \u0633\u064A\u0627\u0633\u0629 Permissions", "\u0627\u0644\u0643\u0627\u0645\u064A\u0631\u0627 \u0648\u0627\u0644\u0645\u0648\u0642\u0639 \u0648\u0627\u0644\u0645\u0627\u064A\u0643 \u062A\u0628\u0642\u0649 \u0645\u062A\u0627\u062D\u0629 \u0644\u0623\u064A \u0643\u0648\u062F \u064A\u0639\u0645\u0644 \u062F\u0627\u062E\u0644 \u0627\u0644\u0635\u0641\u062D\u0629 \u0623\u0648 \u062F\u0627\u062E\u0644 \u0625\u0637\u0627\u0631."],
          ["No Permissions-Policy", "Camera, location and microphone stay available to any code on the page or in a frame."],
          "\u0623\u0636\u0641 Permissions-Policy: camera=(), microphone=(), geolocation=().",
          "Add Permissions-Policy: camera=(), microphone=(), geolocation=()."
        ));
      }
      const server = H("server");
      const xpb = H("x-powered-by");
      if (server && /\d/.test(server)) {
        out.push(F2(
          "banner-server",
          "low",
          "headers",
          ["\u062A\u0631\u0648\u064A\u0633\u0629 Server \u062A\u0643\u0634\u0641 \u0627\u0644\u0625\u0635\u062F\u0627\u0631", "\u0627\u0633\u0645 \u0648\u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u0633\u064A\u0631\u0641\u0631 \u064A\u0633\u0627\u0639\u062F \u0627\u0644\u0645\u0647\u0627\u062C\u0645 \u0639\u0644\u0649 \u0627\u062E\u062A\u064A\u0627\u0631 \u062B\u063A\u0631\u0629 \u0645\u0639\u0631\u0648\u0641\u0629 \u0628\u062F\u0644\u064B\u0627 \u0645\u0646 \u0627\u0644\u062A\u062E\u0645\u064A\u0646."],
          ["Server header leaks a version", "The server name and version help an attacker pick a known exploit instead of guessing."],
          "\u0623\u062E\u0641\u0650 \u0627\u0644\u062A\u0631\u0648\u064A\u0633\u0629: server_tokens off \u0641\u064A nginx\u060C \u0623\u0648 ServerTokens Prod \u0641\u064A Apache.",
          "Hide it: server_tokens off in nginx, or ServerTokens Prod in Apache.",
          server
        ));
      }
      if (xpb) {
        out.push(F2(
          "banner-xpb",
          "low",
          "headers",
          ["\u062A\u0631\u0648\u064A\u0633\u0629 X-Powered-By", "\u062A\u0639\u0644\u0646 \u0627\u0644\u062A\u0642\u0646\u064A\u0629 \u0648\u0627\u0644\u0625\u0635\u062F\u0627\u0631 \u0644\u0643\u0644 \u0632\u0627\u0626\u0631\u060C \u0648\u0647\u064A \u0645\u0639\u0644\u0648\u0645\u0629 \u0644\u0627 \u064A\u062D\u062A\u0627\u062C\u0647\u0627 \u0623\u062D\u062F."],
          ["X-Powered-By header", "It announces the technology and version to every visitor, information nobody needs."],
          "\u0627\u062D\u0630\u0641 \u0627\u0644\u062A\u0631\u0648\u064A\u0633\u0629 \u0645\u0646 \u0625\u0639\u062F\u0627\u062F\u0627\u062A \u0627\u0644\u062A\u0637\u0628\u064A\u0642 \u0623\u0648 \u0627\u0644\u0633\u064A\u0631\u0641\u0631.",
          "Remove the header in the app or server config.",
          xpb
        ));
      }
      if (!H("x-frame-options") && csp && /frame-ancestors/i.test(csp)) {
      }
      return out;
    }
    function checkCookies2(setCookie) {
      const out = [];
      (setCookie || []).forEach((raw) => {
        const first = raw.split(";")[0];
        const name = first.split("=")[0].trim();
        if (!name) return;
        const low = raw.toLowerCase();
        const secure = /;\s*secure/.test(low);
        const httpOnly = /;\s*httponly/.test(low);
        const sameSite = /samesite\s*=\s*([a-z]+)/i.exec(raw);
        const ss = sameSite ? sameSite[1].toLowerCase() : null;
        const sessionish = /sess|sid|token|auth|login|jwt|remember/i.test(name);
        if (!secure) {
          out.push(F2(
            "cookie-secure:" + name,
            sessionish ? "high" : "medium",
            "cookies",
            ["\u0643\u0648\u0643\u064A \u0628\u062F\u0648\u0646 Secure: " + name, "\u0647\u0630\u0627 \u0627\u0644\u0643\u0648\u0643\u064A \u064A\u064F\u0631\u0633\u0644 \u0639\u0628\u0631 HTTP \u0623\u064A\u0636\u064B\u0627\u060C \u0641\u0623\u064A \u0634\u0628\u0643\u0629 \u063A\u064A\u0631 \u0622\u0645\u0646\u0629 \u062A\u0633\u062A\u0637\u064A\u0639 \u0642\u0631\u0627\u0621\u062A\u0647."],
            ["Cookie without Secure: " + name, "This cookie is also sent over plain HTTP, so any unsecured network can read it."],
            "\u0623\u0636\u0641 \u0627\u0644\u0633\u0645\u0629 Secure \u0625\u0644\u0649 \u0627\u0644\u0643\u0648\u0643\u064A.",
            "Add the Secure flag to the cookie.",
            name
          ));
        }
        if (!httpOnly && sessionish) {
          out.push(F2(
            "cookie-httponly:" + name,
            "medium",
            "cookies",
            ["\u0643\u0648\u0643\u064A \u062C\u0644\u0633\u0629 \u0628\u062F\u0648\u0646 HttpOnly: " + name, "\u0623\u064A \u0633\u0643\u0631\u0628\u062A \u064A\u0639\u0645\u0644 \u0641\u064A \u0627\u0644\u0635\u0641\u062D\u0629 \u064A\u0633\u062A\u0637\u064A\u0639 \u0642\u0631\u0627\u0621\u0629 \u0627\u0644\u0643\u0648\u0643\u064A \u0648\u0633\u0631\u0642\u0629 \u0627\u0644\u062C\u0644\u0633\u0629."],
            ["Session cookie without HttpOnly: " + name, "Any script on the page can read the cookie and steal the session."],
            "\u0623\u0636\u0641 HttpOnly \u0644\u0643\u0644 \u0643\u0648\u0643\u064A \u062C\u0644\u0633\u0629.",
            "Add HttpOnly to every session cookie.",
            name
          ));
        }
        if (!ss) {
          out.push(F2(
            "cookie-samesite:" + name,
            sessionish ? "medium" : "low",
            "cookies",
            ["\u0643\u0648\u0643\u064A \u0628\u062F\u0648\u0646 SameSite: " + name, "\u0628\u062F\u0648\u0646 SameSite \u064A\u0633\u062A\u0637\u064A\u0639 \u0645\u0648\u0642\u0639 \u0622\u062E\u0631 \u0625\u0631\u0633\u0627\u0644 \u0637\u0644\u0628\u0627\u062A \u0628\u0627\u0633\u0645 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 (CSRF)."],
            ["Cookie without SameSite: " + name, "Without SameSite another site can send requests as the user (CSRF)."],
            "\u0623\u0636\u0641 SameSite=Lax\u060C \u0623\u0648 Strict \u0644\u0643\u0648\u0643\u064A \u0627\u0644\u062C\u0644\u0633\u0629.",
            "Add SameSite=Lax, or Strict for session cookies.",
            name
          ));
        } else if (ss === "none" && !secure) {
          out.push(F2(
            "cookie-none:" + name,
            "high",
            "cookies",
            ["SameSite=None \u0628\u062F\u0648\u0646 Secure: " + name, "\u0627\u0644\u0645\u062A\u0635\u0641\u062D \u064A\u0631\u0641\u0636 \u0647\u0630\u0647 \u0627\u0644\u062A\u0631\u0643\u064A\u0628\u0629\u060C \u0648\u0627\u0644\u0643\u0648\u0643\u064A \u0642\u062F \u0644\u0627 \u064A\u0639\u0645\u0644 \u0623\u0635\u0644\u064B\u0627."],
            ["SameSite=None without Secure: " + name, "Browsers reject this combination, and the cookie may not work at all."],
            "\u0623\u0636\u0641 Secure \u0645\u0639 SameSite=None.",
            "Add Secure together with SameSite=None.",
            name
          ));
        }
      });
      return out;
    }
    function checkMixed2(html, base) {
      const out = [];
      const hits = [];
      const re = /<(script|img|iframe|link|source|video|audio|form)\b[^>]*?(?:src|href|action)\s*=\s*["'](http:\/\/[^"'\s>]+)["']/gi;
      let m;
      while ((m = re.exec(html)) && hits.length < 40) {
        const tag = m[1].toLowerCase();
        if (tag === "link" && !/stylesheet|preload|icon/i.test(m[0])) continue;
        hits.push({ tag, url: m[2] });
      }
      if (hits.length) {
        const sample = hits.slice(0, 3).map((h) => h.tag + ": " + h.url).join(" | ");
        out.push(F2(
          "mixed",
          "medium",
          "mixed",
          ["\u0645\u062D\u062A\u0648\u0649 \u063A\u064A\u0631 \u0645\u0634\u0641\u0651\u0631 \u062F\u0627\u062E\u0644 \u0635\u0641\u062D\u0629 HTTPS (" + hits.length + ")", "\u0627\u0644\u0635\u0641\u062D\u0629 \u062A\u064F\u062D\u0645\u0651\u0644 \u0645\u0644\u0641\u0627\u062A \u0639\u0628\u0631 HTTP\u060C \u0641\u064A\u0633\u062A\u0637\u064A\u0639 \u0645\u0646 \u064A\u0639\u062A\u0631\u0636 \u0627\u0644\u0634\u0628\u0643\u0629 \u062A\u063A\u064A\u064A\u0631\u0647\u0627. \u0648\u0627\u0644\u0645\u062A\u0635\u0641\u062D \u0642\u062F \u064A\u0645\u0646\u0639\u0647\u0627 \u0641\u062A\u062A\u0639\u0637\u0644 \u0627\u0644\u0635\u0641\u062D\u0629."],
          ["Mixed content on an HTTPS page (" + hits.length + ")", "The page loads files over HTTP, so anyone on the network can replace them, and modern browsers may block them and break the page."],
          "\u062D\u0648\u0651\u0644 \u0643\u0644 \u0631\u0648\u0627\u0628\u0637 \u0627\u0644\u0645\u0648\u0627\u0631\u062F \u0625\u0644\u0649 https:// \u0623\u0648 \u0627\u0633\u062A\u062E\u062F\u0645 \u0631\u0648\u0627\u0628\u0637 \u0646\u0633\u0628\u064A\u0629\u060C \u0648\u0623\u0636\u0641 upgrade-insecure-requests \u0625\u0644\u0649 CSP.",
          "Switch every resource URL to https:// or a relative path, and add upgrade-insecure-requests to the CSP.",
          sample
        ));
      }
      return out;
    }
    var V = "(\\d+)\\.(\\d+)\\.(\\d+)";
    var libRe = (n) => new RegExp(n + "(?:\\.js)?[/@.\\-_\\s]?v?" + V, "i");
    var LIBS = [
      { name: "jQuery", re: libRe("jquery"), safe: [3, 5, 0], cve: "jQuery < 3.5 has known XSS issues (CVE-2020-11022/11023)" },
      { name: "Bootstrap", re: libRe("bootstrap"), safe: [5, 3, 0], cve: "Bootstrap < 4.3.1 / < 3.4.1 XSS in tooltip and data-target (CVE-2019-8331)" },
      { name: "AngularJS", re: libRe("angular"), safe: [1, 8, 10], cve: "AngularJS 1.x is end of life since Jan 2022 and no longer gets security fixes" },
      { name: "React", re: libRe("react"), safe: [18, 0, 0], cve: "React < 16.4.2 has a known XSS in server-side rendering (CVE-2018-6341)" },
      { name: "Lodash", re: libRe("lodash"), safe: [4, 17, 21], cve: "Lodash < 4.17.21 has prototype pollution (CVE-2021-23337)" },
      { name: "Moment.js", re: libRe("moment"), safe: [2, 30, 0], cve: "Moment is in maintenance mode and no longer recommended for new code" },
      { name: "Vue", re: libRe("vue"), safe: [3, 0, 0], cve: "Vue 2 is end of life since Dec 2023" },
      { name: "vee-validate", re: libRe("vee-validate"), safe: [4, 0, 0], cve: "vee-validate 2 is unmaintained and its validation rules had bypass reports" }
    ];
    var POLYFILLS = [
      { re: libRe("html5shiv"), name: "html5shiv", ar: "\u0633\u0643\u0631\u0628\u062A \u062A\u0648\u0627\u0641\u0642 \u0645\u0639 Internet Explorer 8", en: "An Internet Explorer 8 compatibility shim" },
      { re: libRe("respond"), name: "respond.js", ar: "\u0633\u0643\u0631\u0628\u062A \u062A\u0648\u0627\u0641\u0642 \u0645\u0639 Internet Explorer 8", en: "An Internet Explorer 8 compatibility shim" }
    ];
    function cmp(a, b) {
      for (let i = 0; i < 3; i++) {
        if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
      }
      return 0;
    }
    function detectLibs2(html) {
      const out = [];
      const seen = /* @__PURE__ */ new Set();
      for (const pf of POLYFILLS) {
        if (pf.re.test(html)) {
          out.push(F2(
            "polyfill-" + pf.name,
            "info",
            "libs",
            [pf.name + " \u0645\u0627 \u0632\u0627\u0644 \u0645\u062D\u0645\u0651\u0644\u064B\u0627", pf.ar + " \u0645\u0627\u062A \u0645\u0639 Internet Explorer\u060C \u0648\u0628\u0642\u0627\u0624\u0647 \u064A\u0636\u064A\u0641 \u0637\u0644\u0628\u064B\u0627 \u0648\u0628\u0627\u064A\u062A\u0627\u062A \u0628\u0644\u0627 \u0641\u0627\u0626\u062F\u0629."],
            [pf.name + " still loaded", pf.en + " died with Internet Explorer; keeping it adds a request and bytes for nothing."],
            "\u0627\u062D\u0630\u0641 \u0627\u0644\u0633\u0643\u0631\u0628\u062A \u0645\u0646 \u0627\u0644\u0635\u0641\u062D\u0629.",
            "Remove the script from the page.",
            pf.name
          ));
        }
      }
      const beta = /(?:\/|[.-])(?:alpha|beta|rc)[.\-]?\d/i.exec(html);
      if (beta) {
        out.push(F2(
          "beta-build",
          "low",
          "libs",
          ["\u0625\u0635\u062F\u0627\u0631 \u062A\u062C\u0631\u064A\u0628\u064A (beta) \u0641\u064A \u0627\u0644\u0625\u0646\u062A\u0627\u062C", "\u0627\u0644\u0635\u0641\u062D\u0629 \u062A\u062D\u0645\u0651\u0644 \u0645\u0643\u062A\u0628\u0629 \u0628\u0625\u0635\u062F\u0627\u0631 \u0645\u0627 \u0642\u0628\u0644 \u0627\u0644\u0646\u0634\u0631 (" + beta[0].replace(/^[\/.\-]/, "") + "). \u0627\u0644\u0625\u0635\u062F\u0627\u0631\u0627\u062A \u0627\u0644\u062A\u062C\u0631\u064A\u0628\u064A\u0629 \u062A\u062A\u063A\u064A\u0631 \u0628\u0644\u0627 \u0625\u0634\u0639\u0627\u0631 \u0648\u0642\u062F \u062A\u062D\u0645\u0644 \u0623\u062E\u0637\u0627\u0621 \u0645\u0639\u0631\u0648\u0641\u0629."],
          ["Beta build in production", "The page loads a pre-release library version (" + beta[0].replace(/^[\/.\-]/, "") + "). Pre-releases change without notice and can carry known bugs."],
          "\u062B\u0628\u0651\u062A \u0625\u0635\u062F\u0627\u0631\u064B\u0627 \u0645\u0633\u062A\u0642\u0631\u064B\u0627 \u0641\u064A \u0645\u0644\u0641\u0627\u062A\u0643\u060C \u0648\u0644\u0627 \u062A\u0639\u062A\u0645\u062F \u0639\u0644\u0649 \u0631\u0627\u0628\u0637 \u0625\u0635\u062F\u0627\u0631 \u062A\u062C\u0631\u064A\u0628\u064A.",
          "Pin a stable release in your own files instead of loading a pre-release build.",
          beta[0]
        ));
      }
      for (const lib of LIBS) {
        const m = lib.re.exec(html);
        if (!m) continue;
        let v = [m[1], m[2], m[3]].filter((x) => x !== void 0).map(Number);
        if (v.length < 3 || v.some(isNaN)) {
          v = [m[4], m[5], m[6]].filter((x) => x !== void 0).map(Number);
        }
        if (v.length < 3 || v.some(isNaN)) continue;
        const key = lib.name + v.join(".");
        if (seen.has(key)) continue;
        seen.add(key);
        const behind = cmp(v, lib.safe) < 0;
        if (behind) {
          out.push(F2(
            "lib-" + lib.name,
            "medium",
            "libs",
            [lib.name + " \u0625\u0635\u062F\u0627\u0631 \u0642\u062F\u064A\u0645 (" + v.join(".") + ")", "\u0627\u0644\u0645\u0643\u062A\u0628\u0629 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645\u0629 \u0623\u0642\u062F\u0645 \u0645\u0646 \u0627\u0644\u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u0622\u0645\u0646 " + lib.safe.join(".") + ". " + lib.cve],
            ["Outdated " + lib.name + " (" + v.join(".") + ")", "The library is older than the safe version " + lib.safe.join(".") + ". " + lib.cve],
            "\u062D\u062F\u0651\u062B " + lib.name + " \u0625\u0644\u0649 " + lib.safe.join(".") + " \u0623\u0648 \u0623\u062D\u062F\u062B\u060C \u0648\u0623\u0639\u062F \u0628\u0646\u0627\u0621 \u0627\u0644\u0635\u0641\u062D\u0629.",
            "Update " + lib.name + " to " + lib.safe.join(".") + " or newer and rebuild.",
            lib.name + " " + v.join(".")
          ));
        }
      }
      return out;
    }
    var PATTERNS = [
      { id: "stripe_live_secret", name: "Stripe secret key (live)", sev: "critical", re: /\bsk_live_[0-9a-zA-Z]{16,}\b/g, what: "\u0645\u0641\u062A\u0627\u062D Stripe \u0627\u0644\u0633\u0631\u064A \u0627\u0644\u062D\u0642\u064A\u0642\u064A. \u0645\u0646 \u064A\u062D\u0635\u0644 \u0639\u0644\u064A\u0647 \u064A\u0633\u062A\u0637\u064A\u0639 \u062A\u062D\u0648\u064A\u0644 \u0627\u0644\u0623\u0645\u0648\u0627\u0644 \u0648\u0627\u0633\u062A\u0631\u062F\u0627\u062F \u0627\u0644\u0645\u062F\u0641\u0648\u0639\u0627\u062A \u0648\u0642\u0631\u0627\u0621\u0629 \u0628\u064A\u0627\u0646\u0627\u062A \u0627\u0644\u0639\u0645\u0644\u0627\u0621." },
      { id: "stripe_test_secret", name: "Stripe secret key (test)", sev: "high", re: /\bsk_test_[0-9a-zA-Z]{16,}\b/g, what: "\u0645\u0641\u062A\u0627\u062D Stripe \u0627\u0644\u0633\u0631\u064A \u0644\u0648\u0636\u0639 \u0627\u0644\u0627\u062E\u062A\u0628\u0627\u0631. \u0644\u0627 \u064A\u062D\u0648\u0651\u0644 \u0623\u0645\u0648\u0627\u0644\u064B\u0627 \u0644\u0643\u0646\u0647 \u064A\u0643\u0634\u0641 \u062D\u0633\u0627\u0628 \u0627\u0644\u0627\u062E\u062A\u0628\u0627\u0631 \u0643\u0627\u0645\u0644\u064B\u0627." },
      { id: "stripe_restricted", name: "Stripe restricted key", sev: "critical", re: /\brk_live_[0-9a-zA-Z]{16,}\b/g, what: "\u0645\u0641\u062A\u0627\u062D Stripe \u0645\u0642\u064A\u0651\u062F \u0644\u0643\u0646\u0647 \u062D\u0642\u064A\u0642\u064A\u060C \u0648\u0635\u0644\u0627\u062D\u064A\u0627\u062A\u0647 \u062A\u062D\u062F\u062F \u062D\u062C\u0645 \u0627\u0644\u0636\u0631\u0631." },
      { id: "aws_key", name: "AWS access key id", sev: "critical", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, what: "\u0645\u0639\u0631\u0651\u0641 \u0645\u0641\u062A\u0627\u062D AWS. \u0645\u0639 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0633\u0631\u064A \u0627\u0644\u0645\u0642\u0627\u0628\u0644 \u064A\u0641\u062A\u062D \u062D\u0633\u0627\u0628 \u0627\u0644\u0633\u062D\u0627\u0628\u0629: \u0628\u064A\u0627\u0646\u0627\u062A\u060C \u0641\u0648\u0627\u062A\u064A\u0631\u060C \u0648\u062E\u0648\u0627\u062F\u0645." },
      { id: "github_token", name: "GitHub token", sev: "critical", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, what: "\u062A\u0648\u0643\u0646 GitHub \u064A\u0641\u062A\u062D \u0627\u0644\u0645\u0633\u062A\u0648\u062F\u0639\u0627\u062A \u0628\u0627\u0633\u0645 \u0635\u0627\u062D\u0628 \u0627\u0644\u062A\u0648\u0643\u0646\u060C \u0648\u0642\u062F \u064A\u0633\u0645\u062D \u0628\u0627\u0644\u062F\u0641\u0639 \u0625\u0644\u0649 \u0627\u0644\u0641\u0631\u0639 \u0627\u0644\u0631\u0626\u064A\u0633\u064A." },
      { id: "openai_key", name: "OpenAI API key", sev: "critical", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g, what: "\u0645\u0641\u062A\u0627\u062D OpenAI \u064A\u064F\u0633\u062A\u062E\u062F\u0645 \u0639\u0644\u0649 \u062D\u0633\u0627\u0628 \u0635\u0627\u062D\u0628\u0647 \u0628\u0644\u0627 \u0633\u0642\u0641 \u0648\u0627\u0636\u062D\u060C \u0648\u0627\u0644\u0641\u0627\u062A\u0648\u0631\u0629 \u062A\u0635\u0644 \u0625\u0644\u064A\u0647." },
      { id: "sendgrid", name: "SendGrid API key", sev: "critical", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, what: "\u0645\u0641\u062A\u0627\u062D \u0625\u0631\u0633\u0627\u0644 \u0628\u0631\u064A\u062F. \u0645\u0646 \u064A\u062D\u0635\u0644 \u0639\u0644\u064A\u0647 \u064A\u0633\u062A\u0637\u064A\u0639 \u0625\u0631\u0633\u0627\u0644 \u0628\u0631\u064A\u062F \u0628\u0627\u0633\u0645 \u0627\u0644\u0646\u0637\u0627\u0642 \u0648\u062D\u0631\u0642 \u0633\u0645\u0639\u062A\u0647." },
      { id: "mailgun", name: "Mailgun API key", sev: "critical", re: /\bkey-[0-9a-zA-Z]{32}\b/g, what: "\u0645\u0641\u062A\u0627\u062D Mailgun \u064A\u0633\u0645\u062D \u0628\u0625\u0631\u0633\u0627\u0644 \u0628\u0631\u064A\u062F \u0628\u0627\u0633\u0645 \u0627\u0644\u0646\u0637\u0627\u0642." },
      { id: "twilio", name: "Twilio API key", sev: "critical", re: /\bSK[0-9a-f]{32}\b/g, what: "\u0645\u0641\u062A\u0627\u062D Twilio \u064A\u0633\u0645\u062D \u0628\u0625\u0631\u0633\u0627\u0644 \u0631\u0633\u0627\u0626\u0644 \u0648\u0627\u062A\u0635\u0627\u0644\u0627\u062A \u0639\u0644\u0649 \u062D\u0633\u0627\u0628\u0643\u060C \u0648\u0627\u0644\u0641\u0627\u062A\u0648\u0631\u0629 \u0639\u0644\u064A\u0643." },
      { id: "slack_token", name: "Slack token", sev: "critical", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, what: "\u062A\u0648\u0643\u0646 Slack \u064A\u0641\u062A\u062D \u0645\u0633\u0627\u062D\u0629 \u0627\u0644\u0639\u0645\u0644: \u0627\u0644\u0631\u0633\u0627\u0626\u0644 \u0648\u0627\u0644\u0642\u0646\u0648\u0627\u062A \u0648\u0623\u062D\u064A\u0627\u0646\u064B\u0627 \u0627\u0644\u0645\u0644\u0641\u0627\u062A." },
      { id: "google_oauth_secret", name: "Google OAuth client secret", sev: "critical", re: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g, what: "\u0633\u0631 \u0639\u0645\u064A\u0644 Google OAuth\u060C \u064A\u064F\u0633\u062A\u062E\u062F\u0645 \u0644\u0627\u0646\u062A\u062D\u0627\u0644 \u062A\u0637\u0628\u064A\u0642\u0643 \u0641\u064A \u0634\u0627\u0634\u0629 \u062A\u0633\u062C\u064A\u0644 \u0627\u0644\u062F\u062E\u0648\u0644." },
      { id: "private_key", name: "Private key block", sev: "critical", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, what: "\u0645\u0641\u062A\u0627\u062D \u062E\u0627\u0635 \u0643\u0627\u0645\u0644 \u062F\u0627\u062E\u0644 \u0645\u0644\u0641 \u0639\u0627\u0645. \u0623\u064A \u0634\u064A\u0621 \u064A\u062D\u0645\u064A \u0647\u0630\u0627 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0635\u0627\u0631 \u0645\u0643\u0634\u0648\u0641\u064B\u0627." },
      { id: "firebase_db_secret", name: "Firebase legacy database secret", sev: "critical", re: /"?(?:databaseSecret|db_secret)"?\s*[:=]\s*"?([A-Za-z0-9_-]{20,})/g, what: "\u0633\u0631 \u0642\u0627\u0639\u062F\u0629 Firebase \u0627\u0644\u0642\u062F\u064A\u0645\u060C \u064A\u062A\u062C\u0627\u0648\u0632 \u0642\u0648\u0627\u0639\u062F \u0627\u0644\u0623\u0645\u0627\u0646 \u0628\u0627\u0644\u0643\u0627\u0645\u0644." },
      { id: "supabase_jwt", name: "Supabase JWT", sev: "check", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, what: "" },
      { id: "firebase_web", name: "Firebase web config", sev: "info", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, what: "\u0645\u0641\u062A\u0627\u062D Google API \u0639\u0627\u0645 \u0628\u0637\u0628\u064A\u0639\u062A\u0647 (Firebase \u0623\u0648 Maps). \u0644\u064A\u0633 \u062A\u0633\u0631\u064A\u0628\u064B\u0627 \u0628\u062D\u062F \u0630\u0627\u062A\u0647\u060C \u0644\u0643\u0646\u0647 \u064A\u062C\u0628 \u0623\u0646 \u064A\u0643\u0648\u0646 \u0645\u0642\u064A\u0651\u062F\u064B\u0627 \u0628\u0627\u0644\u0646\u0637\u0627\u0642 \u0648\u0627\u0644\u062E\u062F\u0645\u0629." },
      { id: "stripe_pub", name: "Stripe publishable key", sev: "info", re: /\bpk_(?:live|test)_[0-9a-zA-Z]{16,}\b/g, what: "\u0645\u0641\u062A\u0627\u062D Stripe \u0627\u0644\u0639\u0627\u0645\u060C \u0645\u0635\u0645\u0645 \u0644\u0644\u0646\u0634\u0631 \u0641\u064A \u0627\u0644\u0645\u062A\u0635\u0641\u062D. \u0637\u0628\u064A\u0639\u064A \u0648\u062C\u0648\u062F\u0647\u060C \u0648\u062A\u0623\u0643\u062F \u0641\u0642\u0637 \u0623\u0646\u0647 \u0644\u064A\u0633 \u0645\u0641\u062A\u0627\u062D \u062D\u0633\u0627\u0628 \u0622\u062E\u0631." }
    ];
    function scanTextForSecrets2(text, fileUrl, out, seen) {
      for (const p of PATTERNS) {
        p.re.lastIndex = 0;
        let m;
        let hits = 0;
        while ((m = p.re.exec(text)) !== null && hits < 3) {
          hits++;
          const raw = m[1] && p.id === "firebase_db_secret" ? m[1] : m[0];
          if (p.id === "supabase_jwt") {
            const payload = decodeJwt(raw);
            const role = payload && payload.role ? String(payload.role) : "";
            const key2 = "supabase:" + fileUrl + ":" + role;
            if (seen.has(key2)) continue;
            seen.add(key2);
            if (role === "service_role") {
              out.push(F2(
                "supabase_service",
                "critical",
                "secrets",
                ["\u0645\u0641\u062A\u0627\u062D Supabase \u0628\u062E\u062F\u0645\u0629 service_role", "\u0647\u0630\u0627 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u064A\u062A\u062C\u0627\u0648\u0632 \u0643\u0644 \u0642\u0648\u0627\u0639\u062F \u0627\u0644\u0623\u0645\u0627\u0646 \u0641\u064A \u0642\u0627\u0639\u062F\u0629 \u0627\u0644\u0628\u064A\u0627\u0646\u0627\u062A: \u0642\u0631\u0627\u0621\u0629 \u0648\u0643\u062A\u0627\u0628\u0629 \u0648\u062D\u0630\u0641 \u0643\u0644 \u0635\u0641."],
                ["Supabase service_role key", "This key bypasses every row-level security rule in the database: read, write and delete anything."],
                "\u0623\u0644\u063A\u0650 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0646 \u0644\u0648\u062D\u0629 Supabase \u0641\u0648\u0631\u064B\u0627\u060C \u0648\u0636\u0639 anon key \u0641\u0642\u0637 \u0641\u064A \u0627\u0644\u0645\u062A\u0635\u0641\u062D\u060C \u0648\u0627\u0628\u0646\u0650 \u0623\u064A \u0639\u0645\u0644\u064A\u0629 \u062D\u0633\u0627\u0633\u0629 \u0639\u0644\u0649 \u0627\u0644\u0633\u064A\u0631\u0641\u0631.",
                "Rotate the key in the Supabase dashboard now, ship only the anon key to the browser, and move sensitive work to the server.",
                mask2(raw) + " in " + fileUrl
              ));
            } else if (role === "anon") {
              out.push(F2(
                "supabase_anon",
                "info",
                "secrets",
                ["\u0645\u0641\u062A\u0627\u062D Supabase anon \u0639\u0627\u0645", "\u0647\u0630\u0627 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0635\u0645\u0645 \u0644\u0644\u0646\u0634\u0631 \u0641\u064A \u0627\u0644\u0645\u062A\u0635\u0641\u062D. \u0627\u0644\u0623\u0645\u0627\u0646 \u064A\u0639\u062A\u0645\u062F \u0643\u0644\u064A\u064B\u0627 \u0639\u0644\u0649 \u0633\u064A\u0627\u0633\u0627\u062A RLS \u0641\u064A \u0642\u0627\u0639\u062F\u0629 \u0627\u0644\u0628\u064A\u0627\u0646\u0627\u062A\u060C \u0641\u062A\u0623\u0643\u062F \u0623\u0646\u0647\u0627 \u0645\u0641\u0639\u0651\u0644\u0629 \u0639\u0644\u0649 \u0643\u0644 \u062C\u062F\u0648\u0644."],
                ["Public Supabase anon key", "This key is meant for the browser. Safety depends entirely on row-level security, so confirm RLS is on for every table."],
                "\u0631\u0627\u062C\u0639 \u0633\u064A\u0627\u0633\u0627\u062A RLS \u0639\u0644\u0649 \u0643\u0644 \u062C\u062F\u0648\u0644\u060C \u0648\u0641\u0639\u0651\u0644 RLS \u0627\u0641\u062A\u0631\u0627\u0636\u064A\u064B\u0627.",
                "Review RLS policies on every table and default RLS to on.",
                mask2(raw) + " in " + fileUrl
              ));
            }
            continue;
          }
          const key = p.id + ":" + raw.slice(0, 12) + ":" + fileUrl;
          if (seen.has(key)) continue;
          seen.add(key);
          const sev = p.sev === "check" ? "medium" : p.sev;
          const isPublic = sev === "info";
          out.push(F2(
            p.id,
            sev,
            "secrets",
            [(isPublic ? "\u0645\u0641\u062A\u0627\u062D \u0639\u0627\u0645: " : "\u0645\u0641\u062A\u0627\u062D \u0645\u0643\u0634\u0648\u0641: ") + p.name, p.what],
            [(isPublic ? "Public key: " : "Exposed key: ") + p.name, isPublic ? p.what : "A working credential for " + p.name + ". Anyone who opens this file has it, and it is enough to act on the account it belongs to."],
            isPublic ? "\u0642\u064A\u0651\u062F \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0628\u0627\u0644\u0646\u0637\u0627\u0642 \u0648\u0627\u0644\u062E\u062F\u0645\u0629 \u0627\u0644\u0645\u0637\u0644\u0648\u0628\u0629 \u0641\u0642\u0637 \u0641\u064A \u0644\u0648\u062D\u0629 \u0627\u0644\u0645\u0632\u0648\u0651\u062F." : "\u0623\u0644\u063A\u0650 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0646 \u0644\u0648\u062D\u0629 \u0627\u0644\u0645\u0632\u0648\u0651\u062F \u0627\u0644\u0622\u0646\u060C \u062B\u0645 \u0627\u0646\u0642\u0644 \u0623\u064A \u0627\u0633\u062A\u062F\u0639\u0627\u0621 \u064A\u062D\u062A\u0627\u062C\u0647 \u0625\u0644\u0649 \u0627\u0644\u0633\u064A\u0631\u0641\u0631. \u0644\u0627 \u062A\u0639\u062A\u0645\u062F \u0639\u0644\u0649 \u062D\u0630\u0641 \u0627\u0644\u0645\u0644\u0641 \u0648\u062D\u062F\u0647: \u0627\u0644\u0645\u0644\u0641 \u0645\u0648\u062C\u0648\u062F \u0641\u064A \u0646\u0633\u062E \u0627\u0644\u0643\u0627\u0634 \u0648\u0627\u0644\u0623\u0631\u0634\u064A\u0641.",
            isPublic ? "Restrict the key to this domain and the one API it needs in the provider console." : "Rotate the key in the provider console now, then move any call that needs it to the server. Deleting the file is not enough: cached and archived copies exist.",
            mask2(raw) + " in " + fileUrl
          ));
        }
      }
    }
    function scriptUrls2(html, base) {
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
        } catch (e) {
        }
      }
      return [...new Set(urls)];
    }
    module2.exports = { checkHeaders: checkHeaders2, checkCookies: checkCookies2, checkMixed: checkMixed2, detectLibs: detectLibs2, scanTextForSecrets: scanTextForSecrets2, scriptUrls: scriptUrls2, PATTERNS };
  }
});

// api/t2.js
var require_t2 = __commonJS({
  "api/t2.js"(exports2, module2) {
    "use strict";
    var { request: request2, fetchFollow: fetchFollow2, F: F2, mask: mask2 } = require_lib();
    var DOH = "https://cloudflare-dns.com/dns-query";
    var DOH2 = "https://dns.google/resolve";
    async function dnsQuery(name, type) {
      const url = DOH + "?name=" + encodeURIComponent(name) + "&type=" + type;
      let r = await request2(url, { headers: { accept: "application/dns-json" }, timeout: 5e3, maxBytes: 2e5 });
      let data = null;
      try {
        data = JSON.parse(r.body || "{}");
      } catch (e) {
        data = null;
      }
      if (!data || typeof data.Status !== "number") {
        const url2 = DOH2 + "?name=" + encodeURIComponent(name) + "&type=" + type;
        const r2 = await request2(url2, { timeout: 5e3, maxBytes: 2e5 });
        try {
          data = JSON.parse(r2.body || "{}");
        } catch (e) {
          data = null;
        }
      }
      if (!data) return { ok: false, answers: [] };
      const answers = (data.Answer || []).map((a) => String(a.data).replace(/^"|"$/g, "").replace(/"/g, ""));
      return { ok: data.Status === 0, status: data.Status, answers };
    }
    async function mailAuth(domain) {
      const out = [];
      const facts = {};
      const txt = await dnsQuery(domain, "TXT");
      const spf = (txt.answers || []).find((t) => /^v=spf1/i.test(t));
      if (!spf) {
        out.push(F2(
          "spf-missing",
          "high",
          "dns",
          ["\u0644\u0627 \u064A\u0648\u062C\u062F \u0633\u062C\u0644 SPF", "\u0623\u064A \u0634\u062E\u0635 \u064A\u0633\u062A\u0637\u064A\u0639 \u0625\u0631\u0633\u0627\u0644 \u0628\u0631\u064A\u062F \u064A\u062F\u0651\u0639\u064A \u0623\u0646\u0647 \u0645\u0646 " + domain + ". \u0627\u0644\u0645\u0633\u062A\u0642\u0628\u0650\u0644 \u0644\u0627 \u064A\u0645\u0644\u0643 \u0637\u0631\u064A\u0642\u0629 \u064A\u062A\u062D\u0642\u0642 \u0628\u0647\u0627 \u0623\u0646 \u0627\u0644\u0631\u0633\u0627\u0644\u0629 \u0645\u0646\u0643. \u0647\u0630\u0627 \u0645\u062F\u062E\u0644 \u0627\u0644\u062A\u0635\u064A\u0651\u062F \u0628\u0627\u0646\u062A\u062D\u0627\u0644 \u0627\u0633\u0645 \u0634\u0631\u0643\u062A\u0643."],
          ["No SPF record", "Anyone can send mail claiming to be from " + domain + ". Receivers have no way to check the message really came from you, which is how invoice and CEO fraud start."],
          "\u0623\u0636\u0641 \u0633\u062C\u0644 TXT: v=spf1 include:<\u0645\u0632\u0648\u0651\u062F \u0628\u0631\u064A\u062F\u0643> -all (\u0648\u0627\u062D\u0631\u0635 \u0623\u0644\u0627 \u064A\u0632\u064A\u062F \u0639\u0646 \u0639\u0634\u0631\u0629 \u0627\u0633\u062A\u0639\u0644\u0627\u0645\u0627\u062A DNS).",
          "Add a TXT record: v=spf1 include:<your mail provider> -all (keep it under ten DNS lookups)."
        ));
      } else {
        facts.spf = spf;
        if (/[?~]all\s*$/i.test(spf) || !/[-~?]all/i.test(spf)) {
          out.push(F2(
            "spf-soft",
            "medium",
            "dns",
            ["SPF \u0644\u0627 \u064A\u0631\u0641\u0636 \u0627\u0644\u0645\u0631\u0633\u0644 \u0627\u0644\u0645\u0646\u062A\u062D\u0644", '\u0627\u0644\u0633\u062C\u0644 \u064A\u0646\u062A\u0647\u064A \u0628\u0640 ~all \u0623\u0648 ?all\u060C \u0623\u064A "\u0639\u0644\u0651\u0645 \u0627\u0644\u0631\u0633\u0627\u0644\u0629" \u0628\u062F\u0644 "\u0627\u0631\u0641\u0636\u0647\u0627". \u0627\u0644\u062A\u0635\u064A\u0651\u062F \u064A\u0645\u0631 \u0625\u0644\u0649 \u0635\u0646\u062F\u0648\u0642 \u0627\u0644\u0648\u0627\u0631\u062F.'],
            ["SPF does not reject spoofed senders", "The record ends in ~all or ?all, which marks suspicious mail instead of rejecting it. Phishing still reaches the inbox."],
            "\u0623\u0646\u0647\u0650 \u0627\u0644\u0633\u062C\u0644 \u0628\u0640 -all \u0628\u0639\u062F \u0627\u0644\u062A\u0623\u0643\u062F \u0645\u0646 \u0643\u0644 \u0627\u0644\u0645\u0631\u0633\u0644\u064A\u0646 \u0627\u0644\u0634\u0631\u0639\u064A\u064A\u0646.",
            "End the record with -all once every legitimate sender is listed.",
            spf
          ));
        }
      }
      const dmarc = await dnsQuery("_dmarc." + domain, "TXT");
      const rec = (dmarc.answers || []).find((t) => /^v=DMARC1/i.test(t));
      if (!rec) {
        out.push(F2(
          "dmarc-missing",
          "high",
          "dns",
          ["\u0644\u0627 \u064A\u0648\u062C\u062F \u0633\u062C\u0644 DMARC", "\u0628\u062F\u0648\u0646 DMARC \u0644\u0627 \u062A\u0648\u062C\u062F \u0633\u064A\u0627\u0633\u0629 \u062A\u062E\u0628\u0631 Gmail \u0648 Outlook \u0628\u0645\u0627 \u064A\u0641\u0639\u0644\u0647 \u0628\u0631\u064A\u062F\u0643 \u0627\u0644\u0645\u0646\u062A\u062D\u0644\u060C \u0648\u0644\u0627 \u062A\u0642\u0631\u064A\u0631 \u064A\u062E\u0628\u0631\u0643 \u0623\u0646 \u0623\u062D\u062F\u064B\u0627 \u064A\u062D\u0627\u0648\u0644 \u0627\u0646\u062A\u062D\u0627\u0644 \u0646\u0637\u0627\u0642\u0643."],
          ["No DMARC record", "Without DMARC there is no policy telling Gmail and Outlook what to do with mail spoofing your domain, and no report telling you it is happening."],
          "\u0623\u0636\u0641 TXT \u0639\u0644\u0649 _dmarc: v=DMARC1; p=none; rua=mailto:dmarc@" + domain + " \u062B\u0645 \u0627\u0646\u062A\u0642\u0644 \u0625\u0644\u0649 p=quarantine \u0628\u0639\u062F \u0623\u0633\u0628\u0648\u0639\u064A\u0646 \u0645\u0646 \u0627\u0644\u0645\u0631\u0627\u0642\u0628\u0629.",
          "Add a TXT record on _dmarc: v=DMARC1; p=none; rua=mailto:dmarc@" + domain + ", then move to p=quarantine after two weeks of monitoring."
        ));
      } else {
        facts.dmarc = rec;
        const p = /p\s*=\s*([a-z]+)/i.exec(rec);
        if (p && p[1].toLowerCase() === "none") {
          out.push(F2(
            "dmarc-none",
            "medium",
            "dns",
            ["DMARC \u0641\u064A \u0648\u0636\u0639 \u0627\u0644\u0645\u0631\u0627\u0642\u0628\u0629 \u0641\u0642\u0637", "\u0627\u0644\u0633\u064A\u0627\u0633\u0629 p=none \u0644\u0627 \u062A\u0648\u0642\u0641 \u0634\u064A\u0626\u064B\u0627\u060C \u062A\u062C\u0645\u0639 \u062A\u0642\u0627\u0631\u064A\u0631 \u0641\u0642\u0637. \u0627\u0644\u0627\u0646\u062A\u062D\u0627\u0644 \u0645\u0627 \u0632\u0627\u0644 \u064A\u0635\u0644."],
            ["DMARC is monitor-only", "p=none blocks nothing, it only collects reports. Spoofed mail still lands."],
            "\u0628\u0639\u062F \u0645\u0631\u0627\u062C\u0639\u0629 \u0627\u0644\u062A\u0642\u0627\u0631\u064A\u0631\u060C \u0627\u0631\u0641\u0639 \u0627\u0644\u0633\u064A\u0627\u0633\u0629 \u0625\u0644\u0649 p=quarantine \u062B\u0645 p=reject.",
            "After reviewing the reports, raise the policy to p=quarantine then p=reject.",
            rec
          ));
        }
      }
      const selectors = ["default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim"];
      let dkimFound = null;
      for (const s of selectors) {
        const r = await dnsQuery(s + "._domainkey." + domain, "TXT");
        const hit = (r.answers || []).find((t) => /(v=DKIM1|k=rsa|p=[A-Za-z0-9+/]{20,})/i.test(t));
        if (hit) {
          dkimFound = s;
          break;
        }
      }
      facts.dkim = dkimFound;
      if (!dkimFound) {
        out.push(F2(
          "dkim-unknown",
          "info",
          "dns",
          ["\u0644\u0645 \u0623\u062C\u062F \u0633\u062C\u0644 DKIM \u0641\u064A \u0627\u0644\u0645\u062D\u062F\u062F\u0627\u062A \u0627\u0644\u0634\u0627\u0626\u0639\u0629", "\u0627\u0644\u0645\u062D\u062F\u062F (selector) \u0642\u062F \u064A\u0643\u0648\u0646 \u0628\u0627\u0633\u0645 \u0645\u062E\u0635\u0635 \u0645\u0646 \u0645\u0632\u0648\u0651\u062F\u0643\u060C \u0641\u063A\u064A\u0627\u0628\u0647 \u0647\u0646\u0627 \u0644\u0627 \u064A\u0639\u0646\u064A \u063A\u064A\u0627\u0628\u0647 \u0641\u0639\u0644\u064B\u0627."],
          ["No DKIM record under common selectors", "The selector may be a custom name from your mail provider, so its absence here does not prove it is missing."],
          "\u062A\u062D\u0642\u0642 \u0645\u0646 \u0644\u0648\u062D\u0629 \u0645\u0632\u0648\u0651\u062F \u0627\u0644\u0628\u0631\u064A\u062F\u060C \u0648\u062A\u0623\u0643\u062F \u0645\u0646 \u062A\u0641\u0639\u064A\u0644 DKIM \u0644\u0644\u0646\u0637\u0627\u0642.",
          "Check your mail provider console and make sure DKIM signing is on for the domain."
        ));
      }
      return { findings: out, facts };
    }
    var BACKUP_PATHS = ["/backup.zip", "/backup.sql", "/.env.bak", "/config.php.bak", "/wp-config.php.bak", "/db.sql"];
    async function backupFiles(origin, homeBody) {
      const out = [];
      const homeStart = (homeBody || "").replace(/\s+/g, " ").slice(0, 400);
      const found = [];
      for (const p of BACKUP_PATHS) {
        const r = await request2(origin + p, { timeout: 5e3, maxBytes: 6e4 });
        if (r.error || r.status !== 200) continue;
        const body = r.body || "";
        const ct = String(r.headers && r.headers["content-type"] || "");
        const looksHtml = /text\/html/i.test(ct) || /^<!doctype html/i.test(body.trim().slice(0, 60));
        const sameAsHome = homeStart && body.replace(/\s+/g, " ").slice(0, 400) === homeStart;
        if (looksHtml || sameAsHome) continue;
        found.push({ path: p, bytes: r.bytes || body.length, type: ct || "unknown" });
      }
      if (found.length) {
        out.push(F2(
          "backup-exposed",
          "critical",
          "files",
          ["\u0645\u0644\u0641\u0627\u062A \u0646\u0633\u062E \u0627\u062D\u062A\u064A\u0627\u0637\u064A \u0645\u062A\u0627\u062D\u0629 \u0644\u0644\u062A\u0646\u0632\u064A\u0644 (" + found.length + ")", "\u0646\u0633\u062E\u0629 \u0643\u0627\u0645\u0644\u0629 \u0645\u0646 \u0627\u0644\u0645\u0648\u0642\u0639 \u0623\u0648 \u0642\u0627\u0639\u062F\u0629 \u0627\u0644\u0628\u064A\u0627\u0646\u0627\u062A \u064A\u0633\u062A\u0637\u064A\u0639 \u0623\u064A \u0632\u0627\u0626\u0631 \u062A\u0646\u0632\u064A\u0644\u0647\u0627. \u0645\u0646 \u064A\u062D\u0635\u0644 \u0639\u0644\u064A\u0647\u0627 \u064A\u0631\u0649 \u0643\u0644 \u0634\u064A\u0621: \u0627\u0644\u0639\u0645\u0644\u0627\u0621\u060C \u0627\u0644\u0637\u0644\u0628\u0627\u062A\u060C \u0648\u0623\u062D\u064A\u0627\u0646\u064B\u0627 \u0643\u0644\u0645\u0627\u062A \u0627\u0644\u0645\u0631\u0648\u0631."],
          ["Backup files downloadable (" + found.length + ")", "A full copy of the site or database that any visitor can download. Whoever gets it sees everything: customers, orders, sometimes passwords."],
          "\u0627\u062D\u0630\u0641 \u0627\u0644\u0645\u0644\u0641 \u0645\u0646 \u0627\u0644\u0633\u064A\u0631\u0641\u0631 \u0627\u0644\u0622\u0646\u060C \u0648\u0623\u0644\u063A\u0650 \u0623\u064A \u0646\u0633\u062E\u0629 \u0627\u062D\u062A\u064A\u0627\u0637\u064A\u0629 \u0645\u0646 \u0627\u0644\u0648\u064A\u0628 (\u0627\u0644\u0646\u0633\u062E \u0645\u0643\u0627\u0646\u0647\u0627 \u0645\u062C\u0644\u062F \u062E\u0627\u0631\u062C \u062C\u0630\u0631 \u0627\u0644\u0645\u0648\u0642\u0639)\u060C \u0648\u0628\u062F\u0651\u0644 \u0643\u0644\u0645\u0627\u062A \u0627\u0644\u0645\u0631\u0648\u0631 \u0627\u0644\u062A\u064A \u0643\u0627\u0646\u062A \u062F\u0627\u062E\u0644 \u0627\u0644\u0645\u0644\u0641.",
          "Delete the file from the server now, keep backups outside the web root, and rotate every password that was inside it.",
          found.map((f) => f.path + " (" + Math.round(f.bytes / 1024) + " KB, " + f.type + ")").join(", ")
        ));
      }
      return { findings: out, facts: { found } };
    }
    function detectStack(html, headers) {
      const found = [];
      const h = headers || {};
      const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(html || "");
      if (gen) found.push({ raw: gen[1], from: "meta generator" });
      const server = h.server || "";
      if (server) found.push({ raw: server, from: "Server header" });
      if (h["x-powered-by"]) found.push({ raw: h["x-powered-by"], from: "X-Powered-By header" });
      if (h["x-aspnet-version"]) found.push({ raw: "ASP.NET " + h["x-aspnet-version"], from: "X-AspNet-Version header" });
      if (/wp-content\/|wp-includes\//i.test(html || "")) found.push({ raw: "WordPress (paths in markup)", from: "HTML paths" });
      if (/\/_next\/static\//i.test(html || "")) found.push({ raw: "Next.js", from: "HTML paths" });
      if (/cdn\.shopify\.com|Shopify\.theme/i.test(html || "")) found.push({ raw: "Shopify", from: "HTML paths" });
      if (/sites\/default\/files|Drupal\.settings/i.test(html || "")) found.push({ raw: "Drupal", from: "HTML paths" });
      return found;
    }
    var CPE_MAP = [
      { re: /wordpress\s*([\d.]+)/i, cpe: (v) => "cpe:2.3:a:wordpress:wordpress:" + v + ":*:*:*:*:*:*:*", label: "WordPress" },
      { re: /drupal\s*([\d.]+)/i, cpe: (v) => "cpe:2.3:a:drupal:drupal:" + v + ":*:*:*:*:*:*:*", label: "Drupal" },
      { re: /joomla!?\s*([\d.]+)/i, cpe: (v) => "cpe:2.3:a:joomla:joomla\\!:" + v + ":*:*:*:*:*:*:*", label: "Joomla" },
      { re: /nginx\/?([\d.]+)/i, cpe: (v) => "cpe:2.3:a:f5:nginx:" + v + ":*:*:*:*:*:*:*", label: "nginx" },
      { re: /apache\/?([\d.]+)/i, cpe: (v) => "cpe:2.3:a:apache:http_server:" + v + ":*:*:*:*:*:*:*", label: "Apache HTTP Server" },
      { re: /php\/?([\d.]+)/i, cpe: (v) => "cpe:2.3:a:php:php:" + v + ":*:*:*:*:*:*:*", label: "PHP" },
      { re: /jquery[\/ v-]*([\d.]+)/i, cpe: (v) => "cpe:2.3:a:jquery:jquery:" + v + ":*:*:*:*:*:*:*", label: "jQuery" },
      { re: /asp\.net\s*([\d.]+)/i, cpe: (v) => "cpe:2.3:a:microsoft:asp.net:" + v + ":*:*:*:*:*:*:*", label: "ASP.NET" }
    ];
    function cpeFor(found) {
      const out = [];
      const seen = /* @__PURE__ */ new Set();
      for (const f of found) {
        for (const m of CPE_MAP) {
          const hit = m.re.exec(f.raw);
          if (!hit) continue;
          const v = hit[1].replace(/\.$/, "");
          if (!/^\d+\.\d+/.test(v)) continue;
          const key = m.label + v;
          if (seen.has(key)) continue;
          seen.add(key);
          out.push({ label: m.label, version: v, cpe: m.cpe(v) });
        }
      }
      return out.slice(0, 3);
    }
    var NVD_CACHE = globalThis.__nvdCache = globalThis.__nvdCache || /* @__PURE__ */ new Map();
    async function nvdLookup(products) {
      const out = [];
      const facts = [];
      for (const p of products) {
        const key = p.cpe;
        let entry = NVD_CACHE.get(key);
        if (!entry || Date.now() - entry.at > 864e5) {
          const url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=" + encodeURIComponent(p.cpe) + "&resultsPerPage=20";
          const r = await request2(url, { timeout: 12e3, maxBytes: 9e5, headers: { accept: "application/json" } });
          let data = null;
          try {
            data = JSON.parse(r.body || "{}");
          } catch (e) {
          }
          const vulns = data && data.vulnerabilities ? data.vulnerabilities : null;
          if (!vulns) {
            entry = { at: Date.now(), failed: true, cves: [] };
          } else {
            const cves = vulns.map((v) => {
              const c = v.cve || {};
              const metrics = c.metrics || {};
              const m = metrics.cvssMetricV31 && metrics.cvssMetricV31[0] || metrics.cvssMetricV30 && metrics.cvssMetricV30[0] || metrics.cvssMetricV2 && metrics.cvssMetricV2[0] || null;
              const score = m && m.cvssData ? m.cvssData.baseScore : null;
              const sev = m && (m.cvssData.severity || m.baseSeverity) ? String(m.cvssData.severity || m.baseSeverity).toLowerCase() : null;
              const desc = (c.descriptions || []).find((d) => d.lang === "en");
              return { id: c.id, score, severity: sev, desc: desc ? desc.value : "", published: c.published };
            }).filter((c) => c.id);
            cves.sort((a, b) => (b.score || 0) - (a.score || 0));
            entry = { at: Date.now(), failed: false, cves };
          }
          NVD_CACHE.set(key, entry);
          await new Promise((res) => setTimeout(res, 1200));
        }
        facts.push({ product: p.label, version: p.version, checked: !entry.failed, count: entry.cves.length });
        if (entry.failed) continue;
        const serious = entry.cves.filter((c) => (c.score || 0) >= 7 || c.severity === "high" || c.severity === "critical");
        if (entry.cves.length) {
          const top = (serious.length ? serious : entry.cves).slice(0, 3);
          const sev = top.some((c) => (c.score || 0) >= 9) ? "critical" : top.length ? "high" : "medium";
          out.push(F2(
            "cve-" + p.label + "-" + p.version,
            sev,
            "stack",
            [p.label + " " + p.version + ": " + entry.cves.length + " \u062B\u063A\u0631\u0629 \u0645\u0639\u0631\u0648\u0641\u0629", "\u0642\u0627\u0639\u062F\u0629 NVD \u062A\u0633\u062C\u0644 " + entry.cves.length + " \u062B\u063A\u0631\u0629 \u062A\u0646\u0637\u0628\u0642 \u0639\u0644\u0649 \u0647\u0630\u0627 \u0627\u0644\u0625\u0635\u062F\u0627\u0631 \u0628\u0627\u0644\u0630\u0627\u062A. \u0623\u0639\u0644\u0627\u0647\u0627: " + top.map((c) => c.id + (c.score ? " (" + c.score + "/10)" : "")).join(", ") + "."],
            [p.label + " " + p.version + ": " + entry.cves.length + " known vulnerabilities", "The NVD database lists " + entry.cves.length + " CVEs that apply to this exact version. Highest: " + top.map((c) => c.id + (c.score ? " (" + c.score + "/10)" : "")).join(", ") + "."],
            "\u062D\u062F\u0651\u062B " + p.label + " \u0625\u0644\u0649 \u0622\u062E\u0631 \u0625\u0635\u062F\u0627\u0631 \u0645\u062F\u0639\u0648\u0645\u060C \u0648\u0623\u0639\u062F \u0627\u0644\u0627\u062E\u062A\u0628\u0627\u0631 \u0628\u0639\u062F \u0627\u0644\u062A\u062D\u062F\u064A\u062B. \u0625\u0646 \u0643\u0627\u0646 \u0627\u0644\u062A\u062D\u062F\u064A\u062B \u063A\u064A\u0631 \u0645\u0645\u0643\u0646\u060C \u0627\u0628\u062D\u062B \u0639\u0646 \u0628\u062F\u064A\u0644 \u0645\u062F\u0639\u0648\u0645.",
            "Update " + p.label + " to the latest supported release and re-test after the update. If it cannot be updated, plan a supported replacement.",
            top.map((c) => c.id).join(", ")
          ));
        }
      }
      return { findings: out, facts };
    }
    async function subdomains(domain) {
      const out = [];
      const url = "https://crt.sh/?q=" + encodeURIComponent("%." + domain) + "&output=json";
      const r = await request2(url, { timeout: 15e3, maxBytes: 3e6, headers: { accept: "application/json" } });
      let list = [];
      try {
        list = JSON.parse(r.body || "[]");
      } catch (e) {
        list = [];
      }
      if (!Array.isArray(list) || !list.length) {
        return { findings: out, facts: { available: false, subdomains: [] } };
      }
      const names = /* @__PURE__ */ new Set();
      for (const row of list) {
        const nv = String(row.name_value || row.common_name || "");
        nv.split(/\n/).forEach((n) => {
          const clean = n.trim().toLowerCase().replace(/^\*\./, "");
          if (clean && clean.endsWith(domain) && clean !== domain && /^[a-z0-9.-]+$/.test(clean)) names.add(clean);
        });
      }
      const subs = [...names].sort().slice(0, 12);
      const live = [];
      for (const s of subs) {
        const rr = await request2("https://" + s + "/", { method: "GET", readBody: false, timeout: 4e3 });
        if (!rr.error && rr.status && rr.status < 500) live.push({ host: s, status: rr.status });
      }
      if (live.length) {
        out.push(F2(
          "subdomains",
          "info",
          "surface",
          ["\u0646\u0637\u0627\u0642\u0627\u062A \u0641\u0631\u0639\u064A\u0629 \u0639\u0627\u0645\u0629 (" + live.length + " \u0645\u0646 " + subs.length + " \u0627\u0633\u062A\u062C\u0627\u0628)", "\u0633\u062C\u0644\u0627\u062A \u0627\u0644\u0634\u0641\u0627\u0641\u064A\u0629 \u0627\u0644\u0639\u0627\u0645\u0629 \u062A\u064F\u0638\u0647\u0631 \u0646\u0637\u0627\u0642\u0627\u062A \u0641\u0631\u0639\u064A\u0629 \u0644\u0645 \u062A\u0639\u062F \u0641\u064A \u0627\u0644\u0627\u0633\u062A\u062E\u062F\u0627\u0645 \u0623\u0648 \u0644\u0645 \u062A\u064F\u062D\u062F\u0651\u062B. \u0643\u0644 \u0646\u0637\u0627\u0642 \u062D\u064A \u0647\u0648 \u0645\u062F\u062E\u0644 \u0625\u0636\u0627\u0641\u064A \u064A\u062C\u0628 \u0623\u0646 \u064A\u062D\u0645\u0644 \u0646\u0641\u0633 \u0645\u0633\u062A\u0648\u0649 \u0627\u0644\u062D\u0645\u0627\u064A\u0629."],
          ["Public subdomains (" + live.length + " of " + subs.length + " responded)", "Public certificate logs show subdomains that may be forgotten or out of date. Every live one is another door that should carry the same protection."],
          "\u0631\u0627\u062C\u0639 \u0627\u0644\u0642\u0627\u0626\u0645\u0629\u060C \u0648\u0623\u063A\u0644\u0642 \u0645\u0627 \u0644\u0645 \u064A\u0639\u062F \u0645\u0633\u062A\u062E\u062F\u0645\u064B\u0627\u060C \u0648\u0648\u062D\u0651\u062F \u0627\u0644\u062A\u0631\u0648\u064A\u0633\u0627\u062A \u0648\u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0639\u0644\u0649 \u0627\u0644\u0628\u0627\u0642\u064A.",
          "Review the list, retire what is no longer used, and apply the same headers and certificate policy to the rest.",
          live.map((l) => l.host + " (" + l.status + ")").join(", ")
        ));
      }
      return { findings: out, facts: { available: true, subdomains: live } };
    }
    module2.exports = { mailAuth, backupFiles, detectStack, cpeFor, nvdLookup, subdomains, dnsQuery };
  }
});

// api/t3.js
var require_t3 = __commonJS({
  "api/t3.js"(exports2, module2) {
    "use strict";
    var { request: request2, fetchFollow: fetchFollow2, F: F2, mask: mask2 } = require_lib();
    var PATHS = ["/wp-login.php", "/wp-admin/", "/phpmyadmin/", "/server-status", "/admin", "/backup/", "/.well-known/security.txt", "/robots.txt", "/sitemap.xml"];
    var DEFAULT_PAGE_MARKERS = [
      { re: /It works!|Apache2 (?:Ubuntu|Debian) Default Page|Test Page for the Apache/i, label: "Apache default page" },
      { re: /Welcome to nginx/i, label: "nginx default page" },
      { re: /WordPress\s*&rsaquo;\s*Installation|WordPress › Installation/i, label: "WordPress setup screen" },
      { re: /IIS Windows Server|Internet Information Services/i, label: "IIS default page" },
      { re: /Congratulations! You have successfully installed/i, label: "application installer page" }
    ];
    function titleOf(html) {
      const m = /<title[^>]*>([^<]{0,120})/i.exec(html || "");
      return m ? m[1].trim() : "";
    }
    async function portBanner(host, port, secure) {
      const url = (secure ? "https://" : "http://") + host + ":" + port + "/";
      const r = await request2(url, { readBody: false, timeout: 4e3 });
      if (r.error) return { port, open: false };
      return { port, open: true, status: r.status, server: r.headers && r.headers.server || null, powered: r.headers && r.headers["x-powered-by"] || null };
    }
    async function tier3(origin, host, homeBody) {
      const findings = [];
      const facts = { paths: [], ports: [], options: null, login: null, defaultPages: [] };
      for (const p of [{ port: 80, secure: false }, { port: 8080, secure: false }, { port: 8443, secure: true }]) {
        const b = await portBanner(host, p.port, p.secure);
        facts.ports.push(b);
        if (b.open && (b.server || b.powered)) {
          findings.push(F2(
            "banner-" + p.port,
            "low",
            "banners",
            ["\u062E\u062F\u0645\u0629 \u062A\u0639\u0645\u0644 \u0639\u0644\u0649 \u0627\u0644\u0645\u0646\u0641\u0630 " + p.port + " \u0648\u062A\u0639\u0644\u0646 \u0646\u0641\u0633\u0647\u0627", "\u0627\u0644\u0645\u0646\u0641\u0630 " + p.port + " \u064A\u0633\u062A\u062C\u064A\u0628 \u0648\u064A\u0643\u0634\u0641: " + [b.server, b.powered].filter(Boolean).join(" / ") + ". \u0643\u0644 \u0645\u0646\u0641\u0630 \u0645\u0641\u062A\u0648\u062D \u064A\u062C\u0628 \u0623\u0646 \u064A\u0643\u0648\u0646 \u0645\u0642\u0635\u0648\u062F\u064B\u0627 \u0648\u0645\u062D\u0645\u064A\u064B\u0627."],
            ["Service listening on port " + p.port + " and identifying itself", "Port " + p.port + " answers and reveals: " + [b.server, b.powered].filter(Boolean).join(" / ") + ". Every open port should be intentional and protected."],
            "\u0623\u063A\u0644\u0642 \u0627\u0644\u0645\u0646\u0641\u0630 \u0625\u0646 \u0644\u0645 \u064A\u0643\u0646 \u0645\u0633\u062A\u062E\u062F\u0645\u064B\u0627\u060C \u0623\u0648 \u0636\u0639\u0647 \u062E\u0644\u0641 \u0645\u0635\u0627\u062F\u0642\u0629\u060C \u0648\u0623\u062E\u0641\u0650 \u062A\u0631\u0648\u064A\u0633\u0627\u062A \u0627\u0644\u0625\u0635\u062F\u0627\u0631.",
            "Close the port if it is not used, put authentication in front of it, and hide version headers.",
            [b.server, b.powered].filter(Boolean).join(" / ")
          ));
        }
      }
      let loginCandidate = null;
      for (const p of PATHS) {
        const r = await request2(origin + p, { timeout: 5e3, maxBytes: 12e4 });
        const status = r.error ? 0 : r.status;
        const title = status === 200 ? titleOf(r.body) : "";
        facts.paths.push({ path: p, status, title });
        if (status === 200 && !r.error) {
          const body = r.body || "";
          for (const d of DEFAULT_PAGE_MARKERS) {
            if (d.re.test(body)) facts.defaultPages.push({ path: p, label: d.label });
          }
          if (["/wp-login.php", "/wp-admin/", "/phpmyadmin/", "/admin", "/server-status", "/backup/"].includes(p)) {
            if (!loginCandidate) loginCandidate = p;
          }
        }
      }
      const exposed = facts.paths.filter((p) => p.status === 200 && ["/wp-login.php", "/wp-admin/", "/phpmyadmin/", "/admin", "/server-status", "/backup/"].includes(p.path));
      if (exposed.length) {
        findings.push(F2(
          "admin-exposed",
          "high",
          "surface",
          ["\u0645\u0633\u0627\u0631\u0627\u062A \u0625\u062F\u0627\u0631\u0629 \u0645\u0641\u062A\u0648\u062D\u0629 \u0644\u0644\u0639\u0627\u0645\u0629 (" + exposed.length + ")", "\u0647\u0630\u0647 \u0627\u0644\u0645\u0633\u0627\u0631\u0627\u062A \u062A\u0633\u062A\u062C\u064A\u0628 \u0644\u0623\u064A \u0632\u0627\u0626\u0631: " + exposed.map((e) => e.path).join(", ") + ". \u0643\u0644 \u0648\u0627\u062D\u062F \u0645\u0646\u0647\u0627 \u0628\u0627\u0628 \u0644\u062A\u062C\u0631\u0628\u0629 \u0643\u0644\u0645\u0627\u062A \u0645\u0631\u0648\u0631\u060C \u0648/\u0623\u0648 \u0643\u0634\u0641 \u062D\u0627\u0644\u0629 \u0627\u0644\u0633\u064A\u0631\u0641\u0631."],
          ["Admin surfaces open to the public (" + exposed.length + ")", "These paths answer any visitor: " + exposed.map((e) => e.path).join(", ") + ". Each one is a door for password guessing, or leaks server state."],
          "\u0642\u064A\u0651\u062F \u0647\u0630\u0647 \u0627\u0644\u0645\u0633\u0627\u0631\u0627\u062A \u0628\u0639\u0646\u0648\u0627\u0646 IP \u0623\u0648 \u0634\u0647\u0627\u062F\u0629 \u0639\u0645\u064A\u0644 \u0623\u0648 \u062D\u0645\u0627\u064A\u0629 \u0639\u0644\u0649 \u0645\u0633\u062A\u0648\u0649 \u0627\u0644\u0640 VPN\u060C \u0648\u0627\u062D\u0630\u0641 \u0645\u0627 \u0644\u0627 \u062A\u0633\u062A\u062E\u062F\u0645\u0647.",
          "Restrict these paths by IP, client certificate or VPN-level protection, and remove the ones you do not use.",
          exposed.map((e) => e.path + " \u2192 " + e.status).join(", ")
        ));
      }
      const robots = facts.paths.find((p) => p.path === "/robots.txt");
      const secTxt = facts.paths.find((p) => p.path === "/.well-known/security.txt");
      if (secTxt && secTxt.status !== 200) {
        findings.push(F2(
          "security-txt-missing",
          "info",
          "surface",
          ["\u0644\u0627 \u064A\u0648\u062C\u062F security.txt", "\u0644\u0627 \u062A\u0648\u062C\u062F \u0635\u0641\u062D\u0629 \u062A\u062E\u0628\u0631 \u0627\u0644\u0628\u0627\u062D\u062B \u0627\u0644\u0623\u0645\u0646\u064A \u0643\u064A\u0641 \u064A\u0628\u0644\u063A\u0643 \u0639\u0646 \u062B\u063A\u0631\u0629 \u0628\u0634\u0643\u0644 \u062E\u0627\u0635."],
          ["No security.txt", "Nothing tells a security researcher how to report a vulnerability to you privately."],
          "\u0623\u0636\u0641 /.well-known/security.txt \u0641\u064A\u0647 Contact \u0648 Expires.",
          "Add /.well-known/security.txt with Contact and Expires fields."
        ));
      }
      if (facts.defaultPages.length) {
        findings.push(F2(
          "default-page",
          "medium",
          "surface",
          ["\u0635\u0641\u062D\u0629 \u0627\u0641\u062A\u0631\u0627\u0636\u064A\u0629 \u0645\u062A\u0631\u0648\u0643\u0629", "\u0627\u0644\u0635\u0641\u062D\u0629 \u0627\u0644\u0627\u0641\u062A\u0631\u0627\u0636\u064A\u0629 \u0644\u0644\u0633\u064A\u0631\u0641\u0631 \u0623\u0648 \u0627\u0644\u062A\u0637\u0628\u064A\u0642 \u0645\u0627 \u0632\u0627\u0644\u062A \u0645\u0646\u0634\u0648\u0631\u0629: " + facts.defaultPages.map((d) => d.path + " (" + d.label + ")").join(", ") + ". \u0647\u0630\u0647 \u0627\u0644\u0635\u0641\u062D\u0627\u062A \u062A\u0643\u0634\u0641 \u0627\u0644\u062A\u0642\u0646\u064A\u0629 \u0648\u0627\u0644\u0625\u0635\u062F\u0627\u0631."],
          ["Default page left in place", "A server or installer default page is still published: " + facts.defaultPages.map((d) => d.path + " (" + d.label + ")").join(", ") + ". These pages leak the technology and version."],
          "\u0627\u062D\u0630\u0641 \u0627\u0644\u0635\u0641\u062D\u0629 \u0627\u0644\u0627\u0641\u062A\u0631\u0627\u0636\u064A\u0629 \u0623\u0648 \u0627\u0633\u062A\u0628\u062F\u0644\u0647\u0627 \u0628\u0645\u062D\u062A\u0648\u0649 \u0627\u0644\u0645\u0648\u0642\u0639 \u0627\u0644\u062D\u0642\u064A\u0642\u064A.",
          "Delete the default page or replace it with real site content."
        ));
      }
      const opt = await request2(origin + "/", { method: "OPTIONS", timeout: 5e3, maxBytes: 2e4 });
      const allow = opt.headers && (opt.headers.allow || opt.headers["access-control-allow-methods"]);
      facts.options = { status: opt.error ? 0 : opt.status, allow: allow || null };
      if (allow) {
        const verbs = String(allow).toUpperCase();
        const risky = ["PUT", "DELETE", "TRACE", "PATCH", "CONNECT"].filter((v) => new RegExp("\\b" + v + "\\b").test(verbs));
        if (risky.length) {
          findings.push(F2(
            "options-verbs",
            "high",
            "surface",
            ["\u0637\u0631\u0642 \u0643\u062A\u0627\u0628\u0629 \u0645\u0639\u0644\u0646\u0629 \u0639\u0628\u0631 OPTIONS", "\u0627\u0644\u0645\u0648\u0642\u0639 \u064A\u0639\u0644\u0646 \u0623\u0646\u0647 \u064A\u0642\u0628\u0644: " + risky.join(", ") + ". \u0627\u0644\u0637\u0631\u0642 \u0627\u0644\u062A\u064A \u062A\u0639\u062F\u0651\u0644 \u0623\u0648 \u062A\u062D\u0630\u0641 \u064A\u062C\u0628 \u0623\u0644\u0627 \u062A\u0643\u0648\u0646 \u0645\u062A\u0627\u062D\u0629 \u0639\u0644\u0649 \u0648\u0627\u062C\u0647\u0629 \u0639\u0627\u0645\u0629."],
            ["Write methods advertised by OPTIONS", "The site advertises that it accepts: " + risky.join(", ") + ". Methods that change or delete data should not be available on a public surface."],
            "\u0623\u063A\u0644\u0642 PUT \u0648 DELETE \u0648 TRACE \u0639\u0644\u0649 \u0627\u0644\u0637\u0628\u0642\u0629 \u0627\u0644\u0639\u0627\u0645\u0629 (\u0627\u0644\u0640 reverse proxy \u0623\u0648 \u0625\u0639\u062F\u0627\u062F \u0627\u0644\u0633\u064A\u0631\u0641\u0631)\u060C \u0648\u0627\u062A\u0631\u0643 GET \u0648 HEAD \u0648 POST \u0641\u0642\u0637 \u0639\u0646\u062F \u0627\u0644\u062D\u0627\u062C\u0629.",
            "Disable PUT, DELETE and TRACE at the public layer (reverse proxy or server config) and leave only GET, HEAD and POST where needed.",
            String(allow)
          ));
        }
      }
      if (loginCandidate) {
        const loginUrl = origin + loginCandidate;
        const first = await request2(loginUrl, { timeout: 5e3, maxBytes: 12e4 });
        const cookies = first.setCookie || [];
        const hasForm = /<form[\s\S]{0,4000}?(password|passwd|pwd)/i.test(first.body || "");
        const attempts = [{ status: first.status, allow: first.headers && first.headers["retry-after"] }];
        let throttled = false;
        for (let i = 0; i < 2; i++) {
          await new Promise((r) => setTimeout(r, 1400));
          const rr = await request2(loginUrl, { timeout: 5e3, maxBytes: 6e4 });
          attempts.push({ status: rr.error ? 0 : rr.status, retryAfter: rr.headers && rr.headers["retry-after"] });
          if (rr.status === 429 || rr.headers && rr.headers["retry-after"]) {
            throttled = true;
            break;
          }
        }
        facts.login = { path: loginCandidate, hasForm, attempts, cookies: cookies.length };
        if (hasForm && !throttled) {
          findings.push(F2(
            "login-nolimit",
            "medium",
            "login",
            ["\u0644\u0627 \u062D\u062F \u0648\u0627\u0636\u062D \u0644\u0645\u062D\u0627\u0648\u0644\u0627\u062A \u0627\u0644\u062F\u062E\u0648\u0644", "\u062B\u0644\u0627\u062B \u0632\u064A\u0627\u0631\u0627\u062A \u0645\u062A\u062A\u0627\u0644\u064A\u0629 \u0644\u0635\u0641\u062D\u0629 \u0627\u0644\u062F\u062E\u0648\u0644 \u0644\u0645 \u062A\u064F\u0642\u0627\u0628\u0644 \u0628\u0640 429 \u0623\u0648 Retry-After. \u0647\u0630\u0627 \u064A\u0642\u064A\u0633 \u0627\u0644\u062D\u0645\u0627\u064A\u0629 \u0627\u0644\u0638\u0627\u0647\u0631\u0629 \u0639\u0644\u0649 \u0627\u0644\u0635\u0641\u062D\u0629 \u0641\u0642\u0637\u060C \u0648\u0642\u062F \u064A\u0643\u0648\u0646 \u0627\u0644\u062A\u0642\u064A\u064A\u062F \u0645\u0648\u062C\u0648\u062F\u064B\u0627 \u062F\u0627\u062E\u0644 \u0645\u0646\u0637\u0642 \u062A\u0633\u062C\u064A\u0644 \u0627\u0644\u062F\u062E\u0648\u0644."],
            ["No visible limit on login attempts", "Three spaced visits to the login page were not answered with 429 or Retry-After. This measures page-level protection only; throttling may still exist inside the login logic."],
            "\u0623\u0636\u0641 \u062A\u0642\u064A\u064A\u062F\u064B\u0627 \u0639\u0644\u0649 \u0645\u0633\u062A\u0648\u0649 \u0627\u0644\u0635\u0641\u062D\u0629 (429 \u0645\u0639 Retry-After) \u0641\u0648\u0642 \u062A\u0642\u064A\u064A\u062F \u0627\u0644\u0645\u062D\u0627\u0648\u0644\u0627\u062A \u062F\u0627\u062E\u0644 \u0645\u0646\u0637\u0642 \u0627\u0644\u062F\u062E\u0648\u0644\u060C \u0648\u0627\u0639\u0631\u0636 CAPTCHA \u0628\u0639\u062F \u0639\u062F\u062F \u0645\u062D\u0627\u0648\u0644\u0627\u062A \u0641\u0627\u0634\u0644\u0629.",
            "Add page-level throttling (429 with Retry-After) on top of per-account attempt limits, and require a CAPTCHA after repeated failures.",
            attempts.map((a) => a.status).join(" \u2192 ")
          ));
        }
        if (cookies.length) {
          const flagged = cookies.every((c) => /;\s*secure/i.test(c) && /;\s*httponly/i.test(c));
          if (!flagged) {
            findings.push(F2(
              "login-cookie",
              "medium",
              "login",
              ["\u0643\u0648\u0643\u064A \u0635\u0641\u062D\u0629 \u0627\u0644\u062F\u062E\u0648\u0644 \u0646\u0627\u0642\u0635 \u0627\u0644\u062D\u0645\u0627\u064A\u0629", "\u0627\u0644\u0643\u0648\u0643\u064A \u0627\u0644\u0630\u064A \u062A\u0636\u0628\u0637\u0647 \u0635\u0641\u062D\u0629 \u0627\u0644\u062F\u062E\u0648\u0644 \u0644\u0627 \u064A\u062D\u0645\u0644 Secure \u0648 HttpOnly \u0645\u0639\u064B\u0627\u060C \u0641\u064A\u0645\u0643\u0646 \u0642\u0631\u0627\u0621\u062A\u0647 \u0645\u0646 \u0633\u0643\u0631\u0628\u062A \u0623\u0648 \u0625\u0631\u0633\u0627\u0644\u0647 \u0639\u0628\u0631 HTTP."],
              ["Login page cookie is under-protected", "The cookie set by the login page lacks Secure and HttpOnly, so a script can read it or it can travel over plain HTTP."],
              "\u0627\u0636\u0628\u0637 Secure \u0648 HttpOnly \u0648 SameSite=Lax \u0639\u0644\u0649 \u0643\u0644 \u0643\u0648\u0643\u064A \u062C\u0644\u0633\u0629.",
              "Set Secure, HttpOnly and SameSite=Lax on every session cookie."
            ));
          }
        }
      }
      return { findings, facts };
    }
    module2.exports = { tier3, PATHS };
  }
});

// api/app.js
var crypto = require("crypto");
var { request, fetchFollow, tlsInfo, F, hostOf, mask, WEIGHTS, CAPS, MAX_JS_FILES, MAX_JS_BYTES } = require_lib();
var { checkHeaders, checkCookies, checkMixed, detectLibs, scanTextForSecrets, scriptUrls } = require_t1();
var t2 = require_t2();
var t3 = require_t3();
var SECRET = process.env.SCANNER_SECRET || "f3a91c7d2b84e6f05a1d9c3b7e2f8a46";
var BUDGET = 9e3;
var RL = globalThis.__rl = globalThis.__rl || { ips: /* @__PURE__ */ new Map(), hourStart: Date.now(), hourCount: 0 };
function ipOf(req) {
  const xf = req.headers["x-forwarded-for"];
  if (xf) return String(xf).split(",")[0].trim();
  return req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : "unknown";
}
function rateLimit(ip) {
  const now = Date.now();
  if (now - RL.hourStart > 36e5) {
    RL.hourStart = now;
    RL.hourCount = 0;
  }
  if (RL.hourCount >= 60) return { ok: false, reason: "global", retry: Math.ceil((RL.hourStart + 36e5 - now) / 1e3) };
  const last = RL.ips.get(ip) || 0;
  if (now - last < 2e4) return { ok: false, reason: "ip", retry: Math.ceil((2e4 - (now - last)) / 1e3) };
  RL.ips.set(ip, now);
  RL.hourCount++;
  return { ok: true };
}
function tokenFor(host) {
  return crypto.createHmac("sha256", SECRET).update("secscan:" + host).digest("hex").slice(0, 32);
}
function proofValid(host, proof) {
  if (!proof || typeof proof !== "string") return false;
  const want = tokenFor(host);
  const a = Buffer.from(String(proof));
  const b = Buffer.from(want);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
async function verifyOwnership(host) {
  const want = tokenFor(host);
  const dns = await t2.dnsQuery("_secscan-verify." + host, "TXT");
  if ((dns.answers || []).some((a) => a.includes(want))) {
    return { verified: true, method: "dns", token: want };
  }
  const r = await request("https://" + host + "/.well-known/secscan-verify.txt", { timeout: 6e3, maxBytes: 4e3 });
  if (!r.error && r.status === 200 && String(r.body || "").includes(want)) {
    return { verified: true, method: "file", token: want };
  }
  return { verified: false, token: want, dnsChecked: !!(dns && dns.ok), fileStatus: r.error ? 0 : r.status };
}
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
  findings.forEach((f) => {
    if (c[f.sev] !== void 0) c[f.sev]++;
  });
  return c;
}
function strip(findings, tier) {
  return findings.map((f) => ({ id: f.id, sev: f.sev, area: f.area, tier }));
}
async function runTier1(host, origin) {
  const started = Date.now();
  const findings = [];
  const facts = { tls: null, page: null, scripts: [], files: [], requests: 0 };
  const t = await tlsInfo(host);
  facts.tls = t;
  if (!t.ok) {
    findings.push(F(
      "tls-fail",
      "critical",
      "tls",
      ["\u062A\u0639\u0630\u0651\u0631 \u0625\u0646\u0634\u0627\u0621 \u0627\u062A\u0635\u0627\u0644 TLS \u0633\u0644\u064A\u0645", "\u0644\u0645 \u064A\u0643\u062A\u0645\u0644 \u0627\u0644\u0627\u062A\u0635\u0627\u0644 \u0627\u0644\u0622\u0645\u0646 \u0628\u0627\u0644\u0646\u0637\u0627\u0642: " + (t.error || "\u0633\u0628\u0628 \u063A\u064A\u0631 \u0645\u0639\u0631\u0648\u0641") + ". \u0627\u0644\u0632\u0627\u0626\u0631 \u064A\u0631\u0649 \u062A\u062D\u0630\u064A\u0631\u064B\u0627 \u0623\u0648 \u0644\u0627 \u064A\u0635\u0644 \u0623\u0635\u0644\u064B\u0627."],
      ["No working TLS connection", "The secure connection to the domain did not complete: " + (t.error || "unknown reason") + ". The visitor sees a warning or cannot connect at all."],
      "\u062A\u062D\u0642\u0642 \u0645\u0646 \u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0648\u062A\u0648\u0627\u0631\u064A\u062E\u0647\u0627 \u0648\u0627\u0633\u0645 \u0627\u0644\u0646\u0637\u0627\u0642\u060C \u0648\u0645\u0646 \u0623\u0646 \u0627\u0644\u0645\u0646\u0641\u0630 443 \u064A\u0633\u062A\u062C\u064A\u0628.",
      "Check the certificate, its dates and hostname, and that port 443 answers."
    ));
  } else {
    if (t.authorized === false) {
      findings.push(F(
        "tls-invalid",
        "critical",
        "tls",
        ["\u0634\u0647\u0627\u062F\u0629 \u063A\u064A\u0631 \u0645\u0648\u062B\u0648\u0642\u0629", "\u0627\u0644\u0645\u062A\u0635\u0641\u062D \u0644\u0627 \u064A\u062B\u0642 \u0628\u0647\u0630\u0647 \u0627\u0644\u0634\u0647\u0627\u062F\u0629 (" + (t.authError || "\u0633\u0628\u0628 \u063A\u064A\u0631 \u0645\u0639\u0631\u0648\u0641") + "). \u0643\u0644 \u0632\u0627\u0626\u0631 \u064A\u0631\u0649 \u0635\u0641\u062D\u0629 \u062A\u062D\u0630\u064A\u0631 \u062D\u0645\u0631\u0627\u0621 \u0642\u0628\u0644 \u0623\u0646 \u064A\u0635\u0644 \u0625\u0644\u0649 \u0645\u0648\u0642\u0639\u0643."],
        ["Certificate is not trusted", "The browser does not trust this certificate (" + (t.authError || "unknown reason") + "). Every visitor meets a red warning page before reaching the site."],
        "\u0623\u0639\u062F \u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0645\u0646 \u062C\u0647\u0629 \u0645\u0648\u062B\u0648\u0642\u0629\u060C \u0648\u062A\u0623\u0643\u062F \u0623\u0646 \u0627\u0633\u0645 \u0627\u0644\u0646\u0637\u0627\u0642 \u062F\u0627\u062E\u0644 \u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0648\u0623\u0646 \u0633\u0644\u0633\u0644\u0629 \u0627\u0644\u0648\u0633\u064A\u0637\u0629 \u0643\u0627\u0645\u0644\u0629.",
        "Reissue the certificate from a trusted authority, make sure the hostname is inside it, and serve the full intermediate chain.",
        t.authError || ""
      ));
    }
    if (typeof t.daysLeft === "number" && t.daysLeft < 0) {
      findings.push(F(
        "tls-expired",
        "critical",
        "tls",
        ["\u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0645\u0646\u062A\u0647\u064A\u0629", "\u0627\u0646\u062A\u0647\u062A \u0635\u0644\u0627\u062D\u064A\u0629 \u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0645\u0646\u0630 " + Math.abs(t.daysLeft) + " \u064A\u0648\u0645."],
        ["Certificate expired", "The certificate expired " + Math.abs(t.daysLeft) + " days ago."],
        "\u062C\u062F\u0651\u062F \u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0627\u0644\u0622\u0646\u060C \u0648\u0641\u0639\u0651\u0644 \u0627\u0644\u062A\u062C\u062F\u064A\u062F \u0627\u0644\u062A\u0644\u0642\u0627\u0626\u064A.",
        "Renew now and turn on automatic renewal.",
        t.validTo || ""
      ));
    } else if (typeof t.daysLeft === "number" && t.daysLeft < 15) {
      findings.push(F(
        "tls-expiring",
        "medium",
        "tls",
        ["\u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u062A\u0646\u062A\u0647\u064A \u0642\u0631\u064A\u0628\u064B\u0627", "\u0628\u0627\u0642\u064D " + t.daysLeft + " \u064A\u0648\u0645 \u0639\u0644\u0649 \u0627\u0646\u062A\u0647\u0627\u0621 \u0627\u0644\u0634\u0647\u0627\u062F\u0629. \u0625\u0646 \u0644\u0645 \u064A\u062A\u062C\u062F\u062F \u062A\u0644\u0642\u0627\u0626\u064A\u064B\u0627 \u0633\u064A\u062A\u0648\u0642\u0641 \u0627\u0644\u0645\u0648\u0642\u0639 \u0644\u0644\u0632\u0648\u0627\u0631."],
        ["Certificate expires soon", t.daysLeft + " days left. Without automatic renewal the site breaks for visitors."],
        "\u0641\u0639\u0651\u0644 \u0627\u0644\u062A\u062C\u062F\u064A\u062F \u0627\u0644\u062A\u0644\u0642\u0627\u0626\u064A \u0623\u0648 \u062C\u062F\u0651\u062F \u064A\u062F\u0648\u064A\u064B\u0627 \u0642\u0628\u0644 \u0627\u0644\u0627\u0646\u062A\u0647\u0627\u0621.",
        "Enable automatic renewal or renew manually before it expires.",
        t.validTo || ""
      ));
    }
    if (t.protocol && /TLSv1(\.[01])?$/.test(t.protocol)) {
      findings.push(F(
        "tls-version",
        "high",
        "tls",
        ["\u0625\u0635\u062F\u0627\u0631 TLS \u0642\u062F\u064A\u0645 (" + t.protocol + ")", "TLS 1.0 \u0648 1.1 \u0645\u0643\u0633\u0648\u0631\u0627\u0646 \u0639\u0645\u0644\u064A\u064B\u0627 \u0648\u0645\u0633\u0645\u0648\u062D\u0627\u0646 \u0641\u0642\u0637 \u0644\u0623\u062C\u0647\u0632\u0629 \u0642\u062F\u064A\u0645\u0629 \u062C\u062F\u064B\u0627."],
        ["Old TLS version (" + t.protocol + ")", "TLS 1.0 and 1.1 are broken in practice and only kept for very old devices."],
        "\u0627\u0642\u0635\u0631 \u0627\u0644\u062F\u0639\u0645 \u0639\u0644\u0649 TLS 1.2 \u0648 1.3 \u0641\u0642\u0637 \u0641\u064A \u0625\u0639\u062F\u0627\u062F \u0627\u0644\u0633\u064A\u0631\u0641\u0631.",
        "Allow only TLS 1.2 and 1.3 in the server configuration.",
        t.protocol
      ));
    }
    const weakCipher = /RC4|3DES|DES_|EXPORT|NULL|_CBC_SHA(?!\d)|_CBC_SHA$/i.test(t.cipher || "");
    if (weakCipher) {
      findings.push(F(
        "tls-cipher",
        "high",
        "tls",
        ["\u062E\u0648\u0627\u0631\u0632\u0645\u064A\u0629 \u062A\u0634\u0641\u064A\u0631 \u0636\u0639\u064A\u0641\u0629 (" + t.cipher + ")", "\u0647\u0630\u0647 \u0627\u0644\u062E\u0648\u0627\u0631\u0632\u0645\u064A\u0629 \u0642\u062F\u064A\u0645\u0629 \u0648\u0642\u0627\u0628\u0644\u0629 \u0644\u0644\u0643\u0633\u0631 \u0623\u0648 \u0644\u0644\u0647\u062C\u0648\u0645 \u0639\u0644\u0649 \u0637\u0631\u064A\u0642\u0629 \u0627\u0644\u062A\u0634\u0641\u064A\u0631."],
        ["Weak cipher (" + t.cipher + ")", "This cipher suite is old and open to known attacks."],
        "\u0627\u062D\u0630\u0641 \u0627\u0644\u062E\u0648\u0627\u0631\u0632\u0645\u064A\u0627\u062A \u0627\u0644\u0636\u0639\u064A\u0641\u0629 \u0645\u0646 \u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u0633\u064A\u0631\u0641\u0631\u060C \u0648\u0627\u062A\u0631\u0643 GCM \u0648 CHACHA20 \u0641\u0642\u0637.",
        "Remove weak suites from the server list and keep GCM and CHACHA20 only.",
        t.cipher
      ));
    }
  }
  const plain = await request("http://" + host + "/", { readBody: false, timeout: 5e3 });
  facts.requests++;
  if (!plain.error && plain.status === 200) {
    findings.push(F(
      "no-https-redirect",
      "high",
      "tls",
      ["\u0627\u0644\u0645\u0648\u0642\u0639 \u064A\u0639\u0645\u0644 \u0628\u062F\u0648\u0646 \u062A\u0634\u0641\u064A\u0631", "http://" + host + " \u064A\u0631\u062F \u0628\u0635\u0641\u062D\u0629 \u0643\u0627\u0645\u0644\u0629 \u062F\u0648\u0646 \u062A\u062D\u0648\u064A\u0644 \u0625\u0644\u0649 HTTPS. \u0623\u0648\u0644 \u0632\u064A\u0627\u0631\u0629 \u0645\u0646 \u0634\u0628\u0643\u0629 \u0639\u0627\u0645\u0629 \u062A\u064F\u0642\u0631\u0623 \u0643\u0645\u0627 \u0647\u064A."],
      ["Site answers over plain HTTP", "http://" + host + " returns a full page instead of redirecting to HTTPS. The first visit on a public network is readable by anyone."],
      "\u062D\u0648\u0651\u0644 \u0643\u0644 \u0637\u0644\u0628\u0627\u062A HTTP \u0625\u0644\u0649 HTTPS \u0628\u062D\u0627\u0644\u0629 301\u060C \u0648\u0623\u0636\u0641 HSTS.",
      "Redirect all HTTP requests to HTTPS with a 301, and add HSTS."
    ));
  }
  const page = await fetchFollow(origin + "/", { maxBytes: 12e5, timeout: 8e3 });
  facts.requests++;
  if (page.error) {
    findings.push(F(
      "page-fail",
      "high",
      "tls",
      ["\u062A\u0639\u0630\u0651\u0631 \u062A\u062D\u0645\u064A\u0644 \u0627\u0644\u0635\u0641\u062D\u0629", "\u0627\u0644\u0637\u0644\u0628 \u0627\u0644\u0639\u0627\u062F\u064A \u0644\u0644\u0635\u0641\u062D\u0629 \u0641\u0634\u0644: " + page.error + "."],
      ["Page could not be loaded", "An ordinary request for the page failed: " + page.error + "."],
      "\u062A\u062D\u0642\u0642 \u0645\u0646 \u0623\u0646 \u0627\u0644\u0645\u0648\u0642\u0639 \u064A\u0633\u062A\u062C\u064A\u0628 \u0644\u0644\u0637\u0644\u0628\u0627\u062A \u0627\u0644\u0639\u0627\u062F\u064A\u0629 \u0645\u0646 \u0627\u0644\u0634\u0628\u0643\u0627\u062A \u0627\u0644\u0639\u0627\u0645\u0629.",
      "Make sure the site answers ordinary requests from public networks."
    ));
    return { findings, facts };
  }
  facts.page = { status: page.status, finalUrl: page.finalUrl, bytes: page.bytes, ms: page.ms };
  const html = page.body || "";
  const headers = page.headers || {};
  const finalOrigin = function() {
    try {
      const u = new URL(page.finalUrl || origin);
      return u.protocol + "//" + u.host;
    } catch (e) {
      return origin;
    }
  }();
  findings.push(...checkHeaders(headers, finalOrigin));
  findings.push(...checkCookies(page.setCookie));
  findings.push(...checkMixed(html, finalOrigin));
  findings.push(...detectLibs(html));
  const seen = /* @__PURE__ */ new Set();
  scanTextForSecrets(html, page.finalUrl || origin, findings, seen);
  const scripts = scriptUrls(html, page.finalUrl || origin);
  const isLib = (u) => /jquery|vue|bootstrap|angular|lodash|moment|react|vee-validate|html5shiv|respond/i.test(u);
  const libs = scripts.filter(isLib);
  const sameOrigin = scripts.filter((s) => s.startsWith(finalOrigin) && !isLib(s));
  const others = scripts.filter((s) => !s.startsWith(finalOrigin) && !isLib(s));
  const toFetch = libs.concat(sameOrigin, others).slice(0, MAX_JS_FILES);
  for (const s of toFetch) {
    if (Date.now() - started > BUDGET) break;
    const r = await request(s, { timeout: 5e3, maxBytes: MAX_JS_BYTES, headers: { accept: "*/*" } });
    facts.requests++;
    if (r.error || r.status !== 200 || !r.body) continue;
    facts.scripts.push({ url: s, bytes: r.bytes || r.body.length });
    scanTextForSecrets(r.body, s, findings, seen);
    for (const lf of detectLibs(r.body)) {
      if (!findings.some((x) => x.id === lf.id)) findings.push(lf);
    }
  }
  const checks = [
    { path: "/robots.txt", id: "robots" },
    { path: "/.well-known/security.txt", id: "securitytxt" },
    { path: "/.git/HEAD", id: "git" },
    { path: "/.env", id: "env" }
  ];
  for (const c of checks) {
    const r = await request(finalOrigin + c.path, { timeout: 5e3, maxBytes: 4e4 });
    facts.requests++;
    const status = r.error ? 0 : r.status;
    const body = (r.body || "").trim();
    facts.files.push({ path: c.path, status });
    if (c.id === "git" && status === 200 && /^ref:\s+refs\//.test(body)) {
      findings.push(F(
        "git-exposed",
        "critical",
        "files",
        ["\u0645\u062C\u0644\u062F .git \u0645\u0646\u0634\u0648\u0631", "\u0645\u0644\u0641 /.git/HEAD \u0645\u062A\u0627\u062D \u0644\u0644\u0639\u0627\u0645\u0629. \u0647\u0630\u0627 \u064A\u0639\u0646\u064A \u0623\u0646 \u062A\u0627\u0631\u064A\u062E \u0627\u0644\u0643\u0648\u062F \u0643\u0627\u0645\u0644 \u0642\u062F \u064A\u0643\u0648\u0646 \u0642\u0627\u0628\u0644\u064B\u0627 \u0644\u0644\u0627\u0633\u062A\u062E\u0631\u0627\u062C: \u0643\u0644 \u0646\u0633\u062E\u0629 \u0642\u062F\u064A\u0645\u0629\u060C \u0648\u0631\u0628\u0645\u0627 \u0623\u0633\u0631\u0627\u0631 \u0643\u0627\u0646\u062A \u0641\u064A \u0627\u0644\u0643\u0648\u062F."],
        ["The .git directory is published", "/.git/HEAD is public. That usually means the full repository history can be rebuilt: every old version, and any secret that was ever committed."],
        "\u0627\u0645\u0646\u0639 \u0627\u0644\u0648\u0635\u0648\u0644 \u0625\u0644\u0649 \u0627\u0644\u0645\u0633\u0627\u0631\u0627\u062A \u0627\u0644\u062A\u064A \u062A\u0628\u062F\u0623 \u0628\u0646\u0642\u0637\u0629 \u0641\u064A \u0627\u0644\u0633\u064A\u0631\u0641\u0631 \u0623\u0648 \u0627\u0644\u0640 proxy\u060C \u0648\u0627\u0645\u0633\u062D \u062A\u0627\u0631\u064A\u062E \u0627\u0644\u0643\u0648\u062F \u0645\u0646 \u0623\u064A \u0633\u0631 \u062F\u062E\u0644 \u0625\u0644\u064A\u0647.",
        "Block dot-paths at the server or proxy, and purge any secret that ever entered the repository history.",
        "/.git/HEAD \u2192 200"
      ));
    }
    if (c.id === "env" && status === 200 && /^[A-Z0-9_]{2,}\s*=/m.test(body) && !/^\s*</.test(body)) {
      const keys = body.split("\n").filter((l) => /^[A-Z0-9_]{2,}\s*=/.test(l)).length;
      findings.push(F(
        "env-exposed",
        "critical",
        "files",
        ["\u0645\u0644\u0641 .env \u0645\u0646\u0634\u0648\u0631", "\u0645\u0644\u0641 \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A \u0645\u062A\u0627\u062D \u0644\u0644\u0639\u0627\u0645\u0629 \u0648\u0641\u064A\u0647 " + keys + " \u0645\u062A\u063A\u064A\u0631\u064B\u0627. \u0639\u0627\u062F\u0629 \u064A\u062D\u0645\u0644 \u0645\u0641\u0627\u062A\u064A\u062D \u0642\u0627\u0639\u062F\u0629 \u0627\u0644\u0628\u064A\u0627\u0646\u0627\u062A \u0648\u0627\u0644\u0628\u0631\u064A\u062F \u0648\u0627\u0644\u062F\u0641\u0639."],
        ["The .env file is published", "The config file is public and holds " + keys + " variables. It usually carries database, mail and payment keys."],
        "\u0627\u062D\u0630\u0641 \u0627\u0644\u0645\u0644\u0641 \u0645\u0646 \u0627\u0644\u0648\u064A\u0628 \u0641\u0648\u0631\u064B\u0627\u060C \u0648\u0628\u062F\u0651\u0644 \u0643\u0644 \u0645\u0641\u062A\u0627\u062D \u0643\u0627\u0646 \u062F\u0627\u062E\u0644\u0647\u060C \u0648\u0627\u062D\u0641\u0638 \u0627\u0644\u0623\u0633\u0631\u0627\u0631 \u062E\u0627\u0631\u062C \u062C\u0630\u0631 \u0627\u0644\u0645\u0648\u0642\u0639.",
        "Remove it from the web root now, rotate every key inside it, and keep secrets outside the web root.",
        "/.env \u2192 200"
      ));
    }
    if (c.id === "securitytxt" && status === 200 && /contact:/i.test(body)) {
      findings.push(F(
        "securitytxt-ok",
        "info",
        "files",
        ["security.txt \u0645\u0648\u062C\u0648\u062F", "\u064A\u0648\u062C\u062F \u0645\u0633\u0627\u0631 \u062A\u0648\u0627\u0635\u0644 \u0644\u0644\u0628\u0627\u062D\u062B\u064A\u0646 \u0627\u0644\u0623\u0645\u0646\u064A\u064A\u0646\u060C \u0648\u0647\u0630\u0647 \u0639\u0644\u0627\u0645\u0629 \u0646\u0636\u062C."],
        ["security.txt present", "There is a contact path for security researchers, which is a maturity signal."],
        "\u0623\u0628\u0642\u0650 \u0627\u0644\u0645\u0644\u0641 \u0645\u062D\u062F\u062B\u064B\u0627 \u0648\u062A\u0623\u0643\u062F \u0623\u0646 Expires \u0644\u0645 \u064A\u0646\u062A\u0647\u0650.",
        "Keep it current and make sure Expires has not passed.",
        "/.well-known/security.txt \u2192 200"
      ));
    }
  }
  facts.ms = Date.now() - started;
  return { findings: dedupeInfo(findings), facts };
}
function dedupeInfo(findings) {
  const out = [];
  const seen = /* @__PURE__ */ new Map();
  for (const f of findings) {
    if (f.sev !== "info") {
      out.push(f);
      continue;
    }
    if (seen.has(f.id)) {
      const first = seen.get(f.id);
      first.ev = (first.ev ? first.ev + " \xB7 " : "") + (f.ev || "");
      continue;
    }
    seen.set(f.id, f);
    out.push(f);
  }
  return out;
}
function json(res, code, obj) {
  res.statusCode = code;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify(obj));
}
async function readBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  return await new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => {
      data += c;
      if (data.length > 2e4) req.destroy();
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(data || "{}"));
      } catch (e) {
        resolve({});
      }
    });
    req.on("error", () => resolve({}));
  });
}
module.exports = async function handler(req, res) {
  const url = new URL(req.url, "https://" + (req.headers.host || "localhost"));
  const selfHost = (req.headers.host || "").split(":")[0];
  if (url.pathname === "/.well-known/secscan-verify.txt") {
    res.statusCode = 200;
    res.setHeader("content-type", "text/plain; charset=utf-8");
    return res.end("secscan-verify=" + tokenFor(selfHost) + "\n");
  }
  if (url.pathname === "/api/verify") {
    const host2 = String(url.searchParams.get("host") || "").toLowerCase().replace(/^www\./, "");
    if (!host2) return json(res, 400, { ok: false, error: "host required" });
    const v = await verifyOwnership(host2);
    return json(res, 200, { ok: true, host: host2, verified: v.verified, method: v.method || null, token: v.token, fileStatus: v.fileStatus });
  }
  if (url.pathname !== "/api/scan") return json(res, 404, { ok: false, error: "not found" });
  const body = await readBody(req);
  const target = hostOf(body.url || url.searchParams.get("url"));
  if (!target) return json(res, 400, { ok: false, error: "bad url" });
  const ip = ipOf(req);
  const rl = rateLimit(ip);
  if (!rl.ok) {
    res.setHeader("retry-after", String(rl.retry));
    return json(res, 429, { ok: false, error: rl.reason === "global" ? "hourly cap reached, try later" : "one scan at a time", retryAfter: rl.retry });
  }
  const tier = Number(body.tier || 1);
  const host = target.host.replace(/^www\./, "");
  const origin = target.origin;
  if (tier === 2 || tier === 3) return json(res, 403, { ok: false, error: "tier temporarily unavailable", host, tier });
  const verified = proofValid(host, body.proof);
  const started = Date.now();
  try {
    if (tier === 1) {
      const { findings, facts } = await runTier1(host, origin);
      const score = scoreOf(findings);
      return json(res, 200, {
        ok: true,
        tier: 1,
        host,
        origin,
        score,
        counts: countsOf(findings),
        locked: !verified,
        verified,
        findings: verified ? findings : strip(findings, 1),
        facts: verified ? facts : { requests: facts.requests, ms: facts.ms },
        checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
        ms: Date.now() - started
      });
    }
    if (!verified) {
      return json(res, 403, { ok: false, error: "ownership not verified", host, tier, token: tokenFor(host) });
    }
    if (tier === 2) {
      const step = String(body.step || "dns");
      let findings = [], facts = {};
      if (step === "dns") {
        const r = await t2.mailAuth(host);
        findings = r.findings;
        facts = r.facts;
      } else if (step === "files") {
        const home = await fetchFollow(origin + "/", { maxBytes: 2e5, timeout: 6e3 });
        const r = await t2.backupFiles(origin, home.body);
        findings = r.findings;
        facts = r.facts;
      } else if (step === "subs") {
        const r = await t2.subdomains(host);
        findings = r.findings;
        facts = r.facts;
      } else if (step === "cve") {
        const home = await fetchFollow(origin + "/", { maxBytes: 4e5, timeout: 6e3 });
        const stack = t2.detectStack(home.body || "", home.headers || {});
        const products = t2.cpeFor(stack);
        const r = await t2.nvdLookup(products);
        findings = r.findings;
        facts = { stack, products: r.facts };
      }
      return json(res, 200, {
        ok: true,
        tier: 2,
        step,
        host,
        score: scoreOf(findings),
        counts: countsOf(findings),
        findings,
        facts,
        verified: true,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
        ms: Date.now() - started
      });
    }
    if (tier === 3) {
      const perm = body.permission || {};
      const okPerm = perm.accepted === true && String(perm.name || "").trim().length > 1 && /@/.test(String(perm.email || "")) && /^\d{4}-\d{2}-\d{2}/.test(String(perm.date || ""));
      if (!okPerm) return json(res, 403, { ok: false, error: "written permission record required", host });
      const home = await fetchFollow(origin + "/", { maxBytes: 3e5, timeout: 6e3 });
      const { findings, facts } = await t3.tier3(origin, host, home.body);
      const logEntry = {
        kind: "tier3-scan",
        host,
        at: (/* @__PURE__ */ new Date()).toISOString(),
        ip,
        verifiedBy: body.verifiedMethod || "proof",
        permission: { name: perm.name, email: perm.email, date: perm.date, statement: "Owner confirms ownership and authorises this passive scan" }
      };
      console.log("TIER3 " + JSON.stringify(logEntry));
      const log = globalThis.__t3log = globalThis.__t3log || [];
      log.push(logEntry);
      if (log.length > 200) log.shift();
      return json(res, 200, {
        ok: true,
        tier: 3,
        host,
        score: scoreOf(findings),
        counts: countsOf(findings),
        findings,
        facts,
        verified: true,
        logId: crypto.createHash("sha1").update(JSON.stringify(logEntry)).digest("hex").slice(0, 12),
        permission: logEntry.permission,
        checkedAt: (/* @__PURE__ */ new Date()).toISOString(),
        ms: Date.now() - started
      });
    }
    return json(res, 400, { ok: false, error: "unknown tier" });
  } catch (e) {
    console.log("ERR " + (e && e.stack ? e.stack : e));
    return json(res, 500, { ok: false, error: "scan failed", detail: String(e && e.message || e) });
  }
};
async function netlifyInvoke(event) {
  const headers = {};
  for (const k of Object.keys(event.headers || {})) headers[k.toLowerCase()] = event.headers[k];
  let body = {};
  if (event.body) {
    try {
      body = JSON.parse(event.isBase64Encoded ? Buffer.from(event.body, "base64").toString("utf8") : event.body);
    } catch (e) {
      body = {};
    }
  }
  const req = { method: event.httpMethod, url: (event.path || "/") + (event.rawQuery ? "?" + event.rawQuery : ""), headers, body, socket: {} };
  const out = { statusCode: 200, headers: {}, body: "" };
  const res = {
    set statusCode(v) {
      out.statusCode = v;
    },
    get statusCode() {
      return out.statusCode;
    },
    setHeader(k, v) {
      out.headers[k] = v;
    },
    end(b) {
      out.body = b == null ? "" : String(b);
    }
  };
  await module.exports(req, res);
  return out;
}
module.exports.handler = netlifyInvoke;
