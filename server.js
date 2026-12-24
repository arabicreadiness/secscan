'use strict';
/* Node entry point: same handler the site used on Netlify, served as a plain
   HTTP server so the scanner can run on any Node host. */
const http = require('http');
const fs = require('fs');
const path = require('path');
const handler = require('./api/app.js');

const PORT = Number(process.env.PORT || 7860);
const ROOT = __dirname;

/* only these files are public; nothing else in the repo is reachable */
const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/study.html': ['study.html', 'text/html; charset=utf-8'],
  '/robots.txt': ['robots.txt', 'text/plain; charset=utf-8'],
  '/sitemap.xml': ['sitemap.xml', 'application/xml; charset=utf-8']
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'https://' + (req.headers.host || 'localhost'));

  /* cheap health endpoint for the keep-alive ping: no scan, no outbound request */
  if (url.pathname === '/health') {
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ ok: true, up: Math.round(process.uptime()) }));
  }
  const hit = STATIC[url.pathname];
  if (hit && (req.method === 'GET' || req.method === 'HEAD')) {
    try {
      const body = fs.readFileSync(path.join(ROOT, hit[0]));
      res.writeHead(200, { 'content-type': hit[1], 'cache-control': 'public, max-age=300' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    } catch (e) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      return res.end('not found');
    }
  }
  try {
    await handler(req, res);
  } catch (e) {
    if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'server error' }));
  }
});

server.listen(PORT, () => console.log('secscan listening on ' + PORT));
