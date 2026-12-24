#!/usr/bin/env node
// Simple local HTTP server for LAN testing (no dependencies, no-cache headers).
// Usage: node tools/serve.js   (optional PORT env var, default 8080)

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const PORT = Number(process.env.PORT || 8080);
const HOST = '0.0.0.0';

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.elf': 'application/octet-stream',
  '.bin': 'application/octet-stream',
};

function lanAddress() {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const item of list || []) {
      if (item.family === 'IPv4' && !item.internal) return item.address;
    }
  }
  return '127.0.0.1';
}

http.createServer((req, res) => {
  if (req.method === 'POST' && (req.url || '').startsWith('/beacon/')) {
    let body = '';
    req.on('data', (c) => { if (body.length < 65536) body += c.toString('utf8'); });
    req.on('end', () => {
      const tag = (req.url || '').split('?')[0].slice('/beacon/'.length);
      console.log(`[${new Date().toLocaleTimeString()}] [BCN] ${tag} ${body.replace(/\s+/g, ' ').slice(0, 240)}`);
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' }).end('ok');
    });
    return;
  }

  let rel;
  try {
    const urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
    rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  } catch {
    res.writeHead(400).end('Bad Request');
    return;
  }
  const file = path.resolve(ROOT, rel);
  if (file !== ROOT && !file.startsWith(ROOT + path.sep)) {
    res.writeHead(403).end('Forbidden');
    return;
  }
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) {
      console.log(`[${new Date().toLocaleTimeString()}] 404 ${rel}`);
      res.writeHead(404, { 'Cache-Control': 'no-store' }).end('Not Found');
      return;
    }
    const ext = path.extname(file).toLowerCase();
    res.writeHead(200, {
      'Content-Type': TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache, no-store, must-revalidate',
    });
    if (req.method === 'HEAD') { res.end(); return; }
    fs.createReadStream(file).pipe(res);
    console.log(`[${new Date().toLocaleTimeString()}] ${req.method} ${rel}`);
  });
}).listen(PORT, HOST, () => {
  const ip = lanAddress();
  console.log(`Serving ${ROOT}`);
  console.log(`Open on PS5 (firmware 14.42): http://${ip}:${PORT}/`);
});
