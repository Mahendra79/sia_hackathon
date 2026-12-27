import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createAdminAuthMiddleware, getAdminRoute } from './admin-auth.mjs';
import { paymentsEnabled } from './payments.mjs';
import { usingDatabase } from './store.mjs';

const DIST_DIR = path.resolve(import.meta.dirname, '..', 'dist');
const PORT = Number(process.env.PORT || 4173);
const ON_RENDER = Boolean(process.env.RENDER);

// Render erases local files on every deploy, and an unpaid sign-up must never look complete there.
if (ON_RENDER && !(usingDatabase() && paymentsEnabled())) {
  console.error('Set DATABASE_URL, RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET in Render > Environment.');
  process.exit(1);
}

const authMiddleware = createAdminAuthMiddleware();

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.mp4': 'video/mp4',
  '.ico': 'image/x-icon',
};

function serveStatic(req, res) {
  let pathname = '/';
  try {
    pathname = new URL(req.url || '/', 'http://localhost').pathname;
  } catch {
    res.statusCode = 400;
    return res.end('Bad Request');
  }
  if (pathname === '/') pathname = '/index.html';
  const safePath = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(DIST_DIR, safePath);
  if (!fullPath.startsWith(DIST_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    res.statusCode = 404;
    return res.end('Not Found');
  }

  const ext = path.extname(fullPath).toLowerCase();
  const stat = fs.statSync(fullPath);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', MIME[ext] || 'application/octet-stream');

  // Support HTTP 206 byte ranges for MP4 video streaming
  if (ext === '.mp4' && req.headers.range) {
    const [startStr, endStr] = req.headers.range.replace(/bytes=/, '').split('-');
    const start = parseInt(startStr, 10) || 0;
    const end = endStr ? Math.min(parseInt(endStr, 10), stat.size - 1) : stat.size - 1;
    res.statusCode = 206;
    res.setHeader('Content-Range', `bytes ${start}-${end}/${stat.size}`);
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Content-Length', end - start + 1);
    return fs.createReadStream(fullPath, { start, end }).pipe(res);
  }

  res.statusCode = 200;
  res.setHeader('Content-Length', stat.size);
  if (ext === '.mp4') res.setHeader('Accept-Ranges', 'bytes');
  fs.createReadStream(fullPath).pipe(res);
}

const server = http.createServer((req, res) => {
  authMiddleware(req, res, () => serveStatic(req, res));
});

server.listen(PORT, ON_RENDER ? '0.0.0.0' : '127.0.0.1', () => {
  console.log(`APEX QUANTUM 2027 running at http://localhost:${PORT}/ (admin route protected at ${getAdminRoute()})`);
});
