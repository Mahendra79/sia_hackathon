import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { env } from './env.mjs';
import {
  createOrder,
  getCapturedPayment,
  paymentsEnabled,
  validCheckoutSignature,
  validWebhookSignature,
} from './payments.mjs';
import { createEmptyOpsState, loadOpsState, withOpsState } from './store.mjs';

/* ============================================================================
   APEX QUANTUM 2027 — Hardened Server-Side Admin Auth Gateway
   - Zero client-side secrets: admin HTML lives outside public/ & dist/
   - Per-user salted scrypt (N=16384, r=8, p=1, keylen=64)
   - Constant-time ID & digest verification via timingSafeEqual
   - Dummy scrypt on unknown ID + jittered delay to prevent enumeration/timing
   - CSPRNG opaque session cookies (HttpOnly, SameSite=Strict, Secure on TLS)
   - Idle timeout (15m) + absolute TTL (2h) + UA fingerprint binding
   - Per-IP & per-ID brute-force lockout (5 fails / 15m -> 15m lockout, 429)
   - CSRF token verification + same-origin check + strict CSP/security headers
   ============================================================================ */

const DEFAULT_ADMIN_ROUTE = '/sia-ops-console';
const LOCAL_SECRETS_FILE = path.resolve(import.meta.dirname, 'admin.secrets.json');
const RENDER_SECRETS_FILE = '/etc/secrets/admin.secrets.json'; // uploaded under Render > Environment > Secret Files
const SECRETS_FILE = fs.existsSync(RENDER_SECRETS_FILE) ? RENDER_SECRETS_FILE : LOCAL_SECRETS_FILE;
const GATE_TEMPLATE_PATH = path.resolve(import.meta.dirname, 'private', 'admin-gate.html');
const CONSOLE_TEMPLATE_PATH = path.resolve(import.meta.dirname, 'private', 'admin-console.html');

const SESSION_IDLE_MS = 15 * 60 * 1000;
const SESSION_MAX_MS = 2 * 60 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 5;
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const LOCKOUT_MS = 15 * 60 * 1000;
const MAX_BODY_BYTES = 16384;
const REG_RATE_WINDOW_MS = 15 * 60 * 1000;
const REG_RATE_MAX = 25;

const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const DUMMY_SALT = crypto.randomBytes(16).toString('hex');
const DUMMY_HASH = crypto.scryptSync('timing-equalization-dummy-value', DUMMY_SALT, 64, SCRYPT_OPTS);

const sessions = new Map();       // sessionId -> { idHash, operatorLabel, csrfToken, uaHash, createdAt, lastSeen, expiresAt }
const issuedCsrf = new Map();     // csrfToken -> expiresAt
const failedByIp = new Map();     // ip -> { count, windowStart, lockedUntil }
const failedById = new Map();     // idHashHex -> { count, windowStart, lockedUntil }
const regRateByIp = new Map();    // ip -> { count, windowStart }
const authAudit = [];             // ring buffer of sanitized auth events (never logs passwords)

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function pushOpsAudit(state, text) {
  state.auditLog.unshift({
    at: new Date().toISOString(),
    text: String(text || '').slice(0, 240),
  });
  if (state.auditLog.length > 50) state.auditLog.length = 50;
}

function sanitizeText(val, maxLen = 160) {
  return String(val ?? '')
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function checkPublicRegRate(ip) {
  const now = Date.now();
  const rec = regRateByIp.get(ip);
  if (!rec || now - rec.windowStart > REG_RATE_WINDOW_MS) {
    regRateByIp.set(ip, { count: 1, windowStart: now });
    return true;
  }
  if (rec.count >= REG_RATE_MAX) return false;
  rec.count += 1;
  return true;
}

function recordAuthEvent(event, ip, detail = '') {
  authAudit.unshift({
    at: new Date().toISOString(),
    event,
    ip: String(ip || 'unknown').slice(0, 64),
    detail: String(detail).slice(0, 120),
  });
  if (authAudit.length > 50) authAudit.pop();
}

function normalizeRoute(route) {
  let r = String(route || DEFAULT_ADMIN_ROUTE).trim();
  if (!r.startsWith('/')) r = `/${r}`;
  if (r.length > 1 && r.endsWith('/')) r = r.slice(0, -1);
  return r;
}

export function getAdminRoute() {
  try {
    if (fs.existsSync(SECRETS_FILE)) {
      const cfg = JSON.parse(fs.readFileSync(SECRETS_FILE, 'utf8'));
      if (cfg.route) return normalizeRoute(cfg.route);
    }
  } catch {
    // Fallback to env/default
  }
  return normalizeRoute(process.env.ADMIN_ROUTE || DEFAULT_ADMIN_ROUTE);
}

function loadSecrets() {
  try {
    if (!fs.existsSync(SECRETS_FILE)) return null;
    const raw = JSON.parse(fs.readFileSync(SECRETS_FILE, 'utf8'));
    if (!raw.operatorIdHash || !raw.passwordSalt || !raw.passwordHash) return null;
    return raw;
  } catch {
    return null;
  }
}

function sha256Hex(val) {
  return crypto.createHash('sha256').update(String(val || ''), 'utf8').digest('hex');
}

function safeEqualHex(aHex, bHex) {
  try {
    const a = Buffer.from(String(aHex), 'hex');
    const b = Buffer.from(String(bHex), 'hex');
    if (a.length === 0 || a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function isSecureRequest(req) {
  if (req.socket?.encrypted) return true;
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim() === 'https') return true;
  return false;
}

function getClientIp(req) {
  // On Render every connection comes from its proxy, which passes the visitor's address in a header.
  // Used only for rate limits: these headers are not proof of identity.
  if (process.env.RENDER) {
    const forwarded = req.headers['cf-connecting-ip'] || String(req.headers['x-forwarded-for'] || '').split(',')[0];
    if (forwarded.trim()) return forwarded.trim().slice(0, 64);
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function sessionCookieName(req) {
  return isSecureRequest(req) ? '__Host-sia_aq_sid' : 'sia_aq_sid';
}

function csrfCookieName(req) {
  return isSecureRequest(req) ? '__Host-sia_aq_csrf' : 'sia_aq_csrf';
}

function appendCookie(res, cookieStr) {
  const existing = res.getHeader('Set-Cookie');
  if (!existing) res.setHeader('Set-Cookie', [cookieStr]);
  else if (Array.isArray(existing)) res.setHeader('Set-Cookie', [...existing, cookieStr]);
  else res.setHeader('Set-Cookie', [String(existing), cookieStr]);
}

function setSecurityHeaders(res, isHttps = false) {
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data:",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join('; ')
  );
  if (isHttps) {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
}

function sendJson(res, status, obj, req) {
  setSecurityHeaders(res, isSecureRequest(req));
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(obj));
}

function sendNotFound(res) {
  res.statusCode = 404;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.end('Not Found');
}

function isSameOrigin(req) {
  const host = req.headers.host;
  if (!host) return false;
  const origin = req.headers.origin;
  const referer = req.headers.referer;
  if (origin) {
    try {
      return new URL(origin).host === host;
    } catch {
      return false;
    }
  }
  if (referer) {
    try {
      return new URL(referer).host === host;
    } catch {
      return false;
    }
  }
  return true;
}

function checkRateLimit(map, key) {
  const now = Date.now();
  const rec = map.get(key);
  if (!rec) return { blocked: false, remainingAttempts: MAX_FAILED_ATTEMPTS, retryAfterSec: 0 };
  if (rec.lockedUntil && now < rec.lockedUntil) {
    return {
      blocked: true,
      remainingAttempts: 0,
      retryAfterSec: Math.ceil((rec.lockedUntil - now) / 1000),
    };
  }
  if (now - rec.windowStart > ATTEMPT_WINDOW_MS) {
    map.delete(key);
    return { blocked: false, remainingAttempts: MAX_FAILED_ATTEMPTS, retryAfterSec: 0 };
  }
  return {
    blocked: false,
    remainingAttempts: Math.max(0, MAX_FAILED_ATTEMPTS - rec.count),
    retryAfterSec: 0,
  };
}

function recordFailure(map, key) {
  const now = Date.now();
  let rec = map.get(key);
  if (!rec || now - rec.windowStart > ATTEMPT_WINDOW_MS) {
    rec = { count: 1, windowStart: now, lockedUntil: 0 };
  } else {
    rec.count += 1;
  }
  if (rec.count >= MAX_FAILED_ATTEMPTS) {
    rec.lockedUntil = now + LOCKOUT_MS;
  }
  map.set(key, rec);
  return {
    locked: Boolean(rec.lockedUntil && now < rec.lockedUntil),
    retryAfterSec: rec.lockedUntil ? Math.ceil((rec.lockedUntil - now) / 1000) : 0,
    remainingAttempts: Math.max(0, MAX_FAILED_ATTEMPTS - rec.count),
  };
}

function pruneExpired() {
  const now = Date.now();
  for (const [k, s] of sessions) {
    if (now > s.expiresAt || now - s.lastSeen > SESSION_IDLE_MS) sessions.delete(k);
  }
  for (const [k, exp] of issuedCsrf) {
    if (now > exp) issuedCsrf.delete(k);
  }
}

setInterval(pruneExpired, 60_000).unref?.();

function getValidSession(req) {
  const cookies = parseCookies(req.headers.cookie);
  const sid = cookies[sessionCookieName(req)];
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s) return null;
  const now = Date.now();
  if (now > s.expiresAt || now - s.lastSeen > SESSION_IDLE_MS) {
    sessions.delete(sid);
    return null;
  }
  const uaHash = sha256Hex(req.headers['user-agent'] || '');
  if (!safeEqualHex(s.uaHash, uaHash)) {
    sessions.delete(sid);
    recordAuthEvent('SESSION_UA_MISMATCH', getClientIp(req), 'Session invalidated');
    return null;
  }
  s.lastSeen = now;
  return { sid, session: s };
}

async function readJsonBody(req) {
  const text = await readRawBody(req);
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    throw new Error('INVALID_JSON');
  }
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function issueCsrfCookie(req, res) {
  const token = crypto.randomBytes(24).toString('base64url');
  issuedCsrf.set(token, Date.now() + 60 * 60 * 1000);
  const secure = isSecureRequest(req) ? '; Secure' : '';
  appendCookie(res, `${csrfCookieName(req)}=${token}; HttpOnly; SameSite=Strict; Path=/${secure}; Max-Age=3600`);
  return token;
}

function verifyCsrf(req, sessionCsrf = null) {
  const headerToken = String(req.headers['x-csrf-token'] || '');
  const cookieToken = String(parseCookies(req.headers.cookie)[csrfCookieName(req)] || '');
  if (!headerToken || !cookieToken) return false;
  const hBuf = Buffer.from(headerToken, 'utf8');
  const cBuf = Buffer.from(cookieToken, 'utf8');
  if (hBuf.length !== cBuf.length || !crypto.timingSafeEqual(hBuf, cBuf)) return false;

  if (sessionCsrf) {
    const sBuf = Buffer.from(sessionCsrf, 'utf8');
    return hBuf.length === sBuf.length && crypto.timingSafeEqual(hBuf, sBuf);
  }
  const exp = issuedCsrf.get(headerToken);
  return Boolean(exp && Date.now() < exp);
}

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

const BLOCKED_PROBE_PATHS = new Set([
  '/admin',
  '/admin/',
  '/admin.html',
  '/admin-console.html',
  '/admin-gate.html',
  '/dashboard',
  '/dashboard.html',
  '/console',
  '/wp-admin',
]);

// Marks the squad as paid after Razorpay confirms the captured amount. Safe to call more than once.
async function confirmPayment(orderId, paymentId) {
  const payment = await getCapturedPayment(paymentId);
  return withOpsState(async (state, save) => {
    const squad = state.squads.find((s) => s.orderId && s.orderId === orderId);
    if (!squad) return { status: 404, error: `Registration not found. Please contact us with payment ID ${paymentId}.` };
    if (squad.paymentId !== payment.id) {
      if (
        payment.order_id !== orderId ||
        payment.status !== 'captured' ||
        payment.currency !== 'INR' ||
        payment.amount !== squad.feeTotal * 100
      ) {
        return { status: 409, error: `Payment is not complete yet. Please contact us with payment ID ${paymentId} if money was deducted.` };
      }
      squad.payment = 'Confirmed';
      squad.paymentId = payment.id;
      squad.paymentMethod = payment.method || null;
      squad.amountPaid = payment.amount / 100;
      squad.paidAt = new Date().toISOString();
      pushOpsAudit(state, `Razorpay payment received: ${squad.id} ${squad.name} (₹${squad.amountPaid.toLocaleString('en-IN')}, ${payment.id})`);
      await save();
    }
    return { status: 200, squad };
  });
}

export function createAdminAuthMiddleware() {
  const handle = createRequestHandler();
  return async function adminAuthMiddleware(req, res, next) {
    try {
      await handle(req, res, next);
    } catch (err) {
      console.error('[server]', err.message, err.cause?.message || '');
      if (res.headersSent) return res.end();
      sendJson(res, 503, { error: 'Service temporarily unavailable. Please try again in a moment.' }, req);
    }
  };
}

function createRequestHandler() {
  return async function handleRequest(req, res, next) {
    const rawUrl = req.url || '/';
    let pathname = '/';
    try {
      pathname = new URL(rawUrl, 'http://localhost').pathname;
    } catch {
      return sendNotFound(res);
    }

    const adminRoute = getAdminRoute();

    // Hide common scanner paths and block any direct access to server/ private files
    if (
      pathname.startsWith('/server') ||
      pathname.includes('admin.secrets') ||
      BLOCKED_PROBE_PATHS.has(pathname.toLowerCase())
    ) {
      return sendNotFound(res);
    }

    // 0. Public Registration Submission Endpoint (syncs live into Admin Console)
    if (pathname === '/api/register') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      if (!isSameOrigin(req)) return sendJson(res, 403, { error: 'Cross-origin request rejected' }, req);
      if (!String(req.headers['content-type'] || '').toLowerCase().includes('application/json')) {
        return sendJson(res, 415, { error: 'JSON content type required' }, req);
      }

      const ip = getClientIp(req);
      if (!checkPublicRegRate(ip)) {
        return sendJson(res, 429, { error: 'Too many registration submissions. Please wait a few minutes and try again.' }, req);
      }

      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        const status = err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
        return sendJson(res, status, { error: 'Invalid registration payload.' }, req);
      }

      const teamName = sanitizeText(body.teamName, 100);
      const leaderName = sanitizeText(body.leaderName, 100);
      const leaderEmail = sanitizeText(body.leaderEmail, 140).toLowerCase();
      const leaderPhone = sanitizeText(body.leaderPhone, 32);
      const leaderOrg = sanitizeText(body.leaderOrg, 140);
      const projectNotes = sanitizeText(body.projectNotes, 240);
      const memberCount = Number(body.memberCount);

      if (!teamName || !leaderName || !leaderEmail || !leaderPhone || !leaderOrg) {
        return sendJson(res, 400, { error: 'All required team and leader fields must be filled.' }, req);
      }
      if (!EMAIL_RE.test(leaderEmail)) {
        return sendJson(res, 400, { error: 'Please provide a valid team leader email address.' }, req);
      }
      if (!Number.isInteger(memberCount) || memberCount < 3 || memberCount > 5) {
        return sendJson(res, 400, { error: 'Team size must be between 3 and 5 members.' }, req);
      }

      const extraMembers = Array.isArray(body.members) ? body.members.slice(0, memberCount - 1) : [];
      if (extraMembers.length !== memberCount - 1) {
        return sendJson(res, 400, { error: 'Please provide details for every team member.' }, req);
      }
      const memberLabels = [`${leaderName} (Lead · ${leaderEmail})`];
      for (let i = 0; i < extraMembers.length; i++) {
        const mName = sanitizeText(extraMembers[i]?.name, 100);
        const mEmail = sanitizeText(extraMembers[i]?.email, 140).toLowerCase();
        if (!mName || !EMAIL_RE.test(mEmail)) {
          return sendJson(res, 400, { error: `Please enter a valid name and email for Member ${i + 2}.` }, req);
        }
        memberLabels.push(`${mName} (${mEmail})`);
      }

      const { regOpen, feePerMember } = await loadOpsState();
      if (!regOpen) {
        return sendJson(res, 403, { error: 'Registrations are currently closed.' }, req);
      }

      // The server decides the amount; the browser cannot change it.
      const feeTotal = memberCount * feePerMember;
      const order = paymentsEnabled() ? await createOrder(feeTotal, teamName) : null;

      const squad = await withOpsState(async (state, save) => {
        const id = `AQ-${String(state.nextSeq).padStart(2, '0')}`;
        state.nextSeq += 1;
        const newSquad = {
          id,
          name: teamName,
          lead: leaderName,
          email: leaderEmail,
          phone: leaderPhone,
          org: leaderOrg,
          size: memberCount,
          feeTotal,
          track: projectNotes || 'Undecided',
          payment: 'Pending',
          orderId: order?.id ?? null,
          finalist: false,
          score: 0,
          repo: 'Pending submission',
          members: memberLabels,
          createdAt: new Date().toISOString(),
          source: 'public_form',
        };
        state.squads.unshift(newSquad);
        pushOpsAudit(state, `New public registration: ${id} ${teamName} (${memberCount} members, ₹${feeTotal.toLocaleString('en-IN')})`);
        await save();
        return newSquad;
      });

      return sendJson(res, 201, {
        ok: true,
        id: squad.id,
        teamName,
        size: memberCount,
        feeTotal,
        checkout: order && { key: env('RAZORPAY_KEY_ID'), orderId: order.id, amount: order.amount, currency: order.currency },
      }, req);
    }

    // 0b. Browser reports a finished Razorpay checkout; verify it before confirming
    if (pathname === '/api/payment/verify') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      if (!isSameOrigin(req)) return sendJson(res, 403, { error: 'Cross-origin request rejected' }, req);
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'Invalid payment payload.' }, req);
      }
      const orderId = String(body.razorpay_order_id || '');
      const paymentId = String(body.razorpay_payment_id || '');
      if (!paymentsEnabled() || !validCheckoutSignature(orderId, paymentId, body.razorpay_signature)) {
        return sendJson(res, 400, { error: 'Payment could not be verified.' }, req);
      }
      const result = await confirmPayment(orderId, paymentId);
      if (result.error) return sendJson(res, result.status, { error: result.error }, req);
      const { id, name, size, amountPaid } = result.squad;
      return sendJson(res, 200, { ok: true, id, teamName: name, size, amountPaid, paymentId }, req);
    }

    // 0c. Razorpay webhook: confirms payments even if the visitor closed the page
    if (pathname === '/api/payment/webhook') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      let event;
      try {
        const raw = await readRawBody(req);
        if (!validWebhookSignature(raw, req.headers['x-razorpay-signature'])) {
          return sendJson(res, 400, { error: 'Invalid signature' }, req);
        }
        event = JSON.parse(raw);
      } catch {
        return sendJson(res, 400, { error: 'Invalid payload' }, req);
      }
      const payment = event.payload?.payment?.entity;
      if (event.event === 'payment.captured' && payment?.order_id) {
        const result = await confirmPayment(payment.order_id, payment.id);
        if (result.error) console.error('[webhook]', payment.id, result.error);
      }
      return sendJson(res, 200, { ok: true }, req);
    }

    // 1. Admin Gate / Unlocked Console Route
    if (pathname === adminRoute || pathname === `${adminRoute}/`) {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.statusCode = 405;
        return res.end('Method Not Allowed');
      }

      const secure = isSecureRequest(req);
      setSecurityHeaders(res, secure);

      const auth = getValidSession(req);
      if (!auth) {
        const csrfToken = issueCsrfCookie(req, res);
        const tpl = fs.readFileSync(GATE_TEMPLATE_PATH, 'utf8');
        const configured = Boolean(loadSecrets());
        const html = tpl
          .replaceAll('__CSRF_TOKEN__', csrfToken)
          .replaceAll('__ADMIN_ROUTE__', adminRoute)
          .replaceAll('__SETUP_READY__', configured ? 'true' : 'false');
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        return res.end(html);
      }

      // Authenticated! Stream the private Admin Control Center HTML
      const tpl = fs.readFileSync(CONSOLE_TEMPLATE_PATH, 'utf8');
      const remainingMs = Math.max(0, Math.min(auth.session.expiresAt - Date.now(), SESSION_IDLE_MS));
      const html = tpl
        .replaceAll('__CSRF_TOKEN__', auth.session.csrfToken)
        .replaceAll('__ADMIN_ROUTE__', adminRoute)
        .replaceAll('__OPERATOR_LABEL__', auth.session.operatorLabel)
        .replaceAll('__SESSION_EXPIRES_AT__', String(auth.session.expiresAt))
        .replaceAll('__SESSION_IDLE_MS__', String(remainingMs));
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.end(html);
    }

    // 2. Login Endpoint
    if (pathname === '/api/admin/login') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      if (!isSameOrigin(req)) return sendJson(res, 403, { error: 'Cross-origin request rejected' }, req);
      if (!String(req.headers['content-type'] || '').toLowerCase().includes('application/json')) {
        return sendJson(res, 415, { error: 'JSON content type required' }, req);
      }
      if (!verifyCsrf(req)) {
        return sendJson(res, 403, { error: 'Security token expired. Refresh and try again.' }, req);
      }

      const ip = getClientIp(req);
      const ipGate = checkRateLimit(failedByIp, ip);
      if (ipGate.blocked) {
        res.setHeader('Retry-After', String(ipGate.retryAfterSec));
        recordAuthEvent('LOCKED_IP_BLOCKED', ip);
        return sendJson(
          res,
          429,
          { error: 'Too many failed attempts. Access temporarily locked.', retryAfterSec: ipGate.retryAfterSec },
          req
        );
      }

      const secrets = loadSecrets();
      if (!secrets) {
        return sendJson(res, 503, { error: 'Admin credentials not configured. Run npm run admin:setup.' }, req);
      }

      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        const status = err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
        return sendJson(res, status, { error: 'Invalid request payload.' }, req);
      }

      const operatorId = String(body.operatorId || '').trim();
      const password = String(body.password || '');
      const idHash = sha256Hex(operatorId);

      const idGate = checkRateLimit(failedById, idHash);
      if (idGate.blocked) {
        res.setHeader('Retry-After', String(idGate.retryAfterSec));
        return sendJson(
          res,
          429,
          { error: 'Too many failed attempts. Access temporarily locked.', retryAfterSec: idGate.retryAfterSec },
          req
        );
      }

      // Constant-time checks (always compute scrypt to defeat ID enumeration timing leaks)
      const idMatches = safeEqualHex(idHash, secrets.operatorIdHash);
      const salt = idMatches ? secrets.passwordSalt : DUMMY_SALT;
      const derived = crypto.scryptSync(password, salt, 64, SCRYPT_OPTS);
      const expected = idMatches ? Buffer.from(secrets.passwordHash, 'hex') : DUMMY_HASH;
      const passMatches =
        derived.length === expected.length && crypto.timingSafeEqual(derived, expected);

      if (!idMatches || !passMatches) {
        await delay(380 + Math.floor(Math.random() * 160));
        const ipRes = recordFailure(failedByIp, ip);
        const idRes = recordFailure(failedById, idHash);
        const locked = ipRes.locked || idRes.locked;
        const retryAfterSec = Math.max(ipRes.retryAfterSec, idRes.retryAfterSec);
        recordAuthEvent(locked ? 'LOGIN_LOCKOUT' : 'LOGIN_FAILED', ip);
        if (locked) {
          res.setHeader('Retry-After', String(retryAfterSec));
          return sendJson(
            res,
            429,
            { error: 'Too many failed attempts. Console locked for 15 minutes.', retryAfterSec },
            req
          );
        }
        return sendJson(
          res,
          401,
          {
            error: 'Invalid operator ID or access password.',
            remainingAttempts: Math.min(ipRes.remainingAttempts, idRes.remainingAttempts),
          },
          req
        );
      }

      // Success! Clear lockouts, rotate CSPRNG session + CSRF tokens
      failedByIp.delete(ip);
      failedById.delete(idHash);
      issuedCsrf.delete(String(req.headers['x-csrf-token'] || ''));

      const sid = crypto.randomBytes(32).toString('base64url');
      const csrfToken = crypto.randomBytes(24).toString('base64url');
      const now = Date.now();
      const expiresAt = now + SESSION_MAX_MS;

      sessions.set(sid, {
        idHash,
        operatorLabel: String(secrets.operatorLabel || 'SIA Operator').replace(/[<>"'&]/g, ''),
        csrfToken,
        uaHash: sha256Hex(req.headers['user-agent'] || ''),
        createdAt: now,
        lastSeen: now,
        expiresAt,
      });

      const secure = isSecureRequest(req) ? '; Secure' : '';
      appendCookie(res, `${sessionCookieName(req)}=${sid}; HttpOnly; SameSite=Strict; Path=/${secure}; Max-Age=${Math.floor(SESSION_MAX_MS / 1000)}`);
      appendCookie(res, `${csrfCookieName(req)}=${csrfToken}; HttpOnly; SameSite=Strict; Path=/${secure}; Max-Age=${Math.floor(SESSION_MAX_MS / 1000)}`);
      recordAuthEvent('LOGIN_SUCCESS', ip);

      return sendJson(res, 200, { ok: true, redirect: adminRoute }, req);
    }

    // 3. Logout Endpoint
    if (pathname === '/api/admin/logout') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      if (!isSameOrigin(req)) return sendJson(res, 403, { error: 'Cross-origin request rejected' }, req);

      const auth = getValidSession(req);
      if (auth) {
        if (!verifyCsrf(req, auth.session.csrfToken)) {
          return sendJson(res, 403, { error: 'Invalid security token.' }, req);
        }
        sessions.delete(auth.sid);
        recordAuthEvent('LOGOUT', getClientIp(req));
      }
      const secure = isSecureRequest(req) ? '; Secure' : '';
      appendCookie(res, `${sessionCookieName(req)}=; HttpOnly; SameSite=Strict; Path=/${secure}; Max-Age=0`);
      appendCookie(res, `${csrfCookieName(req)}=; HttpOnly; SameSite=Strict; Path=/${secure}; Max-Age=0`);
      return sendJson(res, 200, { ok: true }, req);
    }

    // 4. Session Status & Security Audit Endpoint
    if (pathname === '/api/admin/session') {
      if (req.method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      const auth = getValidSession(req);
      if (!auth) return sendJson(res, 401, { authenticated: false }, req);
      return sendJson(
        res,
        200,
        {
          authenticated: true,
          operator: auth.session.operatorLabel,
          expiresAt: auth.session.expiresAt,
          idleRemainingMs: Math.max(0, SESSION_IDLE_MS - (Date.now() - auth.session.lastSeen)),
          recentSecurityEvents: authAudit.slice(0, 8),
        },
        req
      );
    }

    // 5. Protected Admin State Read Endpoint (Live Monitoring)
    if (pathname === '/api/admin/state') {
      if (req.method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      const auth = getValidSession(req);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' }, req);
      const state = await loadOpsState();
      return sendJson(res, 200, { ok: true, state, securityEvents: authAudit.slice(0, 10) }, req);
    }

    // 6. Protected Admin State Mutation Endpoint (CSRF + Same-Origin)
    if (pathname === '/api/admin/state/action') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' }, req);
      if (!isSameOrigin(req)) return sendJson(res, 403, { error: 'Cross-origin request rejected' }, req);
      const auth = getValidSession(req);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' }, req);
      if (!verifyCsrf(req, auth.session.csrfToken)) {
        return sendJson(res, 403, { error: 'Invalid security token.' }, req);
      }

      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        const status = err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
        return sendJson(res, status, { error: 'Invalid request payload.' }, req);
      }

      return withOpsState(async (state, save) => {
      const action = sanitizeText(body.action, 48);

      switch (action) {
        case 'addSquad': {
          const name = sanitizeText(body.name, 100);
          const lead = sanitizeText(body.lead, 100);
          const email = sanitizeText(body.email, 140).toLowerCase() || 'pending@team.in';
          const phone = sanitizeText(body.phone, 32) || 'Not provided';
          const org = sanitizeText(body.org, 140);
          const track = sanitizeText(body.track, 160) || 'Undecided';
          const size = Math.min(5, Math.max(3, Number(body.size) || 4));
          if (!name || !lead || !org) {
            return sendJson(res, 400, { error: 'Squad name, lead, and organization are required.' }, req);
          }
          const id = `AQ-${String(state.nextSeq).padStart(2, '0')}`;
          state.nextSeq += 1;
          const feeTotal = size * state.feePerMember;
          state.squads.unshift({
            id, name, lead, email, phone, org, size, feeTotal, track,
            payment: 'Pending', finalist: false, score: 0, repo: 'Pending submission',
            members: [`${lead} (Lead)`],
            createdAt: new Date().toISOString(),
            source: 'admin_manual',
          });
          pushOpsAudit(state, `Added squad manually: ${id} ${name}`);
          break;
        }
        case 'setPayment': {
          const allowed = new Set(['Confirmed', 'Pending', 'Flagged']);
          const status = sanitizeText(body.status, 20);
          const squad = state.squads.find((s) => s.id === body.id);
          if (!squad || !allowed.has(status)) return sendJson(res, 400, { error: 'Invalid squad or payment status.' }, req);
          squad.payment = status;
          pushOpsAudit(state, `Set payment to ${status} for ${squad.id} ${squad.name}`);
          break;
        }
        case 'toggleFinalist': {
          const squad = state.squads.find((s) => s.id === body.id);
          if (!squad) return sendJson(res, 404, { error: 'Squad not found.' }, req);
          if (!squad.finalist && state.squads.filter((s) => s.finalist).length >= 10) {
            return sendJson(res, 400, { error: 'Top 10 Finalist limit reached (10/10).' }, req);
          }
          squad.finalist = !squad.finalist;
          pushOpsAudit(state, `${squad.finalist ? 'Shortlisted' : 'Removed'} ${squad.id} ${squad.name} ${squad.finalist ? 'to' : 'from'} Top 10`);
          break;
        }
        case 'setScore': {
          const squad = state.squads.find((s) => s.id === body.id);
          if (!squad) return sendJson(res, 404, { error: 'Squad not found.' }, req);
          const score = Math.min(100, Math.max(0, Math.round(Number(body.score) || 0)));
          squad.score = score;
          pushOpsAudit(state, `Updated jury score for ${squad.id} ${squad.name} to ${score}/100`);
          break;
        }
        case 'deleteSquad': {
          const idx = state.squads.findIndex((s) => s.id === body.id);
          if (idx === -1) return sendJson(res, 404, { error: 'Squad not found.' }, req);
          const [removed] = state.squads.splice(idx, 1);
          pushOpsAudit(state, `Deleted squad ${removed.id} ${removed.name}`);
          break;
        }
        case 'addProblem': {
          const title = sanitizeText(body.title, 120);
          if (!title) return sendJson(res, 400, { error: 'Problem title is required.' }, req);
          const code = sanitizeText(body.code, 16) || `Q-${String(state.problems.length + 1).padStart(2, '0')}`;
          state.problems.push({
            code,
            title,
            category: sanitizeText(body.category, 60) || 'Quantum Computing',
            difficulty: sanitizeText(body.difficulty, 30) || 'Intermediate',
            released: false,
            summary: sanitizeText(body.summary, 280) || '',
          });
          pushOpsAudit(state, `Added problem statement ${code} ${title}`);
          break;
        }
        case 'toggleProblem': {
          const idx = Number(body.index);
          if (!Number.isInteger(idx) || !state.problems[idx]) return sendJson(res, 404, { error: 'Problem not found.' }, req);
          state.problems[idx].released = !state.problems[idx].released;
          pushOpsAudit(state, `${state.problems[idx].released ? 'Released' : 'Locked'} problem ${state.problems[idx].code}`);
          break;
        }
        case 'toggleAllProblems': {
          if (!state.problems.length) break;
          const next = state.problems.some((p) => !p.released);
          state.problems.forEach((p) => { p.released = next; });
          pushOpsAudit(state, `${next ? 'Published' : 'Locked'} all problem statements`);
          break;
        }
        case 'addSchedule': {
          const label = sanitizeText(body.label, 100);
          const date = sanitizeText(body.date, 80);
          if (!label || !date) return sendJson(res, 400, { error: 'Milestone label and date are required.' }, req);
          state.schedule.push({
            id: `s-${Date.now()}`,
            label,
            date,
            detail: sanitizeText(body.detail, 220),
          });
          pushOpsAudit(state, `Added schedule milestone: ${label}`);
          break;
        }
        case 'updateSchedule': {
          const idx = Number(body.index);
          if (!Number.isInteger(idx) || !state.schedule[idx]) return sendJson(res, 404, { error: 'Milestone not found.' }, req);
          if (body.label !== undefined) state.schedule[idx].label = sanitizeText(body.label, 100);
          if (body.date !== undefined) state.schedule[idx].date = sanitizeText(body.date, 80);
          break;
        }
        case 'addPrize': {
          const place = sanitizeText(body.place, 100);
          const amount = sanitizeText(body.amount, 40);
          if (!place || !amount) return sendJson(res, 400, { error: 'Prize title and amount are required.' }, req);
          state.prizes.push({
            id: `p-${Date.now()}`,
            place,
            amount,
            perks: sanitizeText(body.perks, 180),
          });
          pushOpsAudit(state, `Added prize tier: ${place}`);
          break;
        }
        case 'updatePrize': {
          const idx = Number(body.index);
          if (!Number.isInteger(idx) || !state.prizes[idx]) return sendJson(res, 404, { error: 'Prize not found.' }, req);
          if (body.amount !== undefined) state.prizes[idx].amount = sanitizeText(body.amount, 40);
          break;
        }
        case 'addRule': {
          const clause = sanitizeText(body.clause, 80) || `Rule ${state.rules.length + 1}`;
          const text = sanitizeText(body.text, 320);
          if (!text) return sendJson(res, 400, { error: 'Rule text is required.' }, req);
          state.rules.push({ id: `r-${Date.now()}`, clause, text, active: true });
          pushOpsAudit(state, `Added rule clause ${clause}`);
          break;
        }
        case 'toggleRule': {
          const idx = Number(body.index);
          if (!Number.isInteger(idx) || !state.rules[idx]) return sendJson(res, 404, { error: 'Rule not found.' }, req);
          state.rules[idx].active = !state.rules[idx].active;
          break;
        }
        case 'updateSettings': {
          if (body.regOpen !== undefined) state.regOpen = Boolean(body.regOpen);
          if (body.feePerMember !== undefined) state.feePerMember = Math.max(0, Math.round(Number(body.feePerMember) || 299));
          if (body.teamSizeRange !== undefined) state.teamSizeRange = sanitizeText(body.teamSizeRange, 80) || '3 to 5 members';
          if (body.venue !== undefined) state.venue = sanitizeText(body.venue, 200);
          pushOpsAudit(state, `Updated configuration (Registration: ${state.regOpen ? 'Open' : 'Closed'}, Fee: ₹${state.feePerMember})`);
          break;
        }
        case 'broadcast': {
          const subject = sanitizeText(body.subject, 140);
          const audience = sanitizeText(body.audience, 30) || 'all';
          if (!subject) return sendJson(res, 400, { error: 'Broadcast subject is required.' }, req);
          pushOpsAudit(state, `Queued broadcast "${subject}" to ${audience}`);
          break;
        }
        case 'clearAllData': {
          const empty = createEmptyOpsState();
          empty.regOpen = state.regOpen;
          empty.feePerMember = state.feePerMember;
          empty.teamSizeRange = state.teamSizeRange;
          empty.venue = state.venue;
          await save(empty);
          return sendJson(res, 200, { ok: true, state: empty }, req);
        }
        default:
          return sendJson(res, 400, { error: 'Unknown admin action.' }, req);
      }

      await save();
      return sendJson(res, 200, { ok: true, state }, req);
      });
    }

    if (pathname.startsWith('/api/admin/')) {
      return sendNotFound(res);
    }

    return next();
  };
}

export function adminAuthVitePlugin() {
  const middleware = createAdminAuthMiddleware();
  return {
    name: 'sia-admin-auth-gateway',
    configureServer(server) {
      server.middlewares.use(middleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use(middleware);
    },
  };
}
