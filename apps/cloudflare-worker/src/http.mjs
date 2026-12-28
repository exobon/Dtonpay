// HTTP response helpers, security headers (HSTS/CSP), rate limiting, and auth extraction.

import { getJwtSecret, timingSafeEqualStr, verifyJwt } from './crypto.mjs';

export const CSP_PUBLIC = [
  "default-src 'self'",
  "img-src 'self' data: https://cdn.jsdelivr.net https:",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "script-src 'self' 'unsafe-inline'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
].join('; ');

export const CSP_TMA = [
  "default-src 'self'",
  "img-src 'self' data: https:",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "script-src 'self' 'unsafe-inline' https://telegram.org https://sad.adsgram.ai https://libtl.com",
  "connect-src 'self' https://sad.adsgram.ai https://libtl.com https://telegram.org",
  'frame-ancestors https://web.telegram.org https://*.telegram.org',
  "base-uri 'self'",
].join('; ');

export const BASE_SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

export function htmlHeaders({ csp = CSP_PUBLIC, frameDeny = true, cacheControl } = {}) {
  const h = {
    'Content-Type': 'text/html; charset=utf-8',
    ...BASE_SECURITY_HEADERS,
    'Content-Security-Policy': csp,
  };
  if (frameDeny) h['X-Frame-Options'] = 'DENY';
  if (cacheControl) h['Cache-Control'] = cacheControl;
  return h;
}

export function jsonRes(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...BASE_SECURITY_HEADERS,
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      ...headers,
    },
  });
}

export function ok(data, status = 200, headers = {}) {
  return jsonRes({ success: true, data }, status, headers);
}

export function fail(code, message, status = 400) {
  return jsonRes({ success: false, error: { code, message } }, status);
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function nowIso() {
  return new Date().toISOString();
}

export function parseCookies(req) {
  const raw = req.headers.get('Cookie') || '';
  const map = {};
  for (const pair of raw.split(';')) {
    const idx = pair.indexOf('=');
    if (idx > 0) map[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
  }
  return map;
}

export function getBotConfig(env) {
  const rawUser = String(env?.TELEGRAM_BOT_USERNAME || '').trim().replace(/^@/, '');
  const validBotUser = /^[A-Za-z0-9_]{5,32}$/.test(rawUser) && rawUser !== 'your_bot_username';
  const botUsername = validBotUser ? rawUser : '';
  const botUrl = validBotUser ? `https://t.me/${botUsername}` : '#bot-setup';

  const rawSupport = String(env?.SUPPORT_LINK || '').trim();
  const validSupport = /^https:\/\/(t\.me|telegram\.me)\/[A-Za-z0-9_+/-]{3,}$/i.test(rawSupport);
  const supportUrl = validSupport ? rawSupport : botUrl !== '#bot-setup' ? botUrl : '#faq';

  return {
    botUsername,
    botUrl,
    botConfigured: Boolean(env?.TELEGRAM_BOT_TOKEN && validBotUser),
    supportUrl,
    supportConfigured: validSupport,
  };
}

export async function getAdminFromRequest(req, env) {
  const secret = getJwtSecret(env);
  if (!secret) return null;
  const auth = req.headers.get('Authorization') || '';
  let token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (!token) token = parseCookies(req).dtonpay_admin_session || null;
  if (!token) return null;
  const payload = await verifyJwt(token, secret);
  return payload?.sub && payload?.role ? payload : null;
}

export async function isHealthAuthorized(req, env) {
  const auth = req.headers.get('Authorization') || '';
  if (auth.startsWith('Bearer ') && env?.HEALTH_TOKEN && env.HEALTH_TOKEN.length >= 16) {
    if (timingSafeEqualStr(auth.slice(7).trim(), env.HEALTH_TOKEN)) {
      return true;
    }
  }
  const admin = await getAdminFromRequest(req, env);
  return Boolean(admin);
}

// Bounded in-memory sliding-window rate limiter (with optional Cloudflare Rate Limit binding)
const RL_STORE = new Map();
function pruneRlStore(nowMs) {
  if (RL_STORE.size < 500) return;
  for (const [k, entry] of RL_STORE) {
    if (entry.resetAt <= nowMs) RL_STORE.delete(k);
  }
}

export async function checkRateLimit(req, env, bucket, limit, windowSec = 60, subject = '') {
  const binding = env?.[`RL_${bucket.toUpperCase()}`];
  const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
  const key = `${bucket}:${subject || ip}`;
  if (binding && typeof binding.limit === 'function') {
    const res = await binding.limit({ key });
    if (!res?.success) {
      return jsonRes(
        {
          success: false,
          error: { code: 'RATE_LIMITED', message: 'Too many requests. Please slow down.' },
        },
        429,
        { 'Retry-After': String(windowSec) },
      );
    }
    return null;
  }
  const nowMs = Date.now();
  pruneRlStore(nowMs);
  const windowMs = windowSec * 1000;
  let entry = RL_STORE.get(key);
  if (!entry || entry.resetAt <= nowMs) {
    entry = { count: 0, resetAt: nowMs + windowMs };
    RL_STORE.set(key, entry);
  }
  entry.count += 1;
  if (entry.count > limit) {
    const retryAfter = Math.max(1, Math.ceil((entry.resetAt - nowMs) / 1000));
    return jsonRes(
      {
        success: false,
        error: { code: 'RATE_LIMITED', message: 'Too many requests. Please slow down.' },
      },
      429,
      { 'Retry-After': String(retryAfter) },
    );
  }
  return null;
}
