// Dtonpay — All-in-one Cloudflare Worker (Landing + Legal Pages + Admin Console + REST API + D1 + Telegram Webhook)
// Zero external runtime dependencies — uses native Web Crypto, Fetch, and Cloudflare D1 bindings.

const NANO_PER_TON = 1_000_000_000n;
const ROLE_RANK = { SUPPORT: 1, ADMIN: 2, SUPER_ADMIN: 3 };
const WD_TRANS = {
  PENDING: ['APPROVED', 'REJECTED'],
  APPROVED: ['PAID', 'REJECTED'],
  REJECTED: [],
  PAID: [],
};

// ---------- Exact BigInt TON / nanoTON utilities ----------
function tonToNano(input) {
  const s = String(input ?? '').trim();
  if (!/^\d+(?:\.\d+)?$/.test(s)) {
    throw new Error('Invalid TON amount. Use a non-negative decimal string (up to 9 decimals).');
  }
  const [w = '0', f = ''] = s.split('.');
  if (f.length > 9) {
    throw new Error('TON amount exceeds 9 decimal places (rounding rejected).');
  }
  return BigInt(w) * NANO_PER_TON + BigInt(f.padEnd(9, '0'));
}

function nanoToTon(val) {
  const n = BigInt(val ?? 0);
  const neg = n < 0n;
  const abs = neg ? -n : n;
  const whole = abs / NANO_PER_TON;
  const frac = (abs % NANO_PER_TON).toString().padStart(9, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole}${frac ? '.' + frac : ''}`;
}

function crc16Xmodem(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function validateTonAddress(addr) {
  const s = String(addr ?? '').trim();
  if (!s) return { valid: false, reason: 'Wallet address cannot be empty.' };
  if (/^(0|-1):[0-9a-fA-F]{64}$/.test(s)) {
    return { valid: true, normalized: s.toLowerCase() };
  }
  const urlSafe = s.replace(/\+/g, '-').replace(/\//g, '_');
  if (!/^[A-Za-z0-9_-]{48}$/.test(urlSafe)) {
    return { valid: false, reason: 'Expected 48-char TON address (UQ.../EQ...) or raw 0:...' };
  }
  try {
    const b64 = urlSafe.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64);
    if (bin.length !== 36) return { valid: false, reason: 'Invalid address byte length.' };
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    if (![0x11, 0x51, 0x91, 0xd1].includes(bytes[0])) {
      return { valid: false, reason: 'Unsupported TON address tag.' };
    }
    if (bytes[1] !== 0x00 && bytes[1] !== 0xff) {
      return { valid: false, reason: 'Invalid workchain.' };
    }
    const expected = crc16Xmodem(bytes.slice(0, 34));
    const actual = ((bytes[34] << 8) | bytes[35]) & 0xffff;
    if (expected !== actual) return { valid: false, reason: 'TON address checksum failed.' };
    return { valid: true, normalized: urlSafe };
  } catch {
    return { valid: false, reason: 'Could not decode TON address.' };
  }
}

// ---------- Crypto (WebCrypto JWT + timing-safe + PBKDF2) ----------
function b64urlEncode(bytes) {
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(str.length / 4) * 4, '=');
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmacSign(data, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return b64urlEncode(new Uint8Array(sig));
}

async function signJwt(payload, secret, ttlSec = 43200) {
  const enc = new TextEncoder();
  const header = b64urlEncode(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const body = b64urlEncode(
    enc.encode(
      JSON.stringify({
        ...payload,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + ttlSec,
      }),
    ),
  );
  const sig = await hmacSign(`${header}.${body}`, secret);
  return `${header}.${body}.${sig}`;
}

async function verifyJwt(token, secret) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const expected = await hmacSign(`${parts[0]}.${parts[1]}`, secret);
  if (!timingSafeEqualStr(expected, parts[2])) return null;
  try {
    const json = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (!json.exp || json.exp < Math.floor(Date.now() / 1000)) return null;
    return json;
  } catch {
    return null;
  }
}

async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g).map((h) => parseInt(h, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    key,
    256,
  );
  const toHex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `pbkdf2$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'pbkdf2') return false;
  const computed = await hashPassword(password, parts[1]);
  return timingSafeEqualStr(computed, stored);
}

// ---------- Helpers ----------
function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getBotConfig(env) {
  const rawUser = String(env.TELEGRAM_BOT_USERNAME || '').trim().replace(/^@/, '');
  const validBotUser = /^[A-Za-z0-9_]{5,32}$/.test(rawUser) && rawUser !== 'your_bot_username';
  const botUsername = validBotUser ? rawUser : '';
  const botUrl = validBotUser ? `https://t.me/${botUsername}` : '#bot-setup';

  const rawSupport = String(env.SUPPORT_LINK || '').trim();
  const validSupport = /^https:\/\/(t\.me|telegram\.me)\/[A-Za-z0-9_+/-]{3,}$/i.test(rawSupport);
  const supportUrl = validSupport ? rawSupport : botUrl !== '#bot-setup' ? botUrl : '#faq';

  return {
    botUsername,
    botUrl,
    botConfigured: Boolean(env.TELEGRAM_BOT_TOKEN && validBotUser),
    supportUrl,
    supportConfigured: validSupport,
  };
}

const CSP_PUBLIC = [
  "default-src 'self'",
  "img-src 'self' data: https://cdn.jsdelivr.net https:",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "script-src 'self' 'unsafe-inline'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
].join('; ');

const CSP_TMA = [
  "default-src 'self'",
  "img-src 'self' data: https:",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "script-src 'self' 'unsafe-inline' https://telegram.org https://sad.adsgram.ai https://libtl.com",
  "connect-src 'self' https://sad.adsgram.ai https://libtl.com https://telegram.org",
  "frame-ancestors https://web.telegram.org https://*.telegram.org",
  "base-uri 'self'",
].join('; ');

const BASE_SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

function htmlHeaders({ csp = CSP_PUBLIC, frameDeny = true, cacheControl } = {}) {
  const h = {
    'Content-Type': 'text/html; charset=utf-8',
    ...BASE_SECURITY_HEADERS,
    'Content-Security-Policy': csp,
  };
  if (frameDeny) h['X-Frame-Options'] = 'DENY';
  if (cacheControl) h['Cache-Control'] = cacheControl;
  return h;
}

// Bounded in-memory sliding-window rate limiter (with optional Cloudflare Rate Limit binding)
const RL_STORE = new Map();
function pruneRlStore(nowMs) {
  if (RL_STORE.size < 500) return;
  for (const [k, entry] of RL_STORE) {
    if (entry.resetAt <= nowMs) RL_STORE.delete(k);
  }
}

async function checkRateLimit(req, env, bucket, limit, windowSec = 60, subject = '') {
  const binding = env?.[`RL_${bucket.toUpperCase()}`];
  const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
  const key = `${bucket}:${subject || ip}`;
  if (binding && typeof binding.limit === 'function') {
    const res = await binding.limit({ key });
    if (!res?.success) {
      return jsonRes(
        { success: false, error: { code: 'RATE_LIMITED', message: 'Too many requests. Please slow down.' } },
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
      { success: false, error: { code: 'RATE_LIMITED', message: 'Too many requests. Please slow down.' } },
      429,
      { 'Retry-After': String(retryAfter) },
    );
  }
  return null;
}

function jsonRes(data, status = 200, headers = {}) {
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
function ok(data, status = 200, headers = {}) {
  return jsonRes({ success: true, data }, status, headers);
}
function fail(code, message, status = 400) {
  return jsonRes({ success: false, error: { code, message } }, status);
}
function nowIso() {
  return new Date().toISOString();
}
function parseCookies(req) {
  const raw = req.headers.get('Cookie') || '';
  const map = {};
  for (const pair of raw.split(';')) {
    const idx = pair.indexOf('=');
    if (idx > 0) map[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
  }
  return map;
}
function getJwtSecret(env) {
  return env.JWT_SECRET && env.JWT_SECRET.length >= 32 ? env.JWT_SECRET : null;
}

async function getAdminFromRequest(req, env) {
  const secret = getJwtSecret(env);
  if (!secret) return null;
  const auth = req.headers.get('Authorization') || '';
  let token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (!token) token = parseCookies(req).dtonpay_admin_session || null;
  if (!token) return null;
  const payload = await verifyJwt(token, secret);
  return payload?.sub && payload?.role ? payload : null;
}

async function isHealthAuthorized(req, env) {
  const auth = req.headers.get('Authorization') || '';
  if (auth.startsWith('Bearer ') && env.HEALTH_TOKEN && env.HEALTH_TOKEN.length >= 16) {
    if (timingSafeEqualStr(auth.slice(7).trim(), env.HEALTH_TOKEN)) {
      return true;
    }
  }
  const admin = await getAdminFromRequest(req, env);
  return Boolean(admin);
}

async function recordAudit(db, adminId, action, entityType, entityId, details, ip) {
  await db
    .prepare(
      'INSERT INTO admin_audit_logs (id, admin_id, action, entity_type, entity_id, details_json, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(
      crypto.randomUUID(),
      adminId,
      action,
      entityType,
      entityId || null,
      JSON.stringify(details || {}),
      ip || null,
      nowIso(),
    )
    .run();
}

async function getSettings(db) {
  let s = await db.prepare('SELECT * FROM campaign_settings WHERE id = 1').first();
  if (!s) {
    await db
      .prepare('INSERT OR IGNORE INTO campaign_settings (id, updated_at) VALUES (1, ?)')
      .bind(nowIso())
      .run();
    s = await db.prepare('SELECT * FROM campaign_settings WHERE id = 1').first();
  }
  return s;
}

function formatSettings(s) {
  return {
    id: s.id,
    campaignName: s.campaign_name,
    welcomeRewardNano: String(s.welcome_reward_nano),
    referralRewardNano: String(s.referral_reward_nano),
    minWithdrawalNano: String(s.min_withdrawal_nano),
    displayRewardPoolNano: String(s.display_reward_pool_nano),
    contestPrizePoolNano: String(s.contest_prize_pool_nano),
    welcomeRewardTon: nanoToTon(s.welcome_reward_nano),
    referralRewardTon: nanoToTon(s.referral_reward_nano),
    minWithdrawalTon: nanoToTon(s.min_withdrawal_nano),
    displayRewardPoolTon: nanoToTon(s.display_reward_pool_nano),
    contestPrizePoolTon: nanoToTon(s.contest_prize_pool_nano),
    contestWinnerCount: s.contest_winner_count,
    requireTaskForReferralQualification: Boolean(s.require_task_for_referral),
    minTasksForReferralQualification: s.min_tasks_for_referral,
    welcomeMessage: s.welcome_message,
    rulesMessage: s.rules_message,
    payoutNoticeMessage: s.payout_notice_message,
    isPoolFundingVerified: Boolean(s.is_pool_funding_verified),
    fundingVerificationNote: s.funding_verification_note,
    payoutMethodLabel: 'Manual admin processing',
    updatedAt: s.updated_at,
  };
}

async function getUserBalance(db, userId) {
  const { results } = await db
    .prepare('SELECT type, amount_nano FROM reward_ledger_entries WHERE user_id = ?')
    .bind(userId)
    .all();
  let available = 0n;
  let lifetime = 0n;
  let referral = 0n;
  for (const r of results || []) {
    const amt = BigInt(r.amount_nano);
    available += amt;
    if (amt > 0n && r.type !== 'WITHDRAWAL_RELEASE') lifetime += amt;
    if (r.type === 'REFERRAL_REWARD' && amt > 0n) referral += amt;
  }
  const pendingRow = await db
    .prepare(
      "SELECT COALESCE(SUM(amount_nano), 0) AS total FROM withdrawals WHERE user_id = ? AND status IN ('PENDING','APPROVED')",
    )
    .bind(userId)
    .first();
  const pending = BigInt(pendingRow?.total ?? 0);
  return {
    availableNano: available.toString(),
    pendingWithdrawalNano: pending.toString(),
    lifetimeRewardsNano: lifetime.toString(),
    referralRewardsNano: referral.toString(),
    availableTon: nanoToTon(available),
    pendingWithdrawalTon: nanoToTon(pending),
    lifetimeRewardsTon: nanoToTon(lifetime),
    referralRewardsTon: nanoToTon(referral),
  };
}

async function creditLedgerOnce(
  db,
  { userId, type, amountNano, idempotencyKey, description, refType, refId },
) {
  const res = await db
    .prepare(
      'INSERT OR IGNORE INTO reward_ledger_entries (id, user_id, type, amount_nano, idempotency_key, description, reference_type, reference_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(
      crypto.randomUUID(),
      userId,
      type,
      Number(amountNano),
      idempotencyKey,
      description,
      refType || null,
      refId || null,
      nowIso(),
    )
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

function genRefCode(tgId) {
  const rnd = [...crypto.getRandomValues(new Uint8Array(3))]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  return `TON${BigInt(tgId).toString(36).toUpperCase().slice(-4)}${rnd}`;
}

async function getLeaderboard(db, limit = 10) {
  const { results } = await db
    .prepare(
      `SELECT u.id, u.username, u.first_name, COUNT(r.id) AS qualified_referrals
       FROM referrals r
       JOIN users u ON u.id = r.referrer_id
       WHERE r.status = 'QUALIFIED' AND u.status = 'ACTIVE'
       GROUP BY u.id
       ORDER BY qualified_referrals DESC
       LIMIT ?`,
    )
    .bind(Math.min(Math.max(limit, 1), 100))
    .all();
  return (results || []).map((row, idx) => ({
    rank: idx + 1,
    displayName: row.username ? `@${row.username}` : row.first_name || `User #${idx + 1}`,
    qualifiedReferrals: Number(row.qualified_referrals),
  }));
}

// ---------- Core Bot / Airdrop Operations ----------
async function registerUser(db, input) {
  const tgId = String(input.telegramId);
  const rawRef = String(input.referralCode || '').trim().replace(/^ref_/i, '') || null;
  const settings = await getSettings(db);
  const ts = nowIso();

  let user = await db.prepare('SELECT * FROM users WHERE telegram_id = ?').bind(tgId).first();
  const isNewUser = !user;
  let referralNote = null;

  if (!user) {
    let referrerId = null;
    if (rawRef) {
      const refUser = await db
        .prepare('SELECT * FROM users WHERE referral_code = ?')
        .bind(rawRef)
        .first();
      if (!refUser) referralNote = 'Referral code not found.';
      else if (refUser.telegram_id === tgId) referralNote = 'Self-referrals are not allowed.';
      else if (refUser.status !== 'ACTIVE') referralNote = 'Referrer account is inactive.';
      else referrerId = refUser.id;
    }
    const id = crypto.randomUUID();
    const refCode = genRefCode(tgId);
    await db
      .prepare(
        'INSERT INTO users (id, telegram_id, username, first_name, last_name, language_code, referral_code, referred_by_id, status, last_active_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .bind(
        id,
        tgId,
        input.username || null,
        input.firstName || null,
        input.lastName || null,
        input.languageCode || null,
        refCode,
        referrerId,
        'ACTIVE',
        ts,
        ts,
        ts,
      )
      .run();
    user = await db.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();

    if (referrerId) {
      await db
        .prepare(
          'INSERT OR IGNORE INTO referrals (id, referrer_id, referred_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
        )
        .bind(crypto.randomUUID(), referrerId, id, 'PENDING', ts, ts)
        .run();
    }
  } else {
    if (rawRef) {
      referralNote =
        rawRef === user.referral_code
          ? 'Self-referrals are not allowed.'
          : 'You are already registered; referral attribution cannot be changed.';
    }
    await db
      .prepare(
        'UPDATE users SET username = COALESCE(?, username), first_name = COALESCE(?, first_name), last_active_at = ?, updated_at = ? WHERE id = ?',
      )
      .bind(input.username || null, input.firstName || null, ts, ts, user.id)
      .run();
  }

  let welcomeCredited = false;
  if (
    user.status === 'ACTIVE' &&
    !user.welcome_rewarded_at &&
    BigInt(settings.welcome_reward_nano) > 0n
  ) {
    welcomeCredited = await creditLedgerOnce(db, {
      userId: user.id,
      type: 'WELCOME_REWARD',
      amountNano: BigInt(settings.welcome_reward_nano),
      idempotencyKey: `welcome:${user.id}`,
      description: `Welcome reward (${nanoToTon(settings.welcome_reward_nano)} TON)`,
      refType: 'USER',
      refId: user.id,
    });
    if (welcomeCredited) {
      await db
        .prepare('UPDATE users SET welcome_rewarded_at = ?, updated_at = ? WHERE id = ?')
        .bind(ts, ts, user.id)
        .run();
    }
  }

  const balance = await getUserBalance(db, user.id);
  return {
    isNewUser,
    user,
    welcomeCredited,
    referralNote,
    balance,
    settings: formatSettings(settings),
  };
}

async function tryQualifyReferral(db, referredUserId, settings) {
  const ref = await db
    .prepare("SELECT * FROM referrals WHERE referred_id = ? AND status = 'PENDING'")
    .bind(referredUserId)
    .first();
  if (!ref) return false;
  const referrer = await db.prepare('SELECT * FROM users WHERE id = ?').bind(ref.referrer_id).first();
  if (!referrer || referrer.status !== 'ACTIVE') return false;

  if (settings.require_task_for_referral) {
    const cnt = await db
      .prepare("SELECT COUNT(*) AS c FROM task_completions WHERE user_id = ? AND status = 'COMPLETED'")
      .bind(referredUserId)
      .first();
    if (Number(cnt?.c ?? 0) < Number(settings.min_tasks_for_referral)) return false;
  }

  const amt = BigInt(settings.referral_reward_nano);
  const credited = await creditLedgerOnce(db, {
    userId: ref.referrer_id,
    type: 'REFERRAL_REWARD',
    amountNano: amt,
    idempotencyKey: `referral:${ref.id}`,
    description: `Qualified referral reward (${nanoToTon(amt)} TON)`,
    refType: 'REFERRAL',
    refId: ref.id,
  });
  if (credited) {
    const ts = nowIso();
    await db
      .prepare(
        "UPDATE referrals SET status = 'QUALIFIED', reward_nano_snapshot = ?, qualified_at = ?, updated_at = ? WHERE id = ?",
      )
      .bind(Number(amt), ts, ts, ref.id)
      .run();
    return { qualified: true, referrerTelegramId: referrer.telegram_id, amountTon: nanoToTon(amt) };
  }
  return false;
}

// ---------- Telegram Bot Helpers ----------
async function tgCall(token, method, body) {
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return res.json();
}

function mainMenuKb() {
  return {
    inline_keyboard: [
      [
        {
          text: '🚀 Open Mini App (Earn Ads)',
          web_app: { url: 'https://dtonpay.rightsreviews365.workers.dev/app' },
        },
      ],
      [
        { text: 'Complete Tasks', callback_data: 'menu:tasks' },
        { text: 'My Balance', callback_data: 'menu:balance' },
      ],
      [
        { text: 'Daily Check-In', callback_data: 'menu:checkin' },
        { text: 'Invite Friends', callback_data: 'menu:referrals' },
      ],
      [
        { text: 'Leaderboard', callback_data: 'menu:leaderboard' },
        { text: 'Withdraw', callback_data: 'menu:withdraw' },
      ],
      [{ text: 'Help / Rules', callback_data: 'menu:help' }],
    ],
  };
}

async function handleTelegramUpdate(update, env) {
  const token = env.TELEGRAM_BOT_TOKEN;
  const db = env.DB;
  const botCfg = getBotConfig(env);

  if (update.message?.text) {
    const msg = update.message;
    const chatId = msg.chat.id;
    const from = msg.from;
    const tgId = String(from.id);
    const text = msg.text.trim();

    if (text.startsWith('/start')) {
      await db.prepare('DELETE FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).run();
      await db.prepare('DELETE FROM task_verify_sessions WHERE telegram_id = ?').bind(tgId).run();
      const parts = text.split(/\s+/);
      const refCode = parts[1]?.toLowerCase().startsWith('ref_') ? parts[1].slice(4) : null;
      const reg = await registerUser(db, {
        telegramId: tgId,
        username: from.username,
        firstName: from.first_name,
        lastName: from.last_name,
        languageCode: from.language_code,
        referralCode: refCode,
      });
      const { results: activeTasks } = await db
        .prepare('SELECT * FROM tasks WHERE is_active = 1 AND is_archived = 0 ORDER BY sort_order ASC')
        .all();
      const tgTasks = (activeTasks || []).filter((t) => t.type === 'TELEGRAM_CHANNEL');
      const xTasks = (activeTasks || []).filter((t) => t.type === 'X_FOLLOW');
      const igTasks = (activeTasks || []).filter((t) => t.type === 'INSTAGRAM_FOLLOW');
      const poolNote = reg.settings.isPoolFundingVerified ? 'verified' : 'display target';
      const lines = [
        `🪂 <b>${escapeHtml(reg.settings.campaignName)}</b>`,
        ``,
        `🎁 Welcome Bonus: <b>${escapeHtml(reg.settings.welcomeRewardTon)} TON</b>` +
          (reg.welcomeCredited ? ` <i>(credited ✅)</i>` : ''),
        `👥 Referral: <b>${escapeHtml(reg.settings.referralRewardTon)} TON</b> <i>(per qualified user)</i>`,
        `📤 Min. Withdrawal: <b>${escapeHtml(reg.settings.minWithdrawalTon)} TON</b>`,
        ``,
        `🎁 Reward Pool: <b>${escapeHtml(reg.settings.displayRewardPoolTon)} TON</b> <i>(${poolNote})</i>`,
        `🏆 Winners: For all valid users`,
        `🏆 Top ${escapeHtml(reg.settings.contestWinnerCount)} Referrals will share <b>${escapeHtml(reg.settings.contestPrizePoolTon)} TON</b> <i>(${poolNote})</i>`,
        `🛡 Distribution: <i>Manual admin processing (not instant)</i>`,
        ``,
        `———————————————`,
        `📝 <b>Mandatory Tasks:</b>`,
      ];
      if (tgTasks.length) {
        lines.push(``, `✔️ <b>Join our Telegram Channel${tgTasks.length > 1 ? 's' : ''}:</b>`);
        for (const t of tgTasks) {
          const label = t.telegram_chat_id || t.title;
          lines.push(
            t.target_url
              ? `🔹 <a href="${escapeHtml(t.target_url)}">${escapeHtml(label)}</a>`
              : `🔹 ${escapeHtml(label)}`,
          );
        }
      }
      if (xTasks.length) {
        lines.push(``, `✔️ <b>Follow our X (Twitter) Account${xTasks.length > 1 ? 's' : ''}</b> <i>(Self-Attested)</i>:`);
        for (const t of xTasks) {
          lines.push(`🔹 ${escapeHtml(t.target_url || t.title)}`);
        }
      }
      if (igTasks.length) {
        lines.push(``, `✔️ <b>Follow our Instagram Account${igTasks.length > 1 ? 's' : ''}</b> <i>(Self-Attested)</i>:`);
        for (const t of igTasks) {
          lines.push(`🔹 ${escapeHtml(t.target_url || t.title)}`);
        }
      }
      lines.push(`———————————————`);
      if (reg.referralNote) lines.push(``, `ℹ️ <i>${escapeHtml(reg.referralNote)}</i>`);
      lines.push(``, `✅ Click below button to verify your entry and proceed further.`);
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: lines.join('\n'),
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        reply_markup: {
          inline_keyboard: [[{ text: 'Done ✅ Check Now', callback_data: 'start:check' }]],
        },
      });
      return;
    }

    const tSess = await db
      .prepare('SELECT * FROM task_verify_sessions WHERE telegram_id = ?')
      .bind(tgId)
      .first();
    if (tSess) {
      const handle = text.replace(/^@/, '').trim();
      if (!/^[A-Za-z0-9._]{2,30}$/.test(handle)) {
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: `Please send a valid ${tSess.platform} username (e.g. @yourname — letters, numbers, dots, underscores only).`,
        });
        return;
      }
      await db.prepare('DELETE FROM task_verify_sessions WHERE telegram_id = ?').bind(tgId).run();
      const user = await db.prepare('SELECT * FROM users WHERE telegram_id = ?').bind(tgId).first();
      const t = await db.prepare('SELECT * FROM tasks WHERE id = ? AND is_active = 1 AND is_archived = 0').bind(tSess.task_id).first();
      if (!user || !t) {
        await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'Task is no longer available.', reply_markup: mainMenuKb() });
        return;
      }
      const already = await db.prepare('SELECT id FROM task_completions WHERE user_id = ? AND task_id = ?').bind(user.id, t.id).first();
      if (!already) {
        const evidence = `SELF_ATTESTED_HANDLE:${tSess.platform}:@${handle}`;
        await db
          .prepare('INSERT INTO task_completions (id, user_id, task_id, verification_method, status, evidence, reward_nano_snapshot, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
          .bind(crypto.randomUUID(), user.id, t.id, t.verification_method, 'COMPLETED', evidence, t.reward_nano, nowIso())
          .run();
        if (BigInt(t.reward_nano) > 0n) {
          await creditLedgerOnce(db, {
            userId: user.id,
            type: 'TASK_REWARD',
            amountNano: BigInt(t.reward_nano),
            idempotencyKey: `task:${user.id}:${t.id}`,
            description: `Task: ${t.title}`,
            refType: 'TASK',
            refId: t.id,
          });
        }
      }
      const settings = await getSettings(db);
      const qual = await tryQualifyReferral(db, user.id, settings);
      if (qual && qual.referrerTelegramId) {
        await tgCall(token, 'sendMessage', {
          chat_id: qual.referrerTelegramId,
          text: `🎉 Your referral just completed a task! +${qual.amountTon} TON credited.`,
        }).catch(() => {});
      }
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: [
          `✅ <b>${escapeHtml(t.title)}</b> submitted!`,
          `Saved handle: <code>@${escapeHtml(handle)}</code> <i>(self-attested — admin may verify before payout)</i>`,
        ].join('\n'),
        parse_mode: 'HTML',
        reply_markup: mainMenuKb(),
      });
      return;
    }

    const sess = await db
      .prepare('SELECT * FROM withdraw_sessions WHERE telegram_id = ?')
      .bind(tgId)
      .first();
    if (sess) {
      if (sess.stage === 'AWAITING_AMOUNT') {
        try {
          const nano = tonToNano(text);
          if (nano <= 0n) throw new Error('Amount must be greater than 0.');
        } catch (e) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: `Invalid amount: ${e.message}`,
          });
          return;
        }
        await db
          .prepare(
            'UPDATE withdraw_sessions SET stage = ?, amount_ton = ?, updated_at = ? WHERE telegram_id = ?',
          )
          .bind('AWAITING_WALLET', text, nowIso(), tgId)
          .run();
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: `Amount noted: ${text} TON.\nNow send your TON wallet address (UQ..., EQ..., or raw 0:...).`,
        });
        return;
      }
      if (sess.stage === 'AWAITING_WALLET') {
        const v = validateTonAddress(text);
        if (!v.valid) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: `Invalid TON address: ${v.reason}`,
          });
          return;
        }
        await db.prepare('DELETE FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).run();
        const user = await db.prepare('SELECT * FROM users WHERE telegram_id = ?').bind(tgId).first();
        if (!user || user.status !== 'ACTIVE') {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: 'Account not active. Send /start first.',
          });
          return;
        }
        const settings = await getSettings(db);
        const amountNano = tonToNano(sess.amount_ton);
        if (amountNano < BigInt(settings.min_withdrawal_nano)) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: `Minimum withdrawal is ${nanoToTon(settings.min_withdrawal_nano)} TON.`,
            reply_markup: mainMenuKb(),
          });
          return;
        }
        const openPending = await db
          .prepare("SELECT COUNT(*) AS c FROM withdrawals WHERE user_id = ? AND status = 'PENDING'")
          .bind(user.id)
          .first();
        if (Number(openPending?.c ?? 0) > 0) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: 'You already have a PENDING withdrawal request awaiting manual review.',
            reply_markup: mainMenuKb(),
          });
          return;
        }
        const bal = await getUserBalance(db, user.id);
        if (amountNano > BigInt(bal.availableNano)) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: `Insufficient balance. Available: ${bal.availableTon} TON.`,
            reply_markup: mainMenuKb(),
          });
          return;
        }
        const shared = await db
          .prepare('SELECT id FROM withdrawals WHERE wallet_address = ? AND user_id != ? LIMIT 1')
          .bind(v.normalized, user.id)
          .first();
        const wdId = crypto.randomUUID();
        const ts = nowIso();
        await db
          .prepare(
            'INSERT INTO withdrawals (id, user_id, amount_nano, wallet_address, status, idempotency_key, flagged_reason, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
          )
          .bind(
            wdId,
            user.id,
            Number(amountNano),
            v.normalized,
            'PENDING',
            `wd_req:${wdId}`,
            shared ? 'Wallet shared with another account — manual review recommended.' : null,
            ts,
            ts,
          )
          .run();
        await creditLedgerOnce(db, {
          userId: user.id,
          type: 'WITHDRAWAL_RESERVE',
          amountNano: -amountNano,
          idempotencyKey: `wd_reserve:${wdId}`,
          description: `Withdrawal reserved (PENDING manual review): ${nanoToTon(amountNano)} TON`,
          refType: 'WITHDRAWAL',
          refId: wdId,
        });
        const nextBal = await getUserBalance(db, user.id);
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: `Withdrawal submitted!\nAmount: ${nanoToTon(amountNano)} TON\nWallet: ${v.normalized}\nStatus: PENDING\n\nManual admin processing only (not instant).\nRemaining available balance: ${nextBal.availableTon} TON`,
          reply_markup: mainMenuKb(),
        });
      }
    }
    return;
  }

  if (update.callback_query) {
    const cq = update.callback_query;
    const data = cq.data || '';
    const chatId = cq.message?.chat?.id;
    const tgId = String(cq.from.id);
    await tgCall(token, 'answerCallbackQuery', { callback_query_id: cq.id });
    if (!chatId) return;

    const user = await db.prepare('SELECT * FROM users WHERE telegram_id = ?').bind(tgId).first();
    if (!user) {
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: 'Please send /start first to register.',
      });
      return;
    }

    if (data === 'start:check') {
      const { results: tgTasks } = await db
        .prepare(
          "SELECT * FROM tasks WHERE type = 'TELEGRAM_CHANNEL' AND is_active = 1 AND is_archived = 0 ORDER BY sort_order ASC",
        )
        .all();
      const missing = [];
      const settings = await getSettings(db);
      for (const t of tgTasks || []) {
        if (t.verification_method === 'TELEGRAM_GET_CHAT_MEMBER' && t.telegram_chat_id) {
          const ch = await tgCall(token, 'getChatMember', {
            chat_id: t.telegram_chat_id,
            user_id: Number(tgId),
          });
          if (!ch?.ok || !['member', 'administrator', 'creator'].includes(ch?.result?.status)) {
            missing.push(t.telegram_chat_id);
            continue;
          }
          const already = await db
            .prepare('SELECT id FROM task_completions WHERE user_id = ? AND task_id = ?')
            .bind(user.id, t.id)
            .first();
          if (!already) {
            await db
              .prepare(
                'INSERT INTO task_completions (id, user_id, task_id, verification_method, status, evidence, reward_nano_snapshot, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
              )
              .bind(
                crypto.randomUUID(),
                user.id,
                t.id,
                t.verification_method,
                'COMPLETED',
                `verified:${ch.result.status}`,
                t.reward_nano,
                nowIso(),
              )
              .run();
            if (BigInt(t.reward_nano) > 0n) {
              await creditLedgerOnce(db, {
                userId: user.id,
                type: 'TASK_REWARD',
                amountNano: BigInt(t.reward_nano),
                idempotencyKey: `task:${user.id}:${t.id}`,
                description: `Task: ${t.title}`,
                refType: 'TASK',
                refId: t.id,
              });
            }
          }
        }
      }
      if (missing.length) {
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: [
            '⚠️ <b>Verification Incomplete</b>',
            '',
            'Please join the required Telegram channel(s) first:',
            ...missing.map((m) => `🔹 ${escapeHtml(m)}`),
            '',
            'After joining, tap <b>Done ✅ Check Now</b> again.',
          ].join('\n'),
          parse_mode: 'HTML',
          reply_markup: {
            inline_keyboard: [[{ text: 'Done ✅ Check Now', callback_data: 'start:check' }]],
          },
        });
        return;
      }
      const qual = await tryQualifyReferral(db, user.id, settings);
      if (qual && qual.referrerTelegramId) {
        await tgCall(token, 'sendMessage', {
          chat_id: qual.referrerTelegramId,
          text: `🎉 Your referral just verified! +${qual.amountTon} TON credited to your balance.`,
        }).catch(() => {});
      }
      const bal = await getUserBalance(db, user.id);
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: [
          '✅ <b>Verification Complete!</b>',
          '',
          `💰 Available Balance: <code>${escapeHtml(bal.availableTon)} TON</code>`,
          'Use the menu below to claim Daily Check-In, view tasks, invite friends, or request a withdrawal.',
        ].join('\n'),
        parse_mode: 'HTML',
        reply_markup: mainMenuKb(),
      });
      return;
    }

    if (data === 'menu:main') {
      await db.prepare('DELETE FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).run();
      await db.prepare('DELETE FROM task_verify_sessions WHERE telegram_id = ?').bind(tgId).run();
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: 'Choose an option below:',
        reply_markup: mainMenuKb(),
      });
    } else if (data === 'menu:balance') {
      const bal = await getUserBalance(db, user.id);
      const { results: hist } = await db
        .prepare(
          'SELECT amount_nano, description FROM reward_ledger_entries WHERE user_id = ? ORDER BY created_at DESC LIMIT 8',
        )
        .bind(user.id)
        .all();
      const lines = [
        'Your TON Balance',
        `Available: ${bal.availableTon} TON`,
        `Pending Withdrawal: ${bal.pendingWithdrawalTon} TON`,
        `Lifetime Rewards: ${bal.lifetimeRewardsTon} TON`,
        `Referral Rewards: ${bal.referralRewardsTon} TON`,
        '',
        'Recent Balance History:',
        ...(hist?.length
          ? hist.map((h) => `• ${nanoToTon(h.amount_nano)} TON — ${h.description}`)
          : ['No entries yet.']),
      ];
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: lines.join('\n'),
        reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
      });
    } else if (data === 'menu:referrals') {
      const inv = await db
        .prepare('SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ?')
        .bind(user.id)
        .first();
      const qual = await db
        .prepare("SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ? AND status = 'QUALIFIED'")
        .bind(user.id)
        .first();
      const bal = await getUserBalance(db, user.id);
      const refLine = botCfg.botUsername
        ? `Link: https://t.me/${botCfg.botUsername}?start=ref_${user.referral_code}`
        : `Code: ${user.referral_code}`;
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: [
          'Invite Friends & Earn',
          `Referral Code: ${user.referral_code}`,
          refLine,
          '',
          `Total Invited: ${inv?.c ?? 0}`,
          `Qualified Referrals: ${qual?.c ?? 0}`,
          `Referral Rewards Earned: ${bal.referralRewardsTon} TON`,
        ].join('\n'),
        reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
      });
    } else if (data === 'menu:checkin') {
      const today = new Date().toISOString().slice(0, 10);
      const yesterday = new Date(Date.now() - 86400000).toISOString().slice(0, 10);
      const idempKey = `checkin:${user.id}:${today}`;
      const existing = await db
        .prepare('SELECT streak, reward_nano FROM daily_checkins WHERE idempotency_key = ?')
        .bind(idempKey)
        .first();
      if (existing) {
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: [
            'Daily Check-In Already Claimed',
            `Today (${today} UTC): +${nanoToTon(existing.reward_nano)} TON`,
            `Current Streak: ${existing.streak} day(s)`,
            '',
            'Come back after 00:00 UTC tomorrow to continue your streak!',
          ].join('\n'),
          reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
        });
      } else {
        const last = await db
          .prepare('SELECT check_date, streak FROM daily_checkins WHERE user_id = ? ORDER BY check_date DESC LIMIT 1')
          .bind(user.id)
          .first();
        const streak = last && last.check_date === yesterday ? Number(last.streak) + 1 : 1;
        const schedule = [500000n, 700000n, 900000n, 1100000n, 1300000n, 1500000n, 2000000n];
        const rewardNano = schedule[Math.min(streak, 7) - 1];
        const inserted = await db
          .prepare(
            'INSERT OR IGNORE INTO daily_checkins (id, user_id, check_date, streak, reward_nano, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
          )
          .bind(crypto.randomUUID(), user.id, today, streak, Number(rewardNano), idempKey, nowIso())
          .run();
        if ((inserted.meta?.changes ?? 0) > 0) {
          await creditLedgerOnce(db, {
            userId: user.id,
            type: 'DAILY_CHECKIN',
            amountNano: rewardNano,
            idempotencyKey: idempKey,
            description: `Daily check-in streak Day ${streak} (${nanoToTon(rewardNano)} TON)`,
            refType: 'DAILY_CHECKIN',
            refId: today,
          });
        }
        const bal = await getUserBalance(db, user.id);
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: [
            `Daily Check-In Complete! (Day ${streak})`,
            `Reward Credited: +${nanoToTon(rewardNano)} TON`,
            `Available Balance: ${bal.availableTon} TON`,
            '',
            'Keep checking in every UTC day for bigger rewards (Day 7+ cap: 0.002 TON/day).',
          ].join('\n'),
          reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
        });
      }
    } else if (data === 'menu:leaderboard') {
      const leaders = await getLeaderboard(db, 10);
      const settings = await getSettings(db);
      const lines = [
        'Top Referrers Leaderboard (Qualified Only)',
        `Displayed Contest Pool: ${nanoToTon(settings.contest_prize_pool_nano)} TON (Top ${settings.contest_winner_count})`,
        '',
        ...(leaders.length
          ? leaders.map((l) => `${l.rank}. ${l.displayName} — ${l.qualifiedReferrals} qualified`)
          : ['No qualified referrals yet — claim an early top-10 spot!']),
        '',
        settings.is_pool_funding_verified
          ? 'Pool funding marked verified by admin.'
          : 'Note: Displayed prize pool is a target only, not proof of on-chain funding.',
      ];
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: lines.join('\n'),
        reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
      });
    } else if (data === 'menu:help') {
      const s = await getSettings(db);
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: `Help & Campaign Rules\n\n${s.rules_message}\n\nPayout Notice: ${s.payout_notice_message}`,
        reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
      });
    } else if (data === 'menu:tasks') {
      const { results: tasks } = await db
        .prepare('SELECT * FROM tasks WHERE is_active = 1 AND is_archived = 0 ORDER BY sort_order ASC')
        .all();
      const { results: done } = await db
        .prepare('SELECT task_id FROM task_completions WHERE user_id = ?')
        .bind(user.id)
        .all();
      const doneSet = new Set((done || []).map((d) => d.task_id));
      const lines = [
        'Available Tasks',
        'Telegram tasks use instant verification when bot permissions allow.',
        'X tasks use honest self-attestation (not automatically verified).',
        '',
      ];
      const kb = [];
      for (const t of tasks || []) {
        const isDone = doneSet.has(t.id);
        const rewardLabel =
          BigInt(t.reward_nano) > 0n ? `${nanoToTon(t.reward_nano)} TON` : 'Required to Qualify';
        lines.push(`${isDone ? '[DONE]' : '[OPEN]'} ${t.title} — ${rewardLabel}`);
        if (t.target_url) lines.push(`Link: ${t.target_url}`);
        lines.push('');
        if (!isDone) {
          kb.push([
            {
              text:
                t.verification_method === 'SELF_ATTESTATION'
                  ? `Self-Attest: ${t.title.slice(0, 24)}`
                  : `Verify: ${t.title.slice(0, 28)}`,
              callback_data: `task:verify:${t.id}`,
            },
          ]);
        }
      }
      kb.push([{ text: 'Back to Menu', callback_data: 'menu:main' }]);
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: lines.join('\n'),
        reply_markup: { inline_keyboard: kb },
      });
    } else if (data.startsWith('task:verify:')) {
      const taskId = data.slice('task:verify:'.length);
      const task = await db
        .prepare('SELECT * FROM tasks WHERE id = ? AND is_active = 1 AND is_archived = 0')
        .bind(taskId)
        .first();
      if (!task) {
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: 'Task not found or no longer active.',
        });
        return;
      }
      const existing = await db
        .prepare('SELECT id FROM task_completions WHERE user_id = ? AND task_id = ?')
        .bind(user.id, task.id)
        .first();
      if (existing) {
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: 'You have already completed this task.',
        });
        return;
      }
      let evidence = 'SELF_ATTESTED_BY_USER (not automatically verified via official X API)';
      if (task.verification_method === 'SELF_ATTESTATION') {
        const platform = task.type === 'INSTAGRAM_FOLLOW' ? 'Instagram' : task.type === 'X_FOLLOW' ? 'X' : 'Social';
        await db
          .prepare('INSERT OR REPLACE INTO task_verify_sessions (telegram_id, task_id, platform, created_at) VALUES (?, ?, ?, ?)')
          .bind(tgId, task.id, platform, nowIso())
          .run();
        await tgCall(token, 'sendMessage', {
          chat_id: chatId,
          text: [
            `📝 <b>${escapeHtml(task.title)}</b>`,
            task.target_url ? `Link: ${escapeHtml(task.target_url)}` : '',
            '',
            `After following, reply with your <b>${platform} username</b> (e.g. <code>@yourname</code>).`,
            '<i>Self-attested: Admin may check this handle before approving withdrawals.</i>',
          ].filter(Boolean).join('\n'),
          parse_mode: 'HTML',
          reply_markup: { inline_keyboard: [[{ text: 'Cancel', callback_data: 'menu:main' }]] },
        });
        return;
      }
      if (task.verification_method === 'TELEGRAM_GET_CHAT_MEMBER') {
        const check = await tgCall(token, 'getChatMember', {
          chat_id: task.telegram_chat_id,
          user_id: Number(tgId),
        });
        const status = check?.result?.status;
        if (!check?.ok || !['member', 'administrator', 'creator'].includes(status)) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: `Could not verify membership in ${task.telegram_chat_id}. Please join and retry. (Note: bot needs channel permissions to verify membership.)`,
          });
          return;
        }
        evidence = `verified:${status}`;
      }
      await db
        .prepare(
          'INSERT INTO task_completions (id, user_id, task_id, verification_method, status, evidence, reward_nano_snapshot, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .bind(
          crypto.randomUUID(),
          user.id,
          task.id,
          task.verification_method,
          'COMPLETED',
          evidence,
          task.reward_nano,
          nowIso(),
        )
        .run();
      if (BigInt(task.reward_nano) > 0n) {
        await creditLedgerOnce(db, {
          userId: user.id,
          type: 'TASK_REWARD',
          amountNano: BigInt(task.reward_nano),
          idempotencyKey: `task:${user.id}:${task.id}`,
          description:
            task.verification_method === 'SELF_ATTESTATION'
              ? `Task reward (self-attested): ${task.title}`
              : `Task reward: ${task.title}`,
          refType: 'TASK',
          refId: task.id,
        });
      }
      const settings = await getSettings(db);
      const qRes = await tryQualifyReferral(db, user.id, settings);
      if (qRes && qRes.qualified) {
        await tgCall(token, 'sendMessage', {
          chat_id: Number(qRes.referrerTelegramId),
          text: `A friend you invited has qualified! You earned ${qRes.amountTon} TON.`,
        });
      }
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text:
          task.verification_method === 'SELF_ATTESTATION'
            ? `Self-attestation recorded for "${task.title}". Note: X tasks are NOT automatically verified.`
            : `Verified! "${task.title}" completed.`,
        reply_markup: mainMenuKb(),
      });
    } else if (data === 'menu:withdraw') {
      const bal = await getUserBalance(db, user.id);
      const s = await getSettings(db);
      await db
        .prepare(
          'INSERT OR REPLACE INTO withdraw_sessions (telegram_id, stage, amount_ton, updated_at) VALUES (?, ?, NULL, ?)',
        )
        .bind(tgId, 'AWAITING_AMOUNT', nowIso())
        .run();
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: `Request Withdrawal (Manual Admin Processing)\nAvailable: ${bal.availableTon} TON\nMinimum: ${nanoToTon(s.min_withdrawal_nano)} TON\n\nSend the TON amount to withdraw (e.g. ${nanoToTon(s.min_withdrawal_nano)}).`,
        reply_markup: { inline_keyboard: [[{ text: 'Cancel / Back', callback_data: 'menu:main' }]] },
      });
    }
  }
}

// ---------- HTML Renderers (Dynamic env injection, zero hardcoded usernames) ----------
function renderLandingHtml(env, stats) {
  const cfg = getBotConfig(env);
  const botUrlEsc = escapeHtml(cfg.botUrl);
  const botUserEsc = escapeHtml(cfg.botUsername);
  const supportUrlEsc = escapeHtml(cfg.supportUrl);
  const botTargetAttr = cfg.botUsername ? ' target="_blank" rel="noopener noreferrer"' : '';
  const supportTargetAttr = cfg.supportConfigured || cfg.botUsername ? ' target="_blank" rel="noopener noreferrer"' : '';
  const year = new Date().getUTCFullYear();

  const initialWelcome = escapeHtml(stats?.welcomeRewardTon || '0.003');
  const initialRef = escapeHtml(stats?.referralRewardTon || '0.005');
  const initialMin = escapeHtml(stats?.minWithdrawalTon || '0.003');
  const initialUsers = Number(stats?.totalUsers ?? 0);
  const heroCommunityStat = initialUsers >= 10 ? String(initialUsers) : 'Early Access';
  const heroCommunityLabel = initialUsers >= 10 ? 'Registered Users' : 'Launch Cohort Live';
  const setupNotice = cfg.botUsername
    ? ''
    : '<div class="setup-banner" role="status"><strong>Bot link pending configuration:</strong> Set <code>TELEGRAM_BOT_USERNAME</code> and <code>TELEGRAM_BOT_TOKEN</code> in your Cloudflare Worker environment to activate live Telegram CTAs.</div>';

  return `<!doctype html>
<html lang="en" class="scroll-smooth">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link
      rel="icon"
      type="image/svg+xml"
      href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230098EA'/%3E%3Cpath d='M16 25.6L6.6 10c-.7-1.1.1-2.5 1.4-2.5h16c1.3 0 2.1 1.4 1.4 2.5L16 25.6z' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linejoin='round'/%3E%3Cpath d='M16 7.5v18.1' stroke='%23fff' stroke-width='2.1' stroke-linecap='round'/%3E%3C/svg%3E"
    />
    <title>Dtonpay — Refer &amp; Earn TON Rewards on Telegram</title>
    <meta
      name="description"
      content="Join the Dtonpay TON &amp; Telegram Refer &amp; Earn reward program. Complete community tasks, invite qualified friends, compete in the 150 TON Top-10 contest, and track exact TON balances transparently."
    />
    <meta property="og:title" content="Dtonpay — Refer &amp; Earn TON Rewards on Telegram" />
    <meta
      property="og:description"
      content="1,000 TON total campaign reward pool, including a dedicated 150 TON Top-10 Referrer Contest. Safe one-time registration, exact balance tracking, and manual admin payout review."
    />
    <meta
      property="og:image"
      content="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-hero.jpg"
    />
    <meta property="og:type" content="website" />
    <meta name="twitter:card" content="summary_large_image" />
    <meta name="twitter:title" content="Dtonpay — Refer &amp; Earn TON Rewards on Telegram" />
    <meta
      name="twitter:description"
      content="Complete Telegram &amp; social tasks, invite qualified friends, and track exact TON rewards with transparent rules."
    />
    <meta
      name="twitter:image"
      content="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-hero.jpg"
    />
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link
      href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@500;600&family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@600;700;800&display=swap"
      rel="stylesheet"
    />
    <style>
      :root {
        --bg: #f7fafd;
        --paper: #ffffff;
        --inset: #eef6fc;
        --dark: #071426;
        --dark-card: #0b192c;
        --dark-bar: #0f223b;
        --ink: #071426;
        --muted: #4b5d73;
        --line: #d4e2ee;
        --line-strong: #b6cde0;
        --ton: #0098ea;
        --ton-dark: #0077c2;
        --tg: #2aabee;
        --tg-grad: linear-gradient(135deg, #2aabee 0%, #0088cc 100%);
        --ton-soft: #e6f5fe;
        --ton-soft-border: #bae0fc;
        --green: #0f9f6e;
        --green-bg: #dcfce7;
        --amber-bg: #fef3c7;
        --amber-tx: #92400e;
        --amber-bd: #f59e0b;
      }

      * {
        box-sizing: border-box;
        margin: 0;
        padding: 0;
      }

      html,
      body {
        overflow-x: clip;
        max-width: 100%;
      }

      body {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        background: var(--bg);
        color: var(--ink);
        line-height: 1.5;
      }

      h1,
      h2,
      h3,
      .display {
        font-family: 'Space Grotesk', 'Inter', sans-serif;
      }

      .mono {
        font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      }

      .wrap {
        max-width: 1180px;
        margin: 0 auto;
        padding: 0 22px;
      }

      /* Keyframes */
      @keyframes pulse {
        0%,
        100% {
          box-shadow: 0 0 0 0 rgba(15, 159, 110, 0.45);
        }
        50% {
          box-shadow: 0 0 0 7px rgba(15, 159, 110, 0);
        }
      }
      @keyframes floatY {
        0%,
        100% {
          transform: translateY(0px);
        }
        50% {
          transform: translateY(-7px);
        }
      }
      @keyframes floatChip {
        0%,
        100% {
          transform: translateY(0px);
        }
        50% {
          transform: translateY(-4px);
        }
      }
      @keyframes shimmer {
        0% {
          transform: translateX(-120%) skewX(-20deg);
        }
        100% {
          transform: translateX(220%) skewX(-20deg);
        }
      }
      @keyframes glowDrift {
        0%,
        100% {
          transform: translate(0, 0) scale(1);
          opacity: 0.72;
        }
        50% {
          transform: translate(12px, -10px) scale(1.04);
          opacity: 0.95;
        }
      }
      @keyframes gentleZoom {
        0%,
        100% {
          transform: scale(1.01);
        }
        50% {
          transform: scale(1.045);
        }
      }

      .reveal {
        opacity: 0;
        transform: translateY(18px);
        transition: opacity 0.6s cubic-bezier(0.22, 1, 0.36, 1),
          transform 0.6s cubic-bezier(0.22, 1, 0.36, 1);
      }
      .reveal.visible {
        opacity: 1;
        transform: translateY(0);
      }
      .delay-1 {
        transition-delay: 0.06s;
      }
      .delay-2 {
        transition-delay: 0.14s;
      }
      .delay-3 {
        transition-delay: 0.22s;
      }

      /* Sticky frosted header */
      header {
        position: sticky;
        top: 0;
        z-index: 50;
        height: 64px;
        background: rgba(247, 250, 253, 0.9);
        backdrop-filter: blur(16px);
        -webkit-backdrop-filter: blur(16px);
        border-bottom: 1px solid var(--line);
      }

      nav {
        display: flex;
        align-items: center;
        justify-content: space-between;
        height: 64px;
        gap: 12px;
      }

      .brand {
        display: inline-flex;
        align-items: center;
        gap: 10px;
        text-decoration: none;
        color: var(--ink);
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 18px;
        letter-spacing: -0.02em;
        flex-shrink: 0;
      }

      .brand-mark {
        width: 34px;
        height: 34px;
        border-radius: 10px;
        background: var(--tg-grad);
        display: grid;
        place-items: center;
        box-shadow: 0 4px 12px rgba(0, 152, 234, 0.3);
      }

      .nav-right {
        display: flex;
        align-items: center;
        gap: 18px;
      }

      .nav-link {
        text-decoration: none;
        color: var(--muted);
        font-size: 13.5px;
        font-weight: 600;
        transition: color 0.15s;
        white-space: nowrap;
      }
      .nav-link:hover {
        color: var(--ton);
      }

      /* Pill Buttons */
      .btn {
        position: relative;
        overflow: hidden;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        padding: 10px 18px;
        border-radius: 999px;
        font-family: 'Space Grotesk', 'Inter', sans-serif;
        font-size: 13.5px;
        font-weight: 700;
        text-decoration: none;
        cursor: pointer;
        border: 1.5px solid transparent;
        transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1),
          box-shadow 0.2s cubic-bezier(0.22, 1, 0.36, 1), background 0.15s;
        white-space: nowrap;
      }
      .btn:hover {
        transform: translateY(-2px);
      }
      .btn-primary {
        background: var(--ink);
        color: #ffffff;
        border-color: var(--ink);
      }
      .btn-ton {
        background: var(--tg-grad);
        color: #ffffff;
        border-color: var(--ton-dark);
        box-shadow: 0 6px 18px rgba(0, 152, 234, 0.28);
      }
      .btn-ton::after {
        content: '';
        position: absolute;
        top: 0;
        left: 0;
        width: 45%;
        height: 100%;
        background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.3), transparent);
        animation: shimmer 3.8s ease-in-out infinite;
      }
      .btn-outline {
        background: var(--paper);
        color: var(--ink);
        border-color: var(--line-strong);
      }
      .btn-outline:hover {
        border-color: var(--ton);
        color: var(--ton-dark);
      }

      /* Setup Notice */
      .setup-banner {
        margin-bottom: 18px;
        background: var(--amber-bg);
        border: 1px solid var(--amber-bd);
        color: var(--amber-tx);
        border-radius: 12px;
        padding: 10px 14px;
        font-size: 12.5px;
      }

      /* Split Hero (overflow clipped inside dedicated glow wrapper) */
      .hero {
        position: relative;
        overflow-x: clip;
        padding: 44px 0 52px;
        background-image: radial-gradient(rgba(0, 152, 234, 0.13) 1px, transparent 1px);
        background-size: 26px 26px;
      }

      .hero-bg-layer {
        position: absolute;
        inset: 0;
        overflow: hidden;
        pointer-events: none;
        z-index: 0;
      }

      .hglow {
        position: absolute;
        top: -90px;
        right: -80px;
        width: min(460px, 60vw);
        height: min(460px, 60vw);
        border-radius: 50%;
        background: radial-gradient(circle, rgba(42, 171, 238, 0.22), transparent 68%);
        animation: glowDrift 8s ease-in-out infinite;
      }

      .hero-grid {
        position: relative;
        z-index: 1;
        display: grid;
        grid-template-columns: minmax(0, 1fr) minmax(0, 1.06fr);
        gap: 34px;
        align-items: center;
      }

      .eyebrow {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 6px 13px;
        border-radius: 999px;
        border: 1px solid var(--ton-soft-border);
        background: var(--ton-soft);
        font-size: 11.5px;
        font-weight: 700;
        color: var(--ton-dark);
        margin-bottom: 18px;
        letter-spacing: 0.02em;
      }

      .live-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: var(--green);
        animation: pulse 2s infinite;
        flex-shrink: 0;
      }

      .hero h1 {
        font-size: clamp(31px, 4.4vw, 52px);
        font-weight: 800;
        line-height: 1.06;
        letter-spacing: -0.035em;
        margin-bottom: 16px;
      }

      .hero h1 .accent {
        background: linear-gradient(135deg, #0098ea 0%, #2aabee 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
      }

      .hero-sub {
        font-size: 15.8px;
        color: var(--muted);
        max-width: 510px;
        margin-bottom: 24px;
      }

      .hero-ctas {
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin-bottom: 28px;
      }

      .kpi-strip {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 12px;
        padding-top: 20px;
        border-top: 1px solid var(--line);
      }

      .kpi-val {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 18px;
        font-weight: 800;
        color: var(--ink);
        letter-spacing: -0.02em;
      }

      .kpi-lbl {
        font-size: 11.5px;
        color: var(--muted);
        margin-top: 2px;
      }

      /* Dark Hero Stage */
      .stage {
        background: var(--dark);
        border-radius: 22px;
        overflow: hidden;
        box-shadow: 0 26px 56px rgba(7, 20, 38, 0.22);
        border: 1px solid #163052;
      }

      .stage-media {
        position: relative;
        aspect-ratio: 16 / 9;
        overflow: hidden;
        background: var(--dark);
      }

      .stage-media img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
        animation: gentleZoom 11s ease-in-out infinite;
      }

      .stage-overlay {
        position: absolute;
        inset: 0;
        background: linear-gradient(180deg, rgba(7, 20, 38, 0.12) 0%, rgba(7, 20, 38, 0.82) 100%);
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        padding: 16px;
      }

      .chip-row {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 8px;
        flex-wrap: wrap;
      }

      .float-chip {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 6px 11px;
        border-radius: 999px;
        background: rgba(7, 20, 38, 0.78);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(42, 171, 238, 0.35);
        color: #e0f2fe;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        font-weight: 600;
        animation: floatChip 4.5s ease-in-out infinite;
      }

      .float-chip.right {
        animation-delay: 1.5s;
        border-color: rgba(16, 185, 129, 0.45);
        color: #a7f3d0;
      }

      .stage-caption {
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        gap: 12px;
        color: #fff;
      }

      .stage-caption-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 18px;
        font-weight: 800;
      }

      .stage-caption-sub {
        font-size: 12px;
        color: #b6cde4;
      }

      .stage-caption-val {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 17px;
        font-weight: 600;
        color: #38bdf8;
        white-space: nowrap;
      }

      .stage-bar {
        background: var(--dark-bar);
        border-top: 1px solid #1a3354;
        padding: 12px 14px;
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        align-items: center;
        justify-content: space-between;
      }

      .stage-pills {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
      }

      .s-pill {
        background: rgba(255, 255, 255, 0.08);
        color: #cde0f5;
        border: 1px solid rgba(255, 255, 255, 0.14);
        border-radius: 999px;
        padding: 6px 12px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
        transition: 0.15s;
      }

      .s-pill.active,
      .s-pill:hover {
        background: var(--tg);
        color: #ffffff;
        border-color: var(--tg);
      }

      /* Sections */
      section.block {
        padding: 48px 0;
        border-top: 1px solid var(--line);
      }

      .sec-head {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: flex-end;
        gap: 16px;
        margin-bottom: 24px;
      }

      .sec-head h2 {
        font-size: clamp(22px, 2.8vw, 30px);
        font-weight: 800;
        letter-spacing: -0.025em;
      }

      .sec-head p {
        color: var(--muted);
        font-size: 14.5px;
        margin-top: 4px;
      }

      /* Shared Semantic Badge Pill */
      .badge {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 4px 10px;
        border-radius: 999px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        font-weight: 600;
        line-height: 1.2;
        letter-spacing: 0.02em;
        border: 1px solid transparent;
        white-space: nowrap;
        flex-shrink: 0;
      }

      .badge-ton {
        background: var(--ton-soft);
        color: var(--ton-dark);
        border-color: var(--ton-soft-border);
      }

      .badge-dark {
        background: var(--ink);
        color: #38bdf8;
        border-color: var(--ink);
      }

      .badge-green {
        background: var(--green-bg);
        color: var(--green);
        border-color: #a7f3d0;
      }

      .badge-self {
        background: var(--amber-bg);
        color: var(--amber-tx);
        border-color: var(--amber-bd);
      }

      .badge-neutral {
        background: #f1f5f9;
        color: #334155;
        border-color: #cbd5e1;
      }

      /* 3-Step Flow */
      .steps-grid {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 16px;
      }

      .step-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 16px;
        padding: 22px;
        transition: transform 0.25s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s,
          box-shadow 0.25s;
      }

      .step-card:hover {
        transform: translateY(-4px);
        border-color: var(--ton);
        box-shadow: 0 12px 26px rgba(0, 152, 234, 0.1);
      }

      .step-icon {
        width: 44px;
        height: 44px;
        border-radius: 12px;
        background: var(--ton-soft);
        border: 1px solid var(--ton-soft-border);
        color: var(--ton-dark);
        display: grid;
        place-items: center;
        margin-bottom: 14px;
      }

      .step-card h3 {
        font-size: 17px;
        font-weight: 800;
        margin-bottom: 6px;
      }

      .step-card p {
        font-size: 13.5px;
        color: var(--muted);
      }

      /* Dark Calculator Spotlight */
      .dark-banner {
        background: var(--dark-card);
        border: 1px solid #1a3354;
        border-radius: 22px;
        padding: 28px;
        display: grid;
        grid-template-columns: minmax(0, 0.95fr) minmax(0, 1.05fr);
        gap: 28px;
        align-items: center;
        color: #fff;
      }

      .dark-preview {
        background: #071426;
        border: 1px solid rgba(42, 171, 238, 0.22);
        border-radius: 14px;
        padding: 22px;
      }

      .calc-range {
        width: 100%;
        accent-color: var(--tg);
        margin: 12px 0;
        cursor: pointer;
      }

      .dark-banner h2 {
        font-size: clamp(23px, 3vw, 31px);
        font-weight: 800;
        letter-spacing: -0.02em;
        margin: 12px 0 10px;
      }

      .dark-banner p {
        color: #a9bdd4;
        font-size: 14.5px;
        margin-bottom: 14px;
      }

      .ref-gen-box {
        display: flex;
        gap: 8px;
        margin-top: 14px;
        flex-wrap: wrap;
      }

      .ref-input {
        flex: 1;
        min-width: 180px;
        padding: 10px 14px;
        border-radius: 999px;
        border: 1px solid rgba(255, 255, 255, 0.22);
        background: rgba(255, 255, 255, 0.08);
        color: #fff;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 12.5px;
      }
      .ref-input::placeholder {
        color: #8ba5c4;
      }

      /* Balanced Contest + Leaderboard Two-Column Grid */
      .dual-grid {
        display: grid;
        grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr);
        gap: 22px;
        align-items: stretch;
      }

      .right-stack {
        display: flex;
        flex-direction: column;
        gap: 18px;
      }

      .neo-card {
        background: var(--paper);
        border: 2.5px solid var(--ink);
        border-radius: 22px;
        box-shadow: 7px 7px 0 var(--ton);
        padding: 26px;
        display: flex;
        flex-direction: column;
        justify-content: space-between;
      }

      .trophy-banner {
        border-radius: 14px;
        overflow: hidden;
        border: 1px solid var(--line);
        background: #f0f7fc;
        margin-bottom: 16px;
        display: flex;
        align-items: center;
        padding: 8px 16px 8px 8px;
        gap: 14px;
      }

      .trophy-banner img {
        width: 132px;
        height: 99px;
        object-fit: cover;
        border-radius: 10px;
        animation: floatY 5s ease-in-out infinite;
        flex-shrink: 0;
      }

      .neo-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 9px 0;
        font-size: 14px;
        border-bottom: 1px dashed #e2ecf5;
        gap: 10px;
      }

      .neo-row-left {
        display: flex;
        align-items: center;
        gap: 10px;
      }

      .check-circle {
        width: 22px;
        height: 22px;
        border-radius: 50%;
        background: var(--ton-soft);
        border: 1.5px solid var(--ton);
        color: var(--ton-dark);
        display: grid;
        place-items: center;
        font-size: 11px;
        font-weight: 800;
        flex-shrink: 0;
      }

      .pool-explain {
        margin-top: 12px;
        font-size: 12.8px;
        color: var(--muted);
        background: #f8fbfe;
        border: 1px solid var(--line);
        border-radius: 10px;
        padding: 10px 12px;
      }

      .tier-grid {
        display: grid;
        grid-template-columns: repeat(5, minmax(0, 1fr));
        gap: 8px;
        margin-top: 12px;
      }

      .tier-box {
        background: var(--bg);
        border: 1px solid var(--line);
        border-radius: 10px;
        padding: 9px 6px;
        text-align: center;
      }

      .tier-rank {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        color: var(--muted);
      }

      .tier-pct {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 14px;
        color: var(--ton-dark);
      }

      .neo-callout {
        background: var(--inset);
        border: 1.5px solid var(--ton-soft-border);
        border-radius: 12px;
        padding: 12px 14px;
        font-size: 12.5px;
        color: #1e3a5f;
        margin-top: 16px;
      }

      .lb-card,
      .payout-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 20px;
        padding: 24px;
      }

      .lb-empty {
        background: var(--bg);
        border: 1.5px dashed var(--line-strong);
        border-radius: 14px;
        padding: 20px 16px;
        text-align: center;
      }

      .lb-empty p {
        font-size: 13.5px;
        color: var(--muted);
        margin-bottom: 12px;
      }

      .lb-item {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 11px 12px;
        border-radius: 12px;
        background: var(--bg);
        border: 1px solid var(--line);
        margin-top: 9px;
        font-size: 13.5px;
      }

      .payout-steps {
        display: grid;
        gap: 10px;
        margin-top: 12px;
      }

      .payout-step {
        display: flex;
        gap: 12px;
        align-items: flex-start;
        font-size: 13px;
        color: var(--muted);
      }

      .payout-num {
        width: 24px;
        height: 24px;
        border-radius: 50%;
        background: var(--ton-soft);
        color: var(--ton-dark);
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 12px;
        display: grid;
        place-items: center;
        flex-shrink: 0;
        margin-top: 1px;
      }

      /* 4-Column Rates */
      .price-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 14px;
      }

      .p-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 16px;
        padding: 20px;
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        transition: transform 0.25s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s,
          box-shadow 0.25s;
      }
      .p-card:hover {
        transform: translateY(-4px);
        border-color: var(--ton);
        box-shadow: 0 12px 26px rgba(0, 152, 234, 0.1);
      }
      .p-card.featured {
        border-color: var(--ton);
        background: linear-gradient(180deg, #ebf7ff 0%, #ffffff 45%);
      }
      .p-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 12px;
        gap: 8px;
      }
      .p-name {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 15px;
      }
      .p-price {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 26px;
        font-weight: 800;
        letter-spacing: -0.02em;
        margin-bottom: 10px;
      }
      .p-price span {
        font-size: 12.5px;
        font-weight: 500;
        color: var(--muted);
      }
      .p-list {
        font-size: 12.8px;
        color: var(--muted);
        list-style: none;
        display: grid;
        gap: 5px;
        margin-bottom: 18px;
      }

      /* Categorized Balanced Task Rows (4 TG + 3 X) */
      .task-group-title {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        margin: 22px 0 12px;
        font-size: 15px;
        font-weight: 700;
        color: var(--ink);
      }

      .task-grid-tg {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 12px;
      }

      .task-grid-x {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 12px;
      }

      .t-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 14px;
        padding: 15px 16px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        text-decoration: none;
        color: var(--ink);
        transition: transform 0.2s, border-color 0.2s, box-shadow 0.2s;
        min-width: 0;
      }
      .t-card:hover {
        transform: translateY(-3px);
        border-color: var(--ton);
        box-shadow: 0 10px 22px rgba(0, 152, 234, 0.1);
      }
      .t-left {
        display: flex;
        align-items: center;
        gap: 12px;
        min-width: 0;
      }
      .t-icon {
        width: 38px;
        height: 38px;
        border-radius: 10px;
        display: grid;
        place-items: center;
        flex-shrink: 0;
      }
      .t-icon.tg {
        background: var(--ton-soft);
        color: var(--ton);
      }
      .t-icon.x {
        background: #f1f5f9;
        color: #0f172a;
      }
      .t-title {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 700;
        font-size: 14px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .t-sub {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        color: var(--muted);
        margin-top: 2px;
      }

      /* FAQ Accordion */
      .faq-list {
        max-width: 820px;
        display: grid;
        gap: 12px;
      }

      details.faq-item {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 14px;
        padding: 16px 20px;
      }

      details.faq-item summary {
        cursor: pointer;
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 700;
        font-size: 15px;
        list-style: none;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
      }

      details.faq-item summary::after {
        content: '+';
        font-family: 'IBM Plex Mono', monospace;
        color: var(--ton);
        font-size: 18px;
      }

      details.faq-item[open] summary::after {
        content: '−';
      }

      details.faq-item p {
        margin-top: 10px;
        font-size: 13.8px;
        color: var(--muted);
      }

      /* Multi-Column Compliance Footer */
      footer {
        background: var(--dark);
        color: #cde0f5;
        margin-top: 24px;
        padding: 44px 0 32px;
        border-top: 1px solid #163052;
      }

      .footer-grid {
        display: grid;
        grid-template-columns: 1.4fr 1fr 1fr;
        gap: 28px;
        padding-bottom: 28px;
        border-bottom: 1px solid #1a3354;
      }

      .footer-brand {
        display: inline-flex;
        align-items: center;
        gap: 10px;
        color: #ffffff;
        text-decoration: none;
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 18px;
        margin-bottom: 10px;
      }

      .footer-desc {
        font-size: 13.5px;
        color: #93afc9;
        max-width: 340px;
      }

      .footer-col h3 {
        font-size: 13px;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #ffffff;
        margin-bottom: 12px;
      }

      .footer-links {
        list-style: none;
        display: grid;
        gap: 9px;
      }

      .footer-links a {
        color: #93afc9;
        text-decoration: none;
        font-size: 13.5px;
        transition: color 0.15s;
      }

      .footer-links a:hover {
        color: #38bdf8;
      }

      .footer-bottom {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        padding-top: 20px;
        font-size: 12.5px;
        color: #7c99b8;
      }

      /* Mobile-only docked bottom CTA (hidden on desktop >= 768px) */
      .mobile-cta-dock {
        display: none;
      }

      @media (prefers-reduced-motion: reduce) {
        *,
        *::before,
        *::after {
          animation: none !important;
          transition: none !important;
        }
        .reveal {
          opacity: 1;
          transform: none;
        }
      }

      @media (max-width: 1024px) {
        .hero-grid,
        .dark-banner,
        .dual-grid {
          grid-template-columns: 1fr;
        }
        .price-grid {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .task-grid-x,
        .steps-grid {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .footer-grid {
          grid-template-columns: 1fr 1fr;
        }
      }

      @media (max-width: 767px) {
        body {
          padding-bottom: 88px;
        }
        .nav-link {
          display: none;
        }
        .mobile-cta-dock {
          position: fixed;
          left: 0;
          right: 0;
          bottom: 0;
          z-index: 60;
          display: flex;
          padding: 10px 16px calc(12px + env(safe-area-inset-bottom));
          background: rgba(247, 250, 253, 0.96);
          backdrop-filter: blur(12px);
          border-top: 1px solid var(--line);
        }
        .mobile-cta-dock .btn {
          width: 100%;
          padding: 12px 18px;
        }
      }

      @media (max-width: 600px) {
        .kpi-strip,
        .price-grid,
        .task-grid-tg,
        .task-grid-x,
        .steps-grid,
        .footer-grid {
          grid-template-columns: 1fr;
        }
        .tier-grid {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .trophy-banner {
          flex-direction: column;
          text-align: center;
          padding: 14px;
        }
        .neo-card {
          padding: 18px;
          box-shadow: 4px 4px 0 var(--ton);
        }
        .lb-card,
        .payout-card {
          padding: 18px;
        }
        .neo-row {
          flex-wrap: wrap;
        }
      }
    </style>
  </head>
  <body>
    <header>
      <div class="wrap">
        <nav aria-label="Primary navigation">
          <a href="/" class="brand">
            <span class="brand-mark" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
                <path
                  d="M12 20.4L4.6 7.5C4.05 6.65 4.74 5.5 5.83 5.5H18.17C19.26 5.5 19.95 6.65 19.4 7.6L12 20.4Z"
                  stroke="#FFFFFF"
                  stroke-width="2.1"
                  stroke-linejoin="round"
                />
                <path d="M12 5.5V20.4" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" />
              </svg>
            </span>
            Dtonpay
          </a>
          <div class="nav-right">
            <a href="#how" class="nav-link">Refer &amp; Earn</a>
            <a href="#calculator" class="nav-link">Calculator</a>
            <a href="#leaderboard" class="nav-link">Leaderboard</a>
            <a href="#tasks" class="nav-link">Tasks</a>
            <a href="#faq" class="nav-link">FAQ</a>
            <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/>
              </svg>
              Open Bot
            </a>
          </div>
        </nav>
      </div>
    </header>

    <main>
      <!-- Split Hero -->
      <section class="hero" id="bot-setup">
        <div class="hero-bg-layer" aria-hidden="true">
          <div class="hglow"></div>
        </div>
        <div class="wrap">
          ${setupNotice}
          <div class="hero-grid">
            <div>
              <div class="eyebrow">
                <span class="live-dot"></span>
                TON &amp; TELEGRAM REFER &amp; EARN REWARD PROGRAM
              </div>
              <h1>
                Refer friends. Earn <span class="accent">TON rewards</span> transparently.
              </h1>
              <p class="hero-sub">
                Invite friends with your personal Telegram referral link, complete simple community
                tasks, and track every balance entry with exact TON precision.
              </p>
              <div class="hero-ctas">
                <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                    <path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/>
                  </svg>
                  Start on Telegram
                </a>
                <a href="#leaderboard" class="btn btn-primary">150 TON Contest</a>
                <a href="#faq" class="btn btn-outline">Payout Rules</a>
              </div>
              <div class="kpi-strip">
                <div>
                  <div class="kpi-val" id="kpiWelcome">${initialWelcome} TON</div>
                  <div class="kpi-lbl">Welcome Reward</div>
                </div>
                <div>
                  <div class="kpi-val" id="kpiRef">${initialRef} TON</div>
                  <div class="kpi-lbl">Per Qualified Ref</div>
                </div>
                <div>
                  <div class="kpi-val" id="kpiMin">${initialMin} TON</div>
                  <div class="kpi-lbl">Min Withdrawal</div>
                </div>
                <div>
                  <div class="kpi-val" id="kpiUsers">${heroCommunityStat}</div>
                  <div class="kpi-lbl" id="kpiUsersLabel">${heroCommunityLabel}</div>
                </div>
              </div>
            </div>

            <!-- Dark Hero Visual with Custom 3D TON Artwork -->
            <div class="stage">
              <div class="stage-media">
                <img
                  src="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-hero.jpg"
                  alt="3D TON crystal diamond surrounded by Telegram paper planes and orbital rings"
                  loading="eager"
                />
                <div class="stage-overlay">
                  <div class="chip-row">
                    <span class="float-chip" id="stageTag">● SAFE ONE-TIME REGISTRATION</span>
                    <span class="float-chip right">✓ Exact Balance Tracking</span>
                  </div>
                  <div class="stage-caption">
                    <div>
                      <div class="stage-caption-title" id="stageTitle">Welcome Bonus on Start</div>
                      <div class="stage-caption-sub" id="stageDesc">
                        One-time welcome credit &amp; your personal referral link
                      </div>
                    </div>
                    <div class="stage-caption-val" id="stageVal">+${initialWelcome} TON</div>
                  </div>
                </div>
              </div>
              <div class="stage-bar">
                <div class="stage-pills">
                  <button type="button" class="s-pill active" data-stage="start">/start</button>
                  <button type="button" class="s-pill" data-stage="refer">Refer &amp; Earn</button>
                  <button type="button" class="s-pill" data-stage="withdraw">Withdraw</button>
                </div>
                <a href="#tasks" class="btn btn-ton" style="padding: 6px 13px; font-size: 12px">
                  View Tasks →
                </a>
              </div>
            </div>
          </div>
        </div>
      </section>

      <div class="wrap">
        <!-- 3-Step Refer & Earn Program Flow -->
        <section class="block reveal" id="how">
          <div class="sec-head">
            <div>
              <h2>How the Refer &amp; Earn Program Works</h2>
              <p>Bonuses are credited once per qualified friend — never from raw link clicks.</p>
            </div>
            <span class="badge badge-ton">Exact Balance Tracking</span>
          </div>

          <div class="steps-grid">
            <div class="step-card reveal delay-1">
              <div class="step-icon">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true">
                  <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
                  <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
                </svg>
              </div>
              <h3>1. Share Your Unique Link</h3>
              <p>
                Tap <strong>Invite Friends</strong> inside the Telegram bot to get your personal
                referral link (<code class="mono">?start=ref_CODE</code>).
              </p>
            </div>
            <div class="step-card reveal delay-2">
              <div class="step-icon">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
                  <polyline points="22 4 12 14.01 9 11.01"/>
                </svg>
              </div>
              <h3>2. Friend Qualifies</h3>
              <p>
                Your friend joins the bot and completes at least <strong>1 active task</strong>.
                Self-referrals and duplicate accounts are automatically blocked.
              </p>
            </div>
            <div class="step-card reveal delay-3">
              <div class="step-icon">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true">
                  <path d="M21 12V7H5a2 2 0 0 1 0-4h14v4"/>
                  <path d="M3 5v14a2 2 0 0 0 2 2h16v-5"/>
                  <path d="M18 12a2 2 0 0 0 0 4h4v-4Z"/>
                </svg>
              </div>
              <h3>3. Earn &amp; Request Payout</h3>
              <p>
                <strong>${initialRef} TON</strong> is added to your balance and counts toward the
                <strong>Top 10 Contest</strong>. Request manual withdrawal starting at
                <strong>${initialMin} TON</strong>.
              </p>
            </div>
          </div>
        </section>

        <!-- Dark Spotlight Banner: Reward Calculator + Referral Link Preview -->
        <section class="block reveal" id="calculator">
          <div class="dark-banner">
            <div class="dark-preview">
              <div style="display: flex; justify-content: space-between; align-items: baseline">
                <label for="rs" style="font-size: 13px; color: #a9bdd4">Qualified Referrals</label>
                <span class="mono" id="rc" style="color: #38bdf8; font-size: 20px; font-weight: 600">10</span>
              </div>
              <input type="range" id="rs" class="calc-range" min="0" max="200" value="10" />
              <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; color: #cde0f5; margin: 6px 0 16px; cursor: pointer">
                <input type="checkbox" id="wt" checked style="accent-color: #2aabee" />
                Include one-time welcome reward (${initialWelcome} TON)
              </label>
              <div style="border-top: 1px solid rgba(255,255,255,0.12); padding-top: 14px; display: flex; justify-content: space-between; align-items: flex-end; gap: 10px">
                <div>
                  <div style="font-size: 11px; color: #8ba5c4; text-transform: uppercase">Estimated Total</div>
                  <div class="mono" id="cn" style="font-size: 11px; color: #6482a6">53,000,000 nanoTON</div>
                </div>
                <div class="mono" id="ct" style="font-size: 26px; font-weight: 600; color: #38bdf8">0.053 TON</div>
              </div>
            </div>

            <div>
              <span class="badge" style="background: rgba(42,171,238,0.16); color: #7dd3fc; border-color: rgba(42,171,238,0.35)">
                EXACT TON PRECISION
              </span>
              <h2>Reward Calculator &amp; Link Preview</h2>
              <p>
                Estimate your rewards from qualified referrals with exact TON precision and preview
                how your personal Telegram invite link looks before sharing it.
              </p>
              <div class="ref-gen-box">
                <input
                  type="text"
                  id="rci"
                  class="ref-input"
                  aria-label="Referral code"
                  placeholder="Enter your referral code (e.g. TON7X9A)"
                />
                <button type="button" id="cpb" class="btn btn-ton">Copy Link</button>
              </div>
              <div class="mono" id="rpv" style="font-size: 11.5px; color: #7dd3fc; margin-top: 10px; word-break: break-all">
                ${cfg.botUsername ? `https://t.me/${botUserEsc}?start=ref_YOURCODE` : 'Configure TELEGRAM_BOT_USERNAME to generate live invite links'}
              </div>
            </div>
          </div>
        </section>

        <!-- Balanced Two-Column Contest & Leaderboard Section -->
        <section class="block reveal" id="leaderboard">
          <div class="dual-grid">
            <div class="neo-card">
              <div>
                <div class="trophy-banner">
                  <img
                    src="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-trophy.jpg"
                    alt="3D glass blue trophy and TON diamond reward badge"
                    loading="lazy"
                  />
                  <div style="flex: 1">
                    <span class="badge badge-dark">SEASON 1 CONTEST</span>
                    <h2 style="font-size: 22px; font-weight: 800; margin-top: 6px; line-height: 1.15">
                      Top-Referrer Contest
                    </h2>
                    <div class="mono" style="font-size: 11.5px; color: var(--muted); margin-top: 4px">
                      150 TON Contest Share • Top 10 Eligible
                    </div>
                  </div>
                </div>

                <div class="neo-row">
                  <div class="neo-row-left">
                    <span class="check-circle">✓</span>
                    <span>Total Campaign Reward Pool</span>
                  </div>
                  <span class="badge badge-ton">1,000 TON</span>
                </div>
                <div class="neo-row">
                  <div class="neo-row-left">
                    <span class="check-circle">✓</span>
                    <span>Dedicated Top-10 Contest</span>
                  </div>
                  <span class="badge badge-ton">150 TON</span>
                </div>
                <div class="neo-row">
                  <div class="neo-row-left">
                    <span class="check-circle">✓</span>
                    <span>Ranking Rule</span>
                  </div>
                  <span class="badge badge-ton">Qualified Only</span>
                </div>

                <p class="pool-explain">
                  <strong>How the pools relate:</strong> 1,000 TON total campaign reward pool,
                  including a dedicated 150 TON Top-10 Referrer Contest.
                </p>

                <h3 style="font-size: 12px; font-weight: 700; color: var(--muted); margin-top: 14px; text-transform: uppercase; letter-spacing: 0.04em">
                  Configured Prize Split (Top 10 %)
                </h3>
                <div class="tier-grid">
                  <div class="tier-box"><div class="tier-rank">#1</div><div class="tier-pct">25%</div></div>
                  <div class="tier-box"><div class="tier-rank">#2</div><div class="tier-pct">18%</div></div>
                  <div class="tier-box"><div class="tier-rank">#3</div><div class="tier-pct">13%</div></div>
                  <div class="tier-box"><div class="tier-rank">#4</div><div class="tier-pct">10%</div></div>
                  <div class="tier-box"><div class="tier-rank">#5</div><div class="tier-pct">8%</div></div>
                  <div class="tier-box"><div class="tier-rank">#6</div><div class="tier-pct">7%</div></div>
                  <div class="tier-box"><div class="tier-rank">#7</div><div class="tier-pct">6%</div></div>
                  <div class="tier-box"><div class="tier-rank">#8</div><div class="tier-pct">5%</div></div>
                  <div class="tier-box"><div class="tier-rank">#9</div><div class="tier-pct">4%</div></div>
                  <div class="tier-box"><div class="tier-rank">#10</div><div class="tier-pct">4%</div></div>
                </div>
              </div>

              <div class="neo-callout">
                <strong>Transparency Notice:</strong> Displayed reward pools are configurable
                targets and are <em>not</em> proof of on-chain deposits. Contest prizes and
                withdrawals require manual admin approval and an enforced external transaction
                reference.
              </div>
            </div>

            <div class="right-stack">
              <div class="lb-card">
                <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; margin-bottom: 12px">
                  <div>
                    <h2 style="font-size: 20px; font-weight: 800">Live Qualified Leaderboard</h2>
                    <p style="font-size: 12.5px; color: var(--muted)">
                      Real-time standings based strictly on qualified referrals.
                    </p>
                  </div>
                  <span class="badge badge-green">● Live Campaign Stats</span>
                </div>
                <div id="lbl">
                  <div class="lb-empty">
                    <p>
                      Leaderboard opens as soon as the first referrals qualify — claim an early
                      top-10 spot now.
                    </p>
                    <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton" style="padding: 8px 16px; font-size: 12.5px">
                      Start Referring →
                    </a>
                  </div>
                </div>
                <div style="margin-top: 14px; display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); gap: 8px; flex-wrap: wrap">
                  <span id="lbq">Early Access Open</span>
                  <a href="${botUrlEsc}"${botTargetAttr} style="color: var(--ton-dark); font-weight: 700; text-decoration: none">
                    Climb the board →
                  </a>
                </div>
              </div>

              <div class="payout-card">
                <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px">
                  <h3 style="font-size: 17px; font-weight: 800">How Prizes Are Paid</h3>
                  <span class="badge badge-neutral">Manual Review</span>
                </div>
                <div class="payout-steps">
                  <div class="payout-step">
                    <span class="payout-num">1</span>
                    <div><strong>Automatic TON Wallet Validation:</strong> Submit your TON address in the bot (checked before saving).</div>
                  </div>
                  <div class="payout-step">
                    <span class="payout-num">2</span>
                    <div><strong>Protected Payout Reservation:</strong> Requested funds are held safely so your balance can never be double-spent.</div>
                  </div>
                  <div class="payout-step">
                    <span class="payout-num">3</span>
                    <div><strong>Admin Verification &amp; Delivery:</strong> After review, payouts are sent manually to your TON wallet with an enforced external transaction reference.</div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 4-Column Rates -->
        <section class="block reveal" id="rewards">
          <div class="sec-head">
            <div>
              <h2>Rewards &amp; Payout Rules</h2>
              <p>Clear reward rates designed for fair participation and sustainable distribution.</p>
            </div>
            <a href="#faq" class="btn btn-outline">Read Full FAQ →</a>
          </div>

          <div class="price-grid">
            <div class="p-card featured">
              <div>
                <div class="p-top">
                  <span class="p-name">Referral Bonus</span>
                  <span class="badge badge-ton">TOP EARN</span>
                </div>
                <div class="p-price">${initialRef} <span>TON / ref</span></div>
                <ul class="p-list">
                  <li>• Qualified referrals only</li>
                  <li>• Self-referral blocked</li>
                  <li>• Safe one-time credit</li>
                </ul>
              </div>
              <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton" style="width: 100%">
                Get Link →
              </a>
            </div>

            <div class="p-card">
              <div>
                <div class="p-top">
                  <span class="p-name">Welcome Reward</span>
                  <span class="badge badge-green">ONCE</span>
                </div>
                <div class="p-price">${initialWelcome} <span>TON once</span></div>
                <ul class="p-list">
                  <li>• Credited on /start</li>
                  <li>• Safe one-time registration</li>
                  <li>• Exact balance tracking</li>
                </ul>
              </div>
              <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-outline" style="width: 100%">
                Claim /start →
              </a>
            </div>

            <div class="p-card">
              <div>
                <div class="p-top">
                  <span class="p-name">Min Withdrawal</span>
                  <span class="badge badge-dark">MANUAL</span>
                </div>
                <div class="p-price">${initialMin} <span>TON min</span></div>
                <ul class="p-list">
                  <li>• Protected payout reservation</li>
                  <li>• Automatic TON wallet validation</li>
                  <li>• Real Tx Ref required</li>
                </ul>
              </div>
              <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-outline" style="width: 100%">
                Check Status in Bot →
              </a>
            </div>

            <div class="p-card">
              <div>
                <div class="p-top">
                  <span class="p-name">Total Pool</span>
                  <span class="badge badge-self">TARGET</span>
                </div>
                <div class="p-price">1,000 <span>TON cap</span></div>
                <ul class="p-list">
                  <li>• Includes 150 TON contest</li>
                  <li>• Not proof of deposit</li>
                  <li>• Verified only by admin</li>
                </ul>
              </div>
              <a href="#leaderboard" class="btn btn-outline" style="width: 100%">
                View Contest →
              </a>
            </div>
          </div>
        </section>

        <!-- Categorized Balanced Task Grids (No Orphan Cards) -->
        <section class="block reveal" id="tasks">
          <div class="sec-head">
            <div>
              <h2>Active Campaign Tasks</h2>
              <p>Every task clearly states how it is verified and its qualification purpose.</p>
            </div>
            <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">Verify in Bot →</a>
          </div>

          <h3 class="task-group-title">
            <span>Telegram Channel Tasks</span>
            <span class="badge badge-ton">Instant Telegram Verification</span>
          </h3>
          <div class="task-grid-tg" style="grid-template-columns: 1fr">
            <a class="t-card" href="https://t.me/RewardsBoys" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon tg"><svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@RewardsBoys</div>
                  <div class="t-sub">Official Channel • Required to Qualify • Instant Check</div>
                </div>
              </div>
              <span class="badge badge-ton">TG Verify</span>
            </a>
          </div>

          <h3 class="task-group-title" style="margin-top: 28px">
            <span>X &amp; Instagram Follow Tasks</span>
            <span class="badge badge-self">Self-Attested</span>
          </h3>
          <div class="task-grid-x" style="grid-template-columns: repeat(auto-fit, minmax(260px, 1fr))">
            <a class="t-card" href="https://x.com/Digiably365" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon x"><svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@Digiably365</div>
                  <div class="t-sub">Official X Account • Follow</div>
                </div>
              </div>
              <span class="badge badge-self">Self-Attest</span>
            </a>
            <a class="t-card" href="https://www.instagram.com/digiably" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon" style="background:linear-gradient(135deg,#f58529,#dd2a7b,#8134af);color:#fff"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1" fill="currentColor" stroke="none"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@digiably</div>
                  <div class="t-sub">Official Instagram • Follow</div>
                </div>
              </div>
              <span class="badge badge-self">Self-Attest</span>
            </a>
          </div>
        </section>

        <!-- FAQ Section -->
        <section class="block reveal" id="faq">
          <div class="sec-head">
            <div>
              <h2>Frequently Asked Questions</h2>
              <p>Everything you need to know about qualification, balances, and payouts.</p>
            </div>
          </div>
          <div class="faq-list">
            <details class="faq-item" open>
              <summary>Are withdrawals instant?</summary>
              <p>
                No. Every withdrawal request enters <strong>PENDING</strong> status with a
                protected payout reservation so your balance cannot be double-spent. An admin
                manually reviews each request and records an enforced external transaction reference
                before marking it <strong>PAID</strong>.
              </p>
            </details>
            <details class="faq-item">
              <summary>How do the 1,000 TON campaign pool and 150 TON contest work?</summary>
              <p>
                The total campaign reward pool is 1,000 TON, including a dedicated 150 TON Top-10
                Referrer Contest. Both figures are configurable campaign display targets — not proof
                of on-chain deposits — until explicitly verified by an administrator.
              </p>
            </details>
            <details class="faq-item">
              <summary>Why do some tasks say "Self-Attest"?</summary>
              <p>
                Telegram channel joins use instant Telegram verification when bot permissions allow.
                X (Twitter) follow tasks are honestly recorded via user self-attestation unless an
                official X verification API is integrated.
              </p>
            </details>
            <details class="faq-item">
              <summary>How do I check my payout status?</summary>
              <p>
                Open the Telegram bot and tap <strong>Withdraw</strong> or
                <strong>My Balance</strong> to see your latest request status and recorded
                transaction reference.
              </p>
            </details>
          </div>
        </section>
      </div>
    </main>

    <footer>
      <div class="wrap">
        <div class="footer-grid">
          <div>
            <a href="/" class="footer-brand">
              <span class="brand-mark" aria-hidden="true">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
                  <path
                    d="M12 20.4L4.6 7.5C4.05 6.65 4.74 5.5 5.83 5.5H18.17C19.26 5.5 19.95 6.65 19.4 7.6L12 20.4Z"
                    stroke="#FFFFFF"
                    stroke-width="2.1"
                    stroke-linejoin="round"
                  />
                  <path d="M12 5.5V20.4" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" />
                </svg>
              </span>
              Dtonpay
            </a>
            <p class="footer-desc">
              Transparent TON &amp; Telegram Refer &amp; Earn reward program with exact balance
              tracking and manual payout review.
            </p>
          </div>
          <div class="footer-col">
            <h3>Program &amp; Legal</h3>
            <ul class="footer-links">
              <li><a href="#faq">FAQ</a></li>
              <li><a href="/privacy">Privacy Policy</a></li>
              <li><a href="/terms">Terms of Service</a></li>
            </ul>
          </div>
          <div class="footer-col">
            <h3>Community &amp; Support</h3>
            <ul class="footer-links">
              <li><a href="${supportUrlEsc}"${supportTargetAttr}>Official Telegram Channel / Support</a></li>
              <li><a href="${botUrlEsc}"${botTargetAttr}>Open Telegram Bot</a></li>
              <li><a href="#tasks">Active Tasks</a></li>
            </ul>
          </div>
        </div>
        <div class="footer-bottom">
          <div>&copy; ${year} Dtonpay. All rights reserved.</div>
          <div>Manual admin payout processing &bull; Transparent reward rules</div>
        </div>
      </div>
    </footer>

    <!-- Mobile-only docked bottom CTA -->
    <div class="mobile-cta-dock">
      <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/>
        </svg>
        Open Telegram Bot
      </a>
    </div>

    <script>
      window.__DTONPAY_CONFIG__ = ${JSON.stringify({
        botUsername: cfg.botUsername,
        botUrl: cfg.botUrl,
      })};

      // Scroll-triggered reveal animations
      const obs = new IntersectionObserver(
        (entries) => {
          entries.forEach((e) => {
            if (e.isIntersecting) {
              e.target.classList.add('visible');
              obs.unobserve(e.target);
            }
          });
        },
        { threshold: 0.1 },
      );
      document.querySelectorAll('.reveal').forEach((el) => obs.observe(el));

      // Interactive Hero Stage Switcher
      const stages = {
        start: {
          tag: '● SAFE ONE-TIME REGISTRATION',
          title: 'Welcome Bonus on Start',
          desc: 'One-time welcome credit & your personal referral link',
          val: '+${initialWelcome} TON',
        },
        refer: {
          tag: '● REFER & EARN • QUALIFIED',
          title: 'Qualified Referral Credit',
          desc: 'Awarded once after your friend completes 1 task',
          val: '+${initialRef} TON',
        },
        withdraw: {
          tag: '● PAYOUT • MANUAL REVIEW',
          title: 'Protected Payout Reservation',
          desc: 'Automatic TON wallet validation + enforced Tx Ref',
          val: 'PENDING → PAID',
        },
      };
      document.querySelectorAll('.s-pill').forEach((btn) => {
        btn.addEventListener('click', () => {
          document.querySelectorAll('.s-pill').forEach((b) => b.classList.remove('active'));
          btn.classList.add('active');
          const d = stages[btn.dataset.stage];
          document.getElementById('stageTag').textContent = d.tag;
          document.getElementById('stageTitle').textContent = d.title;
          document.getElementById('stageDesc').textContent = d.desc;
          document.getElementById('stageVal').textContent = d.val;
        });
      });

      // Exact BigInt Reward Calculator
      const rs = document.getElementById('rs');
      const rc = document.getElementById('rc');
      const wt = document.getElementById('wt');
      const ct = document.getElementById('ct');
      const cn = document.getElementById('cn');
      const fmtTon = (n) => {
        const w = n / 1_000_000_000n;
        const f = (n % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
        return w + (f ? '.' + f : '') + ' TON';
      };
      const upd = () => {
        const r = BigInt(rs.value);
        const t = (wt.checked ? 3_000_000n : 0n) + r * 5_000_000n;
        rc.textContent = r.toString();
        ct.textContent = fmtTon(t);
        cn.textContent = t.toLocaleString('en-US') + ' nanoTON';
      };
      rs.addEventListener('input', upd);
      wt.addEventListener('change', upd);
      upd();

      // Referral Link Preview & Copy
      const rci = document.getElementById('rci');
      const rpv = document.getElementById('rpv');
      const cpb = document.getElementById('cpb');
      const botUser = (window.__DTONPAY_CONFIG__ && window.__DTONPAY_CONFIG__.botUsername) || '';
      const buildInviteLink = () => {
        const code = (rci.value || 'YOURCODE').replace(/[^A-Za-z0-9_]/g, '').toUpperCase() || 'YOURCODE';
        return botUser ? 'https://t.me/' + botUser + '?start=ref_' + code : '';
      };
      const syncPreview = () => {
        const link = buildInviteLink();
        rpv.textContent = link || 'Configure TELEGRAM_BOT_USERNAME to generate live invite links';
      };
      rci.addEventListener('input', syncPreview);
      cpb.addEventListener('click', async () => {
        const link = buildInviteLink();
        if (!link) {
          syncPreview();
          return;
        }
        try {
          await navigator.clipboard.writeText(link);
          cpb.textContent = '✓ Copied!';
          setTimeout(() => {
            cpb.textContent = 'Copy Link';
          }, 1500);
        } catch {
          rpv.textContent = link;
        }
      });

      // Live Campaign Stats Hydration (cold-start threshold aware)
      fetch('/api/v1/public/stats')
        .then((r) => (r.ok ? r.json() : null))
        .then((j) => {
          if (!j || !j.success) return;
          const d = j.data;
          if (d.campaign) {
            document.getElementById('kpiWelcome').textContent = d.campaign.welcomeRewardTon + ' TON';
            document.getElementById('kpiRef').textContent = d.campaign.referralRewardTon + ' TON';
            document.getElementById('kpiMin').textContent = d.campaign.minWithdrawalTon + ' TON';
          }
          if (typeof d.totalUsers === 'number' && d.totalUsers >= 10) {
            document.getElementById('kpiUsers').textContent = d.totalUsers.toString();
            document.getElementById('kpiUsersLabel').textContent = 'Registered Users';
          } else {
            document.getElementById('kpiUsers').textContent = 'Early Access';
            document.getElementById('kpiUsersLabel').textContent = 'Launch Cohort Live';
          }
          if (typeof d.qualifiedReferrals === 'number' && d.qualifiedReferrals > 0) {
            document.getElementById('lbq').textContent =
              'Qualified referrals: ' + d.qualifiedReferrals;
          } else {
            document.getElementById('lbq').textContent = 'Early Access Open';
          }
        })
        .catch(() => {});

      fetch('/api/v1/public/leaderboard')
        .then((r) => (r.ok ? r.json() : null))
        .then((j) => {
          const box = document.getElementById('lbl');
          if (!box) return;
          box.textContent = '';
          if (!j || !j.success || !j.data || !j.data.items || !j.data.items.length) {
            const ctaUrl = (window.__DTONPAY_CONFIG__ && window.__DTONPAY_CONFIG__.botUrl) || '#bot-setup';
            const empty = document.createElement('div');
            empty.className = 'lb-empty';
            const p = document.createElement('p');
            p.textContent = 'Leaderboard opens as soon as the first referrals qualify — claim an early top-10 spot now.';
            const a = document.createElement('a');
            a.href = ctaUrl;
            a.className = 'btn btn-ton';
            a.style.cssText = 'padding:8px 16px;font-size:12.5px';
            a.textContent = 'Start Referring →';
            empty.append(p, a);
            box.appendChild(empty);
            return;
          }
          j.data.items.forEach((i) => {
            const row = document.createElement('div');
            row.className = 'lb-item';
            const left = document.createElement('div');
            const rank = document.createElement('strong');
            rank.textContent = '#' + String(i.rank ?? '');
            left.appendChild(rank);
            left.appendChild(document.createTextNode('  ' + String(i.displayName ?? '')));
            const badge = document.createElement('span');
            badge.className = 'badge badge-ton';
            badge.textContent = String(i.qualifiedReferrals ?? 0) + ' qualified';
            row.append(left, badge);
            box.appendChild(row);
          });
        })
        .catch(() => {});
    </script>
  </body>
</html>`;
}

function renderLegalPage(title, sections, env) {
  const cfg = getBotConfig(env);
  const year = new Date().getUTCFullYear();
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230098EA'/%3E%3Cpath d='M16 25.6L6.6 10c-.7-1.1.1-2.5 1.4-2.5h16c1.3 0 2.1 1.4 1.4 2.5L16 25.6z' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linejoin='round'/%3E%3Cpath d='M16 7.5v18.1' stroke='%23fff' stroke-width='2.1' stroke-linecap='round'/%3E%3C/svg%3E" />
    <title>${escapeHtml(title)} — Dtonpay</title>
    <meta name="description" content="${escapeHtml(title)} for the Dtonpay TON &amp; Telegram Refer &amp; Earn program." />
    <style>
      *{box-sizing:border-box;margin:0;padding:0}
      body{font-family:Inter,system-ui,-apple-system,sans-serif;background:#f7fafd;color:#071426;line-height:1.65;padding:32px 20px}
      .wrap{max-width:780px;margin:0 auto;background:#fff;border:1.5px solid #d4e2ee;border-radius:18px;padding:32px}
      h1{font-size:28px;margin-bottom:8px;letter-spacing:-.02em}
      .meta{font-size:13px;color:#4b5d73;margin-bottom:22px}
      h2{font-size:17px;margin:20px 0 8px}
      p{font-size:14.5px;color:#334155;margin-bottom:10px}
      a{color:#0077c2;font-weight:600;text-decoration:none}
      .back{display:inline-block;margin-bottom:16px;font-size:13.5px}
      footer{margin-top:26px;padding-top:16px;border-top:1px solid #d4e2ee;font-size:12.5px;color:#64748b}
    </style>
  </head>
  <body>
    <main class="wrap">
      <a class="back" href="/">← Back to Dtonpay</a>
      <h1>${escapeHtml(title)}</h1>
      <div class="meta">Effective Date: ${year}-01-01 &bull; Dtonpay</div>
      ${sections.map((s) => `<h2>${escapeHtml(s.h)}</h2><p>${escapeHtml(s.p)}</p>`).join('')}
      <footer>
        &copy; ${year} Dtonpay. All rights reserved. &bull;
        <a href="/privacy">Privacy Policy</a> &bull;
        <a href="/terms">Terms of Service</a>
        ${cfg.supportConfigured ? ` &bull; <a href="${escapeHtml(cfg.supportUrl)}" target="_blank" rel="noopener noreferrer">Support</a>` : ''}
      </footer>
    </main>
  </body>
</html>`;
}

function renderAdminHtml() {
  return `<!doctype html>
<html lang="en" data-theme="light">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230098EA'/%3E%3Cpath d='M16 25.6L6.6 10c-.7-1.1.1-2.5 1.4-2.5h16c1.3 0 2.1 1.4 1.4 2.5L16 25.6z' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linejoin='round'/%3E%3Cpath d='M16 7.5v18.1' stroke='%23fff' stroke-width='2.1' stroke-linecap='round'/%3E%3C/svg%3E" />
    <title>Dtonpay Admin — Control Center</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet" />
    <style>
      :root {
        --bg: #f5f5f7;
        --bg-elev: rgba(255, 255, 255, 0.82);
        --card: #ffffff;
        --card-2: #fbfbfd;
        --ink: #1d1d1f;
        --muted: #6e6e73;
        --subtle: #86868b;
        --line: rgba(0, 0, 0, 0.08);
        --line-strong: rgba(0, 0, 0, 0.14);
        --accent: #007aff;
        --ton: #0098ea;
        --accent-soft: rgba(0, 122, 255, 0.10);
        --green: #34c759;
        --green-soft: rgba(52, 199, 89, 0.14);
        --amber: #ff9500;
        --amber-soft: rgba(255, 149, 0, 0.15);
        --red: #ff3b30;
        --red-soft: rgba(255, 59, 48, 0.13);
        --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.04), 0 4px 14px rgba(0, 0, 0, 0.03);
        --shadow-md: 0 8px 30px rgba(0, 0, 0, 0.08), 0 1px 3px rgba(0, 0, 0, 0.04);
        --shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.16);
        --radius: 18px;
        --radius-sm: 11px;
        --font: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Inter", system-ui, sans-serif;
        --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Monaco, Consolas, monospace;
      }
      [data-theme="dark"] {
        --bg: #000000;
        --bg-elev: rgba(28, 28, 30, 0.78);
        --card: #1c1c1e;
        --card-2: #242426;
        --ink: #f5f5f7;
        --muted: #a1a1a6;
        --subtle: #8e8e93;
        --line: rgba(255, 255, 255, 0.10);
        --line-strong: rgba(255, 255, 255, 0.18);
        --accent: #0a84ff;
        --ton: #29b6f6;
        --accent-soft: rgba(10, 132, 255, 0.18);
        --green: #30d158;
        --green-soft: rgba(48, 209, 88, 0.18);
        --amber: #ff9f0a;
        --amber-soft: rgba(255, 159, 10, 0.18);
        --red: #ff453a;
        --red-soft: rgba(255, 69, 58, 0.18);
        --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35), 0 4px 16px rgba(0, 0, 0, 0.25);
        --shadow-md: 0 10px 34px rgba(0, 0, 0, 0.48);
        --shadow-lg: 0 28px 72px rgba(0, 0, 0, 0.72);
      }

      * { box-sizing: border-box; margin: 0; padding: 0; }
      html, body { height: 100%; overflow-x: clip; }
      body {
        font-family: var(--font);
        background: var(--bg);
        color: var(--ink);
        -webkit-font-smoothing: antialiased;
        text-rendering: optimizeLegibility;
        font-size: 14px;
        line-height: 1.45;
      }
      button, input, select, textarea { font-family: inherit; font-size: inherit; color: inherit; }
      a { color: inherit; text-decoration: none; }
      .mono { font-family: var(--mono); font-size: 12.5px; }
      .num { font-variant-numeric: tabular-nums; }

      /* Login Screen */
      .login-bg {
        min-height: 100vh;
        display: grid;
        place-items: center;
        padding: 24px;
        background:
          radial-gradient(640px 420px at 20% 10%, rgba(0, 152, 234, 0.14), transparent 60%),
          radial-gradient(520px 380px at 85% 90%, rgba(42, 171, 238, 0.12), transparent 60%),
          var(--bg);
      }
      .login-card {
        width: 100%;
        max-width: 410px;
        background: var(--bg-elev);
        backdrop-filter: blur(28px) saturate(180%);
        -webkit-backdrop-filter: blur(28px) saturate(180%);
        border: 1px solid var(--line);
        border-radius: 26px;
        padding: 36px 30px;
        box-shadow: var(--shadow-md);
      }
      .brand-mark {
        width: 42px; height: 42px; border-radius: 12px;
        background: linear-gradient(145deg, #2aabee, #0077c2);
        color: #fff; display: grid; place-items: center;
        box-shadow: 0 6px 18px rgba(0, 136, 204, 0.30);
        flex-shrink: 0;
      }
      .brand-mark.sm { width: 32px; height: 32px; border-radius: 9px; }

      /* Shell Layout */
      .shell { display: flex; min-height: 100vh; }
      .sidebar {
        width: 248px;
        flex-shrink: 0;
        position: sticky;
        top: 0;
        height: 100vh;
        padding: 18px 14px;
        display: flex;
        flex-direction: column;
        gap: 16px;
        background: var(--bg-elev);
        backdrop-filter: blur(24px) saturate(180%);
        -webkit-backdrop-filter: blur(24px) saturate(180%);
        border-right: 1px solid var(--line);
        z-index: 40;
      }
      .sb-brand {
        display: flex; align-items: center; gap: 10px;
        padding: 6px 8px;
      }
      .sb-title { font-weight: 700; font-size: 15px; letter-spacing: -0.02em; line-height: 1.1; }
      .sb-sub { font-size: 11px; color: var(--subtle); font-weight: 500; }
      .sb-group-label {
        font-size: 11px; font-weight: 600; color: var(--subtle);
        text-transform: uppercase; letter-spacing: 0.05em;
        padding: 4px 10px 2px;
      }
      .sb-nav { display: flex; flex-direction: column; gap: 2px; flex: 1; overflow-y: auto; }
      .nav-item {
        display: flex; align-items: center; gap: 10px;
        padding: 9px 11px;
        border-radius: 10px;
        border: none;
        background: transparent;
        color: var(--muted);
        font-weight: 500;
        font-size: 13.5px;
        cursor: pointer;
        text-align: left;
        transition: background 0.14s ease, color 0.14s ease;
        width: 100%;
      }
      .nav-item:hover { background: var(--line); color: var(--ink); }
      .nav-item.active {
        background: var(--accent-soft);
        color: var(--accent);
        font-weight: 600;
      }
      .nav-item svg { width: 17px; height: 17px; flex-shrink: 0; opacity: 0.9; }
      .nav-badge {
        margin-left: auto;
        font-size: 11px; font-weight: 600;
        padding: 1px 7px; border-radius: 999px;
        background: var(--amber-soft); color: var(--amber);
      }
      .sb-footer {
        border-top: 1px solid var(--line);
        padding-top: 12px;
        display: flex; flex-direction: column; gap: 8px;
      }
      .admin-chip {
        display: flex; align-items: center; gap: 10px;
        padding: 8px; border-radius: 12px; background: var(--card-2);
        border: 1px solid var(--line);
      }
      .avatar {
        width: 30px; height: 30px; border-radius: 50%;
        background: linear-gradient(135deg, #2aabee, #0077c2);
        color: #fff; font-weight: 700; font-size: 12px;
        display: grid; place-items: center; flex-shrink: 0;
      }
      .admin-meta { min-width: 0; flex: 1; }
      .admin-email { font-size: 12px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .admin-role { font-size: 10.5px; color: var(--subtle); font-weight: 600; letter-spacing: 0.03em; }

      /* Main Area */
      .main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
      .topbar {
        position: sticky; top: 0; z-index: 30;
        height: 62px;
        padding: 0 28px;
        display: flex; align-items: center; justify-content: space-between; gap: 12px;
        background: var(--bg-elev);
        backdrop-filter: blur(22px) saturate(180%);
        -webkit-backdrop-filter: blur(22px) saturate(180%);
        border-bottom: 1px solid var(--line);
      }
      .tb-left { display: flex; align-items: center; gap: 12px; min-width: 0; }
      .page-title { font-size: 19px; font-weight: 700; letter-spacing: -0.025em; }
      .page-sub { font-size: 12px; color: var(--subtle); white-space: nowrap; }
      .tb-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
      .menu-btn { display: none; }

      .content { padding: 24px 28px 48px; max-width: 1280px; width: 100%; margin: 0 auto; }

      /* Buttons */
      .btn {
        display: inline-flex; align-items: center; justify-content: center; gap: 6px;
        padding: 8px 14px;
        border-radius: 10px;
        border: 1px solid var(--line-strong);
        background: var(--card);
        color: var(--ink);
        font-size: 13px; font-weight: 600;
        cursor: pointer;
        transition: transform 0.12s ease, background 0.14s ease, border-color 0.14s ease, opacity 0.14s ease;
        white-space: nowrap;
      }
      .btn:hover { background: var(--card-2); border-color: var(--line-strong); }
      .btn:active { transform: scale(0.98); }
      .btn:disabled { opacity: 0.55; cursor: not-allowed; }
      .btn-primary {
        background: var(--accent); border-color: var(--accent); color: #fff;
        box-shadow: 0 2px 8px rgba(0, 122, 255, 0.25);
      }
      .btn-primary:hover { background: #0066d6; border-color: #0066d6; }
      .btn-danger { background: var(--red-soft); border-color: transparent; color: var(--red); }
      .btn-danger:hover { background: var(--red); color: #fff; }
      .btn-success { background: var(--green-soft); border-color: transparent; color: #168036; }
      [data-theme="dark"] .btn-success { color: var(--green); }
      .btn-success:hover { background: var(--green); color: #fff; }
      .btn-ghost { background: transparent; border-color: transparent; color: var(--muted); padding: 7px 9px; }
      .btn-ghost:hover { background: var(--line); color: var(--ink); }
      .btn-sm { padding: 5px 10px; font-size: 12px; border-radius: 8px; }
      .kbd {
        font-family: var(--mono); font-size: 10.5px; color: var(--subtle);
        border: 1px solid var(--line-strong); border-radius: 6px; padding: 1px 5px;
      }

      /* Cards & Bento Grid */
      .card {
        background: var(--card);
        border: 1px solid var(--line);
        border-radius: var(--radius);
        box-shadow: var(--shadow-sm);
      }
      .card-pad { padding: 20px; }
      .card-head {
        display: flex; align-items: center; justify-content: space-between; gap: 12px;
        padding: 16px 20px; border-bottom: 1px solid var(--line); flex-wrap: wrap;
      }
      .card-title { font-size: 14.5px; font-weight: 600; letter-spacing: -0.01em; }
      .card-desc { font-size: 12px; color: var(--subtle); margin-top: 2px; }

      .kpi-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 14px;
        margin-bottom: 16px;
      }
      .kpi {
        padding: 18px 20px;
        display: flex; flex-direction: column; gap: 8px;
        transition: transform 0.16s ease, box-shadow 0.16s ease;
      }
      .kpi:hover { transform: translateY(-2px); box-shadow: var(--shadow-md); }
      .kpi-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
      .kpi-label { font-size: 12px; font-weight: 500; color: var(--muted); }
      .kpi-icon {
        width: 28px; height: 28px; border-radius: 8px;
        display: grid; place-items: center;
        background: var(--accent-soft); color: var(--accent);
      }
      .kpi-icon.green { background: var(--green-soft); color: var(--green); }
      .kpi-icon.amber { background: var(--amber-soft); color: var(--amber); }
      .kpi-val { font-size: 26px; font-weight: 700; letter-spacing: -0.03em; line-height: 1.1; }
      .kpi-sub { font-size: 11.5px; color: var(--subtle); }

      .bento-2 {
        display: grid;
        grid-template-columns: 1.35fr 1fr;
        gap: 16px;
        margin-bottom: 16px;
      }

      /* Banner */
      .banner {
        display: flex; align-items: center; justify-content: space-between; gap: 12px;
        padding: 14px 18px; border-radius: 14px; margin-bottom: 16px;
        border: 1px solid var(--line); background: var(--card); flex-wrap: wrap;
      }
      .banner.info { background: var(--accent-soft); border-color: rgba(0, 122, 255, 0.22); }
      .banner.warn { background: var(--amber-soft); border-color: rgba(255, 149, 0, 0.28); }
      .banner-txt { font-size: 13px; color: var(--ink); }

      /* Inputs & Forms */
      .field { display: grid; gap: 6px; margin-bottom: 14px; }
      .label { font-size: 12.5px; font-weight: 600; color: var(--ink); }
      .hint { font-size: 11.5px; color: var(--subtle); }
      .input, .select, .textarea {
        width: 100%; padding: 9px 12px;
        border-radius: var(--radius-sm);
        border: 1px solid var(--line-strong);
        background: var(--card);
        outline: none;
        transition: border-color 0.14s ease, box-shadow 0.14s ease;
      }
      .input:focus, .select:focus, .textarea:focus {
        border-color: var(--accent);
        box-shadow: 0 0 0 3.5px var(--accent-soft);
      }
      .textarea { min-height: 78px; resize: vertical; }
      .pw-wrap { position: relative; display: flex; align-items: center; }
      .pw-wrap .input { padding-right: 42px; }
      .pw-toggle {
        position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
        background: transparent; border: none; color: var(--muted); cursor: pointer;
        padding: 6px; border-radius: 8px; display: grid; place-items: center;
      }
      .pw-toggle:hover { color: var(--ink); background: var(--line); }

      .form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px 16px; }

      /* Segmented Control */
      .seg {
        display: inline-flex; padding: 3px; border-radius: 10px;
        background: var(--line); gap: 2px; flex-wrap: wrap;
      }
      .seg-btn {
        border: none; background: transparent; color: var(--muted);
        padding: 5px 11px; border-radius: 7.5px; font-size: 12px; font-weight: 600;
        cursor: pointer; transition: all 0.14s ease;
      }
      .seg-btn.active { background: var(--card); color: var(--ink); box-shadow: 0 1px 4px rgba(0,0,0,0.08); }

      /* Toolbar */
      .toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
      .search-box { position: relative; min-width: 220px; flex: 1; max-width: 320px; }
      .search-box svg { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--subtle); width: 15px; height: 15px; }
      .search-box .input { padding-left: 34px; padding-top: 7px; padding-bottom: 7px; }

      /* Table */
      .tbl-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
      table { width: 100%; border-collapse: collapse; min-width: 640px; }
      th {
        font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em;
        color: var(--subtle); text-align: left;
        padding: 11px 18px; border-bottom: 1px solid var(--line);
        background: var(--card-2);
      }
      td {
        padding: 13px 18px; border-bottom: 1px solid var(--line);
        vertical-align: middle; font-size: 13px;
      }
      tr:last-child td { border-bottom: none; }
      tbody tr:hover { background: var(--card-2); }

      /* Pills & Switch */
      .pill {
        display: inline-flex; align-items: center; gap: 6px;
        padding: 3px 9px; border-radius: 999px;
        font-size: 11.5px; font-weight: 600; white-space: nowrap;
      }
      .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
      .pill-green { background: var(--green-soft); color: #168036; }
      [data-theme="dark"] .pill-green { color: var(--green); }
      .pill-amber { background: var(--amber-soft); color: #a35e00; }
      [data-theme="dark"] .pill-amber { color: var(--amber); }
      .pill-red { background: var(--red-soft); color: #c4231b; }
      [data-theme="dark"] .pill-red { color: var(--red); }
      .pill-blue { background: var(--accent-soft); color: var(--accent); }
      .pill-gray { background: var(--line); color: var(--muted); }

      /* Apple Switch */
      .switch {
        position: relative; display: inline-block; width: 42px; height: 24px; flex-shrink: 0;
      }
      .switch input { opacity: 0; width: 0; height: 0; }
      .slider {
        position: absolute; inset: 0; border-radius: 999px;
        background: var(--line-strong); cursor: pointer;
        transition: background 0.18s ease;
      }
      .slider::before {
        content: ""; position: absolute; width: 20px; height: 20px; left: 2px; top: 2px;
        border-radius: 50%; background: #fff; box-shadow: 0 2px 5px rgba(0,0,0,0.18);
        transition: transform 0.18s cubic-bezier(.2,.8,.2,1);
      }
      .switch input:checked + .slider { background: var(--green); }
      .switch input:checked + .slider::before { transform: translateX(18px); }

      /* Empty State */
      .empty {
        padding: 40px 20px; text-align: center; color: var(--subtle);
        font-size: 13.5px;
      }
      .empty strong { display: block; color: var(--ink); font-size: 14.5px; margin-bottom: 4px; }

      /* Error / Alerts */
      .alert-err {
        background: var(--red-soft); color: var(--red);
        padding: 10px 12px; border-radius: 10px;
        font-size: 12.5px; font-weight: 500; margin-bottom: 14px;
      }

      /* Health rows */
      .kv-row {
        display: flex; align-items: center; justify-content: space-between;
        padding: 11px 0; border-bottom: 1px solid var(--line); font-size: 13px;
      }
      .kv-row:last-child { border-bottom: none; }

      /* Contest cards */
      .contest-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 14px; }

      /* Modal */
      .modal-backdrop {
        position: fixed; inset: 0; z-index: 100;
        background: rgba(0, 0, 0, 0.36);
        backdrop-filter: blur(8px);
        -webkit-backdrop-filter: blur(8px);
        display: grid; place-items: center; padding: 18px;
      }
      .modal {
        width: 100%; max-width: 480px;
        background: var(--card);
        border: 1px solid var(--line);
        border-radius: 22px;
        box-shadow: var(--shadow-lg);
        overflow: hidden;
        animation: pop 0.16s cubic-bezier(.2,.8,.2,1);
      }
      .modal-head {
        padding: 18px 22px; border-bottom: 1px solid var(--line);
        display: flex; align-items: center; justify-content: space-between;
      }
      .modal-title { font-size: 16px; font-weight: 700; letter-spacing: -0.02em; }
      .modal-body { padding: 20px 22px; max-height: 70vh; overflow-y: auto; }
      .modal-foot {
        padding: 14px 22px; border-top: 1px solid var(--line);
        display: flex; justify-content: flex-end; gap: 8px;
        background: var(--card-2);
      }
      @keyframes pop {
        from { opacity: 0; transform: scale(0.96) translateY(8px); }
        to { opacity: 1; transform: scale(1) translateY(0); }
      }
      @keyframes spin { to { transform: rotate(360deg); } }
      .spin { animation: spin 0.7s linear infinite; }

      /* Toasts */
      .toast-wrap {
        position: fixed; bottom: 20px; right: 20px; z-index: 120;
        display: flex; flex-direction: column; gap: 8px; pointer-events: none;
      }
      .toast {
        pointer-events: auto;
        display: flex; align-items: center; gap: 9px;
        padding: 11px 16px; border-radius: 14px;
        background: var(--ink); color: var(--card);
        font-size: 13px; font-weight: 500;
        box-shadow: var(--shadow-md);
        animation: pop 0.18s ease;
      }
      .toast.ok .t-dot { background: var(--green); }
      .toast.err .t-dot { background: var(--red); }
      .t-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); flex-shrink: 0; }

      /* Command palette */
      .cmd-item {
        display: flex; align-items: center; justify-content: space-between;
        padding: 10px 12px; border-radius: 10px; border: none; background: transparent;
        width: 100%; text-align: left; cursor: pointer; font-size: 13.5px; font-weight: 500;
      }
      .cmd-item:hover { background: var(--accent-soft); color: var(--accent); }

      /* Mobile Drawer */
      .scrim { display: none; }
      @media (max-width: 1024px) {
        .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .bento-2 { grid-template-columns: 1fr; }
      }
      @media (max-width: 860px) {
        .sidebar {
          position: fixed; left: 0; top: 0; bottom: 0;
          transform: translateX(-100%);
          transition: transform 0.22s cubic-bezier(.2,.8,.2,1);
          box-shadow: var(--shadow-lg);
        }
        .sidebar.open { transform: translateX(0); }
        .scrim.open {
          display: block; position: fixed; inset: 0; z-index: 35;
          background: rgba(0, 0, 0, 0.32); backdrop-filter: blur(4px);
        }
        .menu-btn { display: inline-flex; }
        .topbar { padding: 0 16px; }
        .content { padding: 18px 14px 44px; }
        .form-grid { grid-template-columns: 1fr; }
        .hide-sm { display: none; }
      }
      @media (max-width: 520px) {
        .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
        .kpi { padding: 14px; }
        .kpi-val { font-size: 21px; }
        .page-title { font-size: 17px; }
      }
    </style>
  </head>
  <body>
    <div id="app"></div>
    <div id="modal-root"></div>
    <div id="toast-root" class="toast-wrap" aria-live="polite"></div>

    <script>
      const app = document.getElementById('app');
      const modalRoot = document.getElementById('modal-root');
      const toastRoot = document.getElementById('toast-root');

      const I = {
        ton: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 20.4L4.6 7.5C4.05 6.65 4.74 5.5 5.83 5.5H18.17C19.26 5.5 19.95 6.65 19.4 7.6L12 20.4Z" stroke="currentColor" stroke-width="2.1" stroke-linejoin="round"/><path d="M12 5.5V20.4" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/></svg>',
        grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></svg>',
        users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
        check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="4"/><path d="m9 12 2 2 4-4"/></svg>',
        wallet: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M19 7V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-2"/><path d="M15 11h6v4h-6a2 2 0 0 1 0-4Z"/></svg>',
        trophy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9H4a2 2 0 0 1-2-2V5h4"/><path d="M18 9h2a2 2 0 0 0 2-2V5h-4"/><path d="M6 3h12v6a6 6 0 0 1-12 0V3Z"/><path d="M12 15v5"/><path d="M8 21h8"/></svg>',
        flag: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" x2="4" y1="22" y2="15"/></svg>',
        shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
        sliders: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="4" x2="20" y1="6" y2="6"/><line x1="4" x2="20" y1="12" y2="12"/><line x1="4" x2="20" y1="18" y2="18"/><circle cx="8" cy="6" r="2" fill="var(--card)"/><circle cx="16" cy="12" r="2" fill="var(--card)"/><circle cx="10" cy="18" r="2" fill="var(--card)"/></svg>',
        search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
        refresh: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>',
        moon: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
        sun: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
        menu: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="4" x2="20" y1="7" y2="7"/><line x1="4" x2="20" y1="12" y2="12"/><line x1="4" x2="20" y1="17" y2="17"/></svg>',
        logout: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>',
        eye: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>',
        eyeOff: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>',
        dl: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>',
        plus: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="12" x2="12" y1="5" y2="19"/><line x1="5" x2="19" y1="12" y2="12"/></svg>',
        x: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" x2="6" y1="6" y2="18"/><line x1="6" x2="18" y1="6" y2="18"/></svg>',
        copy: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
        ext: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" x2="21" y1="14" y2="3"/></svg>',
      };

      const NAV = [
        { id: 'overview', label: 'Overview', icon: 'grid' },
        { id: 'users', label: 'Users', icon: 'users' },
        { id: 'tasks', label: 'Tasks', icon: 'check' },
        { id: 'withdrawals', label: 'Withdrawals', icon: 'wallet' },
        { id: 'leaderboard', label: 'Leaderboard', icon: 'trophy' },
        { id: 'contests', label: 'Contests', icon: 'flag' },
        { id: 'audit', label: 'Audit Logs', icon: 'shield' },
        { id: 'team', label: 'Team & Staff', icon: 'users' },
        { id: 'settings', label: 'Settings', icon: 'sliders' },
      ];

      const state = {
        tab: 'overview',
        admin: null,
        err: '',
        drawer: false,
        loading: false,
        theme: localStorage.getItem('dt_theme') || 'light',
        userQ: '',
        userStatus: 'ALL',
        wdStatus: 'ALL',
        pendingWdCount: 0,
        lastUpdated: '',
        cache: {},
      };
      document.documentElement.setAttribute('data-theme', state.theme);

      function esc(v) {
        return String(v ?? '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;');
      }
      function fmtDate(iso) {
        if (!iso) return '—';
        const d = new Date(iso);
        if (isNaN(d)) return esc(iso);
        return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
      }
      function shortAddr(a) {
        const s = String(a || '');
        return s.length > 16 ? s.slice(0, 7) + '…' + s.slice(-6) : s;
      }
      function toast(msg, kind = 'ok') {
        const el = document.createElement('div');
        el.className = 'toast ' + kind;
        const dot = document.createElement('span');
        dot.className = 't-dot';
        const txt = document.createElement('span');
        txt.textContent = String(msg ?? '');
        el.append(dot, txt);
        toastRoot.appendChild(el);
        setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .2s'; setTimeout(() => el.remove(), 220); }, 2800);
      }
      function copyText(txt, label = 'Copied') {
        navigator.clipboard.writeText(String(txt || '')).then(() => toast(label + ' to clipboard')).catch(() => toast('Copy failed', 'err'));
      }
      function exportCsv(filename, headers, rows) {
        const q = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"';
        const csv = [headers.map(q).join(',')].concat(rows.map((r) => r.map(q).join(','))).join('\\n');
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = filename;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 500);
        toast('Exported ' + filename);
      }
      function pill(status) {
        const s = String(status || '').toUpperCase();
        if (['ACTIVE', 'PAID', 'COMPLETED', 'OK', 'LIVE'].includes(s)) return '<span class="pill pill-green"><span class="dot"></span>' + esc(s) + '</span>';
        if (['PENDING', 'APPROVED', 'DRAFT'].includes(s)) return '<span class="pill pill-amber"><span class="dot"></span>' + esc(s) + '</span>';
        if (['REJECTED', 'SUSPENDED', 'ERROR', 'UNAVAILABLE'].includes(s)) return '<span class="pill pill-red"><span class="dot"></span>' + esc(s) + '</span>';
        return '<span class="pill pill-gray">' + esc(s || 'NONE') + '</span>';
      }
      function closeModal() { modalRoot.innerHTML = ''; }
      function openModal({ title, bodyHtml, footHtml, onMount }) {
        modalRoot.innerHTML =
          '<div class="modal-backdrop" id="mb">' +
            '<div class="modal" role="dialog" aria-modal="true">' +
              '<div class="modal-head"><div class="modal-title">' + esc(title) + '</div><button class="btn btn-ghost" id="mclose" aria-label="Close">' + I.x + '</button></div>' +
              '<div class="modal-body">' + bodyHtml + '</div>' +
              (footHtml ? '<div class="modal-foot">' + footHtml + '</div>' : '') +
            '</div>' +
          '</div>';
        document.getElementById('mclose').onclick = closeModal;
        document.getElementById('mb').onclick = (e) => { if (e.target.id === 'mb') closeModal(); };
        if (onMount) onMount();
      }

      async function api(path, opts = {}) {
        const tk = localStorage.getItem('dt_tk');
        const res = await fetch('/api/v1' + path, {
          ...opts,
          headers: {
            'Content-Type': 'application/json',
            ...(tk ? { Authorization: 'Bearer ' + tk } : {}),
            ...(opts.headers || {}),
          },
        });
        const j = await res.json().catch(() => ({}));
        if (!res.ok || !j.success) throw new Error(j.error?.message || ('Request failed (' + res.status + ')'));
        return j.data;
      }
      async function fetchHealth() {
        const tk = localStorage.getItem('dt_tk');
        const r = await fetch('/health', { headers: tk ? { Authorization: 'Bearer ' + tk } : {} });
        return r.json().catch(() => ({ status: 'error' }));
      }
      function toggleTheme() {
        state.theme = state.theme === 'dark' ? 'light' : 'dark';
        localStorage.setItem('dt_theme', state.theme);
        document.documentElement.setAttribute('data-theme', state.theme);
        renderShell();
      }
      function openCmdPalette() {
        const items = NAV.map((n) => '<button class="cmd-item" data-go="' + n.id + '"><span>' + esc(n.label) + '</span><span class="kbd">View</span></button>').join('') +
          '<button class="cmd-item" data-act="refresh"><span>Refresh Current Data</span><span class="kbd">R</span></button>' +
          '<button class="cmd-item" data-act="theme"><span>Toggle ' + (state.theme === 'dark' ? 'Light' : 'Dark') + ' Mode</span><span class="kbd">T</span></button>';
        openModal({
          title: 'Quick Jump',
          bodyHtml: '<div style="display:flex;flex-direction:column;gap:2px">' + items + '</div>',
          onMount: () => {
            modalRoot.querySelectorAll('[data-go]').forEach((b) => (b.onclick = () => { closeModal(); go(b.dataset.go); }));
            modalRoot.querySelectorAll('[data-act]').forEach((b) => (b.onclick = () => {
              closeModal();
              if (b.dataset.act === 'refresh') load();
              if (b.dataset.act === 'theme') toggleTheme();
            }));
          },
        });
      }
      document.addEventListener('keydown', (e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k' && state.admin) {
          e.preventDefault();
          openCmdPalette();
        } else if (e.key === 'Escape') {
          closeModal();
        }
      });

      function renderLogin() {
        app.innerHTML =
          '<div class="login-bg">' +
            '<main class="login-card">' +
              '<div style="display:flex;align-items:center;gap:12px;margin-bottom:22px">' +
                '<div class="brand-mark">' + I.ton + '</div>' +
                '<div>' +
                  '<div style="font-size:20px;font-weight:700;letter-spacing:-0.025em">Dtonpay Admin</div>' +
                  '<div style="font-size:12.5px;color:var(--subtle)">Campaign Control Center</div>' +
                '</div>' +
              '</div>' +
              (state.err ? '<div class="alert-err" role="alert">' + esc(state.err) + '</div>' : '') +
              '<form id="lf">' +
                '<div class="field">' +
                  '<label class="label" for="admin-email">Admin email</label>' +
                  '<input class="input" id="admin-email" name="email" type="email" autocomplete="username" placeholder="you@example.com" required />' +
                '</div>' +
                '<div class="field">' +
                  '<label class="label" for="admin-password">Password</label>' +
                  '<div class="pw-wrap">' +
                    '<input class="input" id="admin-password" name="password" type="password" autocomplete="current-password" placeholder="Enter your password" required />' +
                    '<button type="button" id="pwToggle" class="pw-toggle" aria-label="Toggle password visibility" aria-pressed="false">' + I.eye + '</button>' +
                  '</div>' +
                '</div>' +
                '<button class="btn btn-primary" style="width:100%;padding:11px;margin-top:4px;font-size:14px" type="submit">Sign In</button>' +
              '</form>' +
              '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:20px;padding-top:16px;border-top:1px solid var(--line);font-size:12px;color:var(--subtle)">' +
                '<a href="/" style="color:var(--accent);font-weight:600">← Back to Dtonpay</a>' +
                '<button class="btn btn-ghost btn-sm" id="ltheme">' + (state.theme === 'dark' ? I.sun : I.moon) + '</button>' +
              '</div>' +
            '</main>' +
          '</div>';
        document.getElementById('ltheme').onclick = () => {
          state.theme = state.theme === 'dark' ? 'light' : 'dark';
          localStorage.setItem('dt_theme', state.theme);
          document.documentElement.setAttribute('data-theme', state.theme);
          renderLogin();
        };
        const pwInput = document.getElementById('admin-password');
        const pwToggle = document.getElementById('pwToggle');
        pwToggle.onclick = () => {
          const showing = pwInput.type === 'text';
          pwInput.type = showing ? 'password' : 'text';
          pwToggle.setAttribute('aria-pressed', String(!showing));
          pwToggle.innerHTML = showing ? I.eye : I.eyeOff;
        };
        document.getElementById('lf').onsubmit = async (e) => {
          e.preventDefault();
          state.err = '';
          const btn = e.target.querySelector('button[type="submit"]');
          btn.disabled = true; btn.textContent = 'Signing in…';
          try {
            const d = await api('/auth/login', {
              method: 'POST',
              body: JSON.stringify({ email: e.target.email.value, password: e.target.password.value }),
            });
            localStorage.setItem('dt_tk', d.token);
            toast('Welcome back!');
            load();
          } catch (x) {
            state.err = x.message;
            renderLogin();
          }
        };
      }

      function renderOverview() {
        const s = state.cache.summary;
        const h = state.cache.health || {};
        const lb = state.cache.miniLb || [];
        if (!s) return '<div class="card card-pad empty">Loading overview…</div>';
        const m = s.metrics;
        const c = s.campaign;
        const kpis = [
          ['Total Users', m.totalUsers, 'Registered via Telegram', 'users', ''],
          ['Qualified Referrals', m.qualifiedReferrals, 'Completed required task', 'trophy', 'green'],
          ['Rewards Credited', m.totalRewardsCreditedTon + ' TON', 'Immutable ledger total', 'ton', ''],
          ['Pending Withdrawals', m.pendingWithdrawals, m.approvedWithdrawals + ' approved • ' + m.paidWithdrawals + ' paid', 'wallet', m.pendingWithdrawals > 0 ? 'amber' : ''],
        ];
        return (
          (m.pendingWithdrawals > 0
            ? '<div class="banner warn"><div class="banner-txt"><strong>' + m.pendingWithdrawals + ' withdrawal(s) pending review.</strong> Manual verification required before sending TON.</div><button class="btn btn-sm" data-go="withdrawals">Review Queue →</button></div>'
            : '<div class="banner info"><div class="banner-txt"><strong>All clear.</strong> Display pool: ' + esc(c.displayRewardPoolTon) + ' TON (' + (c.isPoolFundingVerified ? 'verified' : 'target only') + ') • Manual admin payout mode.</div><a class="btn btn-sm" href="/" target="_blank" rel="noopener">Open Landing ' + I.ext + '</a></div>') +
          '<div class="kpi-grid">' +
            kpis.map(([lbl, val, sub, ic, cls]) =>
              '<div class="card kpi"><div class="kpi-top"><span class="kpi-label">' + esc(lbl) + '</span><span class="kpi-icon ' + cls + '">' + I[ic] + '</span></div><div class="kpi-val num">' + esc(val) + '</div><div class="kpi-sub">' + esc(sub) + '</div></div>'
            ).join('') +
          '</div>' +
          '<div class="bento-2">' +
            '<div class="card">' +
              '<div class="card-head"><div><div class="card-title">Top Referrers</div><div class="card-desc">Live qualified referral leaderboard</div></div><button class="btn btn-sm" data-go="leaderboard">View All</button></div>' +
              (lb.length
                ? '<div class="tbl-wrap"><table style="min-width:340px"><thead><tr><th>Rank</th><th>Referrer</th><th style="text-align:right">Qualified</th></tr></thead><tbody>' +
                  lb.slice(0, 5).map((r) => '<tr><td class="num"><strong>#' + r.rank + '</strong></td><td>' + esc(r.displayName) + '</td><td style="text-align:right" class="num"><strong>' + r.qualifiedReferrals + '</strong></td></tr>').join('') +
                  '</tbody></table></div>'
                : '<div class="empty"><strong>No qualified referrals yet</strong>Ranks appear automatically once referred users verify a task.</div>') +
            '</div>' +
            '<div class="card">' +
              '<div class="card-head"><div><div class="card-title">System Status</div><div class="card-desc">Real-time Worker &amp; D1 diagnostics</div></div>' + pill(h.status || 'ok') + '</div>' +
              '<div class="card-pad" style="padding-top:8px;padding-bottom:8px">' +
                '<div class="kv-row"><span>Database (D1)</span>' + pill(h.database || 'ok') + '</div>' +
                '<div class="kv-row"><span>Telegram Bot</span>' + pill(h.telegramConfigured ? 'LIVE' : 'ERROR') + '</div>' +
                '<div class="kv-row"><span>Admin Auth (JWT)</span>' + pill(h.adminAuthConfigured ? 'ACTIVE' : 'ERROR') + '</div>' +
                '<div class="kv-row"><span>Active Tasks</span><strong class="num">' + m.activeTasks + '</strong></div>' +
                '<div class="kv-row"><span>Active Contest</span>' + pill(m.contestStatus) + '</div>' +
                '<div class="kv-row"><span>Payout Method</span><span class="pill pill-blue">Manual Review</span></div>' +
              '</div>' +
            '</div>' +
          '</div>' +
          '<div class="card card-pad" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px">' +
            '<div><div class="card-title">Quick Actions</div><div class="card-desc">Jump straight to common admin workflows</div></div>' +
            '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
              '<button class="btn btn-primary btn-sm" data-go="tasks">' + I.plus + ' Manage Tasks</button>' +
              '<button class="btn btn-sm" data-go="withdrawals">Withdrawals</button>' +
              '<button class="btn btn-sm" data-go="users">Users</button>' +
              '<button class="btn btn-sm" data-go="settings">Campaign Settings</button>' +
            '</div>' +
          '</div>'
        );
      }

      function renderUsers() {
        const all = state.cache.users || [];
        const q = state.userQ.trim().toLowerCase();
        const items = all.filter((u) => {
          if (state.userStatus !== 'ALL' && u.status !== state.userStatus) return false;
          if (!q) return true;
          return [u.username, u.firstName, u.telegramId, u.referralCode].some((x) => String(x || '').toLowerCase().includes(q));
        });
        const rows = items.length
          ? items.map((u) =>
              '<tr>' +
                '<td><strong>' + esc(u.username ? '@' + u.username : (u.firstName || 'User')) + '</strong><div class="hint mono">' + esc(u.referralCode) + '</div>' + (u.socialHandles?.length ? '<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px">' + u.socialHandles.map((h) => '<span class="pill pill-gray" style="font-size:10.5px;padding:1px 7px">' + esc(h) + '</span>').join('') + '</div>' : '') + '</td>' +
                '<td class="mono">' + esc(u.telegramId) + ' <button class="btn btn-ghost btn-sm" data-copy="' + esc(u.telegramId) + '" title="Copy ID">' + I.copy + '</button></td>' +
                '<td class="num"><strong>' + esc(u.balance.availableTon) + ' TON</strong><div class="hint">Ref: ' + esc(u.balance.referralRewardsTon) + ' TON</div></td>' +
                '<td>' + pill(u.status) + '</td>' +
                '<td class="hint">' + fmtDate(u.createdAt) + '</td>' +
                '<td style="text-align:right">' +
                  (state.admin.role !== 'SUPPORT'
                    ? '<button class="btn btn-sm ' + (u.status === 'ACTIVE' ? 'btn-danger' : 'btn-success') + '" data-ustatus="' + esc(u.id) + '" data-next="' + (u.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE') + '">' + (u.status === 'ACTIVE' ? 'Suspend' : 'Reactivate') + '</button>'
                    : '<span class="hint">View only</span>') +
                '</td>' +
              '</tr>'
            ).join('')
          : '<tr><td colspan="6"><div class="empty"><strong>No matching users</strong>Try clearing your search or wait for Telegram signups.</div></td></tr>';
        return (
          '<div class="card">' +
            '<div class="card-head">' +
              '<div class="toolbar" style="flex:1">' +
                '<div class="search-box">' + I.search + '<input class="input" id="userSearch" placeholder="Search username, ID, ref code…" value="' + esc(state.userQ) + '" /></div>' +
                '<div class="seg">' +
                  ['ALL', 'ACTIVE', 'SUSPENDED'].map((st) => '<button class="seg-btn ' + (state.userStatus === st ? 'active' : '') + '" data-uf="' + st + '">' + st + '</button>').join('') +
                '</div>' +
              '</div>' +
              '<button class="btn btn-sm" id="expUsers">' + I.dl + ' CSV</button>' +
            '</div>' +
            '<div class="tbl-wrap"><table><thead><tr><th>User</th><th>Telegram ID</th><th>Balance</th><th>Status</th><th>Joined</th><th style="text-align:right">Action</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
          '</div>'
        );
      }

      function renderTasks() {
        const items = state.cache.tasks || [];
        const rows = items.length
          ? items.map((t) =>
              '<tr>' +
                '<td><strong>' + esc(t.title) + '</strong><div class="hint">' + esc(t.targetUrl || t.telegramChatId || '') + '</div></td>' +
                '<td><span class="pill ' + (t.type === 'TELEGRAM_CHANNEL' ? 'pill-blue' : 'pill-gray') + '">' + esc(t.type === 'TELEGRAM_CHANNEL' ? 'Telegram' : t.type === 'X_FOLLOW' ? 'X Follow' : t.type) + '</span></td>' +
                '<td><span class="pill ' + (t.verificationMethod === 'TELEGRAM_GET_CHAT_MEMBER' ? 'pill-green' : 'pill-amber') + '">' + esc(t.verificationMethod === 'TELEGRAM_GET_CHAT_MEMBER' ? 'TG Verify' : 'Self-Attest') + '</span></td>' +
                '<td class="num"><strong>' + esc(t.rewardTon) + ' TON</strong></td>' +
                '<td>' +
                  (t.isArchived
                    ? pill('ARCHIVED')
                    : '<label class="switch" title="Toggle Active"><input type="checkbox" data-ttog="' + esc(t.id) + '" ' + (t.isActive ? 'checked' : '') + ' /><span class="slider"></span></label>') +
                '</td>' +
                '<td style="text-align:right">' +
                  (!t.isArchived && state.admin.role !== 'SUPPORT'
                    ? '<button class="btn btn-danger btn-sm" data-tarch="' + esc(t.id) + '" data-ttitle="' + esc(t.title) + '">Archive</button>'
                    : '') +
                '</td>' +
              '</tr>'
            ).join('')
          : '<tr><td colspan="6"><div class="empty"><strong>No tasks yet</strong>Create your first Telegram or social task.</div></td></tr>';
        return (
          '<div class="card">' +
            '<div class="card-head">' +
              '<div><div class="card-title">Campaign Tasks (' + items.filter((x) => !x.isArchived && x.isActive).length + ' active)</div><div class="card-desc">Changes apply immediately in the Telegram bot.</div></div>' +
              (state.admin.role !== 'SUPPORT' ? '<button class="btn btn-primary btn-sm" id="newTaskBtn">' + I.plus + ' New Task</button>' : '') +
            '</div>' +
            '<div class="tbl-wrap"><table><thead><tr><th>Task</th><th>Type</th><th>Verification</th><th>Reward</th><th>Active</th><th style="text-align:right">Actions</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
          '</div>'
        );
      }

      function renderWithdrawals() {
        const all = state.cache.withdrawals || [];
        const items = all.filter((w) => state.wdStatus === 'ALL' || w.status === state.wdStatus);
        const rows = items.length
          ? items.map((w) => {
              let actions = '';
              if (state.admin.role !== 'SUPPORT') {
                if (w.status === 'PENDING') {
                  actions = '<button class="btn btn-success btn-sm" data-wd="' + esc(w.id) + '" data-wa="approve">Approve</button> <button class="btn btn-danger btn-sm" data-wd="' + esc(w.id) + '" data-wa="reject">Reject</button>';
                } else if (w.status === 'APPROVED') {
                  actions = '<button class="btn btn-primary btn-sm" data-wd="' + esc(w.id) + '" data-wa="mark-paid">Mark Paid</button> <button class="btn btn-danger btn-sm" data-wd="' + esc(w.id) + '" data-wa="reject">Reject</button>';
                } else if (w.txReference) {
                  actions = '<span class="mono hint">' + esc(shortAddr(w.txReference)) + '</span>';
                }
              }
              return (
                '<tr>' +
                  '<td><strong>' + esc(w.user.username ? '@' + w.user.username : (w.user.firstName || w.user.telegramId)) + '</strong>' + (w.flaggedReason ? '<div style="margin-top:4px"><span class="pill pill-red">Flagged</span></div>' : '') + (w.socialHandles?.length ? '<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px">' + w.socialHandles.map((h) => '<span class="pill pill-amber" style="font-size:10.5px;padding:1px 7px">' + esc(h) + '</span>').join('') + '</div>' : '') + '</td>' +
                  '<td class="num"><strong>' + esc(w.amountTon) + ' TON</strong></td>' +
                  '<td class="mono">' + esc(shortAddr(w.walletAddress)) + ' <button class="btn btn-ghost btn-sm" data-copy="' + esc(w.walletAddress) + '" title="Copy Wallet">' + I.copy + '</button></td>' +
                  '<td>' + pill(w.status) + '</td>' +
                  '<td class="hint">' + fmtDate(w.createdAt) + '</td>' +
                  '<td style="text-align:right;white-space:nowrap">' + actions + '</td>' +
                '</tr>'
              );
            }).join('')
          : '<tr><td colspan="6"><div class="empty"><strong>No withdrawals here</strong>All manual payout requests will appear in this queue.</div></td></tr>';
        return (
          '<div class="banner info"><div class="banner-txt"><strong>Manual payout policy:</strong> Marking a request <strong>PAID</strong> requires an external transaction hash (<code>txReference</code>, min 6 chars) and payment note.</div></div>' +
          '<div class="card">' +
            '<div class="card-head">' +
              '<div class="seg">' +
                ['ALL', 'PENDING', 'APPROVED', 'PAID', 'REJECTED'].map((st) => '<button class="seg-btn ' + (state.wdStatus === st ? 'active' : '') + '" data-wf="' + st + '">' + st + '</button>').join('') +
              '</div>' +
              '<button class="btn btn-sm" id="expWd">' + I.dl + ' CSV</button>' +
            '</div>' +
            '<div class="tbl-wrap"><table><thead><tr><th>User</th><th>Amount</th><th>Wallet</th><th>Status</th><th>Requested</th><th style="text-align:right">Actions</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
          '</div>'
        );
      }

      function renderLeaderboard() {
        const items = state.cache.leaderboard || [];
        return (
          '<div class="card">' +
            '<div class="card-head"><div><div class="card-title">Top 20 Referrers</div><div class="card-desc">Ranked strictly by qualified referrals.</div></div></div>' +
            (items.length
              ? '<div class="tbl-wrap"><table style="min-width:360px"><thead><tr><th>Rank</th><th>Participant</th><th style="text-align:right">Qualified Referrals</th></tr></thead><tbody>' +
                items.map((r) => '<tr><td class="num"><strong>' + (r.rank <= 3 ? ['🥇','🥈','🥉'][r.rank - 1] + ' ' : '#') + r.rank + '</strong></td><td>' + esc(r.displayName) + '</td><td style="text-align:right" class="num"><strong>' + r.qualifiedReferrals + '</strong></td></tr>').join('') +
                '</tbody></table></div>'
              : '<div class="empty"><strong>No qualified referrals yet</strong>Once referred users complete a verified task, rankings appear here.</div>') +
          '</div>'
        );
      }

      function renderContests() {
        const items = state.cache.contests || [];
        if (!items.length) return '<div class="card empty"><strong>No contests configured</strong>Create a contest in D1 to track seasonal prizes.</div>';
        return '<div class="contest-grid">' + items.map((c) =>
          '<div class="card card-pad">' +
            '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:14px">' +
              '<div class="card-title">' + esc(c.title) + '</div>' + pill(c.status) +
            '</div>' +
            '<div class="kv-row"><span>Display Prize Pool</span><strong class="num">' + esc(c.prizePoolTon) + ' TON</strong></div>' +
            '<div class="kv-row"><span>Winner Slots</span><strong class="num">Top ' + esc(c.winnerCount) + '</strong></div>' +
          '</div>'
        ).join('') + '</div>';
      }

      function renderAudit() {
        const items = state.cache.audit || [];
        if (!items.length) return '<div class="card empty"><strong>No audit logs yet</strong>Admin actions like approving payouts, toggling tasks, and updating settings are logged here.</div>';
        return (
          '<div class="card">' +
            '<div class="card-head"><div><div class="card-title">Admin Audit Trail</div><div class="card-desc">Immutable record of administrative actions.</div></div></div>' +
            '<div class="tbl-wrap"><table><thead><tr><th>Time</th><th>Action</th><th>Admin</th><th>Entity</th><th>Details</th></tr></thead><tbody>' +
              items.map((l) =>
                '<tr>' +
                  '<td class="hint" style="white-space:nowrap">' + fmtDate(l.created_at) + '</td>' +
                  '<td><span class="pill pill-blue">' + esc(l.action) + '</span></td>' +
                  '<td><strong>' + esc(l.admin_email) + '</strong><div class="hint">' + esc(l.admin_role) + '</div></td>' +
                  '<td class="mono">' + esc(l.entity_type) + (l.entity_id ? '<div class="hint">' + esc(shortAddr(l.entity_id)) + '</div>' : '') + '</td>' +
                  '<td class="mono hint" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(l.details_json) + '">' + esc(l.details_json) + '</td>' +
                '</tr>'
              ).join('') +
            '</tbody></table></div>' +
          '</div>'
        );
      }

      function renderTeam() {
        if (state.admin.role !== 'SUPER_ADMIN') {
          return '<div class="card card-pad empty"><strong>Super Admin Only</strong>Only a <code>SUPER_ADMIN</code> can view or manage team staff accounts.</div>';
        }
        const items = state.cache.team || [];
        const rolePill = (r) => {
          if (r === 'SUPER_ADMIN') return '<span class="pill pill-blue"><span class="dot"></span>SUPER_ADMIN</span>';
          if (r === 'ADMIN') return '<span class="pill pill-green"><span class="dot"></span>ADMIN</span>';
          return '<span class="pill pill-gray"><span class="dot"></span>SUPPORT</span>';
        };
        const rows = items.length
          ? items.map((m) => {
              const isSelf = m.email === state.admin.email;
              return (
                '<tr>' +
                  '<td><strong>' + esc(m.name) + (isSelf ? ' <span class="pill pill-blue" style="margin-left:6px">You</span>' : '') + '</strong><div class="hint">' + esc(m.email) + '</div></td>' +
                  '<td>' + rolePill(m.role) + '</td>' +
                  '<td><label class="switch" title="' + (isSelf ? 'Cannot deactivate yourself' : 'Toggle Active') + '"><input type="checkbox" data-mtog="' + esc(m.id) + '" ' + (m.isActive ? 'checked' : '') + ' ' + (isSelf ? 'disabled' : '') + ' /><span class="slider"></span></label></td>' +
                  '<td class="hint">' + fmtDate(m.lastLoginAt) + '</td>' +
                  '<td class="hint">' + fmtDate(m.createdAt) + '</td>' +
                  '<td style="text-align:right"><button class="btn btn-sm" data-medit="' + esc(m.id) + '">Edit</button></td>' +
                '</tr>'
              );
            }).join('')
          : '<tr><td colspan="6"><div class="empty"><strong>No team members yet</strong>Click Add Staff to invite your first admin or support member.</div></td></tr>';
        return (
          '<div class="banner info"><div class="banner-txt"><strong>Role Guide:</strong> <code>SUPPORT</code> (view only) • <code>ADMIN</code> (users, tasks, withdrawals, audit) • <code>SUPER_ADMIN</code> (full access + settings + team)</div></div>' +
          '<div class="card">' +
            '<div class="card-head">' +
              '<div><div class="card-title">Team &amp; Staff (' + items.filter((x) => x.isActive).length + ' active)</div><div class="card-desc">Add Admins, Support staff, or additional Super Admins securely.</div></div>' +
              '<button class="btn btn-primary btn-sm" id="addStaffBtn">' + I.plus + ' Add Staff</button>' +
            '</div>' +
            '<div class="tbl-wrap"><table><thead><tr><th>Member</th><th>Role</th><th>Active</th><th>Last Login</th><th>Created</th><th style="text-align:right">Actions</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
          '</div>'
        );
      }

      function renderSettings() {
        const s = state.cache.settings;
        if (!s) return '<div class="card empty">Loading settings…</div>';
        const ro = state.admin.role !== 'SUPER_ADMIN';
        return (
          '<form id="sf" class="card">' +
            '<div class="card-head"><div><div class="card-title">Campaign Settings</div><div class="card-desc">' + (ro ? 'Read-only (SUPER_ADMIN required to edit).' : 'Changes save directly to D1 and reflect across bot &amp; landing.') + '</div></div>' +
              (!ro ? '<button type="submit" class="btn btn-primary btn-sm">Save Changes</button>' : '') +
            '</div>' +
            '<div class="card-pad">' +
              '<div class="form-grid">' +
                '<div class="field"><label class="label">Campaign Name</label><input class="input" name="campaignName" value="' + esc(s.campaignName) + '" ' + (ro ? 'disabled' : '') + ' /></div>' +
                '<div class="field"><label class="label">Min Withdrawal (TON)</label><input class="input num" name="minWithdrawalTon" value="' + esc(s.minWithdrawalTon) + '" ' + (ro ? 'disabled' : '') + ' /></div>' +
                '<div class="field"><label class="label">Welcome Reward (TON)</label><input class="input num" name="welcomeRewardTon" value="' + esc(s.welcomeRewardTon) + '" ' + (ro ? 'disabled' : '') + ' /></div>' +
                '<div class="field"><label class="label">Referral Reward (TON)</label><input class="input num" name="referralRewardTon" value="' + esc(s.referralRewardTon) + '" ' + (ro ? 'disabled' : '') + ' /></div>' +
                '<div class="field"><label class="label">Display Reward Pool (TON)</label><input class="input num" name="displayRewardPoolTon" value="' + esc(s.displayRewardPoolTon) + '" ' + (ro ? 'disabled' : '') + ' /></div>' +
                '<div class="field"><label class="label">Contest Prize Pool (TON)</label><input class="input num" name="contestPrizePoolTon" value="' + esc(s.contestPrizePoolTon) + '" ' + (ro ? 'disabled' : '') + ' /></div>' +
              '</div>' +
              '<div class="field"><label class="label">Welcome Message (Telegram /start)</label><textarea class="textarea" name="welcomeMessage" ' + (ro ? 'disabled' : '') + '>' + esc(s.welcomeMessage) + '</textarea></div>' +
              '<div class="field"><label class="label">Rules Message (Help / Rules)</label><textarea class="textarea" name="rulesMessage" ' + (ro ? 'disabled' : '') + '>' + esc(s.rulesMessage) + '</textarea></div>' +
              '<div class="kv-row" style="padding-top:12px">' +
                '<div><div class="label">Pool Funding Verified</div><div class="hint">Enable ONLY if on-chain funds are actually deposited and verified.</div></div>' +
                '<label class="switch"><input type="checkbox" name="isPoolFundingVerified" ' + (s.isPoolFundingVerified ? 'checked' : '') + ' ' + (ro ? 'disabled' : '') + ' /><span class="slider"></span></label>' +
              '</div>' +
            '</div>' +
          '</form>'
        );
      }

      function renderShell() {
        if (!state.admin) return renderLogin();
        const cur = NAV.find((n) => n.id === state.tab) || NAV[0];
        const initials = String(state.admin.email || 'A').slice(0, 1).toUpperCase();
        let body = '';
        if (state.tab === 'overview') body = renderOverview();
        else if (state.tab === 'users') body = renderUsers();
        else if (state.tab === 'tasks') body = renderTasks();
        else if (state.tab === 'withdrawals') body = renderWithdrawals();
        else if (state.tab === 'leaderboard') body = renderLeaderboard();
        else if (state.tab === 'contests') body = renderContests();
        else if (state.tab === 'audit') body = renderAudit();
        else if (state.tab === 'team') body = renderTeam();
        else if (state.tab === 'settings') body = renderSettings();

        app.innerHTML =
          '<div class="scrim ' + (state.drawer ? 'open' : '') + '" id="scrim"></div>' +
          '<div class="shell">' +
            '<aside class="sidebar ' + (state.drawer ? 'open' : '') + '">' +
              '<div class="sb-brand">' +
                '<div class="brand-mark sm">' + I.ton + '</div>' +
                '<div><div class="sb-title">Dtonpay</div><div class="sb-sub">Admin Console</div></div>' +
              '</div>' +
              '<nav class="sb-nav" aria-label="Admin sections">' +
                '<div class="sb-group-label">Workspace</div>' +
                NAV.map((n) =>
                  '<button class="nav-item ' + (state.tab === n.id ? 'active' : '') + '" data-tab="' + n.id + '">' +
                    I[n.icon] + '<span>' + esc(n.label) + '</span>' +
                    (n.id === 'withdrawals' && state.pendingWdCount > 0 ? '<span class="nav-badge">' + state.pendingWdCount + '</span>' : '') +
                  '</button>'
                ).join('') +
              '</nav>' +
              '<div class="sb-footer">' +
                '<a class="nav-item" href="/" target="_blank" rel="noopener">' + I.ext + '<span>View Landing Page</span></a>' +
                '<div class="admin-chip">' +
                  '<div class="avatar">' + esc(initials) + '</div>' +
                  '<div class="admin-meta"><div class="admin-email">' + esc(state.admin.email) + '</div><div class="admin-role">' + esc(state.admin.role) + '</div></div>' +
                  '<button class="btn btn-ghost btn-sm" id="lo" title="Logout">' + I.logout + '</button>' +
                '</div>' +
              '</div>' +
            '</aside>' +
            '<div class="main">' +
              '<header class="topbar">' +
                '<div class="tb-left">' +
                  '<button class="btn btn-ghost menu-btn" id="menuBtn" aria-label="Menu">' + I.menu + '</button>' +
                  '<div><div class="page-title">' + esc(cur.label) + '</div>' + (state.lastUpdated ? '<div class="page-sub hide-sm">Updated ' + esc(state.lastUpdated) + '</div>' : '') + '</div>' +
                '</div>' +
                '<div class="tb-right">' +
                  '<button class="btn btn-sm hide-sm" id="cmdBtn">' + I.search + '<span>Jump</span><span class="kbd">⌘K</span></button>' +
                  '<button class="btn btn-ghost" id="refBtn" title="Refresh">' + '<span class="' + (state.loading ? 'spin' : '') + '" style="display:grid">' + I.refresh + '</span></button>' +
                  '<button class="btn btn-ghost" id="themeBtn" title="Toggle theme">' + (state.theme === 'dark' ? I.sun : I.moon) + '</button>' +
                '</div>' +
              '</header>' +
              '<main class="content">' + body + '</main>' +
            '</div>' +
          '</div>';
        bindEvents();
      }

      function bindEvents() {
        const g = (id) => document.getElementById(id);
        if (g('menuBtn')) g('menuBtn').onclick = () => { state.drawer = !state.drawer; renderShell(); };
        if (g('scrim')) g('scrim').onclick = () => { state.drawer = false; renderShell(); };
        if (g('themeBtn')) g('themeBtn').onclick = toggleTheme;
        if (g('refBtn')) g('refBtn').onclick = () => load(true);
        if (g('cmdBtn')) g('cmdBtn').onclick = openCmdPalette;
        if (g('lo')) g('lo').onclick = async () => {
          await api('/auth/logout', { method: 'POST' }).catch(() => {});
          localStorage.removeItem('dt_tk');
          state.admin = null;
          state.err = '';
          renderLogin();
        };
        app.querySelectorAll('[data-tab]').forEach((b) => (b.onclick = () => go(b.dataset.tab)));
        app.querySelectorAll('[data-go]').forEach((b) => (b.onclick = () => go(b.dataset.go)));
        app.querySelectorAll('[data-copy]').forEach((b) => (b.onclick = () => copyText(b.dataset.copy)));

        // Users
        const us = g('userSearch');
        if (us) {
          us.oninput = (e) => {
            const pos = e.target.selectionStart;
            state.userQ = e.target.value;
            renderShell();
            const nu = g('userSearch');
            if (nu) { nu.focus(); nu.setSelectionRange(pos, pos); }
          };
        }
        app.querySelectorAll('[data-uf]').forEach((b) => (b.onclick = () => { state.userStatus = b.dataset.uf; renderShell(); }));
        if (g('expUsers')) g('expUsers').onclick = () => {
          const rows = (state.cache.users || []).map((u) => [u.id, u.telegramId, u.username || '', u.firstName || '', u.referralCode, u.balance.availableTon, u.status, u.createdAt]);
          exportCsv('dtonpay-users.csv', ['id', 'telegramId', 'username', 'firstName', 'referralCode', 'availableTon', 'status', 'createdAt'], rows);
        };
        app.querySelectorAll('[data-ustatus]').forEach((b) => (b.onclick = () => {
          const id = b.dataset.ustatus, next = b.dataset.next;
          openModal({
            title: next === 'SUSPENDED' ? 'Suspend User' : 'Reactivate User',
            bodyHtml: '<p style="font-size:13.5px;color:var(--muted)">Are you sure you want to set this user to <strong>' + next + '</strong>?</p>',
            footHtml: '<button class="btn" onclick="document.getElementById(\\'mclose\\').click()">Cancel</button><button class="btn ' + (next === 'SUSPENDED' ? 'btn-danger' : 'btn-success') + '" id="uconf">Confirm</button>',
            onMount: () => {
              g('uconf').onclick = async () => {
                try {
                  await api('/admin/users/' + id + '/status', { method: 'PATCH', body: JSON.stringify({ status: next }) });
                  closeModal(); toast('User updated to ' + next); load();
                } catch (e) { toast(e.message, 'err'); }
              };
            },
          });
        }));

        // Tasks
        if (g('newTaskBtn')) g('newTaskBtn').onclick = () => {
          openModal({
            title: 'Create New Task',
            bodyHtml:
              '<form id="ntf">' +
                '<div class="field"><label class="label">Title</label><input class="input" name="title" placeholder="Join @YourChannel" required /></div>' +
                '<div class="field"><label class="label">Description</label><textarea class="textarea" name="description" placeholder="Instructions shown to users" required></textarea></div>' +
                '<div class="form-grid">' +
                  '<div class="field"><label class="label">Type</label><select class="select" name="type"><option value="TELEGRAM_CHANNEL">Telegram Channel</option><option value="X_FOLLOW">X (Twitter) Follow</option></select></div>' +
                  '<div class="field"><label class="label">Verification</label><select class="select" name="verificationMethod"><option value="TELEGRAM_GET_CHAT_MEMBER">TG Verify</option><option value="SELF_ATTESTATION">Self-Attestation</option></select></div>' +
                '</div>' +
                '<div class="form-grid">' +
                  '<div class="field"><label class="label">Target URL</label><input class="input" name="targetUrl" placeholder="https://t.me/..." /></div>' +
                  '<div class="field"><label class="label">Telegram Chat ID</label><input class="input" name="telegramChatId" placeholder="@YourChannel" /></div>' +
                '</div>' +
                '<div class="field"><label class="label">Reward (TON)</label><input class="input num" name="rewardTon" value="0" /></div>' +
              '</form>',
            footHtml: '<button class="btn" onclick="document.getElementById(\\'mclose\\').click()">Cancel</button><button class="btn btn-primary" id="ntsave">Create Task</button>',
            onMount: () => {
              g('ntsave').onclick = async () => {
                const f = g('ntf');
                if (!f.reportValidity()) return;
                const fd = new FormData(f);
                try {
                  await api('/admin/tasks', { method: 'POST', body: JSON.stringify(Object.fromEntries(fd.entries())) });
                  closeModal(); toast('Task created'); load();
                } catch (e) { toast(e.message, 'err'); }
              };
            },
          });
        };
        app.querySelectorAll('[data-ttog]').forEach((inp) => (inp.onchange = async () => {
          try {
            await api('/admin/tasks/' + inp.dataset.ttog, { method: 'PATCH', body: JSON.stringify({ isActive: inp.checked }) });
            toast(inp.checked ? 'Task activated' : 'Task paused');
            load();
          } catch (e) { inp.checked = !inp.checked; toast(e.message, 'err'); }
        }));
        app.querySelectorAll('[data-tarch]').forEach((b) => (b.onclick = () => {
          const id = b.dataset.tarch, title = b.dataset.ttitle;
          openModal({
            title: 'Archive Task',
            bodyHtml: '<p style="font-size:13.5px;color:var(--muted)">Archive <strong>' + esc(title) + '</strong>? It will be hidden from the Telegram bot.</p>',
            footHtml: '<button class="btn" onclick="document.getElementById(\\'mclose\\').click()">Cancel</button><button class="btn btn-danger" id="taconf">Archive</button>',
            onMount: () => {
              g('taconf').onclick = async () => {
                try {
                  await api('/admin/tasks/' + id, { method: 'DELETE' });
                  closeModal(); toast('Task archived'); load();
                } catch (e) { toast(e.message, 'err'); }
              };
            },
          });
        }));

        // Withdrawals
        app.querySelectorAll('[data-wf]').forEach((b) => (b.onclick = () => { state.wdStatus = b.dataset.wf; renderShell(); }));
        if (g('expWd')) g('expWd').onclick = () => {
          const rows = (state.cache.withdrawals || []).map((w) => [w.id, w.user.telegramId, w.user.username || '', w.amountTon, w.walletAddress, w.status, w.txReference || '', w.createdAt]);
          exportCsv('dtonpay-withdrawals.csv', ['id', 'telegramId', 'username', 'amountTon', 'walletAddress', 'status', 'txReference', 'createdAt'], rows);
        };
        app.querySelectorAll('[data-wd]').forEach((b) => (b.onclick = () => {
          const id = b.dataset.wd, act = b.dataset.wa;
          if (act === 'mark-paid') {
            openModal({
              title: 'Mark Withdrawal PAID',
              bodyHtml:
                '<form id="mpf">' +
                  '<div class="field"><label class="label">External Transaction Hash (txReference)</label><input class="input mono" name="txReference" minlength="6" placeholder="Tonkeeper / Tonviewer tx hash" required /></div>' +
                  '<div class="field"><label class="label">Payment Note</label><input class="input" name="paymentNote" placeholder="Sent manually via Tonkeeper" required /></div>' +
                '</form>',
              footHtml: '<button class="btn" onclick="document.getElementById(\\'mclose\\').click()">Cancel</button><button class="btn btn-primary" id="mpok">Confirm Paid</button>',
              onMount: () => {
                g('mpok').onclick = async () => {
                  const f = g('mpf');
                  if (!f.reportValidity()) return;
                  const fd = new FormData(f);
                  try {
                    await api('/admin/withdrawals/' + id + '/mark-paid', { method: 'POST', body: JSON.stringify(Object.fromEntries(fd.entries())) });
                    closeModal(); toast('Marked PAID'); load();
                  } catch (e) { toast(e.message, 'err'); }
                };
              },
            });
          } else {
            openModal({
              title: act === 'approve' ? 'Approve Withdrawal' : 'Reject Withdrawal',
              bodyHtml:
                '<div class="field"><label class="label">Admin Note (optional)</label><input class="input" id="wdNote" placeholder="' + (act === 'reject' ? 'Reason for rejection' : 'Verified — ready to send manually') + '" /></div>' +
                (act === 'reject' ? '<p class="hint">Rejecting automatically releases the reserved balance back to the user.</p>' : ''),
              footHtml: '<button class="btn" onclick="document.getElementById(\\'mclose\\').click()">Cancel</button><button class="btn ' + (act === 'approve' ? 'btn-success' : 'btn-danger') + '" id="wdok">Confirm</button>',
              onMount: () => {
                g('wdok').onclick = async () => {
                  try {
                    await api('/admin/withdrawals/' + id + '/' + act, { method: 'POST', body: JSON.stringify({ adminNote: g('wdNote').value }) });
                    closeModal(); toast('Withdrawal ' + (act === 'approve' ? 'approved' : 'rejected')); load();
                  } catch (e) { toast(e.message, 'err'); }
                };
              },
            });
          }
        }));

        // Team & Staff
        if (g('addStaffBtn')) g('addStaffBtn').onclick = () => {
          openModal({
            title: 'Add Team Staff Member',
            bodyHtml:
              '<form id="stf">' +
                '<div class="field"><label class="label">Full Name</label><input class="input" name="name" minlength="2" placeholder="e.g. Rahul Sharma" required /></div>' +
                '<div class="field"><label class="label">Email Address</label><input class="input" name="email" type="email" placeholder="staff@example.com" required /></div>' +
                '<div class="field"><label class="label">Role</label><select class="select" name="role"><option value="SUPPORT">SUPPORT — View only</option><option value="ADMIN" selected>ADMIN — Users, tasks, payouts, audit</option><option value="SUPER_ADMIN">SUPER_ADMIN — Full access + team &amp; settings</option></select></div>' +
                '<div class="field"><label class="label">Temporary Password (12+ chars)</label><div class="pw-wrap"><input class="input" id="stPw" name="password" type="password" minlength="12" placeholder="Minimum 12 characters" required /><button type="button" id="stPwTog" class="pw-toggle" aria-label="Toggle password">' + I.eye + '</button></div></div>' +
              '</form>',
            footHtml: '<button class="btn" onclick="document.getElementById(\\'mclose\\').click()">Cancel</button><button class="btn btn-primary" id="stSave">Create Member</button>',
            onMount: () => {
              const p = g('stPw'), t = g('stPwTog');
              t.onclick = () => { const s = p.type === 'text'; p.type = s ? 'password' : 'text'; t.innerHTML = s ? I.eye : I.eyeOff; };
              g('stSave').onclick = async () => {
                const f = g('stf');
                if (!f.reportValidity()) return;
                const fd = new FormData(f);
                try {
                  await api('/admin/team', { method: 'POST', body: JSON.stringify(Object.fromEntries(fd.entries())) });
                  closeModal(); toast('Team member created'); load();
                } catch (e) { toast(e.message, 'err'); }
              };
            },
          });
        };
        app.querySelectorAll('[data-mtog]').forEach((inp) => (inp.onchange = async () => {
          try {
            await api('/admin/team/' + inp.dataset.mtog, { method: 'PATCH', body: JSON.stringify({ isActive: inp.checked }) });
            toast(inp.checked ? 'Staff enabled' : 'Staff disabled');
            load();
          } catch (e) { inp.checked = !inp.checked; toast(e.message, 'err'); }
        }));
        app.querySelectorAll('[data-medit]').forEach((btn) => (btn.onclick = () => {
          const m = (state.cache.team || []).find((x) => x.id === btn.dataset.medit);
          if (!m) return;
          const isSelf = m.email === state.admin.email;
          openModal({
            title: 'Edit Team Member',
            bodyHtml:
              '<form id="emf">' +
                '<div class="field"><label class="label">Full Name</label><input class="input" name="name" minlength="2" value="' + esc(m.name) + '" required /></div>' +
                '<div class="field"><label class="label">Email</label><input class="input" value="' + esc(m.email) + '" disabled /></div>' +
                '<div class="field"><label class="label">Role</label><select class="select" name="role" ' + (isSelf ? 'disabled' : '') + '>' +
                  ['SUPPORT', 'ADMIN', 'SUPER_ADMIN'].map((r) => '<option value="' + r + '" ' + (m.role === r ? 'selected' : '') + '>' + r + '</option>').join('') +
                '</select>' + (isSelf ? '<div class="hint">You cannot demote your own Super Admin role.</div>' : '') + '</div>' +
                '<div class="field"><label class="label">Reset Password (optional, 12+ chars)</label><input class="input" name="password" type="password" minlength="12" placeholder="Leave blank to keep current" /></div>' +
              '</form>',
            footHtml: '<button class="btn" onclick="document.getElementById(\\'mclose\\').click()">Cancel</button><button class="btn btn-primary" id="emSave">Save Changes</button>',
            onMount: () => {
              g('emSave').onclick = async () => {
                const f = g('emf');
                if (!f.reportValidity()) return;
                const fd = new FormData(f);
                const payload = { name: fd.get('name') };
                if (!isSelf && fd.get('role')) payload.role = fd.get('role');
                if (fd.get('password')) payload.password = fd.get('password');
                try {
                  await api('/admin/team/' + m.id, { method: 'PATCH', body: JSON.stringify(payload) });
                  closeModal(); toast('Team member updated'); load();
                } catch (e) { toast(e.message, 'err'); }
              };
            },
          });
        }));

        // Settings
        const sf = g('sf');
        if (sf) {
          sf.onsubmit = async (e) => {
            e.preventDefault();
            const fd = new FormData(sf);
            const payload = {
              campaignName: fd.get('campaignName'),
              welcomeRewardTon: fd.get('welcomeRewardTon'),
              referralRewardTon: fd.get('referralRewardTon'),
              minWithdrawalTon: fd.get('minWithdrawalTon'),
              displayRewardPoolTon: fd.get('displayRewardPoolTon'),
              contestPrizePoolTon: fd.get('contestPrizePoolTon'),
              welcomeMessage: fd.get('welcomeMessage'),
              rulesMessage: fd.get('rulesMessage'),
              isPoolFundingVerified: sf.isPoolFundingVerified.checked,
            };
            try {
              const d = await api('/admin/settings', { method: 'PATCH', body: JSON.stringify(payload) });
              state.cache.settings = d.settings;
              toast('Settings saved to D1');
              renderShell();
            } catch (err) { toast(err.message, 'err'); }
          };
        }
      }

      function go(tabId) {
        state.tab = tabId;
        state.drawer = false;
        load();
      }

      async function load(manual = false) {
        state.loading = true;
        try {
          const me = await api('/auth/me');
          state.admin = me.admin;
          if (state.tab === 'overview') {
            const [s, h, lb] = await Promise.all([api('/admin/summary'), fetchHealth(), api('/admin/leaderboard')]);
            state.cache.summary = s;
            state.cache.health = h;
            state.cache.miniLb = lb.items || [];
            state.pendingWdCount = s.metrics.pendingWithdrawals || 0;
          } else if (state.tab === 'users') {
            const d = await api('/admin/users');
            state.cache.users = d.items || [];
          } else if (state.tab === 'tasks') {
            const d = await api('/admin/tasks');
            state.cache.tasks = d.items || [];
          } else if (state.tab === 'withdrawals') {
            const d = await api('/admin/withdrawals');
            state.cache.withdrawals = d.items || [];
            state.pendingWdCount = state.cache.withdrawals.filter((w) => w.status === 'PENDING').length;
          } else if (state.tab === 'leaderboard') {
            const d = await api('/admin/leaderboard');
            state.cache.leaderboard = d.items || [];
          } else if (state.tab === 'contests') {
            const d = await api('/admin/contests');
            state.cache.contests = d.items || [];
          } else if (state.tab === 'audit') {
            const d = await api('/admin/audit-logs');
            state.cache.audit = d.items || [];
          } else if (state.tab === 'team') {
            if (state.admin.role === 'SUPER_ADMIN') {
              const d = await api('/admin/team');
              state.cache.team = d.items || [];
            } else {
              state.cache.team = [];
            }
          } else if (state.tab === 'settings') {
            const d = await api('/admin/settings');
            state.cache.settings = d.settings;
          }
          state.lastUpdated = new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
          if (manual) toast('Refreshed');
        } catch (e) {
          if (String(e.message).toLowerCase().includes('auth') || String(e.message).includes('401')) {
            state.admin = null;
            localStorage.removeItem('dt_tk');
          } else {
            toast(e.message, 'err');
          }
        } finally {
          state.loading = false;
          renderShell();
        }
      }
      load();
    </script>
  </body>
</html>`;
}

// ---------- Telegram Mini App Auth & Game Helpers ----------
const SPIN_REWARDS = [10, 25, 50, 100, 150, 250];
const SPIN_WEIGHTS = [28, 25, 20, 15, 8, 4];
const AD_DAILY_LIMIT = 6;
const AD_COOLDOWN_SEC = 45;
const AD_REWARD_NANO = 200000n;
const GAME_TAP_DAILY_CAP = 5000;
const GAME_REDEEM_POINTS = 1000;
const GAME_REDEEM_NANO = 1_000_000n;
const GAME_REDEEM_DAILY_CAP = 5;
const FLAPPY_FREE_PER_DAY = 5;
const FLAPPY_TOTAL_PER_DAY = 10;
const FLAPPY_MAX_PTS_PER_RUN = 100;
const FLAPPY_MAX_PTS_PER_DAY = 300;
const FLAPPY_MIN_SEC_PER_PIPE = 1.0;

async function verifyTelegramInitData(initData, botToken) {
  if (!initData || !botToken) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash || !/^[0-9a-fA-F]{64}$/.test(hash)) return null;
  params.delete('hash');
  const dataCheckString = [...params.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');
  const enc = new TextEncoder();
  const webKey = await crypto.subtle.importKey(
    'raw',
    enc.encode('WebAppData'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const secretKey = await crypto.subtle.sign('HMAC', webKey, enc.encode(botToken));
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    secretKey,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(dataCheckString));
  const computedHex = [...new Uint8Array(sig)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  if (!timingSafeEqualStr(computedHex, hash.toLowerCase())) return null;
  const authDate = Number(params.get('auth_date') || 0);
  if (!authDate || Math.abs(Date.now() / 1000 - authDate) > 86400) return null;
  try {
    const user = JSON.parse(params.get('user') || 'null');
    return user?.id ? user : null;
  } catch {
    return null;
  }
}

function pickSpinIndex() {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  let r = buf[0] % 100;
  for (let i = 0; i < SPIN_WEIGHTS.length; i++) {
    if (r < SPIN_WEIGHTS[i]) return i;
    r -= SPIN_WEIGHTS[i];
  }
  return 0;
}

async function getGameState(db, userId, td, ts) {
  let g = await db.prepare('SELECT * FROM user_game_state WHERE user_id = ?').bind(userId).first();
  if (!g) {
    await db
      .prepare(
        'INSERT OR IGNORE INTO user_game_state (user_id, points, energy, max_energy, taps_today, tap_date, last_energy_at, updated_at) VALUES (?, 0, 100, 100, 0, ?, ?, ?)',
      )
      .bind(userId, td, ts, ts)
      .run();
    g = await db.prepare('SELECT * FROM user_game_state WHERE user_id = ?').bind(userId).first();
  }
  const maxEnergy = Number(g.max_energy || 100);
  const lastMs = new Date(g.last_energy_at).getTime();
  const safeLastMs = Number.isFinite(lastMs) ? lastMs : Date.now();
  const elapsedSec = Math.max(0, Math.floor((Date.now() - safeLastMs) / 1000));
  const refill = Math.floor(elapsedSec / 3);
  const energy = Math.min(maxEnergy, Number(g.energy || 0) + refill);
  const tapsToday = g.tap_date === td ? Number(g.taps_today || 0) : 0;
  const nextLastEnergyAt =
    energy >= maxEnergy
      ? ts
      : refill > 0
        ? new Date(safeLastMs + refill * 3000).toISOString()
        : g.last_energy_at;
  return {
    points: Number(g.points || 0),
    energy,
    maxEnergy,
    tapsToday,
    dailyCap: GAME_TAP_DAILY_CAP,
    redeemRatePoints: GAME_REDEEM_POINTS,
    redeemRateTon: nanoToTon(GAME_REDEEM_NANO),
    lastEnergyAt: nextLastEnergyAt,
  };
}

async function getSpinState(db, userId, td) {
  const row = await db
    .prepare('SELECT COUNT(*) AS c FROM game_spins WHERE user_id = ? AND spin_date = ?')
    .bind(userId, td)
    .first();
  const used = Number(row?.c ?? 0);
  return {
    freeAvailable: used === 0,
    usedToday: used,
    maxFreePerDay: 1,
    maxTotalPerDay: 4,
    rewards: SPIN_REWARDS,
  };
}

async function getFlappyState(db, userId, td) {
  const [todayR, bestR] = await Promise.all([
    db
      .prepare(
        'SELECT COUNT(*) AS c, COALESCE(SUM(reward_pts), 0) AS p FROM flappy_plays WHERE user_id = ? AND play_date = ?',
      )
      .bind(userId, td)
      .first(),
    db
      .prepare('SELECT COALESCE(MAX(score), 0) AS b FROM flappy_plays WHERE user_id = ?')
      .bind(userId)
      .first(),
  ]);
  return {
    playsToday: Number(todayR?.c ?? 0),
    pointsToday: Number(todayR?.p ?? 0),
    maxFreePerDay: FLAPPY_FREE_PER_DAY,
    maxTotalPerDay: FLAPPY_TOTAL_PER_DAY,
    maxPtsPerDay: FLAPPY_MAX_PTS_PER_DAY,
    bestScore: Number(bestR?.b ?? 0),
  };
}

// ---------- Main Fetch Router ----------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    const db = env.DB;

    try {
      // Landing & Legal pages
      if (method === 'GET' && (path === '/' || path === '/landing')) {
        let stats = null;
        if (db) {
          try {
            const [s, uc] = await Promise.all([
              getSettings(db),
              db.prepare('SELECT COUNT(*) AS c FROM users').first(),
            ]);
            stats = {
              welcomeRewardTon: nanoToTon(s.welcome_reward_nano),
              referralRewardTon: nanoToTon(s.referral_reward_nano),
              minWithdrawalTon: nanoToTon(s.min_withdrawal_nano),
              totalUsers: Number(uc?.c ?? 0),
            };
          } catch {
            stats = null;
          }
        }
        return new Response(renderLandingHtml(env, stats), {
          headers: htmlHeaders({ cacheControl: 'public, max-age=60' }),
        });
      }

      if (method === 'GET' && path === '/privacy') {
        return new Response(
          renderLegalPage(
            'Privacy Policy',
            [
              {
                h: '1. Information We Store',
                p: 'When you interact with the Dtonpay Telegram bot, we store your Telegram user ID, optional username and first name, referral attribution, task completion records, reward balance entries, and any TON wallet address you submit for a withdrawal request.',
              },
              {
                h: '2. How We Use Information',
                p: 'Data is used solely to operate the Refer & Earn campaign, verify task completion, prevent duplicate or self-referral abuse, calculate leaderboard rankings, and process manual withdrawal requests.',
              },
              {
                h: '3. Private Data Protection',
                p: 'We never request wallet seed phrases or private keys, and we never publish private Telegram IDs or wallet addresses on public leaderboards.',
              },
            ],
            env,
          ),
          { headers: htmlHeaders() },
        );
      }

      if (method === 'GET' && path === '/terms') {
        return new Response(
          renderLegalPage(
            'Terms of Service',
            [
              {
                h: '1. Eligibility & Fair Play',
                p: 'One Telegram account per person. Self-referrals, automated farming, and duplicate task claims are prohibited and may be disqualified during manual review.',
              },
              {
                h: '2. Campaign Display Pools',
                p: 'The displayed 1,000 TON campaign pool and 150 TON Top-10 Referrer Contest pool are configurable campaign targets and are not proof of on-chain deposits.',
              },
              {
                h: '3. Manual Payout Processing',
                p: 'Withdrawals are not instant. Every payout request is manually reviewed by an administrator and requires an enforced external transaction reference before being marked PAID.',
              },
            ],
            env,
          ),
          { headers: htmlHeaders() },
        );
      }

      if (method === 'GET' && path === '/admin') {
        return new Response(renderAdminHtml(), {
          headers: htmlHeaders(),
        });
      }

      // Hardened /health endpoint
      if (method === 'GET' && path === '/health') {
        let dbOk = true;
        try {
          await db.prepare('SELECT 1 AS ok').first();
        } catch {
          dbOk = false;
        }
        const authorized = await isHealthAuthorized(req, env);
        if (!authorized) {
          return jsonRes({ status: dbOk ? 'ok' : 'error' }, dbOk ? 200 : 503);
        }
        const botCfg = getBotConfig(env);
        return jsonRes(
          {
            status: dbOk ? 'ok' : 'error',
            service: 'dtonpay-cloudflare-worker',
            database: dbOk ? 'ok' : 'unavailable',
            telegramConfigured: botCfg.botConfigured,
            adminAuthConfigured: Boolean(getJwtSecret(env)),
            timestamp: nowIso(),
          },
          dbOk ? 200 : 503,
        );
      }

      // Public campaign stats & leaderboard
      if (method === 'GET' && path === '/api/v1/public/stats') {
        const [s, tc, uc, qc] = await Promise.all([
          getSettings(db),
          db.prepare('SELECT COUNT(*) AS c FROM tasks WHERE is_active = 1 AND is_archived = 0').first(),
          db.prepare('SELECT COUNT(*) AS c FROM users').first(),
          db.prepare("SELECT COUNT(*) AS c FROM referrals WHERE status = 'QUALIFIED'").first(),
        ]);
        const botCfg = getBotConfig(env);
        return ok({
          campaign: formatSettings(s),
          activeTasks: Number(tc?.c ?? 0),
          totalUsers: Number(uc?.c ?? 0),
          qualifiedReferrals: Number(qc?.c ?? 0),
          botUrl: botCfg.botUsername ? `https://t.me/${botCfg.botUsername}` : '',
          note: 'Display pool targets are not proof of on-chain funding. Payouts are manual.',
        });
      }

      if (method === 'GET' && path === '/api/v1/public/leaderboard') {
        return ok({
          items: await getLeaderboard(db, 10),
          note: 'Ranked strictly by qualified referrals.',
        });
      }

      // Telegram Webhook
      if (method === 'POST' && path === '/telegram/webhook') {
        if (!env.TELEGRAM_BOT_TOKEN) {
          return fail('BOT_NOT_CONFIGURED', 'TELEGRAM_BOT_TOKEN secret is not configured yet.', 503);
        }
        if (env.TELEGRAM_WEBHOOK_SECRET) {
          const hdr = req.headers.get('X-Telegram-Bot-Api-Secret-Token') || '';
          if (!timingSafeEqualStr(hdr, env.TELEGRAM_WEBHOOK_SECRET)) {
            return fail('UNAUTHORIZED', 'Invalid webhook secret token.', 401);
          }
        }
        const update = await req.json();
        await handleTelegramUpdate(update, env);
        return ok({ received: true });
      }

      // Admin Auth
      if (path.startsWith('/api/v1/auth/')) {
        const rl = await checkRateLimit(req, env, 'auth', 10, 60);
        if (rl) return rl;
      }

      if (method === 'POST' && path === '/api/v1/auth/login') {
        const secret = getJwtSecret(env);
        if (!secret) return fail('AUTH_NOT_CONFIGURED', 'JWT_SECRET is not configured.', 503);
        const body = await req.json().catch(() => ({}));
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');
        if (!email || !password) return fail('VALIDATION_ERROR', 'Email and password are required.', 400);

        const admin = await db
          .prepare('SELECT * FROM admin_users WHERE email = ? AND is_active = 1')
          .bind(email)
          .first();
        if (!admin || !(await verifyPassword(password, admin.password_hash))) {
          return fail('UNAUTHORIZED', 'Invalid email or password.', 401);
        }
        const token = await signJwt(
          { sub: admin.id, email: admin.email, name: admin.name, role: admin.role },
          secret,
        );
        await db
          .prepare('UPDATE admin_users SET last_login_at = ?, updated_at = ? WHERE id = ?')
          .bind(nowIso(), nowIso(), admin.id)
          .run();
        await recordAudit(
          db,
          admin.id,
          'ADMIN_LOGIN',
          'ADMIN_USER',
          admin.id,
          {},
          req.headers.get('CF-Connecting-IP'),
        );
        return ok(
          { token, admin: { id: admin.id, email: admin.email, name: admin.name, role: admin.role } },
          200,
          {
            'Set-Cookie': `dtonpay_admin_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200`,
          },
        );
      }

      if (method === 'POST' && path === '/api/v1/auth/logout') {
        return ok({ loggedOut: true }, 200, {
          'Set-Cookie': 'dtonpay_admin_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0',
        });
      }

      if (method === 'GET' && path === '/api/v1/auth/me') {
        const admin = await getAdminFromRequest(req, env);
        if (!admin) return fail('UNAUTHORIZED', 'Authentication required.', 401);
        return ok({ admin: { id: admin.sub, email: admin.email, name: admin.name, role: admin.role } });
      }

      if (method === 'POST' && path === '/api/v1/internal/bootstrap-admin') {
        const expected = env.INTERNAL_API_SECRET;
        const provided = req.headers.get('x-internal-secret') || '';
        if (!expected || !timingSafeEqualStr(provided, expected)) {
          return fail('UNAUTHORIZED', 'Invalid secret.', 401);
        }
        const body = await req.json().catch(() => ({}));
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');
        const name = String(body.name || 'Platform Super Admin').trim();
        if (!email.includes('@') || password.length < 12) {
          return fail('VALIDATION_ERROR', 'Valid email and password (12+ chars) required.', 400);
        }
        const existing = await db.prepare('SELECT id FROM admin_users WHERE email = ?').bind(email).first();
        if (existing) return fail('CONFLICT', 'Admin with this email already exists.', 409);
        const id = crypto.randomUUID();
        const ts = nowIso();
        await db
          .prepare(
            'INSERT INTO admin_users (id, email, password_hash, name, role, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)',
          )
          .bind(id, email, await hashPassword(password), name, 'SUPER_ADMIN', ts, ts)
          .run();
        return ok({ id, email, role: 'SUPER_ADMIN' }, 201);
      }

      // Protected /api/v1/admin/*
      if (path.startsWith('/api/v1/admin/')) {
        const admin = await getAdminFromRequest(req, env);
        if (!admin) return fail('UNAUTHORIZED', 'Admin authentication required.', 401);
        const hasRole = (min) => (ROLE_RANK[admin.role] || 0) >= ROLE_RANK[min];
        const ip = req.headers.get('CF-Connecting-IP');

        if (method === 'GET' && path === '/api/v1/admin/summary') {
          const [u, q, l, p, a, pd, t, c, s] = await Promise.all([
            db.prepare('SELECT COUNT(*) AS c FROM users').first(),
            db.prepare("SELECT COUNT(*) AS c FROM referrals WHERE status = 'QUALIFIED'").first(),
            db.prepare("SELECT COALESCE(SUM(amount_nano), 0) AS s FROM reward_ledger_entries WHERE amount_nano > 0 AND type != 'WITHDRAWAL_RELEASE'").first(),
            db.prepare("SELECT COUNT(*) AS c FROM withdrawals WHERE status = 'PENDING'").first(),
            db.prepare("SELECT COUNT(*) AS c FROM withdrawals WHERE status = 'APPROVED'").first(),
            db.prepare("SELECT COUNT(*) AS c FROM withdrawals WHERE status = 'PAID'").first(),
            db.prepare('SELECT COUNT(*) AS c FROM tasks WHERE is_active = 1 AND is_archived = 0').first(),
            db.prepare('SELECT title, status FROM contests ORDER BY created_at DESC LIMIT 1').first(),
            getSettings(db),
          ]);
          return ok({
            metrics: {
              totalUsers: Number(u?.c ?? 0),
              qualifiedReferrals: Number(q?.c ?? 0),
              totalRewardsCreditedTon: nanoToTon(l?.s ?? 0),
              pendingWithdrawals: Number(p?.c ?? 0),
              approvedWithdrawals: Number(a?.c ?? 0),
              paidWithdrawals: Number(pd?.c ?? 0),
              activeTasks: Number(t?.c ?? 0),
              contestStatus: c?.status || 'NONE',
              contestTitle: c?.title || null,
            },
            campaign: formatSettings(s),
          });
        }

        if (method === 'GET' && path === '/api/v1/admin/users') {
          const { results } = await db.prepare('SELECT * FROM users ORDER BY created_at DESC LIMIT 100').all();
          const { results: shRows } = await db
            .prepare("SELECT user_id, evidence FROM task_completions WHERE evidence LIKE 'SELF_ATTESTED_HANDLE:%'")
            .all();
          const shMap = {};
          for (const r of shRows || []) {
            const parts = String(r.evidence || '').split(':');
            if (parts.length >= 3) {
              (shMap[r.user_id] = shMap[r.user_id] || []).push(`${parts[1]}: ${parts.slice(2).join(':')}`);
            }
          }
          const items = await Promise.all(
            (results || []).map(async (u) => ({
              id: u.id,
              telegramId: u.telegram_id,
              username: u.username,
              firstName: u.first_name,
              referralCode: u.referral_code,
              status: u.status,
              createdAt: u.created_at,
              socialHandles: shMap[u.id] || [],
              balance: await getUserBalance(db, u.id),
            })),
          );
          return ok({ items });
        }

        const userStatusMatch = path.match(/^\/api\/v1\/admin\/users\/([^/]+)\/status$/);
        if (method === 'PATCH' && userStatusMatch) {
          if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
          const body = await req.json().catch(() => ({}));
          if (!['ACTIVE', 'SUSPENDED'].includes(body.status)) return fail('VALIDATION_ERROR', 'Invalid status.', 400);
          await db.prepare('UPDATE users SET status = ?, updated_at = ? WHERE id = ?').bind(body.status, nowIso(), userStatusMatch[1]).run();
          await recordAudit(db, admin.sub, body.status === 'SUSPENDED' ? 'USER_SUSPENDED' : 'USER_REACTIVATED', 'USER', userStatusMatch[1], body, ip);
          return ok({ updated: true });
        }

        if (method === 'GET' && path === '/api/v1/admin/tasks') {
          const { results } = await db.prepare('SELECT * FROM tasks ORDER BY sort_order ASC, created_at ASC').all();
          return ok({
            items: (results || []).map((t) => ({
              id: t.id,
              title: t.title,
              description: t.description,
              type: t.type,
              verificationMethod: t.verification_method,
              targetUrl: t.target_url,
              telegramChatId: t.telegram_chat_id,
              rewardTon: nanoToTon(t.reward_nano),
              isActive: Boolean(t.is_active),
              isArchived: Boolean(t.is_archived),
            })),
          });
        }

        if (method === 'POST' && path === '/api/v1/admin/tasks') {
          if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
          const b = await req.json().catch(() => ({}));
          if (!b.title || !b.description || !b.type || !b.verificationMethod) {
            return fail('VALIDATION_ERROR', 'title, description, type, verificationMethod required.', 400);
          }
          const rewardNano = tonToNano(b.rewardTon ?? '0');
          const id = crypto.randomUUID();
          const ts = nowIso();
          await db
            .prepare(
              'INSERT INTO tasks (id, title, description, type, verification_method, target_url, telegram_chat_id, reward_nano, is_active, is_archived, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)',
            )
            .bind(id, b.title, b.description, b.type, b.verificationMethod, b.targetUrl || null, b.telegramChatId || null, Number(rewardNano), ts, ts)
            .run();
          await recordAudit(db, admin.sub, 'TASK_CREATED', 'TASK', id, { title: b.title }, ip);
          return ok({ id }, 201);
        }

        const taskMatch = path.match(/^\/api\/v1\/admin\/tasks\/([^/]+)$/);
        if (taskMatch && method === 'PATCH') {
          if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
          const b = await req.json().catch(() => ({}));
          await db.prepare('UPDATE tasks SET is_active = ?, updated_at = ? WHERE id = ?').bind(b.isActive ? 1 : 0, nowIso(), taskMatch[1]).run();
          await recordAudit(db, admin.sub, 'TASK_UPDATED', 'TASK', taskMatch[1], b, ip);
          return ok({ updated: true });
        }
        if (taskMatch && method === 'DELETE') {
          if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
          await db.prepare('UPDATE tasks SET is_active = 0, is_archived = 1, updated_at = ? WHERE id = ?').bind(nowIso(), taskMatch[1]).run();
          await recordAudit(db, admin.sub, 'TASK_ARCHIVED', 'TASK', taskMatch[1], {}, ip);
          return ok({ archived: true });
        }

        if (method === 'GET' && path === '/api/v1/admin/withdrawals') {
          const { results } = await db
            .prepare(
              `SELECT w.*, u.username, u.first_name, u.telegram_id
               FROM withdrawals w JOIN users u ON u.id = w.user_id
               ORDER BY w.created_at DESC LIMIT 100`,
            )
            .all();
          const { results: shRows } = await db
            .prepare("SELECT user_id, evidence FROM task_completions WHERE evidence LIKE 'SELF_ATTESTED_HANDLE:%'")
            .all();
          const shMap = {};
          for (const r of shRows || []) {
            const parts = String(r.evidence || '').split(':');
            if (parts.length >= 3) {
              (shMap[r.user_id] = shMap[r.user_id] || []).push(`${parts[1]}: ${parts.slice(2).join(':')}`);
            }
          }
          return ok({
            items: (results || []).map((w) => ({
              id: w.id,
              amountTon: nanoToTon(w.amount_nano),
              walletAddress: w.wallet_address,
              status: w.status,
              adminNote: w.admin_note,
              txReference: w.tx_reference,
              flaggedReason: w.flagged_reason,
              createdAt: w.created_at,
              socialHandles: shMap[w.user_id] || [],
              user: { username: w.username, firstName: w.first_name, telegramId: w.telegram_id },
            })),
          });
        }

        const wdMatch = path.match(/^\/api\/v1\/admin\/withdrawals\/([^/]+)\/(approve|reject|mark-paid)$/);
        if (method === 'POST' && wdMatch) {
          const rl = await checkRateLimit(req, env, 'withdraw', 10, 60, `adm:${admin.sub}`);
          if (rl) return rl;
          if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
          const [, wdId, action] = wdMatch;
          const target = action === 'approve' ? 'APPROVED' : action === 'reject' ? 'REJECTED' : 'PAID';
          const wd = await db.prepare('SELECT * FROM withdrawals WHERE id = ?').bind(wdId).first();
          if (!wd) return fail('NOT_FOUND', 'Withdrawal not found.', 404);
          if (!(WD_TRANS[wd.status] || []).includes(target)) {
            return fail('CONFLICT', `Cannot transition from ${wd.status} to ${target}.`, 409);
          }
          const b = await req.json().catch(() => ({}));
          const ts = nowIso();
          if (target === 'PAID') {
            if (!b.txReference || String(b.txReference).trim().length < 6 || !b.paymentNote) {
              return fail('VALIDATION_ERROR', 'txReference (min 6 chars) and paymentNote are required to mark PAID.', 400);
            }
            await db
              .prepare('UPDATE withdrawals SET status = ?, tx_reference = ?, payment_note = ?, paid_by_id = ?, paid_at = ?, updated_at = ? WHERE id = ?')
              .bind('PAID', String(b.txReference).trim(), String(b.paymentNote).trim(), admin.sub, ts, ts, wdId)
              .run();
          } else {
            await db
              .prepare('UPDATE withdrawals SET status = ?, admin_note = ?, reviewed_by_id = ?, reviewed_at = ?, updated_at = ? WHERE id = ?')
              .bind(target, String(b.adminNote || '').trim() || null, admin.sub, ts, ts, wdId)
              .run();
            if (target === 'REJECTED') {
              await creditLedgerOnce(db, {
                userId: wd.user_id,
                type: 'WITHDRAWAL_RELEASE',
                amountNano: BigInt(wd.amount_nano),
                idempotencyKey: `wd_release:${wdId}`,
                description: `Withdrawal rejected — reserved balance released: ${nanoToTon(wd.amount_nano)} TON`,
                refType: 'WITHDRAWAL',
                refId: wdId,
              });
            }
          }
          await recordAudit(db, admin.sub, `WITHDRAWAL_${target}`, 'WITHDRAWAL', wdId, b, ip);
          return ok({ status: target });
        }

        if (method === 'GET' && path === '/api/v1/admin/leaderboard') {
          return ok({ items: await getLeaderboard(db, 20) });
        }

        if (method === 'GET' && path === '/api/v1/admin/contests') {
          const { results } = await db.prepare('SELECT * FROM contests ORDER BY created_at DESC').all();
          return ok({
            items: (results || []).map((c) => ({
              id: c.id,
              title: c.title,
              status: c.status,
              prizePoolTon: nanoToTon(c.prize_pool_nano),
              winnerCount: c.winner_count,
            })),
          });
        }

        if (method === 'GET' && path === '/api/v1/admin/settings') {
          return ok({ settings: formatSettings(await getSettings(db)) });
        }

        if (method === 'PATCH' && path === '/api/v1/admin/settings') {
          if (!hasRole('SUPER_ADMIN')) return fail('FORBIDDEN', 'SUPER_ADMIN role required.', 403);
          const b = await req.json().catch(() => ({}));
          const s = await getSettings(db);
          await db
            .prepare(
              `UPDATE campaign_settings SET
                campaign_name = ?, welcome_reward_nano = ?, referral_reward_nano = ?, min_withdrawal_nano = ?,
                display_reward_pool_nano = ?, contest_prize_pool_nano = ?, is_pool_funding_verified = ?,
                welcome_message = ?, rules_message = ?, updated_at = ?
               WHERE id = 1`,
            )
            .bind(
              b.campaignName ?? s.campaign_name,
              Number(b.welcomeRewardTon !== undefined ? tonToNano(b.welcomeRewardTon) : s.welcome_reward_nano),
              Number(b.referralRewardTon !== undefined ? tonToNano(b.referralRewardTon) : s.referral_reward_nano),
              Number(b.minWithdrawalTon !== undefined ? tonToNano(b.minWithdrawalTon) : s.min_withdrawal_nano),
              Number(b.displayRewardPoolTon !== undefined ? tonToNano(b.displayRewardPoolTon) : s.display_reward_pool_nano),
              Number(b.contestPrizePoolTon !== undefined ? tonToNano(b.contestPrizePoolTon) : s.contest_prize_pool_nano),
              b.isPoolFundingVerified !== undefined ? (b.isPoolFundingVerified ? 1 : 0) : s.is_pool_funding_verified,
              b.welcomeMessage ?? s.welcome_message,
              b.rulesMessage ?? s.rules_message,
              nowIso(),
            )
            .run();
          await recordAudit(db, admin.sub, 'SETTINGS_UPDATED', 'CAMPAIGN_SETTINGS', '1', b, ip);
          return ok({ settings: formatSettings(await getSettings(db)) });
        }

        if (method === 'GET' && path === '/api/v1/admin/audit-logs') {
          if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
          const { results } = await db
            .prepare(
              `SELECT l.*, a.name AS admin_name, a.email AS admin_email, a.role AS admin_role
               FROM admin_audit_logs l JOIN admin_users a ON a.id = l.admin_id
               ORDER BY l.created_at DESC LIMIT 100`,
            )
            .all();
          return ok({ items: results || [] });
        }

        // Team & Staff Management (SUPER_ADMIN only)
        if (method === 'GET' && path === '/api/v1/admin/team') {
          if (!hasRole('SUPER_ADMIN')) return fail('FORBIDDEN', 'SUPER_ADMIN role required.', 403);
          const { results } = await db
            .prepare(
              'SELECT id, email, name, role, is_active, last_login_at, created_at, updated_at FROM admin_users ORDER BY created_at ASC',
            )
            .all();
          return ok({
            items: (results || []).map((m) => ({
              id: m.id,
              email: m.email,
              name: m.name,
              role: m.role,
              isActive: Boolean(m.is_active),
              lastLoginAt: m.last_login_at,
              createdAt: m.created_at,
            })),
          });
        }

        if (method === 'POST' && path === '/api/v1/admin/team') {
          if (!hasRole('SUPER_ADMIN')) return fail('FORBIDDEN', 'SUPER_ADMIN role required.', 403);
          const b = await req.json().catch(() => ({}));
          const email = String(b.email || '').trim().toLowerCase();
          const name = String(b.name || '').trim();
          const role = String(b.role || 'SUPPORT').trim().toUpperCase();
          const password = String(b.password || '');
          if (!email.includes('@') || name.length < 2 || password.length < 12) {
            return fail('VALIDATION_ERROR', 'Valid name, email, and password (12+ chars) required.', 400);
          }
          if (!['SUPPORT', 'ADMIN', 'SUPER_ADMIN'].includes(role)) {
            return fail('VALIDATION_ERROR', 'Role must be SUPPORT, ADMIN, or SUPER_ADMIN.', 400);
          }
          const exists = await db.prepare('SELECT id FROM admin_users WHERE email = ?').bind(email).first();
          if (exists) return fail('CONFLICT', 'A team member with this email already exists.', 409);
          const id = crypto.randomUUID();
          const ts = nowIso();
          await db
            .prepare(
              'INSERT INTO admin_users (id, email, password_hash, name, role, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)',
            )
            .bind(id, email, await hashPassword(password), name, role, ts, ts)
            .run();
          await recordAudit(db, admin.sub, 'TEAM_MEMBER_CREATED', 'ADMIN_USER', id, { email, name, role }, ip);
          return ok({ id, email, name, role, isActive: true }, 201);
        }

        const teamMatch = path.match(/^\/api\/v1\/admin\/team\/([^/]+)$/);
        if (method === 'PATCH' && teamMatch) {
          if (!hasRole('SUPER_ADMIN')) return fail('FORBIDDEN', 'SUPER_ADMIN role required.', 403);
          const targetId = teamMatch[1];
          const target = await db.prepare('SELECT * FROM admin_users WHERE id = ?').bind(targetId).first();
          if (!target) return fail('NOT_FOUND', 'Team member not found.', 404);
          const b = await req.json().catch(() => ({}));
          const nextName = b.name !== undefined ? String(b.name).trim() : target.name;
          const nextRole = b.role !== undefined ? String(b.role).trim().toUpperCase() : target.role;
          const nextActive = b.isActive !== undefined ? Boolean(b.isActive) : Boolean(target.is_active);
          if (!['SUPPORT', 'ADMIN', 'SUPER_ADMIN'].includes(nextRole)) {
            return fail('VALIDATION_ERROR', 'Invalid role.', 400);
          }
          if (nextName.length < 2) {
            return fail('VALIDATION_ERROR', 'Name must be at least 2 characters.', 400);
          }
          if (targetId === admin.sub && (!nextActive || nextRole !== 'SUPER_ADMIN')) {
            return fail('CONFLICT', 'You cannot deactivate or demote your own Super Admin account.', 409);
          }
          if (target.role === 'SUPER_ADMIN' && target.is_active && (!nextActive || nextRole !== 'SUPER_ADMIN')) {
            const cnt = await db
              .prepare("SELECT COUNT(*) AS c FROM admin_users WHERE role = 'SUPER_ADMIN' AND is_active = 1")
              .first();
            if (Number(cnt?.c ?? 0) <= 1) {
              return fail('CONFLICT', 'Cannot remove or demote the last active Super Admin.', 409);
            }
          }
          const ts = nowIso();
          if (b.password !== undefined && String(b.password).length > 0) {
            const pw = String(b.password);
            if (pw.length < 12) {
              return fail('VALIDATION_ERROR', 'New password must be at least 12 characters.', 400);
            }
            await db
              .prepare('UPDATE admin_users SET name = ?, role = ?, is_active = ?, password_hash = ?, updated_at = ? WHERE id = ?')
              .bind(nextName, nextRole, nextActive ? 1 : 0, await hashPassword(pw), ts, targetId)
              .run();
          } else {
            await db
              .prepare('UPDATE admin_users SET name = ?, role = ?, is_active = ?, updated_at = ? WHERE id = ?')
              .bind(nextName, nextRole, nextActive ? 1 : 0, ts, targetId)
              .run();
          }
          await recordAudit(
            db,
            admin.sub,
            'TEAM_MEMBER_UPDATED',
            'ADMIN_USER',
            targetId,
            { name: nextName, role: nextRole, isActive: nextActive, passwordReset: Boolean(b.password) },
            ip,
          );
          return ok({ id: targetId, name: nextName, role: nextRole, isActive: nextActive });
        }

        if (method === 'POST' && path === '/api/v1/admin/bot/set-menu-button') {
          if (!hasRole('SUPER_ADMIN')) return fail('FORBIDDEN', 'SUPER_ADMIN role required.', 403);
          if (!env.TELEGRAM_BOT_TOKEN) {
            return fail('SERVICE_UNAVAILABLE', 'TELEGRAM_BOT_TOKEN missing.', 503);
          }
          const r = await tgCall(env.TELEGRAM_BOT_TOKEN, 'setChatMenuButton', {
            menu_button: {
              type: 'web_app',
              text: 'Play & Earn',
              web_app: { url: 'https://dtonpay.rightsreviews365.workers.dev/app' },
            },
          });
          await recordAudit(db, admin.sub, 'BOT_MENU_BUTTON_SET', 'BOT', 'menu_button', { ok: Boolean(r?.ok) }, ip);
          return r?.ok
            ? ok({ set: true, text: 'Play & Earn' })
            : fail('TELEGRAM_ERROR', r?.description || 'Failed to set menu button.', 502);
        }

        return fail('NOT_FOUND', 'Admin endpoint not found.', 404);
      }

      // Telegram Mini App (/app) — self-hosted from D1 app_assets with no-store cache headers
      if (method === 'GET' && path === '/app') {
        const row = await db
          .prepare('SELECT value FROM app_assets WHERE key = ?')
          .bind('tma_html_v1')
          .first();
        if (row?.value) {
          return new Response(row.value, {
            headers: htmlHeaders({
              csp: CSP_TMA,
              frameDeny: false,
              cacheControl: 'no-store, no-cache, must-revalidate',
            }),
          });
        }
        return new Response('Mini App asset pending upload.', { status: 503 });
      }

      // Telegram Mini App API (/api/v1/tma/*) — HMAC-SHA256 verified initData + atomic anti-cheat
      if (path.startsWith('/api/v1/tma/')) {
        const tgu = await verifyTelegramInitData(
          req.headers.get('X-Telegram-Init-Data') || '',
          env.TELEGRAM_BOT_TOKEN,
        );
        if (!tgu?.id) {
          return fail('UNAUTHORIZED', 'Open this Mini App from the official Telegram bot.', 401);
        }
        const tgId = String(tgu.id);
        if (path === '/api/v1/tma/withdraw') {
          const rl = await checkRateLimit(req, env, 'withdraw', 5, 60, `tma:${tgId}`);
          if (rl) return rl;
        } else if (
          path.startsWith('/api/v1/tma/game/') ||
          path === '/api/v1/tma/ad-reward' ||
          path === '/api/v1/tma/checkin'
        ) {
          const rl = await checkRateLimit(req, env, 'game', 40, 60, `tma:${tgId}`);
          if (rl) return rl;
        }
        const ts = nowIso();
        const td = ts.slice(0, 10);
        const yd = new Date(Date.now() - 86400000).toISOString().slice(0, 10);
        const cfg = getBotConfig(env);
        const s = await getSettings(db);

        let usr = await db.prepare('SELECT * FROM users WHERE telegram_id = ?').bind(tgId).first();
        if (!usr) {
          const id = crypto.randomUUID();
          await db
            .prepare(
              'INSERT INTO users (id, telegram_id, username, first_name, last_name, language_code, referral_code, referred_by_id, status, last_active_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)',
            )
            .bind(
              id,
              tgId,
              tgu.username || null,
              tgu.first_name || null,
              tgu.last_name || null,
              tgu.language_code || null,
              genRefCode(tgId),
              'ACTIVE',
              ts,
              ts,
              ts,
            )
            .run();
          usr = await db.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
          if (BigInt(s.welcome_reward_nano) > 0n) {
            const wc = await creditLedgerOnce(db, {
              userId: usr.id,
              type: 'WELCOME_REWARD',
              amountNano: BigInt(s.welcome_reward_nano),
              idempotencyKey: `welcome:${usr.id}`,
              description: `Welcome reward (${nanoToTon(s.welcome_reward_nano)} TON)`,
              refType: 'USER',
              refId: usr.id,
            });
            if (wc) {
              await db
                .prepare('UPDATE users SET welcome_rewarded_at = ?, updated_at = ? WHERE id = ?')
                .bind(ts, ts, usr.id)
                .run();
            }
          }
        }
        if (usr.status !== 'ACTIVE') {
          return fail('FORBIDDEN', 'Account is suspended.', 403);
        }

        const adsgramBlockId = String(env.ADSGRAM_BLOCK_ID || '').trim();
        const monetagZoneId = String(env.MONETAG_ZONE_ID || '').trim();
        const monetagSdkUrl = String(env.MONETAG_SDK_URL || '').trim();
        const adsConfigured = Boolean(adsgramBlockId || monetagZoneId);

        if (method === 'GET' && path === '/api/v1/tma/me') {
          const [b, inv, qual, tasksR, doneR, ckToday, ckLast, adCnt, adLast, histR, game, spin, flappy] =
            await Promise.all([
              getUserBalance(db, usr.id),
              db.prepare('SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ?').bind(usr.id).first(),
              db
                .prepare("SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ? AND status = 'QUALIFIED'")
                .bind(usr.id)
                .first(),
              db.prepare('SELECT * FROM tasks WHERE is_active = 1 AND is_archived = 0 ORDER BY sort_order ASC').all(),
              db.prepare('SELECT task_id FROM task_completions WHERE user_id = ?').bind(usr.id).all(),
              db
                .prepare('SELECT streak FROM daily_checkins WHERE idempotency_key = ?')
                .bind(`checkin:${usr.id}:${td}`)
                .first(),
              db
                .prepare('SELECT check_date, streak FROM daily_checkins WHERE user_id = ? ORDER BY check_date DESC LIMIT 1')
                .bind(usr.id)
                .first(),
              db
                .prepare('SELECT COUNT(*) AS c FROM ad_views WHERE user_id = ? AND view_date = ?')
                .bind(usr.id, td)
                .first(),
              db
                .prepare('SELECT created_at FROM ad_views WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
                .bind(usr.id)
                .first(),
              db
                .prepare('SELECT amount_nano, description, created_at FROM reward_ledger_entries WHERE user_id = ? ORDER BY created_at DESC LIMIT 8')
                .bind(usr.id)
                .all(),
              getGameState(db, usr.id, td, ts),
              getSpinState(db, usr.id, td),
              getFlappyState(db, usr.id, td),
            ]);
          const doneSet = new Set((doneR?.results || []).map((x) => x.task_id));
          const used = Number(adCnt?.c ?? 0);
          const lastMs = adLast?.created_at ? new Date(adLast.created_at).getTime() : 0;
          const cooldownSeconds = lastMs
            ? Math.max(0, AD_COOLDOWN_SEC - Math.floor((Date.now() - lastMs) / 1000))
            : 0;
          const streak = ckToday
            ? Number(ckToday.streak)
            : ckLast && ckLast.check_date === yd
              ? Number(ckLast.streak)
              : 0;
          return ok({
            user: { id: usr.id, telegramId: tgId, username: usr.username, firstName: usr.first_name },
            balance: b,
            campaign: formatSettings(s),
            referrals: {
              code: usr.referral_code,
              link: cfg.botUsername ? `https://t.me/${cfg.botUsername}?start=ref_${usr.referral_code}` : '',
              total: Number(inv?.c ?? 0),
              qualified: Number(qual?.c ?? 0),
            },
            checkin: { claimedToday: Boolean(ckToday), streak },
            game,
            spin,
            flappy,
            ads: {
              configured: adsConfigured,
              adsgramBlockId,
              monetagZoneId,
              monetagSdkUrl,
              dailyLimit: AD_DAILY_LIMIT,
              remaining: Math.max(0, AD_DAILY_LIMIT - used),
              cooldownSeconds,
              rewardTon: nanoToTon(AD_REWARD_NANO),
            },
            tasks: (tasksR?.results || []).map((t) => ({
              id: t.id,
              title: t.title,
              type: t.type,
              verificationMethod: t.verification_method,
              targetUrl: t.target_url,
              rewardTon: nanoToTon(t.reward_nano),
              completed: doneSet.has(t.id),
            })),
            history: (histR?.results || []).map((h) => ({
              amountTon: nanoToTon(h.amount_nano),
              description: h.description,
              createdAt: h.created_at,
            })),
          });
        }

        if (method === 'POST' && path === '/api/v1/tma/checkin') {
          const ik = `checkin:${usr.id}:${td}`;
          const ex = await db
            .prepare('SELECT streak, reward_nano FROM daily_checkins WHERE idempotency_key = ?')
            .bind(ik)
            .first();
          if (ex) return fail('CONFLICT', 'Already claimed today.', 409);
          const last = await db
            .prepare('SELECT check_date, streak FROM daily_checkins WHERE user_id = ? ORDER BY check_date DESC LIMIT 1')
            .bind(usr.id)
            .first();
          const sk = last && last.check_date === yd ? Number(last.streak) + 1 : 1;
          const sch = [500000n, 700000n, 900000n, 1100000n, 1300000n, 1500000n, 2000000n];
          const rw = sch[Math.min(sk, 7) - 1];
          const ins = await db
            .prepare(
              'INSERT OR IGNORE INTO daily_checkins (id, user_id, check_date, streak, reward_nano, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(crypto.randomUUID(), usr.id, td, sk, Number(rw), ik, ts)
            .run();
          if ((ins.meta?.changes ?? 0) === 0) {
            return fail('CONFLICT', 'Already claimed today.', 409);
          }
          await creditLedgerOnce(db, {
            userId: usr.id,
            type: 'DAILY_CHECKIN',
            amountNano: rw,
            idempotencyKey: ik,
            description: `Daily check-in streak Day ${sk} (${nanoToTon(rw)} TON)`,
            refType: 'DAILY_CHECKIN',
            refId: td,
          });
          return ok({ streak: sk, rewardTon: nanoToTon(rw) });
        }

        if (method === 'POST' && path === '/api/v1/tma/ad-reward') {
          if (!adsConfigured) return fail('SERVICE_UNAVAILABLE', 'Ad networks not configured yet.', 503);
          const body = await req.json().catch(() => ({}));
          const prov = String(body.provider || '').toLowerCase();
          if (!['adsgram', 'monetag'].includes(prov)) {
            return fail('VALIDATION_ERROR', 'Invalid ad provider.', 400);
          }
          const cnt = await db
            .prepare('SELECT COUNT(*) AS c FROM ad_views WHERE user_id = ? AND view_date = ?')
            .bind(usr.id, td)
            .first();
          const used = Number(cnt?.c ?? 0);
          if (used >= AD_DAILY_LIMIT) return fail('RATE_LIMIT', 'Daily ad limit reached.', 429);
          const last = await db
            .prepare('SELECT created_at FROM ad_views WHERE user_id = ? ORDER BY created_at DESC LIMIT 1')
            .bind(usr.id)
            .first();
          if (last?.created_at && Date.now() - new Date(last.created_at).getTime() < AD_COOLDOWN_SEC * 1000) {
            return fail('RATE_LIMIT', 'Please wait before watching another ad.', 429);
          }
          const ik = `ad:${usr.id}:${td}:${used + 1}`;
          const ins = await db
            .prepare(
              'INSERT OR IGNORE INTO ad_views (id, user_id, view_date, provider, reward_nano, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(crypto.randomUUID(), usr.id, td, prov, Number(AD_REWARD_NANO), ik, ts)
            .run();
          if ((ins.meta?.changes ?? 0) === 0) {
            return fail('CONFLICT', 'Ad reward already processed. Please retry.', 409);
          }
          await creditLedgerOnce(db, {
            userId: usr.id,
            type: 'AD_REWARD',
            amountNano: AD_REWARD_NANO,
            idempotencyKey: ik,
            description: `Rewarded ad (${prov})`,
            refType: 'AD_VIEW',
            refId: td,
          });
          return ok({ rewardTon: nanoToTon(AD_REWARD_NANO), remaining: Math.max(0, AD_DAILY_LIMIT - used - 1) });
        }

        const tvMatch = path.match(/^\/api\/v1\/tma\/tasks\/([^/]+)\/verify$/);
        if (method === 'POST' && tvMatch) {
          const tid = decodeURIComponent(tvMatch[1]);
          const t = await db
            .prepare('SELECT * FROM tasks WHERE id = ? AND is_active = 1 AND is_archived = 0')
            .bind(tid)
            .first();
          if (!t) return fail('NOT_FOUND', 'Task unavailable.', 404);
          if (
            await db
              .prepare('SELECT id FROM task_completions WHERE user_id = ? AND task_id = ?')
              .bind(usr.id, t.id)
              .first()
          ) {
            return ok({ message: 'Already completed.' });
          }
          let ev = 'SELF_ATTESTED';
          if (t.verification_method === 'TELEGRAM_GET_CHAT_MEMBER') {
            const ch = await tgCall(env.TELEGRAM_BOT_TOKEN, 'getChatMember', {
              chat_id: t.telegram_chat_id,
              user_id: Number(tgId),
            });
            if (!ch?.ok || !['member', 'administrator', 'creator'].includes(ch?.result?.status)) {
              return fail('VERIFICATION_FAILED', `Join ${t.telegram_chat_id} first, then retry.`, 400);
            }
            ev = `verified:${ch.result.status}`;
          } else {
            const b = await req.json().catch(() => ({}));
            const hd = String(b.handle || '').replace(/^@/, '').trim();
            if (!/^[A-Za-z0-9._]{2,30}$/.test(hd)) {
              return fail('VALIDATION_ERROR', 'Enter a valid username (letters, numbers, dots, underscores).', 400);
            }
            const pf = t.type === 'INSTAGRAM_FOLLOW' ? 'Instagram' : t.type === 'X_FOLLOW' ? 'X' : 'Social';
            ev = `SELF_ATTESTED_HANDLE:${pf}:@${hd}`;
          }
          const ins = await db
            .prepare(
              'INSERT OR IGNORE INTO task_completions (id, user_id, task_id, verification_method, status, evidence, reward_nano_snapshot, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(crypto.randomUUID(), usr.id, t.id, t.verification_method, 'COMPLETED', ev, t.reward_nano, ts)
            .run();
          if ((ins.meta?.changes ?? 0) === 0) return ok({ message: 'Already completed.' });
          if (BigInt(t.reward_nano) > 0n) {
            await creditLedgerOnce(db, {
              userId: usr.id,
              type: 'TASK_REWARD',
              amountNano: BigInt(t.reward_nano),
              idempotencyKey: `task:${usr.id}:${t.id}`,
              description: `Task: ${t.title}`,
              refType: 'TASK',
              refId: t.id,
            });
          }
          const qual = await tryQualifyReferral(db, usr.id, s);
          if (qual?.referrerTelegramId) {
            await tgCall(env.TELEGRAM_BOT_TOKEN, 'sendMessage', {
              chat_id: qual.referrerTelegramId,
              text: `🎉 Your referral just verified! +${qual.amountTon} TON credited.`,
            }).catch(() => {});
          }
          return ok({ message: 'Task verified!' });
        }

        if (method === 'GET' && path === '/api/v1/tma/leaderboard') {
          return ok({ items: await getLeaderboard(db, 10) });
        }

        if (method === 'POST' && path === '/api/v1/tma/withdraw') {
          const b = await req.json().catch(() => ({}));
          let amountNano;
          try {
            amountNano = tonToNano(b.amountTon);
            if (amountNano <= 0n) throw new Error('Must be > 0');
          } catch (e) {
            return fail('VALIDATION_ERROR', e.message, 400);
          }
          const v = validateTonAddress(b.walletAddress);
          if (!v.valid) return fail('VALIDATION_ERROR', v.reason, 400);
          if (amountNano < BigInt(s.min_withdrawal_nano)) {
            return fail('VALIDATION_ERROR', `Minimum withdrawal is ${nanoToTon(s.min_withdrawal_nano)} TON.`, 400);
          }
          const pend = await db
            .prepare("SELECT COUNT(*) AS c FROM withdrawals WHERE user_id = ? AND status = 'PENDING'")
            .bind(usr.id)
            .first();
          if (Number(pend?.c ?? 0) > 0) {
            return fail('CONFLICT', 'You already have a PENDING withdrawal awaiting manual review.', 409);
          }
          const bal = await getUserBalance(db, usr.id);
          if (amountNano > BigInt(bal.availableNano)) {
            return fail('CONFLICT', `Insufficient balance. Available: ${bal.availableTon} TON.`, 409);
          }
          const sh = await db
            .prepare('SELECT id FROM withdrawals WHERE wallet_address = ? AND user_id != ? LIMIT 1')
            .bind(v.normalized, usr.id)
            .first();
          const wid = crypto.randomUUID();
          await db
            .prepare(
              'INSERT INTO withdrawals (id, user_id, amount_nano, wallet_address, status, idempotency_key, flagged_reason, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(
              wid,
              usr.id,
              Number(amountNano),
              v.normalized,
              'PENDING',
              `wd_req:${wid}`,
              sh ? 'Wallet shared with another account — manual review recommended.' : null,
              ts,
              ts,
            )
            .run();
          await creditLedgerOnce(db, {
            userId: usr.id,
            type: 'WITHDRAWAL_RESERVE',
            amountNano: -amountNano,
            idempotencyKey: `wd_reserve:${wid}`,
            description: `Withdrawal reserved (PENDING manual review): ${nanoToTon(amountNano)} TON`,
            refType: 'WITHDRAWAL',
            refId: wid,
          });
          return ok({ id: wid, status: 'PENDING' }, 201);
        }

        if (method === 'POST' && path === '/api/v1/tma/game/tap') {
          const b = await req.json().catch(() => ({}));
          const rawTaps = Math.floor(Number(b.taps || 0));
          if (!Number.isFinite(rawTaps) || rawTaps < 1) {
            return fail('VALIDATION_ERROR', 'Invalid taps.', 400);
          }
          const g = await getGameState(db, usr.id, td, ts);
          const leftToday = Math.max(0, g.dailyCap - g.tapsToday);
          const accepted = Math.min(rawTaps, 50, g.energy, leftToday);
          if (accepted <= 0) {
            return ok({
              points: g.points,
              energy: g.energy,
              maxEnergy: g.maxEnergy,
              tapsToday: g.tapsToday,
              dailyCap: g.dailyCap,
              accepted: 0,
            });
          }
          const nextEnergy = g.energy - accepted;
          const nextTaps = g.tapsToday + accepted;
          // Atomic conditional update prevents race-condition double-spend of energy/daily cap
          const upd = await db
            .prepare(
              'UPDATE user_game_state SET points = points + ?, energy = ?, taps_today = ?, tap_date = ?, last_energy_at = ?, updated_at = ? WHERE user_id = ? AND (? = 0 OR (CASE WHEN tap_date = ? THEN taps_today ELSE 0 END) + ? <= ?)',
            )
            .bind(
              accepted,
              nextEnergy,
              nextTaps,
              td,
              g.lastEnergyAt,
              ts,
              usr.id,
              accepted,
              td,
              accepted,
              g.dailyCap,
            )
            .run();
          if ((upd.meta?.changes ?? 0) === 0) {
            return fail('CONFLICT', 'Tap state changed, please retry.', 409);
          }
          return ok({
            points: g.points + accepted,
            energy: nextEnergy,
            maxEnergy: g.maxEnergy,
            tapsToday: nextTaps,
            dailyCap: g.dailyCap,
            accepted,
          });
        }

        if (method === 'POST' && path === '/api/v1/tma/game/redeem') {
          const b = await req.json().catch(() => ({}));
          const rawUnits = Math.floor(Number(b.units ?? 1));
          if (!Number.isFinite(rawUnits) || rawUnits < 1 || rawUnits > GAME_REDEEM_DAILY_CAP) {
            return fail('VALIDATION_ERROR', `Units must be between 1 and ${GAME_REDEEM_DAILY_CAP}.`, 400);
          }
          const units = rawUnits;
          const costPts = units * GAME_REDEEM_POINTS;
          const rewardNano = BigInt(units) * GAME_REDEEM_NANO;
          const rCnt = await db
            .prepare('SELECT COUNT(*) AS c FROM point_redemptions WHERE user_id = ? AND redeem_date = ?')
            .bind(usr.id, td)
            .first();
          const usedRedeem = Number(rCnt?.c ?? 0);
          if (usedRedeem >= GAME_REDEEM_DAILY_CAP) {
            return fail('RATE_LIMIT', `Daily redeem limit reached (${GAME_REDEEM_DAILY_CAP}/day).`, 429);
          }
          const g = await getGameState(db, usr.id, td, ts);
          if (g.points < costPts) {
            return fail('CONFLICT', `Need at least ${costPts} points.`, 409);
          }
          // Deterministic slot idempotency prevents concurrent double-redemption past daily cap
          const slotKey = `redeem:${usr.id}:${td}:${usedRedeem + 1}`;
          const rid = crypto.randomUUID();
          const ins = await db
            .prepare(
              'INSERT OR IGNORE INTO point_redemptions (id, user_id, points_spent, reward_nano, redeem_date, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(rid, usr.id, costPts, Number(rewardNano), td, slotKey, ts)
            .run();
          if ((ins.meta?.changes ?? 0) === 0) {
            return fail('CONFLICT', 'Redemption already processed. Please retry.', 409);
          }
          const upd = await db
            .prepare('UPDATE user_game_state SET points = points - ?, updated_at = ? WHERE user_id = ? AND points >= ?')
            .bind(costPts, ts, usr.id, costPts)
            .run();
          if ((upd.meta?.changes ?? 0) === 0) {
            await db.prepare('DELETE FROM point_redemptions WHERE id = ?').bind(rid).run();
            return fail('CONFLICT', 'Insufficient points.', 409);
          }
          await creditLedgerOnce(db, {
            userId: usr.id,
            type: 'GAME_REWARD',
            amountNano: rewardNano,
            idempotencyKey: slotKey,
            description: `Game redeem: ${costPts} pts → ${nanoToTon(rewardNano)} TON`,
            refType: 'GAME_REDEEM',
            refId: rid,
          });
          const nextBal = await getUserBalance(db, usr.id);
          return ok({
            redeemedPoints: costPts,
            rewardTon: nanoToTon(rewardNano),
            points: g.points - costPts,
            balance: nextBal,
          });
        }

        if (method === 'POST' && path === '/api/v1/tma/game/spin') {
          const b = await req.json().catch(() => ({}));
          const sp = await getSpinState(db, usr.id, td);
          if (sp.usedToday >= sp.maxTotalPerDay) {
            return fail('RATE_LIMIT', 'Daily spin limit reached. Come back tomorrow!', 429);
          }
          const isFree = sp.usedToday === 0;
          const src = isFree ? 'FREE' : 'AD';
          if (!isFree) {
            if (!adsConfigured) {
              return fail('CONFLICT', 'Free spin used today! Come back tomorrow UTC.', 409);
            }
            if (!['adsgram', 'monetag'].includes(String(b.provider || '').toLowerCase())) {
              return fail('VALIDATION_ERROR', 'Watch a rewarded ad for an extra spin.', 400);
            }
          }
          const sliceIndex = pickSpinIndex();
          const rewardPts = SPIN_REWARDS[sliceIndex];
          const g = await getGameState(db, usr.id, td, ts);
          const sid = crypto.randomUUID();
          const ik = `spin:${usr.id}:${td}:${sp.usedToday + 1}`;
          const ins = await db
            .prepare(
              'INSERT OR IGNORE INTO game_spins (id, user_id, spin_date, reward_pts, source, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(sid, usr.id, td, rewardPts, src, ik, ts)
            .run();
          if ((ins.meta?.changes ?? 0) === 0) {
            return fail('CONFLICT', 'Spin already processed. Refresh and retry.', 409);
          }
          const nextPts = g.points + rewardPts;
          await db
            .prepare('UPDATE user_game_state SET points = ?, updated_at = ? WHERE user_id = ?')
            .bind(nextPts, ts, usr.id)
            .run();
          return ok({
            sliceIndex,
            rewardPts,
            points: nextPts,
            source: src,
            freeAvailable: false,
            usedToday: sp.usedToday + 1,
            maxTotalPerDay: sp.maxTotalPerDay,
          });
        }

        if (method === 'POST' && path === '/api/v1/tma/game/flappy-start') {
          const fl = await getFlappyState(db, usr.id, td);
          if (fl.playsToday >= fl.maxTotalPerDay) {
            return fail('RATE_LIMIT', 'Daily Flappy TON limit reached. Come back tomorrow!', 429);
          }
          const runId = crypto.randomUUID();
          await db
            .prepare(
              'INSERT OR REPLACE INTO app_assets (key, value, updated_at) VALUES (?, ?, ?)',
            )
            .bind(`flappy_run:${usr.id}:${runId}`, ts, ts)
            .run();
          return ok({ runId, startedAt: ts });
        }

        if (method === 'POST' && path === '/api/v1/tma/game/flappy-finish') {
          const b = await req.json().catch(() => ({}));
          const rawScore = Math.floor(Number(b.score || 0));
          const score = Math.max(0, Math.min(500, Number.isFinite(rawScore) ? rawScore : 0));
          const runId = String(b.runId || '').trim();
          if (!runId) {
            return fail('VALIDATION_ERROR', 'Missing server-issued runId. Start the game first.', 400);
          }
          const rKey = `flappy_run:${usr.id}:${runId}`;
          const runRow = await db.prepare('SELECT value FROM app_assets WHERE key = ?').bind(rKey).first();
          if (!runRow?.value) {
            return fail('CONFLICT', 'Invalid or expired game run.', 409);
          }
          const elapsedSec = (Date.now() - new Date(runRow.value).getTime()) / 1000;
          if (score > 0 && elapsedSec < score * FLAPPY_MIN_SEC_PER_PIPE) {
            return fail('VALIDATION_ERROR', 'Score rejected: implausible completion time.', 400);
          }
          await db.prepare('DELETE FROM app_assets WHERE key = ?').bind(rKey).run();
          const fl = await getFlappyState(db, usr.id, td);
          if (fl.playsToday >= fl.maxTotalPerDay) {
            return fail('RATE_LIMIT', 'Daily Flappy TON limit reached. Come back tomorrow!', 429);
          }
          const isFree = fl.playsToday < fl.maxFreePerDay;
          const src = isFree ? 'FREE' : 'AD';
          if (!isFree) {
            if (!adsConfigured) {
              return fail('CONFLICT', 'Free plays used today! Come back tomorrow UTC.', 409);
            }
            if (!['adsgram', 'monetag'].includes(String(b.provider || '').toLowerCase())) {
              return fail('VALIDATION_ERROR', 'Watch a rewarded ad for an extra play.', 400);
            }
          }
          const leftPts = Math.max(0, fl.maxPtsPerDay - fl.pointsToday);
          const rewardPts = Math.min(score * 2, FLAPPY_MAX_PTS_PER_RUN, leftPts);
          const fid = crypto.randomUUID();
          const ik = `flappy:${usr.id}:${td}:${fl.playsToday + 1}`;
          const ins = await db
            .prepare(
              'INSERT OR IGNORE INTO flappy_plays (id, user_id, play_date, score, reward_pts, source, idempotency_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(fid, usr.id, td, score, rewardPts, src, ik, ts)
            .run();
          if ((ins.meta?.changes ?? 0) === 0) {
            return fail('CONFLICT', 'Run already recorded.', 409);
          }
          const g = await getGameState(db, usr.id, td, ts);
          const nextPts = g.points + rewardPts;
          if (rewardPts > 0) {
            await db
              .prepare('UPDATE user_game_state SET points = ?, updated_at = ? WHERE user_id = ?')
              .bind(nextPts, ts, usr.id)
              .run();
          }
          const nextBest = Math.max(fl.bestScore, score);
          return ok({
            score,
            rewardPts,
            points: nextPts,
            playsToday: fl.playsToday + 1,
            maxFreePerDay: fl.maxFreePerDay,
            maxTotalPerDay: fl.maxTotalPerDay,
            pointsToday: fl.pointsToday + rewardPts,
            maxPtsPerDay: fl.maxPtsPerDay,
            bestScore: nextBest,
            isNewBest: score > fl.bestScore && score > 0,
          });
        }

        return fail('NOT_FOUND', 'TMA endpoint not found.', 404);
      }

      return fail('NOT_FOUND', 'Endpoint not found.', 404);
    } catch (err) {
      return fail('INTERNAL_ERROR', err?.message || 'Unexpected error.', 500);
    }
  },
};
