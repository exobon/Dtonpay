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
  const validSupport = /^https:\/\/(t\.me|telegram\.me)\/[A-Za-z0-9_+/\-]{3,}$/i.test(rawSupport);
  const supportUrl = validSupport ? rawSupport : botUrl !== '#bot-setup' ? botUrl : '#faq';

  return {
    botUsername,
    botUrl,
    botConfigured: Boolean(env.TELEGRAM_BOT_TOKEN && validBotUser),
    supportUrl,
    supportConfigured: validSupport,
  };
}

function jsonRes(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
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
  return env.JWT_SECRET && env.JWT_SECRET.length >= 16 ? env.JWT_SECRET : null;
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
      const lines = [`Welcome to ${reg.settings.campaignName}!`, '', reg.settings.welcomeMessage];
      if (reg.welcomeCredited)
        lines.push('', `Welcome reward credited: ${reg.settings.welcomeRewardTon} TON`);
      if (reg.referralNote) lines.push('', `Note: ${reg.referralNote}`);
      lines.push(
        '',
        `Available balance: ${reg.balance.availableTon} TON`,
        `Displayed campaign pool: ${reg.settings.displayRewardPoolTon} TON (${reg.settings.isPoolFundingVerified ? 'verified by admin' : 'display target only — not proof of on-chain funding'})`,
        'Payout method: Manual admin processing (not instant).',
      );
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: lines.join('\n'),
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

    if (data === 'menu:main') {
      await db.prepare('DELETE FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).run();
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
          <div class="task-grid-tg">
            <a class="t-card" href="https://t.me/golden_age_MD" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon tg"><svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@golden_age_MD</div>
                  <div class="t-sub">Required to Qualify • Instant Check</div>
                </div>
              </div>
              <span class="badge badge-ton">TG Verify</span>
            </a>
            <a class="t-card" href="https://t.me/crypyooooo" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon tg"><svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@crypyooooo</div>
                  <div class="t-sub">Required to Qualify • Instant Check</div>
                </div>
              </div>
              <span class="badge badge-ton">TG Verify</span>
            </a>
            <a class="t-card" href="https://t.me/AirdropsBrotherOfficial" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon tg"><svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@AirdropsBrotherOfficial</div>
                  <div class="t-sub">Required to Qualify • Instant Check</div>
                </div>
              </div>
              <span class="badge badge-ton">TG Verify</span>
            </a>
            <a class="t-card" href="https://t.me/PayoutsHelper" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon tg"><svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@PayoutsHelper</div>
                  <div class="t-sub">Required to Qualify • Instant Check</div>
                </div>
              </div>
              <span class="badge badge-ton">TG Verify</span>
            </a>
          </div>

          <h3 class="task-group-title" style="margin-top: 28px">
            <span>X (Twitter) Follow Tasks</span>
            <span class="badge badge-self">Self-Attested</span>
          </h3>
          <div class="task-grid-x">
            <a class="t-card" href="https://x.com/5CentsToADollar" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon x"><svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@5CentsToADollar</div>
                  <div class="t-sub">Required to Qualify • Follow</div>
                </div>
              </div>
              <span class="badge badge-self">Self-Attest</span>
            </a>
            <a class="t-card" href="https://x.com/TigerGroup_UAE" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon x"><svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@TigerGroup_UAE</div>
                  <div class="t-sub">Required to Qualify • Follow</div>
                </div>
              </div>
              <span class="badge badge-self">Self-Attest</span>
            </a>
            <a class="t-card" href="https://x.com/SatsumeOfficial" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                <span class="t-icon x"><svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg></span>
                <div style="min-width:0">
                  <div class="t-title">@SatsumeOfficial</div>
                  <div class="t-sub">Required to Qualify • Follow</div>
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
          if (!j || !j.success || !j.data || !j.data.items || !j.data.items.length) {
            const ctaUrl = (window.__DTONPAY_CONFIG__ && window.__DTONPAY_CONFIG__.botUrl) || '#bot-setup';
            box.innerHTML =
              '<div class="lb-empty"><p>Leaderboard opens as soon as the first referrals qualify — claim an early top-10 spot now.</p><a href="' +
              ctaUrl +
              '" class="btn btn-ton" style="padding:8px 16px;font-size:12.5px">Start Referring →</a></div>';
            return;
          }
          box.innerHTML = j.data.items
            .map(
              (i) =>
                '<div class="lb-item"><div><strong>#' +
                i.rank +
                '</strong> &nbsp;' +
                i.displayName +
                '</div><span class="badge badge-ton">' +
                i.qualifiedReferrals +
                ' qualified</span></div>',
            )
            .join('');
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
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230098EA'/%3E%3Cpath d='M16 25.6L6.6 10c-.7-1.1.1-2.5 1.4-2.5h16c1.3 0 2.1 1.4 1.4 2.5L16 25.6z' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linejoin='round'/%3E%3Cpath d='M16 7.5v18.1' stroke='%23fff' stroke-width='2.1' stroke-linecap='round'/%3E%3C/svg%3E" />
    <title>Dtonpay Admin Console</title>
    <link
      href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@500;600&family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@700;800&display=swap"
      rel="stylesheet"
    />
    <style>
      *{box-sizing:border-box;margin:0;padding:0}
      html,body{overflow-x:clip}
      body{font-family:Inter,system-ui,sans-serif;background:#F7FAFD;color:#071426;min-height:100vh}
      h1,h2,.b{font-family:'Space Grotesk',Inter,sans-serif}
      .w{max-width:1120px;margin:0 auto;padding:24px}
      .c{background:#fff;border:1.5px solid #D4E2EE;border-radius:16px;padding:20px;margin-bottom:14px}
      .neo{border:2.5px solid #071426;box-shadow:6px 6px 0 #0098EA;border-radius:20px}
      .g{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
      .b{padding:9px 16px;border-radius:999px;border:1.5px solid #0077C2;background:linear-gradient(135deg,#2AABEE,#0088CC);color:#fff;font-weight:700;cursor:pointer;font-size:.84rem;text-decoration:none;display:inline-flex;align-items:center}
      .bd{background:#071426;color:#fff;border-color:#071426}.bs{background:#fff;color:#071426;border-color:#B6CDE0}
      .fg{display:grid;gap:6px;margin-bottom:12px}
      .fl{font-size:13px;font-weight:600;color:#071426}
      .pw-wrap{position:relative;display:flex;align-items:center}
      input{padding:10px 12px;border:1.5px solid #D4E2EE;border-radius:10px;width:100%;font-size:.9rem;background:#fff;color:#071426}
      input:focus{outline:none;border-color:#0098EA;box-shadow:0 0 0 3px rgba(0,152,234,.14)}
      .pw-wrap input{padding-right:44px}
      .pw-toggle{position:absolute;right:8px;top:50%;transform:translateY(-50%);background:transparent;border:none;color:#4B5D73;cursor:pointer;padding:6px;border-radius:8px;display:grid;place-items:center}
      .pw-toggle:hover{color:#071426;background:#EEF6FC}
      table{width:100%;border-collapse:collapse;font-size:.85rem}
      th{font-size:.72rem;text-transform:uppercase;color:#4B5D73;font-family:'IBM Plex Mono',monospace}
      th,td{padding:11px;border-bottom:1px solid #D4E2EE;text-align:left}
      .tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
      .top{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid #D4E2EE;flex-wrap:wrap;gap:10px}
      .er{background:#FEE2E2;border:1px solid #DC2626;color:#991B1B;padding:10px;border-radius:10px;margin-bottom:12px;font-size:.84rem}
      .tbl-scroll{overflow-x:auto}
    </style>
  </head>
  <body>
    <div class="w" id="app">Loading...</div>
    <script>
      const app = document.getElementById('app');
      let tab = 'summary', err = '';
      async function api(p, o = {}) {
        const tk = localStorage.getItem('dt_tk');
        const r = await fetch('/api/v1' + p, {
          ...o,
          headers: { 'Content-Type': 'application/json', ...(tk ? { Authorization: 'Bearer ' + tk } : {}), ...(o.headers || {}) },
        });
        const j = await r.json();
        if (!r.ok || !j.success) throw new Error(j.error?.message || 'Failed');
        return j.data;
      }
      const eyeOpen = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>';
      const eyeOff = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>';
      function login() {
        app.innerHTML =
          '<main class="c neo" style="max-width:420px;margin:72px auto;padding:28px">' +
            '<div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">' +
              '<span style="width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,#2AABEE,#0088CC);color:#fff;display:grid;place-items:center">' +
                '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 20.4L4.6 7.5C4.05 6.65 4.74 5.5 5.83 5.5H18.17C19.26 5.5 19.95 6.65 19.4 7.6L12 20.4Z" stroke="#fff" stroke-width="2.1" stroke-linejoin="round"/><path d="M12 5.5V20.4" stroke="#fff" stroke-width="1.9" stroke-linecap="round"/></svg>' +
              '</span>' +
              '<h1>Dtonpay Admin</h1>' +
            '</div>' +
            '<p style="font-size:.84rem;color:#4B5D73;margin-bottom:18px">Protected campaign management console</p>' +
            (err ? '<div class="er" role="alert">' + err + '</div>' : '') +
            '<form id="lf">' +
              '<div class="fg">' +
                '<label class="fl" for="admin-email">Admin email</label>' +
                '<input id="admin-email" name="email" type="email" autocomplete="username" placeholder="you@example.com" required />' +
              '</div>' +
              '<div class="fg">' +
                '<label class="fl" for="admin-password">Password</label>' +
                '<div class="pw-wrap">' +
                  '<input id="admin-password" name="password" type="password" autocomplete="current-password" placeholder="Enter your password" required />' +
                  '<button type="button" id="pwToggle" class="pw-toggle" aria-label="Toggle password visibility" aria-pressed="false">' + eyeOpen + '</button>' +
                '</div>' +
              '</div>' +
              '<button class="b" style="width:100%;justify-content:center;padding:12px;margin-top:6px" type="submit">Sign In →</button>' +
            '</form>' +
            '<p style="margin-top:16px;font-size:.8rem"><a href="/" style="color:#0077C2;font-weight:600;text-decoration:none">← Back to Dtonpay</a></p>' +
          '</main>';
        const pwInput = document.getElementById('admin-password');
        const pwToggle = document.getElementById('pwToggle');
        pwToggle.onclick = () => {
          const showing = pwInput.type === 'text';
          pwInput.type = showing ? 'password' : 'text';
          pwToggle.setAttribute('aria-pressed', String(!showing));
          pwToggle.innerHTML = showing ? eyeOpen : eyeOff;
        };
        document.getElementById('lf').onsubmit = async (e) => {
          e.preventDefault();
          err = '';
          try {
            const d = await api('/auth/login', {
              method: 'POST',
              body: JSON.stringify({ email: e.target.email.value, password: e.target.password.value }),
            });
            localStorage.setItem('dt_tk', d.token);
            load();
          } catch (x) {
            err = x.message;
            login();
          }
        };
      }
      async function load() {
        try {
          const { admin } = await api('/auth/me');
          let body = '';
          if (tab === 'summary') {
            const d = await api('/admin/summary');
            const m = d.metrics;
            body =
              '<div class="g">' +
              [['Users', m.totalUsers], ['Qualified Refs', m.qualifiedReferrals], ['Credited', m.totalRewardsCreditedTon + ' TON'], ['Pending WD', m.pendingWithdrawals], ['Approved WD', m.approvedWithdrawals], ['Paid WD', m.paidWithdrawals], ['Active Tasks', m.activeTasks], ['Contest', m.contestStatus]]
                .map((x) => '<div class="c"><div style="font-size:.72rem;color:#4B5D73;font-family:IBM Plex Mono,monospace;text-transform:uppercase">' + x[0] + '</div><div style="font-family:Space Grotesk,sans-serif;font-size:1.4rem;font-weight:800;margin-top:4px">' + x[1] + '</div></div>')
                .join('') +
              '</div><div class="c" style="background:#E6F5FE;border-color:#0098EA;font-size:.86rem"><strong>Transparency:</strong> Display pool ' + d.campaign.displayRewardPoolTon + ' TON (Verified: ' + d.campaign.isPoolFundingVerified + '). All payouts require manual admin processing.</div>';
          } else if (tab === 'tasks') {
            const d = await api('/admin/tasks');
            body = '<div class="c tbl-scroll"><table><tr><th>Title</th><th>Type</th><th>Verification</th><th>Reward</th></tr>' + d.items.map((t) => '<tr><td><strong>' + t.title + '</strong></td><td>' + t.type + '</td><td>' + t.verificationMethod + '</td><td>' + t.rewardTon + ' TON</td></tr>').join('') + '</table></div>';
          } else if (tab === 'users') {
            const d = await api('/admin/users');
            body = '<div class="c tbl-scroll"><table><tr><th>User</th><th>Telegram ID</th><th>Available</th><th>Status</th></tr>' + (d.items.length ? d.items.map((u) => '<tr><td>' + (u.username ? '@' + u.username : u.firstName || u.referralCode) + '</td><td>' + u.telegramId + '</td><td>' + u.balance.availableTon + ' TON</td><td>' + u.status + '</td></tr>').join('') : '<tr><td colspan="4">No users yet.</td></tr>') + '</table></div>';
          } else if (tab === 'withdrawals') {
            const d = await api('/admin/withdrawals');
            body = '<div class="c tbl-scroll"><table><tr><th>User</th><th>Amount</th><th>Wallet</th><th>Status</th></tr>' + (d.items.length ? d.items.map((w) => '<tr><td>' + (w.user.username ? '@' + w.user.username : w.user.telegramId) + '</td><td>' + w.amountTon + ' TON</td><td style="font-family:monospace">' + w.walletAddress + '</td><td>' + w.status + '</td></tr>').join('') : '<tr><td colspan="4">No withdrawals yet.</td></tr>') + '</table></div>';
          } else if (tab === 'settings') {
            const d = await api('/admin/settings');
            body = '<div class="c"><pre style="font-size:.78rem;overflow:auto;font-family:IBM Plex Mono,monospace">' + JSON.stringify(d.settings, null, 2) + '</pre></div>';
          }
          app.innerHTML =
            '<div class="top"><div><h1>Dtonpay Admin</h1><span style="font-size:.8rem;color:#4B5D73;font-family:IBM Plex Mono,monospace">' + admin.email + ' • ' + admin.role + '</span></div><div style="display:flex;gap:8px"><a class="b bs" href="/">Landing</a><button class="b bd" id="lo">Logout</button></div></div>' +
            '<div class="tabs">' + ['summary', 'users', 'tasks', 'withdrawals', 'settings'].map((t) => '<button class="b ' + (tab === t ? '' : 'bs') + '" data-t="' + t + '">' + t.toUpperCase() + '</button>').join('') + '</div>' + body;
          document.getElementById('lo').onclick = async () => {
            await api('/auth/logout', { method: 'POST' }).catch(() => {});
            localStorage.removeItem('dt_tk');
            login();
          };
          app.querySelectorAll('[data-t]').forEach((b) => (b.onclick = () => { tab = b.dataset.t; load(); }));
        } catch {
          login();
        }
      }
      load();
    </script>
  </body>
</html>`;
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
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=60' },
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
          { headers: { 'Content-Type': 'text/html; charset=utf-8' } },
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
          { headers: { 'Content-Type': 'text/html; charset=utf-8' } },
        );
      }

      if (method === 'GET' && path === '/admin') {
        return new Response(renderAdminHtml(), {
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' },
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
        return ok({
          campaign: formatSettings(s),
          activeTasks: Number(tc?.c ?? 0),
          totalUsers: Number(uc?.c ?? 0),
          qualifiedReferrals: Number(qc?.c ?? 0),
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
          const items = await Promise.all(
            (results || []).map(async (u) => ({
              id: u.id,
              telegramId: u.telegram_id,
              username: u.username,
              firstName: u.first_name,
              referralCode: u.referral_code,
              status: u.status,
              createdAt: u.created_at,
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
              user: { username: w.username, firstName: w.first_name, telegramId: w.telegram_id },
            })),
          });
        }

        const wdMatch = path.match(/^\/api\/v1\/admin\/withdrawals\/([^/]+)\/(approve|reject|mark-paid)$/);
        if (method === 'POST' && wdMatch) {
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

        return fail('NOT_FOUND', 'Admin endpoint not found.', 404);
      }

      return fail('NOT_FOUND', 'Endpoint not found.', 404);
    } catch (err) {
      return fail('INTERNAL_ERROR', err?.message || 'Unexpected error.', 500);
    }
  },
};
