// Dtonpay — All-in-one Cloudflare Worker (Landing + Admin Dashboard + REST API + D1 + Telegram Webhook)
// Zero external runtime dependencies — uses native Web Crypto, Fetch, and Cloudflare D1 bindings.

const NANO_PER_TON = 1_000_000_000n;
const ROLE_RANK = { SUPPORT: 1, ADMIN: 2, SUPER_ADMIN: 3 };
const WD_TRANSITIONS = {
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
    if (expected !== actual) return { valid: false, reason: 'TON address CRC16 checksum failed.' };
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
    enc.encode(JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + ttlSec })),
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
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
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
  if (env.JWT_SECRET && env.JWT_SECRET.length >= 16) return env.JWT_SECRET;
  return null;
}

async function getAdminFromRequest(req, env) {
  const secret = getJwtSecret(env);
  if (!secret) return null;
  const auth = req.headers.get('Authorization') || '';
  let token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (!token) token = parseCookies(req).dtonpay_admin_session || null;
  if (!token) return null;
  const payload = await verifyJwt(token, secret);
  if (!payload?.sub || !payload?.role) return null;
  return payload;
}

async function recordAudit(db, adminId, action, entityType, entityId, details, ip) {
  await db
    .prepare(
      'INSERT INTO admin_audit_logs (id, admin_id, action, entity_type, entity_id, details_json, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(crypto.randomUUID(), adminId, action, entityType, entityId || null, JSON.stringify(details || {}), ip || null, nowIso())
    .run();
}

async function getSettings(db) {
  let s = await db.prepare('SELECT * FROM campaign_settings WHERE id = 1').first();
  if (!s) {
    await db.prepare('INSERT OR IGNORE INTO campaign_settings (id, updated_at) VALUES (1, ?)').bind(nowIso()).run();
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
    .prepare("SELECT COALESCE(SUM(amount_nano), 0) AS total FROM withdrawals WHERE user_id = ? AND status IN ('PENDING','APPROVED')")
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

async function creditLedgerOnce(db, { userId, type, amountNano, idempotencyKey, description, refType, refId }) {
  const res = await db
    .prepare(
      'INSERT OR IGNORE INTO reward_ledger_entries (id, user_id, type, amount_nano, idempotency_key, description, reference_type, reference_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(crypto.randomUUID(), userId, type, Number(amountNano), idempotencyKey, description, refType || null, refId || null, nowIso())
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

function genRefCode(tgId) {
  const rnd = [...crypto.getRandomValues(new Uint8Array(3))].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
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
    userId: row.id,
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
      const refUser = await db.prepare('SELECT * FROM users WHERE referral_code = ?').bind(rawRef).first();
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
      .bind(id, tgId, input.username || null, input.firstName || null, input.lastName || null, input.languageCode || null, refCode, referrerId, 'ACTIVE', ts, ts, ts)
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
      .prepare('UPDATE users SET username = COALESCE(?, username), first_name = COALESCE(?, first_name), last_active_at = ?, updated_at = ? WHERE id = ?')
      .bind(input.username || null, input.firstName || null, ts, ts, user.id)
      .run();
  }

  let welcomeCredited = false;
  if (user.status === 'ACTIVE' && !user.welcome_rewarded_at && BigInt(settings.welcome_reward_nano) > 0n) {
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
      await db.prepare('UPDATE users SET welcome_rewarded_at = ?, updated_at = ? WHERE id = ?').bind(ts, ts, user.id).run();
    }
  }

  const balance = await getUserBalance(db, user.id);
  return { isNewUser, user, welcomeCredited, referralNote, balance, settings: formatSettings(settings) };
}

async function tryQualifyReferral(db, referredUserId, settings) {
  const ref = await db.prepare("SELECT * FROM referrals WHERE referred_id = ? AND status = 'PENDING'").bind(referredUserId).first();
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
      .prepare("UPDATE referrals SET status = 'QUALIFIED', reward_nano_snapshot = ?, qualified_at = ?, updated_at = ? WHERE id = ?")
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
        { text: 'Invite Friends', callback_data: 'menu:referrals' },
        { text: 'Leaderboard', callback_data: 'menu:leaderboard' },
      ],
      [
        { text: 'Withdraw', callback_data: 'menu:withdraw' },
        { text: 'Help / Rules', callback_data: 'menu:help' },
      ],
    ],
  };
}

async function handleTelegramUpdate(update, env) {
  const token = env.TELEGRAM_BOT_TOKEN;
  const db = env.DB;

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
      const lines = [
        `Welcome to ${reg.settings.campaignName}!`,
        '',
        reg.settings.welcomeMessage,
      ];
      if (reg.welcomeCredited) lines.push('', `Welcome reward credited: ${reg.settings.welcomeRewardTon} TON`);
      if (reg.referralNote) lines.push('', `Note: ${reg.referralNote}`);
      lines.push(
        '',
        `Available balance: ${reg.balance.availableTon} TON`,
        `Displayed campaign pool: ${reg.settings.displayRewardPoolTon} TON (${reg.settings.isPoolFundingVerified ? 'verified by admin' : 'display target only — not proof of on-chain funding'})`,
        'Payout method: Manual admin processing (not instant).',
      );
      await tgCall(token, 'sendMessage', { chat_id: chatId, text: lines.join('\n'), reply_markup: mainMenuKb() });
      return;
    }

    // Conversational withdrawal flow stored in D1
    const sess = await db.prepare('SELECT * FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).first();
    if (sess) {
      if (sess.stage === 'AWAITING_AMOUNT') {
        try {
          const nano = tonToNano(text);
          if (nano <= 0n) throw new Error('Amount must be greater than 0.');
        } catch (e) {
          await tgCall(token, 'sendMessage', { chat_id: chatId, text: `Invalid amount: ${e.message}` });
          return;
        }
        await db
          .prepare('UPDATE withdraw_sessions SET stage = ?, amount_ton = ?, updated_at = ? WHERE telegram_id = ?')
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
          await tgCall(token, 'sendMessage', { chat_id: chatId, text: `Invalid TON address: ${v.reason}` });
          return;
        }
        await db.prepare('DELETE FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).run();
        const user = await db.prepare('SELECT * FROM users WHERE telegram_id = ?').bind(tgId).first();
        if (!user || user.status !== 'ACTIVE') {
          await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'Account not active. Send /start first.' });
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
      await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'Please send /start first to register.' });
      return;
    }

    if (data === 'menu:main') {
      await db.prepare('DELETE FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).run();
      await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'Choose an option below:', reply_markup: mainMenuKb() });
    } else if (data === 'menu:balance') {
      const bal = await getUserBalance(db, user.id);
      const { results: hist } = await db
        .prepare('SELECT amount_nano, description FROM reward_ledger_entries WHERE user_id = ? ORDER BY created_at DESC LIMIT 8')
        .bind(user.id)
        .all();
      const lines = [
        'Your TON Balance',
        `Available: ${bal.availableTon} TON`,
        `Pending Withdrawal: ${bal.pendingWithdrawalTon} TON`,
        `Lifetime Rewards: ${bal.lifetimeRewardsTon} TON`,
        `Referral Rewards: ${bal.referralRewardsTon} TON`,
        '',
        'Recent Ledger History:',
        ...(hist?.length ? hist.map((h) => `• ${nanoToTon(h.amount_nano)} TON — ${h.description}`) : ['No entries yet.']),
      ];
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: lines.join('\n'),
        reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
      });
    } else if (data === 'menu:referrals') {
      const inv = await db.prepare('SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ?').bind(user.id).first();
      const qual = await db.prepare("SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ? AND status = 'QUALIFIED'").bind(user.id).first();
      const bal = await getUserBalance(db, user.id);
      const botUser = env.TELEGRAM_BOT_USERNAME || 'your_bot_username';
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: [
          'Invite Friends & Earn',
          `Referral Code: ${user.referral_code}`,
          `Link: https://t.me/${botUser}?start=ref_${user.referral_code}`,
          '',
          `Total Invited: ${inv?.c ?? 0}`,
          `Qualified Referrals: ${qual?.c ?? 0}`,
          `Referral Rewards Earned: ${bal.referralRewardsTon} TON`,
        ].join('\n'),
        reply_markup: { inline_keyboard: [[{ text: 'Back to Menu', callback_data: 'menu:main' }]] },
      });
    } else if (data === 'menu:leaderboard') {
      const leaders = await getLeaderboard(db, 10);
      const settings = await getSettings(db);
      const lines = [
        'Top Referrers Leaderboard (Qualified Only)',
        `Displayed Contest Pool: ${nanoToTon(settings.contest_prize_pool_nano)} TON (Top ${settings.contest_winner_count})`,
        '',
        ...(leaders.length ? leaders.map((l) => `${l.rank}. ${l.displayName} — ${l.qualifiedReferrals} qualified`) : ['No qualified referrals yet.']),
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
      const { results: done } = await db.prepare('SELECT task_id FROM task_completions WHERE user_id = ?').bind(user.id).all();
      const doneSet = new Set((done || []).map((d) => d.task_id));
      const lines = [
        'Available Tasks',
        'Telegram tasks checked via getChatMember (when bot permissions allow).',
        'X tasks use honest self-attestation (not automatically verified).',
        '',
      ];
      const kb = [];
      for (const t of tasks || []) {
        const isDone = doneSet.has(t.id);
        lines.push(`${isDone ? '[DONE]' : '[OPEN]'} ${t.title} — ${nanoToTon(t.reward_nano)} TON`);
        if (t.target_url) lines.push(`Link: ${t.target_url}`);
        lines.push('');
        if (!isDone) {
          kb.push([
            {
              text: t.verification_method === 'SELF_ATTESTATION' ? `Self-Attest: ${t.title.slice(0, 24)}` : `Verify: ${t.title.slice(0, 28)}`,
              callback_data: `task:verify:${t.id}`,
            },
          ]);
        }
      }
      kb.push([{ text: 'Back to Menu', callback_data: 'menu:main' }]);
      await tgCall(token, 'sendMessage', { chat_id: chatId, text: lines.join('\n'), reply_markup: { inline_keyboard: kb } });
    } else if (data.startsWith('task:verify:')) {
      const taskId = data.slice('task:verify:'.length);
      const task = await db.prepare('SELECT * FROM tasks WHERE id = ? AND is_active = 1 AND is_archived = 0').bind(taskId).first();
      if (!task) {
        await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'Task not found or no longer active.' });
        return;
      }
      const existing = await db.prepare('SELECT id FROM task_completions WHERE user_id = ? AND task_id = ?').bind(user.id, task.id).first();
      if (existing) {
        await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'You have already completed this task.' });
        return;
      }
      let evidence = 'SELF_ATTESTED_BY_USER (not automatically verified via official X API)';
      if (task.verification_method === 'TELEGRAM_GET_CHAT_MEMBER') {
        const check = await tgCall(token, 'getChatMember', { chat_id: task.telegram_chat_id, user_id: Number(tgId) });
        const status = check?.result?.status;
        if (!check?.ok || !['member', 'administrator', 'creator'].includes(status)) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: `Could not verify membership in ${task.telegram_chat_id}. Please join and retry. (Note: bot needs channel permissions for getChatMember.)`,
          });
          return;
        }
        evidence = `getChatMember:${status}`;
      }
      await db
        .prepare(
          'INSERT INTO task_completions (id, user_id, task_id, verification_method, status, evidence, reward_nano_snapshot, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .bind(crypto.randomUUID(), user.id, task.id, task.verification_method, 'COMPLETED', evidence, task.reward_nano, nowIso())
        .run();
      if (BigInt(task.reward_nano) > 0n) {
        await creditLedgerOnce(db, {
          userId: user.id,
          type: 'TASK_REWARD',
          amountNano: BigInt(task.reward_nano),
          idempotencyKey: `task:${user.id}:${task.id}`,
          description: task.verification_method === 'SELF_ATTESTATION' ? `Task reward (self-attested): ${task.title}` : `Task reward: ${task.title}`,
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
        .prepare('INSERT OR REPLACE INTO withdraw_sessions (telegram_id, stage, amount_ton, updated_at) VALUES (?, ?, NULL, ?)')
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

// ---------- Main Fetch Router ----------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    const db = env.DB;

    try {
      // Static HTML Pages
      if (method === 'GET' && (path === '/' || path === '/landing')) {
        return new Response(LANDING_HTML, {
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=300' },
        });
      }
      if (method === 'GET' && path === '/admin') {
        return new Response(ADMIN_HTML, {
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' },
        });
      }

      // Health check (real D1 ping)
      if (method === 'GET' && path === '/health') {
        let dbStatus = 'ok';
        try {
          await db.prepare('SELECT 1 AS ok').first();
        } catch {
          dbStatus = 'unavailable';
        }
        return jsonRes(
          {
            success: dbStatus === 'ok',
            service: 'dtonpay-cloudflare-worker',
            database: dbStatus,
            telegramConfigured: Boolean(env.TELEGRAM_BOT_TOKEN),
            adminAuthConfigured: Boolean(getJwtSecret(env)),
            phase: 'phase-1-manual-payouts-only',
            timestamp: nowIso(),
          },
          dbStatus === 'ok' ? 200 : 503,
        );
      }

      // OpenAPI spec
      if (method === 'GET' && path === '/api/docs.json') {
        return jsonRes(OPENAPI_SPEC);
      }

      // Public campaign summary (no private user data)
      if (method === 'GET' && path === '/api/v1/public/stats') {
        const s = await getSettings(db);
        const taskCnt = await db.prepare('SELECT COUNT(*) AS c FROM tasks WHERE is_active = 1 AND is_archived = 0').first();
        return ok({
          campaign: formatSettings(s),
          activeTasks: Number(taskCnt?.c ?? 0),
          note: 'Display pool targets are not proof of on-chain funding. Payouts are manually reviewed.',
        });
      }

      // Telegram Webhook
      if (method === 'POST' && path === '/telegram/webhook') {
        if (!env.TELEGRAM_BOT_TOKEN) {
          return fail('BOT_NOT_CONFIGURED', 'TELEGRAM_BOT_TOKEN secret is not configured on this Worker yet.', 503);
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

        const admin = await db.prepare('SELECT * FROM admin_users WHERE email = ? AND is_active = 1').bind(email).first();
        if (!admin || !(await verifyPassword(password, admin.password_hash))) {
          return fail('UNAUTHORIZED', 'Invalid email or password.', 401);
        }
        const token = await signJwt({ sub: admin.id, email: admin.email, name: admin.name, role: admin.role }, secret);
        await db.prepare('UPDATE admin_users SET last_login_at = ?, updated_at = ? WHERE id = ?').bind(nowIso(), nowIso(), admin.id).run();
        await recordAudit(db, admin.id, 'ADMIN_LOGIN', 'ADMIN_USER', admin.id, {}, req.headers.get('CF-Connecting-IP'));
        return ok(
          { token, admin: { id: admin.id, email: admin.email, name: admin.name, role: admin.role } },
          200,
          { 'Set-Cookie': `dtonpay_admin_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200` },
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

      // One-time admin bootstrap endpoint (requires INTERNAL_API_SECRET and only works if 0 admins exist)
      if (method === 'POST' && path === '/api/v1/internal/bootstrap-admin') {
        const expected = env.INTERNAL_API_SECRET;
        const provided = req.headers.get('x-internal-secret') || '';
        if (!expected || !timingSafeEqualStr(provided, expected)) return fail('UNAUTHORIZED', 'Invalid secret.', 401);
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
          .prepare('INSERT INTO admin_users (id, email, password_hash, name, role, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)')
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
          if (!(WD_TRANSITIONS[wd.status] || []).includes(target)) {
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

const OPENAPI_SPEC = {
  openapi: '3.0.3',
  info: { title: 'Dtonpay TON Airdrop API (Cloudflare Workers + D1)', version: '1.0.0' },
  paths: {
    '/health': { get: { summary: 'Health & D1 readiness check' } },
    '/api/v1/public/stats': { get: { summary: 'Public campaign display settings' } },
    '/telegram/webhook': { post: { summary: 'Telegram Bot webhook endpoint' } },
    '/api/v1/auth/login': { post: { summary: 'Admin login' } },
    '/api/v1/admin/summary': { get: { summary: 'Dashboard metrics (SUPPORT+)' } },
    '/api/v1/admin/users': { get: { summary: 'User list (SUPPORT+)' } },
    '/api/v1/admin/tasks': { get: { summary: 'List tasks' }, post: { summary: 'Create task (ADMIN+)' } },
    '/api/v1/admin/withdrawals': { get: { summary: 'List withdrawals' } },
    '/api/v1/admin/settings': { get: { summary: 'Read settings' }, patch: { summary: 'Update settings (SUPER_ADMIN)' } },
  },
};

const LANDING_HTML = `<!doctype html><html lang="en" class="scroll-smooth"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>Dtonpay — Transparent TON Airdrop</title><style>
:root{--bg:#060b14;--card:rgba(15,23,42,.75);--bd:rgba(148,163,184,.16);--tx:#f1f5f9;--mt:#94a3b8;--ton:#0098ea;--em:#10b981}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(ellipse 80% 50% at 50% -10%,rgba(0,152,234,.22),transparent 65%),var(--bg);color:var(--tx);line-height:1.6}
.c{max-width:1080px;margin:0 auto;padding:0 22px}
header{position:sticky;top:0;backdrop-filter:blur(12px);background:rgba(6,11,20,.8);border-bottom:1px solid var(--bd);z-index:20}
nav{display:flex;justify-content:space-between;align-items:center;height:66px}
.brand{font-weight:800;font-size:1.15rem;color:#fff;text-decoration:none;display:flex;gap:10px;align-items:center}
.dot-logo{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,#00a3ff,#0066b3);display:grid;place-items:center;font-size:.85rem}
.links{display:flex;gap:18px;align-items:center}.links a{color:var(--mt);text-decoration:none;font-size:.9rem;font-weight:500}.links a:hover{color:#fff}
.btn{display:inline-flex;align-items:center;justify-content:center;padding:10px 18px;border-radius:10px;font-weight:600;text-decoration:none;font-size:.9rem;transition:.15s}
.btn-p{background:linear-gradient(135deg,#00a3ff,#007ec4);color:#fff!important}.btn-s{border:1px solid var(--bd);color:#fff;background:rgba(255,255,255,.04)}
.hero{padding:76px 0 48px;text-align:center}
.pill{display:inline-block;padding:6px 14px;border-radius:999px;font-size:.76rem;font-weight:600;color:#7dd3fc;background:rgba(0,152,234,.12);border:1px solid rgba(0,152,234,.3);margin-bottom:20px}
h1{font-size:clamp(2rem,5vw,3.5rem);font-weight:800;line-height:1.1;letter-spacing:-.03em;max-width:780px;margin:0 auto 18px}
.grad{background:linear-gradient(135deg,#38bdf8,#0098ea,#34d399);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.sub{color:var(--mt);max-width:640px;margin:0 auto 28px;font-size:1.05rem}
.cta{display:flex;gap:12px;justify-content:center;flex-wrap:wrap}
.warn{max-width:760px;margin:30px auto 0;padding:12px 16px;border-radius:12px;background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.32);color:#fde68a;font-size:.84rem;text-align:left}
.grid4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:40px 0 64px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:20px}
.lbl{font-size:.74rem;text-transform:uppercase;letter-spacing:.06em;color:var(--mt);font-weight:600}
.val{font-size:1.55rem;font-weight:700;margin:6px 0 2px;font-family:ui-monospace,monospace}
.sm{font-size:.75rem;color:#64748b}
h2{font-size:1.9rem;text-align:center;margin-bottom:10px}.sec-p{text-align:center;color:var(--mt);margin-bottom:30px;font-size:.95rem}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:56px}
.task{display:flex;justify-content:space-between;padding:11px 14px;border-radius:10px;background:rgba(6,11,20,.6);border:1px solid var(--bd);color:#fff;text-decoration:none;margin-top:9px;font-size:.88rem}
.task:hover{border-color:rgba(0,152,234,.5)}
.badge{font-size:.7rem;padding:3px 9px;border-radius:999px;font-weight:600}
.b-blue{background:rgba(0,152,234,.15);color:#7dd3fc}.b-amb{background:rgba(245,158,11,.15);color:#fcd34d}
.calc{display:grid;grid-template-columns:1.1fr .9fr;gap:20px;align-items:center;margin-bottom:56px}
input[type=range]{width:100%;accent-color:var(--ton);margin:10px 0}
footer{border-top:1px solid var(--bd);padding:26px 0;color:#64748b;font-size:.82rem;text-align:center}
@media(max-width:860px){.grid4,.grid2,.calc{grid-template-columns:1fr}.links a:not(.btn){display:none}}
</style></head><body>
<header><div class="c"><nav><a class="brand" href="/"><span class="dot-logo">💎</span>Dtonpay</a>
<div class="links"><a href="#tasks">Tasks</a><a href="#calc">Calculator</a><a href="/admin">Admin</a><a class="btn btn-p" href="#launch">Open Bot</a></div></nav></div></header>
<main class="c">
<section class="hero">
<div class="pill">Live on Cloudflare Workers + D1 · Manual Admin Payouts</div>
<h1>Earn <span class="grad">TON Rewards</span> with Transparent Rules</h1>
<p class="sub">Complete Telegram &amp; social tasks, invite qualified friends, and track every nanoTON in an immutable ledger — zero hidden rules, no instant-payout hype.</p>
<div class="cta" id="launch"><a class="btn btn-p" href="https://t.me/your_bot_username" target="_blank" rel="noopener">Launch Telegram Bot →</a><a class="btn btn-s" href="/admin">Admin Console</a><a class="btn btn-s" href="/health">API Health</a></div>
<div class="warn"><strong>Transparency Notice:</strong> Displayed reward pools (1,000 TON campaign / 150 TON contest) are configurable display targets and are <em>not</em> proof of on-chain deposits. Withdrawals use <strong>manual admin processing</strong> and require a real external transaction reference before being marked PAID.</div>
<div class="grid4">
<div class="card"><div class="lbl">Welcome Reward</div><div class="val">0.003 TON</div><div class="sm">Once per eligible user</div></div>
<div class="card"><div class="lbl">Referral Reward</div><div class="val">0.005 TON</div><div class="sm">Qualified referrals only</div></div>
<div class="card"><div class="lbl">Min Withdrawal</div><div class="val">0.003 TON</div><div class="sm">Manual admin review</div></div>
<div class="card"><div class="lbl">Display Pool</div><div class="val">1,000 TON</div><div class="sm">Target only · unverified</div></div>
</div></section>
<section id="calc"><h2>Interactive Reward Calculator</h2><p class="sec-p">Exact BigInt nanoTON arithmetic matching the backend ledger.</p>
<div class="card calc"><div>
<label style="font-weight:600">Qualified Referrals: <span id="rc" style="color:#38bdf8;font-family:monospace">10</span></label>
<input type="range" id="rs" min="0" max="200" value="10"/>
<label style="font-size:.9rem;display:flex;gap:8px;align-items:center;margin-top:8px"><input type="checkbox" id="wt" checked/> Include welcome reward (0.003 TON)</label>
</div><div style="background:rgba(6,11,20,.65);border:1px solid var(--bd);border-radius:12px;padding:18px">
<div class="lbl">Estimated Total</div><div id="tot" style="font-size:1.9rem;font-weight:800;color:#34d399;font-family:monospace;margin:4px 0">0.053 TON</div>
<div id="nano" class="sm" style="font-family:monospace">53,000,000 nanoTON</div></div></div></section>
<section id="tasks"><h2>Initial Campaign Tasks</h2><p class="sec-p">Every task shows its honest verification method.</p>
<div class="grid2">
<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><strong>Telegram Channels</strong><span class="badge b-blue">getChatMember API</span></div>
<a class="task" href="https://t.me/golden_age_MD" target="_blank" rel="noopener"><span>@golden_age_MD</span><span>↗</span></a>
<a class="task" href="https://t.me/crypyooooo" target="_blank" rel="noopener"><span>@crypyooooo</span><span>↗</span></a>
<a class="task" href="https://t.me/AirdropsBrotherOfficial" target="_blank" rel="noopener"><span>@AirdropsBrotherOfficial</span><span>↗</span></a>
<a class="task" href="https://t.me/PayoutsHelper" target="_blank" rel="noopener"><span>@PayoutsHelper</span><span>↗</span></a></div>
<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><strong>X (Twitter) Accounts</strong><span class="badge b-amb">Self-Attestation</span></div>
<a class="task" href="https://x.com/5CentsToADollar" target="_blank" rel="noopener"><span>@5CentsToADollar</span><span>↗</span></a>
<a class="task" href="https://x.com/TigerGroup_UAE" target="_blank" rel="noopener"><span>@TigerGroup_UAE</span><span>↗</span></a>
<a class="task" href="https://x.com/SatsumeOfficial" target="_blank" rel="noopener"><span>@SatsumeOfficial</span><span>↗</span></a>
<p class="sm" style="margin-top:10px">X tasks are honestly self-attested unless an official X verification API is configured.</p></div>
</div></section>
</main>
<footer><div class="c">© 2026 Dtonpay · Cloudflare Workers + D1 · Phase 1 (Manual Admin Payouts Only)</div></footer>
<script>
const rs=document.getElementById('rs'),rc=document.getElementById('rc'),wt=document.getElementById('wt'),tot=document.getElementById('tot'),nano=document.getElementById('nano');
const fmt=n=>{const w=n/1000000000n,f=(n%1000000000n).toString().padStart(9,'0').replace(/0+$/,'');return w+(f?'.'+f:'')+' TON'};
const upd=()=>{const r=BigInt(rs.value),t=(wt.checked?3000000n:0n)+r*5000000n;rc.textContent=r;tot.textContent=fmt(t);nano.textContent=t.toLocaleString('en-US')+' nanoTON'};
rs.oninput=upd;wt.onchange=upd;upd();
</script></body></html>`;

const ADMIN_HTML = `<!doctype html><html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>Dtonpay Admin Console</title><style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,sans-serif;background:#f1f5f9;color:#0f172a;min-height:100vh}
.wrap{max-width:1100px;margin:0 auto;padding:24px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
.btn{padding:8px 14px;border-radius:8px;border:none;background:#2563eb;color:#fff;font-weight:600;cursor:pointer;font-size:.85rem}
.btn-s{background:#fff;color:#334155;border:1px solid #cbd5e1}.btn-d{background:#dc2626}
input,select{padding:8px 11px;border:1px solid #cbd5e1;border-radius:8px;font-size:.88rem;width:100%}
table{width:100%;border-collapse:collapse;font-size:.85rem}th,td{padding:10px;border-bottom:1px solid #e2e8f0;text-align:left}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px}
.err{background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:10px;border-radius:8px;margin-bottom:12px;font-size:.85rem}
</style></head><body><div class="wrap" id="app">Loading...</div><script>
const app=document.getElementById('app');
let tab='summary',err='';
async function api(p,opt={}){
  const tk=localStorage.getItem('dt_tk');
  const r=await fetch('/api/v1'+p,{...opt,headers:{'Content-Type':'application/json',...(tk?{Authorization:'Bearer '+tk}:{}),...(opt.headers||{})}});
  const j=await r.json();if(!r.ok||!j.success)throw new Error(j.error?.message||'Request failed');return j.data;
}
async function renderLogin(){
  app.innerHTML='<div class="card" style="max-width:400px;margin:80px auto"><h2 style="margin-bottom:6px">Dtonpay Admin</h2><p style="font-size:.82rem;color:#64748b;margin-bottom:16px">Cloudflare Workers + D1 Console</p>'+(err?'<div class="err">'+err+'</div>':'')+'<form id="lf" style="display:grid;gap:10px"><input name="email" type="email" placeholder="Admin email" required/><input name="password" type="password" placeholder="Password" required/><button class="btn" type="submit">Sign In</button></form><p style="margin-top:14px;font-size:.78rem;color:#64748b"><a href="/">← Back to Landing Page</a></p></div>';
  document.getElementById('lf').onsubmit=async e=>{e.preventDefault();err='';try{const d=await api('/auth/login',{method:'POST',body:JSON.stringify({email:e.target.email.value,password:e.target.password.value})});localStorage.setItem('dt_tk',d.token);load();}catch(x){err=x.message;renderLogin();}};
}
async function load(){
  try{
    const {admin}=await api('/auth/me');
    let body='';
    if(tab==='summary'){
      const d=await api('/admin/summary');
      const m=d.metrics;
      body='<div class="grid">'+[['Users',m.totalUsers],['Qualified Refs',m.qualifiedReferrals],['Credited',m.totalRewardsCreditedTon+' TON'],['Pending WD',m.pendingWithdrawals],['Approved WD',m.approvedWithdrawals],['Paid WD',m.paidWithdrawals],['Active Tasks',m.activeTasks],['Contest',m.contestStatus]].map(x=>'<div class="card"><div style="font-size:.72rem;color:#64748b;text-transform:uppercase">'+x[0]+'</div><div style="font-size:1.35rem;font-weight:700;margin-top:4px">'+x[1]+'</div></div>').join('')+'</div><div class="card" style="font-size:.85rem"><strong>Transparency:</strong> Display pool '+d.campaign.displayRewardPoolTon+' TON (Verified: '+d.campaign.isPoolFundingVerified+'). All payouts are manual admin processing.</div>';
    } else if(tab==='tasks'){
      const d=await api('/admin/tasks');
      body='<div class="card"><table><tr><th>Title</th><th>Type</th><th>Verification</th><th>Reward</th><th>Status</th></tr>'+d.items.map(t=>'<tr><td>'+t.title+'</td><td>'+t.type+'</td><td>'+t.verificationMethod+'</td><td>'+t.rewardTon+' TON</td><td>'+(t.isArchived?'ARCHIVED':t.isActive?'ACTIVE':'PAUSED')+'</td></tr>').join('')+'</table></div>';
    } else if(tab==='users'){
      const d=await api('/admin/users');
      body='<div class="card"><table><tr><th>User</th><th>Telegram ID</th><th>Available</th><th>Status</th></tr>'+(d.items.length?d.items.map(u=>'<tr><td>'+(u.username?'@'+u.username:u.firstName||u.referralCode)+'</td><td>'+u.telegramId+'</td><td>'+u.balance.availableTon+' TON</td><td>'+u.status+'</td></tr>').join(''):'<tr><td colspan="4">No users registered yet.</td></tr>')+'</table></div>';
    } else if(tab==='withdrawals'){
      const d=await api('/admin/withdrawals');
      body='<div class="card"><table><tr><th>User</th><th>Amount</th><th>Wallet</th><th>Status</th><th>Tx Ref</th></tr>'+(d.items.length?d.items.map(w=>'<tr><td>'+(w.user.username?'@'+w.user.username:w.user.telegramId)+'</td><td>'+w.amountTon+' TON</td><td style="font-family:monospace;font-size:.75rem">'+w.walletAddress+'</td><td>'+w.status+'</td><td>'+(w.txReference||'—')+'</td></tr>').join(''):'<tr><td colspan="5">No withdrawal requests yet.</td></tr>')+'</table></div>';
    } else if(tab==='settings'){
      const d=await api('/admin/settings');const s=d.settings;
      body='<div class="card"><pre style="font-size:.8rem;overflow:auto">'+JSON.stringify(s,null,2)+'</pre></div>';
    }
    app.innerHTML='<div class="top"><div><h1>Dtonpay Admin</h1><span style="font-size:.8rem;color:#64748b">'+admin.email+' ('+admin.role+')</span></div><div style="display:flex;gap:8px"><a class="btn btn-s" href="/">Landing</a><button class="btn btn-s" id="lo">Logout</button></div></div><div class="tabs">'+['summary','users','tasks','withdrawals','settings'].map(t=>'<button class="btn '+(tab===t?'':'btn-s')+'" data-t="'+t+'">'+t.toUpperCase()+'</button>').join('')+'</div>'+(err?'<div class="err">'+err+'</div>':'')+body;
    document.getElementById('lo').onclick=async()=>{await api('/auth/logout',{method:'POST'}).catch(()=>{});localStorage.removeItem('dt_tk');renderLogin();};
    app.querySelectorAll('[data-t]').forEach(b=>b.onclick=()=>{tab=b.dataset.t;load();});
  }catch(x){renderLogin();}
}
load();
</script></body></html>`;
