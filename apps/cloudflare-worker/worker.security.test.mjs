import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker from './worker.mjs';
import { nanoToUsd, usdToNano, validatePayoutDestination } from './src/crypto.mjs';

const BOT_TOKEN = '123456:TEST_BOT_TOKEN_FOR_UNIT_TESTS_ONLY';
const JWT_32 = 'a'.repeat(32);

function makeInitData(userObj, { botToken = BOT_TOKEN, authDate = Math.floor(Date.now() / 1000), tamper = false } = {}) {
  const params = new URLSearchParams();
  params.set('auth_date', String(authDate));
  params.set('user', JSON.stringify(userObj));
  const dcs = [...params.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');
  const secretKey = crypto.createHmac('sha256', 'WebAppData').update(botToken).digest();
  let hash = crypto.createHmac('sha256', secretKey).update(dcs).digest('hex');
  if (tamper) hash = (hash[0] === '0' ? '1' : '0') + hash.slice(1);
  params.set('hash', hash);
  return params.toString();
}

function createMockDb() {
  const tables = {
    campaign_settings: [
      {
        id: 1,
        campaign_name: 'Dtonpay',
        welcome_reward_nano: 100000000,
        referral_reward_nano: 250000000,
        min_withdrawal_nano: 5000000000,
        display_reward_pool_nano: 10000000000000,
        contest_prize_pool_nano: 1000000000000,
        contest_winner_count: 10,
        require_task_for_referral: 1,
        min_tasks_for_referral: 1,
        welcome_message: 'Welcome',
        rules_message: 'Rules',
        payout_notice_message: 'Manual',
        is_pool_funding_verified: 0,
        funding_verification_note: null,
        updated_at: new Date().toISOString(),
      },
    ],
    users: [],
    admin_users: [],
    tasks: [],
    task_completions: [],
    referrals: [],
    reward_ledger_entries: [],
    withdrawals: [],
    daily_checkins: [],
    ad_views: [],
    user_game_state: [],
    point_redemptions: [],
    game_spins: [],
    flappy_plays: [],
    app_assets: [],
    admin_audit_logs: [],
  };

  function prepare(sql) {
    const q = sql.replace(/\s+/g, ' ').trim();
    let args = [];
    const stmt = {
      bind(...a) {
        args = a;
        return stmt;
      },
      async first() {
        if (q === 'SELECT 1 AS ok') return { ok: 1 };
        if (q.startsWith('SELECT * FROM campaign_settings WHERE id = 1')) return tables.campaign_settings[0] || null;
        if (q.startsWith('SELECT * FROM users WHERE telegram_id = ?'))
          return tables.users.find((u) => u.telegram_id === args[0]) || null;
        if (q.startsWith('SELECT * FROM users WHERE id = ?'))
          return tables.users.find((u) => u.id === args[0]) || null;
        if (q.startsWith('SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ? AND status'))
          return { c: tables.referrals.filter((r) => r.referrer_id === args[0] && r.status === 'QUALIFIED').length };
        if (q.startsWith('SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ?'))
          return { c: tables.referrals.filter((r) => r.referrer_id === args[0]).length };
        if (q.startsWith('SELECT streak FROM daily_checkins WHERE idempotency_key = ?') || q.startsWith('SELECT streak, reward_nano FROM daily_checkins WHERE idempotency_key = ?'))
          return tables.daily_checkins.find((c) => c.idempotency_key === args[0]) || null;
        if (q.startsWith('SELECT check_date, streak FROM daily_checkins WHERE user_id = ?')) {
          const rows = tables.daily_checkins.filter((c) => c.user_id === args[0]).sort((a, b) => b.check_date.localeCompare(a.check_date));
          return rows[0] || null;
        }
        if (q.startsWith('SELECT COUNT(*) AS c FROM ad_views WHERE user_id = ? AND view_date = ?'))
          return { c: tables.ad_views.filter((a) => a.user_id === args[0] && a.view_date === args[1]).length };
        if (q.startsWith('SELECT created_at FROM ad_views WHERE user_id = ?')) {
          const rows = tables.ad_views.filter((a) => a.user_id === args[0]).sort((a, b) => b.created_at.localeCompare(a.created_at));
          return rows[0] || null;
        }
        if (q.startsWith('SELECT COALESCE(SUM(amount_nano), 0) AS total FROM withdrawals')) {
          const total = tables.withdrawals
            .filter((w) => w.user_id === args[0] && (w.status === 'PENDING' || w.status === 'APPROVED'))
            .reduce((s, w) => s + Number(w.amount_nano), 0);
          return { total };
        }
        if (q.startsWith('SELECT * FROM user_game_state WHERE user_id = ?'))
          return tables.user_game_state.find((g) => g.user_id === args[0]) || null;
        if (q.startsWith('SELECT COUNT(*) AS c FROM game_spins WHERE user_id = ? AND spin_date = ?'))
          return { c: tables.game_spins.filter((g) => g.user_id === args[0] && g.spin_date === args[1]).length };
        if (q.startsWith('SELECT COUNT(*) AS c, COALESCE(SUM(reward_pts), 0) AS p FROM flappy_plays')) {
          const rows = tables.flappy_plays.filter((f) => f.user_id === args[0] && f.play_date === args[1]);
          return { c: rows.length, p: rows.reduce((s, r) => s + r.reward_pts, 0) };
        }
        if (q.startsWith('SELECT COALESCE(MAX(score), 0) AS b FROM flappy_plays')) {
          const rows = tables.flappy_plays.filter((f) => f.user_id === args[0]);
          return { b: rows.reduce((m, r) => Math.max(m, r.score), 0) };
        }
        if (q.startsWith('SELECT COUNT(*) AS c FROM point_redemptions WHERE user_id = ? AND redeem_date = ?'))
          return { c: tables.point_redemptions.filter((r) => r.user_id === args[0] && r.redeem_date === args[1]).length };
        if (q.startsWith('SELECT value FROM app_assets WHERE key = ?'))
          return tables.app_assets.find((a) => a.key === args[0]) || null;
        if (q.startsWith('SELECT * FROM admin_users WHERE email = ?'))
          return tables.admin_users.find((a) => a.email === args[0] && a.is_active === 1) || null;
        return null;
      },
      async all() {
        if (q.startsWith('SELECT type, amount_nano FROM reward_ledger_entries WHERE user_id = ?'))
          return { results: tables.reward_ledger_entries.filter((e) => e.user_id === args[0]) };
        if (q.startsWith('SELECT amount_nano, description, created_at FROM reward_ledger_entries WHERE user_id = ?'))
          return { results: tables.reward_ledger_entries.filter((e) => e.user_id === args[0]).slice(-8).reverse() };
        if (q.startsWith('SELECT * FROM tasks WHERE is_active = 1 AND is_archived = 0'))
          return { results: tables.tasks.filter((t) => t.is_active === 1 && t.is_archived === 0) };
        if (q.startsWith('SELECT task_id FROM task_completions WHERE user_id = ?'))
          return { results: tables.task_completions.filter((t) => t.user_id === args[0]) };
        return { results: [] };
      },
      async run() {
        if (q.startsWith('INSERT INTO users (')) {
          tables.users.push({
            id: args[0], telegram_id: args[1], username: args[2], first_name: args[3],
            last_name: args[4], language_code: args[5], referral_code: args[6], referred_by_id: null,
            status: args[7], welcome_rewarded_at: null, last_active_at: args[8], created_at: args[9], updated_at: args[10],
          });
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('INSERT OR IGNORE INTO reward_ledger_entries')) {
          if (tables.reward_ledger_entries.some((e) => e.idempotency_key === args[4])) return { meta: { changes: 0 } };
          tables.reward_ledger_entries.push({
            id: args[0], user_id: args[1], type: args[2], amount_nano: args[3],
            idempotency_key: args[4], description: args[5], reference_type: args[6], reference_id: args[7], created_at: args[8],
          });
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('UPDATE users SET welcome_rewarded_at')) {
          const u = tables.users.find((x) => x.id === args[2]);
          if (u) u.welcome_rewarded_at = args[0];
          return { meta: { changes: u ? 1 : 0 } };
        }
        if (q.startsWith('INSERT OR IGNORE INTO daily_checkins')) {
          if (tables.daily_checkins.some((c) => c.idempotency_key === args[5])) return { meta: { changes: 0 } };
          tables.daily_checkins.push({
            id: args[0], user_id: args[1], check_date: args[2], streak: args[3],
            reward_nano: args[4], idempotency_key: args[5], created_at: args[6],
          });
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('INSERT OR IGNORE INTO user_game_state')) {
          if (tables.user_game_state.some((g) => g.user_id === args[0])) return { meta: { changes: 0 } };
          tables.user_game_state.push({
            user_id: args[0], points: 0, energy: 100, max_energy: 100,
            taps_today: 0, tap_date: args[1], last_energy_at: args[2], updated_at: args[3],
          });
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('UPDATE user_game_state SET points = points + ?')) {
          const [accepted, nextEnergy, nextTaps, td, lastEnergyAt, ts, uid, , , , cap] = args;
          const g = tables.user_game_state.find((x) => x.user_id === uid);
          if (!g) return { meta: { changes: 0 } };
          const curToday = g.tap_date === td ? g.taps_today : 0;
          if (curToday + accepted > cap) return { meta: { changes: 0 } };
          g.points += accepted; g.energy = nextEnergy; g.taps_today = nextTaps; g.tap_date = td; g.last_energy_at = lastEnergyAt; g.updated_at = ts;
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('UPDATE user_game_state SET points = points - ?')) {
          const [cost, ts, uid, minPts] = args;
          const g = tables.user_game_state.find((x) => x.user_id === uid && x.points >= minPts);
          if (!g) return { meta: { changes: 0 } };
          g.points -= cost; g.updated_at = ts;
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('UPDATE user_game_state SET points = ?, updated_at = ? WHERE user_id = ?')) {
          const [pts, ts, uid] = args;
          const g = tables.user_game_state.find((x) => x.user_id === uid);
          if (!g) return { meta: { changes: 0 } };
          g.points = pts; g.updated_at = ts;
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('INSERT OR IGNORE INTO game_spins')) {
          if (tables.game_spins.some((s) => s.idempotency_key === args[5])) return { meta: { changes: 0 } };
          tables.game_spins.push({
            id: args[0], user_id: args[1], spin_date: args[2], reward_pts: args[3],
            source: args[4], idempotency_key: args[5], created_at: args[6],
          });
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('INSERT OR REPLACE INTO app_assets')) {
          const idx = tables.app_assets.findIndex((a) => a.key === args[0]);
          const row = { key: args[0], value: args[1], updated_at: args[2] };
          if (idx >= 0) tables.app_assets[idx] = row; else tables.app_assets.push(row);
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('DELETE FROM app_assets WHERE key = ?')) {
          const before = tables.app_assets.length;
          tables.app_assets = tables.app_assets.filter((a) => a.key !== args[0]);
          return { meta: { changes: before - tables.app_assets.length } };
        }
        if (q.startsWith('INSERT OR IGNORE INTO flappy_plays')) {
          if (tables.flappy_plays.some((f) => f.idempotency_key === args[6])) return { meta: { changes: 0 } };
          tables.flappy_plays.push({
            id: args[0], user_id: args[1], play_date: args[2], score: args[3],
            reward_pts: args[4], source: args[5], idempotency_key: args[6], created_at: args[7],
          });
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('INSERT OR IGNORE INTO point_redemptions')) {
          if (tables.point_redemptions.some((r) => r.idempotency_key === args[5])) return { meta: { changes: 0 } };
          tables.point_redemptions.push({
            id: args[0], user_id: args[1], points_spent: args[2], reward_nano: args[3],
            redeem_date: args[4], idempotency_key: args[5], created_at: args[6],
          });
          return { meta: { changes: 1 } };
        }
        if (q.startsWith('DELETE FROM point_redemptions WHERE id = ?')) {
          tables.point_redemptions = tables.point_redemptions.filter((r) => r.id !== args[0]);
          return { meta: { changes: 1 } };
        }
        return { meta: { changes: 1 } };
      },
    };
    return stmt;
  }

  return { prepare, _tables: tables };
}

function makeEnv(extra = {}) {
  return {
    DB: createMockDb(),
    TELEGRAM_BOT_TOKEN: BOT_TOKEN,
    JWT_SECRET: JWT_32,
    ...extra,
  };
}

function req(path, { method = 'GET', initData, body, ip = '1.2.3.4' } = {}) {
  const headers = { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip };
  if (initData) headers['X-Telegram-Init-Data'] = initData;
  return new Request(`https://dtonpay.test${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
}

test('rejects missing, tampered, and expired Telegram initData with 401', async () => {
  const env = makeEnv();
  const user = { id: 1001, username: 'alice', first_name: 'Alice' };

  const rMissing = await worker.fetch(req('/api/v1/tma/me'), env);
  assert.equal(rMissing.status, 401);

  const rTamper = await worker.fetch(req('/api/v1/tma/me', { initData: makeInitData(user, { tamper: true }) }), env);
  assert.equal(rTamper.status, 401);

  const oldDate = Math.floor(Date.now() / 1000) - 90000;
  const rExpired = await worker.fetch(req('/api/v1/tma/me', { initData: makeInitData(user, { authDate: oldDate }) }), env);
  assert.equal(rExpired.status, 401);

  const rValid = await worker.fetch(req('/api/v1/tma/me', { initData: makeInitData(user) }), env);
  assert.equal(rValid.status, 200);
});

test('prevents replayed daily check-in and spin claims', async () => {
  const env = makeEnv();
  const initData = makeInitData({ id: 2002, username: 'bob', first_name: 'Bob' });

  const c1 = await worker.fetch(req('/api/v1/tma/checkin', { method: 'POST', initData }), env);
  assert.equal(c1.status, 200);
  const c2 = await worker.fetch(req('/api/v1/tma/checkin', { method: 'POST', initData }), env);
  assert.equal(c2.status, 409);

  const s1 = await worker.fetch(req('/api/v1/tma/game/spin', { method: 'POST', initData }), env);
  assert.equal(s1.status, 200);
  const s2 = await worker.fetch(req('/api/v1/tma/game/spin', { method: 'POST', initData }), env);
  assert.equal(s2.status, 409);
});

test('enforces Flappy server runId and rejects spoofed instant high scores', async () => {
  const env = makeEnv();
  const initData = makeInitData({ id: 3003, username: 'carol', first_name: 'Carol' });

  // Missing runId -> 400
  const rNoRun = await worker.fetch(req('/api/v1/tma/game/flappy-finish', {
    method: 'POST', initData, body: { score: 20 },
  }), env);
  assert.equal(rNoRun.status, 400);

  // Start real run, then immediately spoof score 20 -> 400 (implausible elapsed time)
  const rStart = await worker.fetch(req('/api/v1/tma/game/flappy-start', { method: 'POST', initData }), env);
  assert.equal(rStart.status, 200);
  const { data: { runId } } = await rStart.json();

  const rSpoof = await worker.fetch(req('/api/v1/tma/game/flappy-finish', {
    method: 'POST', initData, body: { score: 20, runId },
  }), env);
  assert.equal(rSpoof.status, 400);

  // Valid runId with score 0 succeeds once, replay rejected with 409
  const rOk = await worker.fetch(req('/api/v1/tma/game/flappy-finish', {
    method: 'POST', initData, body: { score: 0, runId },
  }), env);
  assert.equal(rOk.status, 200);
  const rReplay = await worker.fetch(req('/api/v1/tma/game/flappy-finish', {
    method: 'POST', initData, body: { score: 0, runId },
  }), env);
  assert.equal(rReplay.status, 409);
});

test('rejects over-cap redeem, invalid units, and unconfigured ad rewards', async () => {
  const env = makeEnv();
  const initData = makeInitData({ id: 4004, username: 'dave', first_name: 'Dave' });

  const rBadUnits = await worker.fetch(req('/api/v1/tma/game/redeem', {
    method: 'POST', initData, body: { units: 99 },
  }), env);
  assert.equal(rBadUnits.status, 400);

  const rNoPts = await worker.fetch(req('/api/v1/tma/game/redeem', {
    method: 'POST', initData, body: { units: 1 },
  }), env);
  assert.equal(rNoPts.status, 409);

  const rAdUnconf = await worker.fetch(req('/api/v1/tma/ad-reward', {
    method: 'POST', initData, body: { provider: 'adsgram' },
  }), env);
  assert.equal(rAdUnconf.status, 503);
});

test('enforces JWT_SECRET >= 32 chars, HSTS/CSP headers, and 429 rate limiting', async () => {
  // Weak JWT_SECRET (20 chars) must fail with 503 AUTH_NOT_CONFIGURED
  const weakEnv = makeEnv({ JWT_SECRET: 'short_secret_20chars' });
  const rWeak = await worker.fetch(req('/api/v1/auth/login', {
    method: 'POST', ip: '9.9.9.1', body: { email: 'a@b.com', password: 'password1234' },
  }), weakEnv);
  assert.equal(rWeak.status, 503);
  assert.equal(rWeak.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(rWeak.headers.get('x-frame-options'), 'DENY');
  assert.match(rWeak.headers.get('strict-transport-security') || '', /max-age=31536000/);
  assert.ok(rWeak.headers.get('content-security-policy'));

  // Landing HTML security headers
  const env = makeEnv();
  const rHome = await worker.fetch(req('/', { ip: '9.9.9.2' }), env);
  assert.equal(rHome.status, 200);
  assert.equal(rHome.headers.get('x-frame-options'), 'DENY');
  assert.match(rHome.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);

  // /app allows Telegram framing via CSP frame-ancestors
  env.DB._tables.app_assets.push({ key: 'tma_html_v1', value: '<html><body>ok</body></html>', updated_at: new Date().toISOString() });
  const rApp = await worker.fetch(req('/app', { ip: '9.9.9.3' }), env);
  assert.equal(rApp.status, 200);
  assert.equal(rApp.headers.get('x-frame-options'), null);
  assert.match(rApp.headers.get('content-security-policy') || '', /web\.telegram\.org/);

  // Rate limit /api/v1/auth/login (limit 10 / 60s per IP) -> 11th request returns 429
  let lastStatus = 0;
  let retryAfter = null;
  for (let i = 0; i < 11; i++) {
    const r = await worker.fetch(req('/api/v1/auth/login', {
      method: 'POST', ip: '8.8.8.8', body: { email: 'x@y.com', password: 'wrongpassword' },
    }), env);
    lastStatus = r.status;
    retryAfter = r.headers.get('retry-after');
  }
  assert.equal(lastStatus, 429);
  assert.ok(Number(retryAfter) >= 1);
});

test('formats USD amounts and validates PayPal payout emails', () => {
  assert.equal(nanoToUsd(5000000000n), '5.00');
  assert.equal(nanoToUsd(10000000n), '0.01');
  assert.equal(nanoToUsd(125000000n), '0.125');
  assert.equal(nanoToUsd(-250000000n), '-0.25');
  assert.equal(usdToNano('5'), 5000000000n);
  assert.equal(usdToNano('0.01'), 10000000n);
  assert.equal(validatePayoutDestination('Pay@Example.com').normalized, 'pay@example.com');
  assert.equal(validatePayoutDestination('not-an-email').valid, false);
  assert.equal(validatePayoutDestination('UQAbcdef123').valid, false);
});
