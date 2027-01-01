// D1 database helpers, immutable ledger operations, referral qualification, and game state management.

import { nanoToUsd } from './crypto.mjs';
import { nowIso } from './http.mjs';

export const ROLE_RANK = { SUPPORT: 1, ADMIN: 2, SUPER_ADMIN: 3 };
export const WD_TRANS = {
  PENDING: ['APPROVED', 'REJECTED'],
  APPROVED: ['PAID', 'REJECTED'],
  REJECTED: [],
  PAID: [],
};

export const SPIN_REWARDS = [10, 25, 50, 100, 150, 250];
export const SPIN_WEIGHTS = [28, 25, 20, 15, 8, 4];
export const AD_DAILY_LIMIT = 10;
export const AD_COOLDOWN_SEC = 30;
export const AD_REWARD_NANO = 10_000_000n; // $0.01 per rewarded ad
export const GAME_TAP_DAILY_CAP = 5000;
export const GAME_REDEEM_POINTS = 1000;
export const GAME_REDEEM_NANO = 10_000_000n; // 1,000 pts = $0.01
export const GAME_REDEEM_DAILY_CAP = 5;
export const FLAPPY_FREE_PER_DAY = 5;
export const FLAPPY_TOTAL_PER_DAY = 10;
export const FLAPPY_MAX_PTS_PER_RUN = 100;
export const FLAPPY_MAX_PTS_PER_DAY = 300;
export const FLAPPY_MIN_SEC_PER_PIPE = 1.0;

export async function recordAudit(db, adminId, action, entityType, entityId, details, ip) {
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

export async function getSettings(db) {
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

export function formatSettings(s) {
  return {
    id: s.id,
    campaignName: s.campaign_name,
    welcomeRewardNano: String(s.welcome_reward_nano),
    referralRewardNano: String(s.referral_reward_nano),
    minWithdrawalNano: String(s.min_withdrawal_nano),
    displayRewardPoolNano: String(s.display_reward_pool_nano),
    contestPrizePoolNano: String(s.contest_prize_pool_nano),
    welcomeRewardUsd: nanoToUsd(s.welcome_reward_nano),
    referralRewardUsd: nanoToUsd(s.referral_reward_nano),
    minWithdrawalUsd: nanoToUsd(s.min_withdrawal_nano),
    displayRewardPoolUsd: nanoToUsd(s.display_reward_pool_nano),
    contestPrizePoolUsd: nanoToUsd(s.contest_prize_pool_nano),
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

export async function getUserBalance(db, userId) {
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
    availableUsd: nanoToUsd(available),
    pendingWithdrawalUsd: nanoToUsd(pending),
    lifetimeRewardsUsd: nanoToUsd(lifetime),
    referralRewardsUsd: nanoToUsd(referral),
  };
}

export async function creditLedgerOnce(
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

export function genRefCode(tgId) {
  const rnd = [...crypto.getRandomValues(new Uint8Array(3))]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  return `USD${BigInt(tgId).toString(36).toUpperCase().slice(-4)}${rnd}`;
}

export async function getLeaderboard(db, limit = 10) {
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

export async function getActiveTasks(db) {
  const { results } = await db
    .prepare('SELECT * FROM tasks WHERE is_active = 1 AND is_archived = 0 ORDER BY sort_order ASC')
    .all();
  return results || [];
}

export async function registerUser(db, input) {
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
      description: `Welcome reward (${nanoToUsd(settings.welcome_reward_nano)} USD)`,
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

export async function tryQualifyReferral(db, referredUserId, settings) {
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
    description: `Qualified referral reward (${nanoToUsd(amt)} USD)`,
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
    return { qualified: true, referrerTelegramId: referrer.telegram_id, amountUsd: nanoToUsd(amt) };
  }
  return false;
}

export function pickSpinIndex() {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  let r = buf[0] % 100;
  for (let i = 0; i < SPIN_WEIGHTS.length; i++) {
    if (r < SPIN_WEIGHTS[i]) return i;
    r -= SPIN_WEIGHTS[i];
  }
  return 0;
}

export async function getGameState(db, userId, td, ts) {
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
    redeemRateUsd: nanoToUsd(GAME_REDEEM_NANO),
    lastEnergyAt: nextLastEnergyAt,
  };
}

export async function getSpinState(db, userId, td) {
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

export async function getFlappyState(db, userId, td) {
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

export async function getSocialHandlesMap(db) {
  const { results } = await db
    .prepare("SELECT user_id, evidence FROM task_completions WHERE evidence LIKE 'SELF_ATTESTED_HANDLE:%'")
    .all();
  const map = {};
  for (const r of results || []) {
    const parts = String(r.evidence || '').split(':');
    if (parts.length >= 3) {
      (map[r.user_id] = map[r.user_id] || []).push(`${parts[1]}: ${parts.slice(2).join(':')}`);
    }
  }
  return map;
}
