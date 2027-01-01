// Telegram Mini App API route handlers (/api/v1/tma/*).

import {
  nanoToUsd,
  usdToNano,
  validatePayoutDestination,
  verifyTelegramInitData,
} from '../crypto.mjs';
import {
  AD_COOLDOWN_SEC,
  AD_DAILY_LIMIT,
  AD_REWARD_NANO,
  FLAPPY_MAX_PTS_PER_RUN,
  FLAPPY_MIN_SEC_PER_PIPE,
  GAME_REDEEM_DAILY_CAP,
  GAME_REDEEM_NANO,
  GAME_REDEEM_POINTS,
  SPIN_REWARDS,
  creditLedgerOnce,
  formatSettings,
  genRefCode,
  getActiveTasks,
  getFlappyState,
  getGameState,
  getLeaderboard,
  getSettings,
  getSpinState,
  getUserBalance,
  pickSpinIndex,
  tryQualifyReferral,
} from '../db.mjs';
import {
  checkRateLimit,
  fail,
  getBotConfig,
  nowIso,
  ok,
} from '../http.mjs';
import { tgCall } from '../telegram.mjs';

export async function handleTmaRoute(req, env, path, method) {
  if (!path.startsWith('/api/v1/tma/')) return null;

  const db = env.DB;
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
        description: `Welcome reward ($${nanoToUsd(s.welcome_reward_nano)})`,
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
    const [b, inv, qual, activeTasks, doneR, ckToday, ckLast, adCnt, adLast, histR, game, spin, flappy] =
      await Promise.all([
        getUserBalance(db, usr.id),
        db.prepare('SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ?').bind(usr.id).first(),
        db
          .prepare("SELECT COUNT(*) AS c FROM referrals WHERE referrer_id = ? AND status = 'QUALIFIED'")
          .bind(usr.id)
          .first(),
        getActiveTasks(db),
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
        rewardUsd: nanoToUsd(AD_REWARD_NANO),
      },
      tasks: activeTasks.map((t) => ({
        id: t.id,
        title: t.title,
        type: t.type,
        verificationMethod: t.verification_method,
        targetUrl: t.target_url,
        rewardUsd: nanoToUsd(t.reward_nano),
        completed: doneSet.has(t.id),
      })),
      history: (histR?.results || []).map((h) => ({
        amountUsd: nanoToUsd(h.amount_nano),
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
    const sch = [10_000_000n, 15_000_000n, 20_000_000n, 25_000_000n, 30_000_000n, 40_000_000n, 100_000_000n]; // $0.01 → $0.10 on Day 7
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
      description: `Daily check-in streak Day ${sk} ($${nanoToUsd(rw)})`,
      refType: 'DAILY_CHECKIN',
      refId: td,
    });
    return ok({ streak: sk, rewardUsd: nanoToUsd(rw) });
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
      description: `Rewarded ad (${prov}) — $${nanoToUsd(AD_REWARD_NANO)}`,
      refType: 'AD_VIEW',
      refId: td,
    });
    return ok({ rewardUsd: nanoToUsd(AD_REWARD_NANO), remaining: Math.max(0, AD_DAILY_LIMIT - used - 1) });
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
        text: `🎉 Your referral just verified! +$${qual.amountUsd} credited to your Dtonpay balance.`,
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
      amountNano = usdToNano(b.amountUsd);
      if (amountNano <= 0n) throw new Error('Must be > 0');
    } catch (e) {
      return fail('VALIDATION_ERROR', e.message, 400);
    }
    const v = validatePayoutDestination(b.paypalEmail ?? b.walletAddress);
    if (!v.valid) return fail('VALIDATION_ERROR', v.reason, 400);
    if (amountNano < BigInt(s.min_withdrawal_nano)) {
      return fail('VALIDATION_ERROR', `Minimum withdrawal is $${nanoToUsd(s.min_withdrawal_nano)}.`, 400);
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
      return fail('CONFLICT', `Insufficient balance. Available: $${bal.availableUsd}.`, 409);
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
        sh ? 'PayPal account shared with another account — manual review recommended.' : null,
        ts,
        ts,
      )
      .run();
    await creditLedgerOnce(db, {
      userId: usr.id,
      type: 'WITHDRAWAL_RESERVE',
      amountNano: -amountNano,
      idempotencyKey: `wd_reserve:${wid}`,
      description: `Withdrawal reserved (PENDING manual review): $${nanoToUsd(amountNano)} via PayPal`,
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
    const costPts = rawUnits * GAME_REDEEM_POINTS;
    const rewardNano = BigInt(rawUnits) * GAME_REDEEM_NANO;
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
      description: `Game redeem: ${costPts} pts → $${nanoToUsd(rewardNano)}`,
      refType: 'GAME_REDEEM',
      refId: rid,
    });
    const nextBal = await getUserBalance(db, usr.id);
    return ok({
      redeemedPoints: costPts,
      rewardUsd: nanoToUsd(rewardNano),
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
      return fail('RATE_LIMIT', 'Daily Flappy reward limit reached. Come back tomorrow!', 429);
    }
    const runId = crypto.randomUUID();
    await db
      .prepare('INSERT OR REPLACE INTO app_assets (key, value, updated_at) VALUES (?, ?, ?)')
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
      return fail('RATE_LIMIT', 'Daily Flappy reward limit reached. Come back tomorrow!', 429);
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
