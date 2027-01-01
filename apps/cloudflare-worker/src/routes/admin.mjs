// Admin, auth, and internal bootstrap route handlers (/api/v1/auth/*, /api/v1/internal/*, /api/v1/admin/*).

import {
  getJwtSecret,
  hashPassword,
  nanoToUsd,
  signJwt,
  timingSafeEqualStr,
  usdToNano,
  verifyPassword,
} from '../crypto.mjs';
import {
  ROLE_RANK,
  WD_TRANS,
  creditLedgerOnce,
  formatSettings,
  getLeaderboard,
  getSettings,
  getSocialHandlesMap,
  getUserBalance,
  recordAudit,
} from '../db.mjs';
import {
  checkRateLimit,
  fail,
  getAdminFromRequest,
  nowIso,
  ok,
} from '../http.mjs';
import { tgCall } from '../telegram.mjs';

export async function handleAdminRoute(req, env, path, method) {
  const db = env.DB;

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
    await recordAudit(db, admin.id, 'ADMIN_LOGIN', 'ADMIN_USER', admin.id, { email }, req.headers.get('CF-Connecting-IP'));
    return ok(
      {
        token,
        admin: { id: admin.id, email: admin.email, name: admin.name, role: admin.role },
      },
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
    return ok({ admin });
  }

  // Internal Bootstrap Super Admin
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
  if (!path.startsWith('/api/v1/admin/')) return null;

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
        totalRewardsCreditedUsd: nanoToUsd(l?.s ?? 0),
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
    const [{ results }, shMap] = await Promise.all([
      db.prepare('SELECT * FROM users ORDER BY created_at DESC LIMIT 100').all(),
      getSocialHandlesMap(db),
    ]);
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
    await db
      .prepare('UPDATE users SET status = ?, updated_at = ? WHERE id = ?')
      .bind(body.status, nowIso(), userStatusMatch[1])
      .run();
    await recordAudit(
      db,
      admin.sub,
      body.status === 'SUSPENDED' ? 'USER_SUSPENDED' : 'USER_REACTIVATED',
      'USER',
      userStatusMatch[1],
      body,
      ip,
    );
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
        rewardUsd: nanoToUsd(t.reward_nano),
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
    const rewardNano = usdToNano(b.rewardUsd ?? '0');
    const id = crypto.randomUUID();
    const ts = nowIso();
    await db
      .prepare(
        'INSERT INTO tasks (id, title, description, type, verification_method, target_url, telegram_chat_id, reward_nano, is_active, is_archived, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)',
      )
      .bind(
        id,
        b.title,
        b.description,
        b.type,
        b.verificationMethod,
        b.targetUrl || null,
        b.telegramChatId || null,
        Number(rewardNano),
        ts,
        ts,
      )
      .run();
    await recordAudit(db, admin.sub, 'TASK_CREATED', 'TASK', id, { title: b.title }, ip);
    return ok({ id }, 201);
  }

  const taskMatch = path.match(/^\/api\/v1\/admin\/tasks\/([^/]+)$/);
  if (taskMatch && method === 'PATCH') {
    if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
    const b = await req.json().catch(() => ({}));
    await db
      .prepare('UPDATE tasks SET is_active = ?, updated_at = ? WHERE id = ?')
      .bind(b.isActive ? 1 : 0, nowIso(), taskMatch[1])
      .run();
    await recordAudit(db, admin.sub, 'TASK_UPDATED', 'TASK', taskMatch[1], b, ip);
    return ok({ updated: true });
  }
  if (taskMatch && method === 'DELETE') {
    if (!hasRole('ADMIN')) return fail('FORBIDDEN', 'ADMIN role required.', 403);
    await db
      .prepare('UPDATE tasks SET is_active = 0, is_archived = 1, updated_at = ? WHERE id = ?')
      .bind(nowIso(), taskMatch[1])
      .run();
    await recordAudit(db, admin.sub, 'TASK_ARCHIVED', 'TASK', taskMatch[1], {}, ip);
    return ok({ archived: true });
  }

  if (method === 'GET' && path === '/api/v1/admin/withdrawals') {
    const [{ results }, shMap] = await Promise.all([
      db
        .prepare(
          `SELECT w.*, u.username, u.first_name, u.telegram_id
           FROM withdrawals w JOIN users u ON u.id = w.user_id
           ORDER BY w.created_at DESC LIMIT 100`,
        )
        .all(),
      getSocialHandlesMap(db),
    ]);
    return ok({
      items: (results || []).map((w) => ({
        id: w.id,
        amountUsd: nanoToUsd(w.amount_nano),
        paypalEmail: w.wallet_address,
        payoutMethod: 'PAYPAL',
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
          description: `Withdrawal rejected — reserved balance released: $${nanoToUsd(wd.amount_nano)}`,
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
        prizePoolUsd: nanoToUsd(c.prize_pool_nano),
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
        Number(b.welcomeRewardUsd !== undefined ? usdToNano(b.welcomeRewardUsd) : s.welcome_reward_nano),
        Number(b.referralRewardUsd !== undefined ? usdToNano(b.referralRewardUsd) : s.referral_reward_nano),
        Number(b.minWithdrawalUsd !== undefined ? usdToNano(b.minWithdrawalUsd) : s.min_withdrawal_nano),
        Number(b.displayRewardPoolUsd !== undefined ? usdToNano(b.displayRewardPoolUsd) : s.display_reward_pool_nano),
        Number(b.contestPrizePoolUsd !== undefined ? usdToNano(b.contestPrizePoolUsd) : s.contest_prize_pool_nano),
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
    const appUrl = env.APP_URL
      ? `${String(env.APP_URL).replace(/\/$/, '')}/app`
      : 'https://dtonpay.rightsreviews365.workers.dev/app';
    const r = await tgCall(env.TELEGRAM_BOT_TOKEN, 'setChatMenuButton', {
      menu_button: {
        type: 'web_app',
        text: 'Play & Earn',
        web_app: { url: appUrl },
      },
    });
    await recordAudit(db, admin.sub, 'BOT_MENU_BUTTON_SET', 'BOT', 'menu_button', { ok: Boolean(r?.ok) }, ip);
    return r?.ok
      ? ok({ set: true, text: 'Play & Earn' })
      : fail('TELEGRAM_ERROR', r?.description || 'Failed to set menu button.', 502);
  }

  return fail('NOT_FOUND', 'Admin endpoint not found.', 404);
}
