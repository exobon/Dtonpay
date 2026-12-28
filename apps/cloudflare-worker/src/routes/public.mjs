// Public page, health, stats, leaderboard, and Telegram webhook route handlers.

import { getJwtSecret, nanoToTon, timingSafeEqualStr } from '../crypto.mjs';
import {
  formatSettings,
  getActiveTasks,
  getLeaderboard,
  getSettings,
} from '../db.mjs';
import {
  CSP_TMA,
  fail,
  getBotConfig,
  htmlHeaders,
  isHealthAuthorized,
  jsonRes,
  nowIso,
  ok,
} from '../http.mjs';
import { handleTelegramUpdate } from '../telegram.mjs';
import { renderLandingHtml, renderLegalPage } from '../templates.mjs';

export async function handlePublicRoute(req, env, path, method) {
  const db = env.DB;

  if (method === 'GET' && (path === '/' || path === '/landing')) {
    let stats = null;
    let activeTasks = [];
    if (db) {
      try {
        const [s, uc, tasks] = await Promise.all([
          getSettings(db),
          db.prepare('SELECT COUNT(*) AS c FROM users').first(),
          getActiveTasks(db),
        ]);
        stats = {
          welcomeRewardTon: nanoToTon(s.welcome_reward_nano),
          referralRewardTon: nanoToTon(s.referral_reward_nano),
          minWithdrawalTon: nanoToTon(s.min_withdrawal_nano),
          totalUsers: Number(uc?.c ?? 0),
        };
        activeTasks = tasks;
      } catch {
        stats = null;
      }
    }
    return new Response(renderLandingHtml(env, stats, activeTasks), {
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
    const row = db
      ? await db.prepare('SELECT value FROM app_assets WHERE key = ?').bind('admin_html_v3').first().catch(() => null)
      : null;
    if (row?.value) {
      return new Response(row.value, { headers: htmlHeaders() });
    }
    return new Response(
      '<!doctype html><html><body>Admin console asset not loaded in D1 app_assets (key: admin_html_v3).</body></html>',
      { status: 503, headers: htmlHeaders() },
    );
  }

  if (method === 'GET' && path === '/app') {
    const row = db
      ? await db.prepare('SELECT value FROM app_assets WHERE key = ?').bind('tma_html_v1').first().catch(() => null)
      : null;
    if (row?.value) {
      return new Response(row.value, {
        headers: htmlHeaders({
          csp: CSP_TMA,
          frameDeny: false,
          cacheControl: 'no-store, no-cache, must-revalidate',
        }),
      });
    }
    return new Response('Mini App asset pending upload.', { status: 503, headers: htmlHeaders({ csp: CSP_TMA, frameDeny: false }) });
  }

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

  return null;
}
