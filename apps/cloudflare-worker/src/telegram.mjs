// Telegram Bot API client, inline keyboards, and webhook update handlers.

import { nanoToTon, tonToNano, validateTonAddress } from './crypto.mjs';
import {
  creditLedgerOnce,
  getLeaderboard,
  getSettings,
  getUserBalance,
  registerUser,
  tryQualifyReferral,
} from './db.mjs';
import { escapeHtml, getBotConfig, nowIso } from './http.mjs';

export async function tgCall(token, method, body) {
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return res.json();
}

export function mainMenuKb(appUrl = "https://dtonpay.rightsreviews365.workers.dev/app") {
  return {
    inline_keyboard: [
      [
        {
          text: '🚀 Open Mini App (Earn Ads)',
          web_app: { url: appUrl },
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

export async function handleTelegramUpdate(update, env) {
  const token = env.TELEGRAM_BOT_TOKEN;
  const db = env.DB;
  const botCfg = getBotConfig(env);
  const appUrl = env.APP_URL ? `${String(env.APP_URL).replace(/\/$/, "")}/app` : "https://dtonpay.rightsreviews365.workers.dev/app";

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
        reply_markup: mainMenuKb(appUrl),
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
            reply_markup: mainMenuKb(appUrl),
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
            reply_markup: mainMenuKb(appUrl),
          });
          return;
        }
        const bal = await getUserBalance(db, user.id);
        if (amountNano > BigInt(bal.availableNano)) {
          await tgCall(token, 'sendMessage', {
            chat_id: chatId,
            text: `Insufficient balance. Available: ${bal.availableTon} TON.`,
            reply_markup: mainMenuKb(appUrl),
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
          reply_markup: mainMenuKb(appUrl),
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
        reply_markup: mainMenuKb(appUrl),
      });
      return;
    }

    if (data === 'menu:main') {
      await db.prepare('DELETE FROM withdraw_sessions WHERE telegram_id = ?').bind(tgId).run();
      await db.prepare('DELETE FROM task_verify_sessions WHERE telegram_id = ?').bind(tgId).run();
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: 'Choose an option below:',
        reply_markup: mainMenuKb(appUrl),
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
        reply_markup: mainMenuKb(appUrl),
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
