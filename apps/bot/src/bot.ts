import { Bot, InlineKeyboard } from 'grammy';
import { tonToNano, validateTonAddress } from '@dtonpay/shared';
import { type BotApiClient } from './apiClient.js';
import { checkTelegramMembership } from './telegramVerifier.js';

type WithdrawStep =
  | { stage: 'AWAITING_AMOUNT' }
  | { stage: 'AWAITING_WALLET'; amountTon: string };

const withdrawSessions = new Map<string, WithdrawStep>();

export function buildMainMenuKeyboard(): InlineKeyboard {
  return new InlineKeyboard()
    .text('Complete Tasks', 'menu:tasks')
    .text('My Balance', 'menu:balance')
    .row()
    .text('Invite Friends', 'menu:referrals')
    .text('Leaderboard', 'menu:leaderboard')
    .row()
    .text('Withdraw', 'menu:withdraw')
    .text('Help / Rules', 'menu:help');
}

export function createTelegramBot(token: string, api: BotApiClient) {
  const bot = new Bot(token);

  bot.catch((err) => {
    console.error('[Bot Error]', err.error);
  });

  // /start [ref_<code>]
  bot.command('start', async (ctx) => {
    const from = ctx.from;
    if (!from) return;

    withdrawSessions.delete(String(from.id));
    const payload = typeof ctx.match === 'string' ? ctx.match.trim() : '';
    const referralCode = payload.toLowerCase().startsWith('ref_') ? payload.slice(4) : null;

    try {
      const res = await api.register({
        telegramId: String(from.id),
        username: from.username ?? null,
        firstName: from.first_name ?? null,
        lastName: from.last_name ?? null,
        languageCode: from.language_code ?? null,
        referralCode,
      });

      const lines = [
        `Welcome to *${res.settings.campaignName}*!`,
        '',
        res.settings.welcomeMessage,
      ];

      if (res.welcomeRewardCredited) {
        lines.push('', `Welcome reward credited: *${res.settings.welcomeRewardTon} TON*`);
      }
      if (res.referralRejectedReason === 'SELF_REFERRAL_REJECTED') {
        lines.push('', 'Note: Self-referrals are not allowed.');
      } else if (res.referralRejectedReason === 'DUPLICATE_REFERRAL_PREVENTED') {
        lines.push('', 'Note: Your account was already registered; referral attribution cannot be changed.');
      }

      lines.push(
        '',
        `Current available balance: *${res.balance.availableTon} TON*`,
        `Displayed campaign pool: ${res.settings.displayRewardPoolTon} TON (${res.settings.isPoolFundingVerified ? 'funding verified by admin' : 'display target only — not proof of on-chain funding'}).`,
        '',
        'Payout method: *Manual admin processing* (not instant).',
      );

      await ctx.reply(lines.join('\n'), {
        parse_mode: 'Markdown',
        reply_markup: buildMainMenuKeyboard(),
      });
    } catch (err) {
      await ctx.reply(
        `Sorry, registration failed: ${err instanceof Error ? err.message : 'Unexpected error'}. Please try again.`,
      );
    }
  });

  bot.callbackQuery('menu:main', async (ctx) => {
    await ctx.answerCallbackQuery();
    withdrawSessions.delete(String(ctx.from.id));
    await ctx.editMessageText('Choose an option below:', {
      reply_markup: buildMainMenuKeyboard(),
    });
  });

  // Tasks menu
  bot.callbackQuery('menu:tasks', async (ctx) => {
    await ctx.answerCallbackQuery();
    const tgId = String(ctx.from.id);
    try {
      const { tasks } = await api.getTasks(tgId);
      if (tasks.length === 0) {
        await ctx.editMessageText('No active tasks are available right now.', {
          reply_markup: new InlineKeyboard().text('Back to Menu', 'menu:main'),
        });
        return;
      }

      const lines = [
        '*Available Tasks*',
        'Telegram tasks are checked via `getChatMember` when bot permissions allow.',
        'X (Twitter) tasks use honest *self-attestation* unless an official X API is configured.',
        '',
      ];

      const kb = new InlineKeyboard();
      for (const task of tasks) {
        const statusIcon = task.completed ? '[DONE]' : '[OPEN]';
        const methodLabel =
          task.verificationMethod === 'TELEGRAM_GET_CHAT_MEMBER'
            ? 'Telegram Check'
            : task.verificationMethod === 'SELF_ATTESTATION'
              ? 'Self-Attestation'
              : 'Manual Review';
        lines.push(
          `${statusIcon} *${task.title}*`,
          `Type: ${task.type} | Verification: ${methodLabel} | Reward: ${task.rewardTon} TON`,
        );
        if (task.targetUrl) {
          lines.push(`Link: ${task.targetUrl}`);
        }
        lines.push('');

        if (!task.completed) {
          const btnLabel =
            task.verificationMethod === 'SELF_ATTESTATION'
              ? `Self-Attest: ${task.title.slice(0, 24)}`
              : `Verify: ${task.title.slice(0, 28)}`;
          kb.text(btnLabel, `task:verify:${task.id}`).row();
        }
      }
      kb.text('Back to Menu', 'menu:main');

      await ctx.editMessageText(lines.join('\n'), {
        parse_mode: 'Markdown',
        reply_markup: kb,
      });
    } catch (err) {
      await ctx.reply(`Could not load tasks: ${err instanceof Error ? err.message : 'Error'}`);
    }
  });

  // Verify task callback
  bot.callbackQuery(/^task:verify:(.+)$/, async (ctx) => {
    await ctx.answerCallbackQuery({ text: 'Checking task...' });
    const taskId = ctx.match[1]!;
    const tgId = String(ctx.from.id);

    try {
      const { tasks } = await api.getTasks(tgId);
      const task = tasks.find((t) => t.id === taskId);
      if (!task) {
        await ctx.reply('This task is no longer available or the button has expired.');
        return;
      }
      if (task.completed) {
        await ctx.reply('You have already completed this task.');
        return;
      }

      if (task.verificationMethod === 'TELEGRAM_GET_CHAT_MEMBER') {
        if (!task.telegramChatId) {
          await ctx.reply('Task is missing a Telegram chat ID. Please contact an admin.');
          return;
        }
        const check = await checkTelegramMembership(ctx.api, task.telegramChatId, ctx.from.id);
        if (!check.verified) {
          await ctx.reply(check.userMessage);
          return;
        }
        const res = await api.verifyTask({
          telegramId: tgId,
          taskId,
          telegramCheckPassed: true,
          memberStatus: check.status,
          evidence: `getChatMember:${check.status}`,
        });
        await ctx.reply(
          `Verified! "${task.title}" completed.\n${res.taskRewardCredited ? 'Reward credited to your ledger.' : 'Completion recorded.'}\nAvailable balance: *${res.balance.availableTon} TON*`,
          { parse_mode: 'Markdown', reply_markup: buildMainMenuKeyboard() },
        );
        return;
      }

      // Honest self-attestation for X / custom tasks
      const res = await api.verifyTask({
        telegramId: tgId,
        taskId,
        evidence: 'USER_SELF_ATTESTATION_VIA_TELEGRAM_BOT',
      });
      await ctx.reply(
        `Self-attestation recorded for "${task.title}".\nNote: This task is NOT automatically verified via an external X API.\nAvailable balance: *${res.balance.availableTon} TON*`,
        { parse_mode: 'Markdown', reply_markup: buildMainMenuKeyboard() },
      );
    } catch (err) {
      await ctx.reply(`Task verification failed: ${err instanceof Error ? err.message : 'Error'}`);
    }
  });

  // Balance
  bot.callbackQuery('menu:balance', async (ctx) => {
    await ctx.answerCallbackQuery();
    try {
      const { balance, history } = await api.getBalance(String(ctx.from.id));
      const lines = [
        '*Your TON Balance*',
        `Available: *${balance.availableTon} TON*`,
        `Pending Withdrawal: ${balance.pendingWithdrawalTon} TON`,
        `Lifetime Rewards: ${balance.lifetimeRewardsTon} TON`,
        `Referral Rewards: ${balance.referralRewardsTon} TON`,
        '',
        '*Recent Ledger History:*',
      ];
      if (history.length === 0) {
        lines.push('No ledger entries yet.');
      } else {
        for (const h of history.slice(0, 8)) {
          lines.push(`• ${h.amountTon} TON — ${h.description}`);
        }
      }
      await ctx.editMessageText(lines.join('\n'), {
        parse_mode: 'Markdown',
        reply_markup: new InlineKeyboard().text('Back to Menu', 'menu:main'),
      });
    } catch (err) {
      await ctx.reply(`Could not load balance: ${err instanceof Error ? err.message : 'Error'}`);
    }
  });

  // Referrals
  bot.callbackQuery('menu:referrals', async (ctx) => {
    await ctx.answerCallbackQuery();
    try {
      const ref = await api.getReferrals(String(ctx.from.id));
      const lines = [
        '*Invite Friends & Earn*',
        `Your referral code: \`${ref.referralCode}\``,
        `Your link: ${ref.referralLink}`,
        '',
        `Total Invited: ${ref.totalInvited}`,
        `Qualified Referrals: *${ref.qualifiedReferrals}*`,
        `Referral Rewards Earned: *${ref.referralRewardsTon} TON*`,
        '',
        'Referral bonuses are only awarded after your invited friend meets the campaign qualification rules.',
      ];
      await ctx.editMessageText(lines.join('\n'), {
        parse_mode: 'Markdown',
        reply_markup: new InlineKeyboard().text('Back to Menu', 'menu:main'),
      });
    } catch (err) {
      await ctx.reply(`Could not load referrals: ${err instanceof Error ? err.message : 'Error'}`);
    }
  });

  // Leaderboard
  bot.callbackQuery('menu:leaderboard', async (ctx) => {
    await ctx.answerCallbackQuery();
    try {
      const data = await api.getLeaderboard();
      const lines = [
        '*Top Referrers Leaderboard*',
        'Ranked strictly by *qualified referrals* (not raw clicks).',
        '',
      ];
      if (data.contest) {
        lines.push(
          `Contest: *${data.contest.title}* (${data.contest.status})`,
          `Displayed Prize Pool: ${data.contest.prizePoolTon} TON (Top ${data.contest.winnerCount})`,
          '',
        );
      }
      if (data.leaderboard.length === 0) {
        lines.push('No qualified referrals recorded yet.');
      } else {
        for (const row of data.leaderboard) {
          lines.push(`${row.rank}. ${row.displayName} — ${row.qualifiedReferrals} qualified`);
        }
      }
      lines.push('', `_${data.fundingNote}_`);

      await ctx.editMessageText(lines.join('\n'), {
        parse_mode: 'Markdown',
        reply_markup: new InlineKeyboard().text('Back to Menu', 'menu:main'),
      });
    } catch (err) {
      await ctx.reply(`Could not load leaderboard: ${err instanceof Error ? err.message : 'Error'}`);
    }
  });

  // Withdrawals
  bot.callbackQuery('menu:withdraw', async (ctx) => {
    await ctx.answerCallbackQuery();
    const tgId = String(ctx.from.id);
    try {
      const [{ balance }, { settings }, { items }] = await Promise.all([
        api.getBalance(tgId),
        api.getSettings(),
        api.getWithdrawals(tgId),
      ]);

      withdrawSessions.set(tgId, { stage: 'AWAITING_AMOUNT' });
      const lines = [
        '*Request Withdrawal (Manual Admin Processing)*',
        `Available balance: *${balance.availableTon} TON*`,
        `Minimum withdrawal: *${settings.minWithdrawalTon} TON*`,
        '',
        'Withdrawals are NOT instant. Requests stay PENDING until an administrator reviews them and confirms a real external transfer.',
        '',
        `Send the amount in TON to withdraw (for example: \`${settings.minWithdrawalTon}\`), or tap Back to cancel.`,
      ];

      if (items.length > 0) {
        lines.push('', '*Recent Withdrawal Requests:*');
        for (const w of items.slice(0, 5)) {
          lines.push(
            `• ${w.amountTon} TON — *${w.status}*${w.txReference ? ` (Ref: \`${w.txReference}\`)` : ''}`,
          );
        }
      }

      await ctx.editMessageText(lines.join('\n'), {
        parse_mode: 'Markdown',
        reply_markup: new InlineKeyboard().text('Cancel / Back', 'menu:main'),
      });
    } catch (err) {
      await ctx.reply(`Could not start withdrawal: ${err instanceof Error ? err.message : 'Error'}`);
    }
  });

  // Help / Rules
  bot.callbackQuery('menu:help', async (ctx) => {
    await ctx.answerCallbackQuery();
    try {
      const { settings } = await api.getSettings();
      const lines = [
        '*Help & Campaign Rules*',
        '',
        settings.rulesMessage,
        '',
        `*Payout Notice:* ${settings.payoutNoticeMessage}`,
      ];
      await ctx.editMessageText(lines.join('\n'), {
        parse_mode: 'Markdown',
        reply_markup: new InlineKeyboard().text('Back to Menu', 'menu:main'),
      });
    } catch (err) {
      await ctx.reply(`Could not load rules: ${err instanceof Error ? err.message : 'Error'}`);
    }
  });

  // Conversational withdrawal text handler
  bot.on('message:text', async (ctx) => {
    const tgId = String(ctx.from.id);
    const session = withdrawSessions.get(tgId);
    if (!session) return;

    const text = ctx.message.text.trim();
    if (session.stage === 'AWAITING_AMOUNT') {
      try {
        const nano = tonToNano(text);
        if (nano <= 0n) throw new Error('Amount must be greater than 0.');
      } catch (err) {
        await ctx.reply(
          `Invalid amount: ${err instanceof Error ? err.message : 'Enter a valid decimal TON amount.'}`,
        );
        return;
      }
      withdrawSessions.set(tgId, { stage: 'AWAITING_WALLET', amountTon: text });
      await ctx.reply(
        `Amount noted: *${text} TON*.\nNow send your *TON wallet address* (e.g. UQ..., EQ..., or raw 0:...).`,
        { parse_mode: 'Markdown' },
      );
      return;
    }

    if (session.stage === 'AWAITING_WALLET') {
      const validation = validateTonAddress(text);
      if (!validation.valid) {
        await ctx.reply(`Invalid TON wallet address: ${validation.reason}\nPlease send a valid TON address.`);
        return;
      }
      withdrawSessions.delete(tgId);
      try {
        const res = await api.requestWithdrawal({
          telegramId: tgId,
          amountTon: session.amountTon,
          walletAddress: text,
        });
        await ctx.reply(
          `Withdrawal request created!\n` +
            `Amount: *${res.withdrawal.amountTon} TON*\n` +
            `Wallet: \`${res.withdrawal.walletAddress}\`\n` +
            `Status: *${res.withdrawal.status}*\n\n` +
            `Processing method: *Manual admin processing* (not instant).\n` +
            `Remaining available balance: *${res.balance.availableTon} TON*`,
          { parse_mode: 'Markdown', reply_markup: buildMainMenuKeyboard() },
        );
      } catch (err) {
        await ctx.reply(
          `Withdrawal request failed: ${err instanceof Error ? err.message : 'Unexpected error'}`,
          { reply_markup: buildMainMenuKeyboard() },
        );
      }
    }
  });

  // Fallback for unknown/expired callbacks
  bot.on('callback_query:data', async (ctx) => {
    await ctx.answerCallbackQuery({ text: 'This button has expired. Please use the menu.' });
  });

  return bot;
}
