import { Router } from 'express';
import { prisma } from '@dtonpay/database';
import {
  botRegisterSchema,
  botTaskVerifySchema,
  botWithdrawSchema,
  nanoToTon,
  NotFoundError,
} from '@dtonpay/shared';
import { getEnv } from '../config/env.js';
import { requireInternalBotSecret } from '../middleware/auth.js';
import { createWithdrawalRateLimiter } from '../middleware/rateLimit.js';
import {
  registerUser,
  requestWithdrawal,
  verifyAndCompleteTask,
} from '../services/airdropService.js';
import {
  formatSettingsResponse,
  getOrCreateCampaignSettings,
} from '../services/campaignService.js';
import { getQualifiedReferralLeaderboard } from '../services/leaderboardService.js';
import { getUserBalanceSummary } from '../services/ledgerService.js';
import { serializeJson } from '../utils/serialize.js';

export const botRouter = Router();

botRouter.use(requireInternalBotSecret);

botRouter.post('/register', async (req, res, next) => {
  try {
    const body = botRegisterSchema.parse(req.body);
    const result = await registerUser(body);
    res.json({
      success: true,
      data: serializeJson({
        isNewUser: result.isNewUser,
        user: result.user,
        referralAttributed: result.referralAttributed,
        referralRejectedReason: result.referralRejectedReason,
        welcomeRewardCredited: result.welcomeRewardCredited,
        balance: result.balance,
        settings: formatSettingsResponse(result.settings),
      }),
    });
  } catch (err) {
    next(err);
  }
});

botRouter.get('/settings', async (_req, res, next) => {
  try {
    const settings = await getOrCreateCampaignSettings(prisma);
    res.json({ success: true, data: serializeJson({ settings: formatSettingsResponse(settings) }) });
  } catch (err) {
    next(err);
  }
});

botRouter.get('/users/:telegramId/balance', async (req, res, next) => {
  try {
    const tgId = BigInt(String(req.params.telegramId));
    const user = await prisma.user.findUnique({ where: { telegramId: tgId } });
    if (!user) throw new NotFoundError('User not found.');

    const [balance, history] = await Promise.all([
      getUserBalanceSummary(prisma, user.id),
      prisma.rewardLedgerEntry.findMany({
        where: { userId: user.id },
        orderBy: { createdAt: 'desc' },
        take: 15,
      }),
    ]);

    res.json({
      success: true,
      data: serializeJson({
        balance,
        history: history.map((h) => ({
          id: h.id,
          type: h.type,
          amountTon: nanoToTon(h.amountNano),
          description: h.description,
          createdAt: h.createdAt,
        })),
      }),
    });
  } catch (err) {
    next(err);
  }
});

botRouter.get('/users/:telegramId/referrals', async (req, res, next) => {
  try {
    const tgId = BigInt(String(req.params.telegramId));
    const user = await prisma.user.findUnique({ where: { telegramId: tgId } });
    if (!user) throw new NotFoundError('User not found.');

    const [totalInvited, qualifiedCount, balance] = await Promise.all([
      prisma.referral.count({ where: { referrerId: user.id } }),
      prisma.referral.count({ where: { referrerId: user.id, status: 'QUALIFIED' } }),
      getUserBalanceSummary(prisma, user.id),
    ]);

    const botUsername = getEnv().TELEGRAM_BOT_USERNAME;
    const referralLink = `https://t.me/${botUsername}?start=ref_${user.referralCode}`;

    res.json({
      success: true,
      data: serializeJson({
        referralCode: user.referralCode,
        referralLink,
        totalInvited,
        qualifiedReferrals: qualifiedCount,
        referralRewardsTon: balance.referralRewardsTon,
      }),
    });
  } catch (err) {
    next(err);
  }
});

botRouter.get('/users/:telegramId/tasks', async (req, res, next) => {
  try {
    const tgId = BigInt(String(req.params.telegramId));
    const user = await prisma.user.findUnique({ where: { telegramId: tgId } });
    if (!user) throw new NotFoundError('User not found.');

    const [tasks, completions] = await Promise.all([
      prisma.task.findMany({
        where: { isActive: true, isArchived: false },
        orderBy: [{ sortOrder: 'asc' }, { createdAt: 'asc' }],
      }),
      prisma.taskCompletion.findMany({
        where: { userId: user.id },
        select: { taskId: true, status: true, verificationMethod: true, completedAt: true },
      }),
    ]);

    const completionMap = new Map(completions.map((c) => [c.taskId, c]));

    res.json({
      success: true,
      data: serializeJson({
        tasks: tasks.map((t) => ({
          id: t.id,
          title: t.title,
          description: t.description,
          instructions: t.instructions,
          type: t.type,
          verificationMethod: t.verificationMethod,
          targetUrl: t.targetUrl,
          telegramChatId: t.telegramChatId,
          rewardTon: nanoToTon(t.rewardNano),
          completed: completionMap.has(t.id),
          completionStatus: completionMap.get(t.id)?.status ?? null,
        })),
      }),
    });
  } catch (err) {
    next(err);
  }
});

botRouter.post('/tasks/verify', async (req, res, next) => {
  try {
    const body = botTaskVerifySchema.parse(req.body);
    const result = await verifyAndCompleteTask(body);
    res.json({
      success: true,
      data: serializeJson({
        completion: result.completion,
        taskRewardCredited: result.taskRewardCredited,
        referralQualified: result.referralQualified,
        balance: result.balance,
      }),
    });
  } catch (err) {
    next(err);
  }
});

botRouter.get('/leaderboard', async (_req, res, next) => {
  try {
    const [leaderboard, contest, settings] = await Promise.all([
      getQualifiedReferralLeaderboard(10),
      prisma.contest.findFirst({ orderBy: { createdAt: 'desc' } }),
      getOrCreateCampaignSettings(prisma),
    ]);

    res.json({
      success: true,
      data: serializeJson({
        leaderboard,
        contest: contest
          ? {
              title: contest.title,
              status: contest.status,
              prizePoolTon: nanoToTon(contest.prizePoolNano),
              winnerCount: contest.winnerCount,
              startsAt: contest.startsAt,
              endsAt: contest.endsAt,
              eligibilityRule: contest.eligibilityRule,
            }
          : null,
        displayContestPoolTon: nanoToTon(settings.contestPrizePoolNano),
        fundingNote: settings.isPoolFundingVerified
          ? 'Pool funding marked verified by admin.'
          : 'Displayed prize pools are configurable targets and NOT proof of on-chain funding.',
      }),
    });
  } catch (err) {
    next(err);
  }
});

botRouter.post('/withdrawals', createWithdrawalRateLimiter(), async (req, res, next) => {
  try {
    const body = botWithdrawSchema.parse(req.body);
    const result = await requestWithdrawal(body);
    res.status(201).json({
      success: true,
      data: serializeJson({
        withdrawal: {
          ...result.withdrawal,
          amountTon: nanoToTon(result.withdrawal.amountNano),
        },
        balance: result.balance,
      }),
    });
  } catch (err) {
    next(err);
  }
});

botRouter.get('/users/:telegramId/withdrawals', async (req, res, next) => {
  try {
    const tgId = BigInt(String(req.params.telegramId));
    const user = await prisma.user.findUnique({ where: { telegramId: tgId } });
    if (!user) throw new NotFoundError('User not found.');

    const items = await prisma.withdrawal.findMany({
      where: { userId: user.id },
      orderBy: { createdAt: 'desc' },
      take: 20,
    });

    res.json({
      success: true,
      data: serializeJson({
        items: items.map((w) => ({
          id: w.id,
          amountTon: nanoToTon(w.amountNano),
          walletAddress: w.walletAddress,
          status: w.status,
          txReference: w.txReference,
          adminNote: w.adminNote,
          createdAt: w.createdAt,
          paidAt: w.paidAt,
        })),
      }),
    });
  } catch (err) {
    next(err);
  }
});

// Notification outbox polling for bot process
botRouter.get('/notifications/pending', async (_req, res, next) => {
  try {
    const items = await prisma.botNotification.findMany({
      where: { status: 'PENDING', attempts: { lt: 5 } },
      orderBy: { createdAt: 'asc' },
      take: 25,
    });
    res.json({ success: true, data: serializeJson({ items }) });
  } catch (err) {
    next(err);
  }
});

botRouter.post('/notifications/:id/ack', async (req, res, next) => {
  try {
    const id = String(req.params.id);
    const success = req.body?.success === true;
    const errorMessage = typeof req.body?.error === 'string' ? req.body.error.slice(0, 500) : null;

    const updated = await prisma.botNotification.update({
      where: { id },
      data: success
        ? { status: 'SENT', sentAt: new Date(), attempts: { increment: 1 } }
        : { status: 'FAILED', lastError: errorMessage, attempts: { increment: 1 } },
    });

    res.json({ success: true, data: serializeJson({ notification: updated }) });
  } catch (err) {
    next(err);
  }
});
