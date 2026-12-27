import { Router } from 'express';
import { prisma, type WithdrawalStatus } from '@dtonpay/database';
import {
  ConflictError,
  createContestSchema,
  createTaskSchema,
  HONESTY_DISCLOSURES,
  nanoToTon,
  NotFoundError,
  paginationQuerySchema,
  tonToNano,
  updateCampaignSettingsSchema,
  updateTaskSchema,
  updateUserStatusSchema,
  withdrawalApproveRejectSchema,
  withdrawalMarkPaidSchema,
} from '@dtonpay/shared';
import {
  type AuthenticatedRequest,
  requireAdminAuth,
  requireRole,
} from '../middleware/auth.js';
import { transitionWithdrawal } from '../services/airdropService.js';
import { recordAdminAudit } from '../services/auditService.js';
import {
  formatSettingsResponse,
  getOrCreateCampaignSettings,
} from '../services/campaignService.js';
import { getQualifiedReferralLeaderboard } from '../services/leaderboardService.js';
import { createLedgerEntryOnce, getUserBalanceSummary } from '../services/ledgerService.js';
import { serializeJson } from '../utils/serialize.js';

export const adminRouter = Router();

// Every admin endpoint requires a valid authenticated admin session
adminRouter.use(requireAdminAuth);

// ---- Dashboard Overview ----
adminRouter.get('/summary', requireRole('SUPPORT'), async (_req, res, next) => {
  try {
    const sevenDaysAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
    const [
      totalUsers,
      activeUsers,
      qualifiedReferrals,
      creditsAgg,
      pendingWithdrawals,
      approvedWithdrawals,
      paidWithdrawals,
      activeTasks,
      latestContest,
      settings,
    ] = await Promise.all([
      prisma.user.count(),
      prisma.user.count({ where: { status: 'ACTIVE', lastActiveAt: { gte: sevenDaysAgo } } }),
      prisma.referral.count({ where: { status: 'QUALIFIED' } }),
      prisma.rewardLedgerEntry.aggregate({
        where: { amountNano: { gt: 0n }, type: { not: 'WITHDRAWAL_RELEASE' } },
        _sum: { amountNano: true },
      }),
      prisma.withdrawal.count({ where: { status: 'PENDING' } }),
      prisma.withdrawal.count({ where: { status: 'APPROVED' } }),
      prisma.withdrawal.count({ where: { status: 'PAID' } }),
      prisma.task.count({ where: { isActive: true, isArchived: false } }),
      prisma.contest.findFirst({ orderBy: { createdAt: 'desc' } }),
      getOrCreateCampaignSettings(prisma),
    ]);

    const totalRewardsCreditedNano = creditsAgg._sum.amountNano ?? 0n;

    res.json({
      success: true,
      data: serializeJson({
        metrics: {
          totalUsers,
          activeUsers,
          qualifiedReferrals,
          totalRewardsCreditedNano: totalRewardsCreditedNano.toString(),
          totalRewardsCreditedTon: nanoToTon(totalRewardsCreditedNano),
          pendingWithdrawals,
          approvedWithdrawals,
          paidWithdrawals,
          activeTasks,
          contestStatus: latestContest?.status ?? 'NONE',
          contestTitle: latestContest?.title ?? null,
        },
        campaign: formatSettingsResponse(settings),
        dataSourceNotice:
          'Metrics reflect recorded application database entries only. On-chain wallet balances and funding are NOT automatically verified in Phase 1.',
        disclosures: HONESTY_DISCLOSURES,
      }),
    });
  } catch (err) {
    next(err);
  }
});

// ---- Users ----
adminRouter.get('/users', requireRole('SUPPORT'), async (req, res, next) => {
  try {
    const query = paginationQuerySchema.parse(req.query);
    const statusFilter: 'ACTIVE' | 'SUSPENDED' | undefined =
      req.query.status === 'ACTIVE' || req.query.status === 'SUSPENDED'
        ? req.query.status
        : undefined;

    const where = {
      ...(statusFilter ? { status: statusFilter } : {}),
      ...(query.search
        ? {
            OR: [
              { username: { contains: query.search, mode: 'insensitive' as const } },
              { firstName: { contains: query.search, mode: 'insensitive' as const } },
              { referralCode: { contains: query.search, mode: 'insensitive' as const } },
              ...(/^\d+$/.test(query.search) ? [{ telegramId: BigInt(query.search) }] : []),
            ],
          }
        : {}),
    };

    const [total, users] = await Promise.all([
      prisma.user.count({ where }),
      prisma.user.findMany({
        where,
        orderBy: { createdAt: query.sortOrder },
        skip: (query.page - 1) * query.limit,
        take: query.limit,
        include: {
          _count: {
            select: {
              taskCompletions: true,
              referralsSent: true,
              withdrawals: true,
            },
          },
        },
      }),
    ]);

    const items = await Promise.all(
      users.map(async (u) => {
        const balance = await getUserBalanceSummary(prisma, u.id);
        return {
          ...u,
          balance,
        };
      }),
    );

    res.json({
      success: true,
      data: serializeJson({
        items,
        pagination: {
          page: query.page,
          limit: query.limit,
          total,
          totalPages: Math.ceil(total / query.limit) || 1,
        },
      }),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.get('/users/:id', requireRole('SUPPORT'), async (req, res, next) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: String(req.params.id) },
      include: {
        referredBy: { select: { id: true, username: true, referralCode: true } },
        taskCompletions: {
          include: { task: { select: { id: true, title: true, type: true } } },
          orderBy: { completedAt: 'desc' },
        },
        referralsSent: {
          include: {
            referred: { select: { id: true, username: true, createdAt: true, status: true } },
          },
          orderBy: { createdAt: 'desc' },
        },
        ledgerEntries: { orderBy: { createdAt: 'desc' }, take: 100 },
        withdrawals: { orderBy: { createdAt: 'desc' }, take: 50 },
      },
    });
    if (!user) throw new NotFoundError('User not found.');
    const balance = await getUserBalanceSummary(prisma, user.id);
    res.json({ success: true, data: serializeJson({ user, balance }) });
  } catch (err) {
    next(err);
  }
});

adminRouter.patch(
  '/users/:id/status',
  requireRole('ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const body = updateUserStatusSchema.parse(req.body);
      const userId = String(req.params.id);
      const existing = await prisma.user.findUnique({ where: { id: userId } });
      if (!existing) throw new NotFoundError('User not found.');

      const updated = await prisma.user.update({
        where: { id: userId },
        data: {
          status: body.status,
          flaggedReason: body.status === 'SUSPENDED' ? body.reason ?? existing.flaggedReason : null,
        },
      });

      await recordAdminAudit(prisma, {
        adminId: req.admin!.sub,
        action: body.status === 'SUSPENDED' ? 'USER_SUSPENDED' : 'USER_REACTIVATED',
        entityType: 'USER',
        entityId: userId,
        ipAddress: req.ip ?? null,
        details: { previousStatus: existing.status, newStatus: body.status, reason: body.reason },
      });

      res.json({ success: true, data: serializeJson({ user: updated }) });
    } catch (err) {
      next(err);
    }
  },
);

// ---- Tasks ----
adminRouter.get('/tasks', requireRole('SUPPORT'), async (req, res, next) => {
  try {
    const includeArchived = req.query.includeArchived === 'true';
    const tasks = await prisma.task.findMany({
      where: includeArchived ? {} : { isArchived: false },
      orderBy: [{ sortOrder: 'asc' }, { createdAt: 'asc' }],
      include: { _count: { select: { completions: true } } },
    });

    res.json({
      success: true,
      data: serializeJson({
        items: tasks.map((t) => ({
          ...t,
          rewardTon: nanoToTon(t.rewardNano),
        })),
      }),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.post('/tasks', requireRole('ADMIN'), async (req: AuthenticatedRequest, res, next) => {
  try {
    const body = createTaskSchema.parse(req.body);
    const task = await prisma.task.create({
      data: {
        title: body.title,
        description: body.description,
        instructions: body.instructions ?? null,
        type: body.type,
        verificationMethod: body.verificationMethod,
        targetUrl: body.targetUrl ?? null,
        telegramChatId: body.telegramChatId ?? null,
        rewardNano: tonToNano(body.rewardTon),
        sortOrder: body.sortOrder,
        isActive: body.isActive,
      },
    });

    await recordAdminAudit(prisma, {
      adminId: req.admin!.sub,
      action: 'TASK_CREATED',
      entityType: 'TASK',
      entityId: task.id,
      ipAddress: req.ip ?? null,
      details: { title: task.title, type: task.type, rewardNano: task.rewardNano.toString() },
    });

    res.status(201).json({
      success: true,
      data: serializeJson({ task: { ...task, rewardTon: nanoToTon(task.rewardNano) } }),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.patch(
  '/tasks/:id',
  requireRole('ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const taskId = String(req.params.id);
      const body = updateTaskSchema.parse(req.body);
      const existing = await prisma.task.findUnique({ where: { id: taskId } });
      if (!existing) throw new NotFoundError('Task not found.');

      const task = await prisma.task.update({
        where: { id: taskId },
        data: {
          ...(body.title !== undefined ? { title: body.title } : {}),
          ...(body.description !== undefined ? { description: body.description } : {}),
          ...(body.instructions !== undefined ? { instructions: body.instructions } : {}),
          ...(body.type !== undefined ? { type: body.type } : {}),
          ...(body.verificationMethod !== undefined
            ? { verificationMethod: body.verificationMethod }
            : {}),
          ...(body.targetUrl !== undefined ? { targetUrl: body.targetUrl } : {}),
          ...(body.telegramChatId !== undefined ? { telegramChatId: body.telegramChatId } : {}),
          ...(body.rewardTon !== undefined ? { rewardNano: tonToNano(body.rewardTon) } : {}),
          ...(body.sortOrder !== undefined ? { sortOrder: body.sortOrder } : {}),
          ...(body.isActive !== undefined ? { isActive: body.isActive } : {}),
          ...(body.isArchived !== undefined ? { isArchived: body.isArchived } : {}),
        },
      });

      await recordAdminAudit(prisma, {
        adminId: req.admin!.sub,
        action: 'TASK_UPDATED',
        entityType: 'TASK',
        entityId: task.id,
        ipAddress: req.ip ?? null,
        details: body,
      });

      res.json({
        success: true,
        data: serializeJson({ task: { ...task, rewardTon: nanoToTon(task.rewardNano) } }),
      });
    } catch (err) {
      next(err);
    }
  },
);

adminRouter.delete(
  '/tasks/:id',
  requireRole('ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const taskId = String(req.params.id);
      const existing = await prisma.task.findUnique({ where: { id: taskId } });
      if (!existing) throw new NotFoundError('Task not found.');

      // Archive safely to preserve historical TaskCompletion records
      const task = await prisma.task.update({
        where: { id: taskId },
        data: { isActive: false, isArchived: true },
      });

      await recordAdminAudit(prisma, {
        adminId: req.admin!.sub,
        action: 'TASK_ARCHIVED',
        entityType: 'TASK',
        entityId: task.id,
        ipAddress: req.ip ?? null,
      });

      res.json({ success: true, data: serializeJson({ task }) });
    } catch (err) {
      next(err);
    }
  },
);

// ---- Withdrawals ----
adminRouter.get('/withdrawals', requireRole('SUPPORT'), async (req, res, next) => {
  try {
    const query = paginationQuerySchema.parse(req.query);
    const allowedStatuses: WithdrawalStatus[] = ['PENDING', 'APPROVED', 'REJECTED', 'PAID'];
    const statusFilter = allowedStatuses.includes(req.query.status as WithdrawalStatus)
      ? (req.query.status as WithdrawalStatus)
      : undefined;

    const where = {
      ...(statusFilter ? { status: statusFilter } : {}),
      ...(query.search
        ? {
            OR: [
              { walletAddress: { contains: query.search, mode: 'insensitive' as const } },
              { txReference: { contains: query.search, mode: 'insensitive' as const } },
              { user: { username: { contains: query.search, mode: 'insensitive' as const } } },
            ],
          }
        : {}),
    };

    const [total, items] = await Promise.all([
      prisma.withdrawal.count({ where }),
      prisma.withdrawal.findMany({
        where,
        orderBy: { createdAt: query.sortOrder },
        skip: (query.page - 1) * query.limit,
        take: query.limit,
        include: {
          user: { select: { id: true, telegramId: true, username: true, firstName: true } },
          reviewedBy: { select: { id: true, name: true, email: true } },
          paidBy: { select: { id: true, name: true, email: true } },
        },
      }),
    ]);

    res.json({
      success: true,
      data: serializeJson({
        items: items.map((w) => ({
          ...w,
          amountTon: nanoToTon(w.amountNano),
        })),
        pagination: {
          page: query.page,
          limit: query.limit,
          total,
          totalPages: Math.ceil(total / query.limit) || 1,
        },
      }),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.get('/withdrawals/:id', requireRole('SUPPORT'), async (req, res, next) => {
  try {
    const w = await prisma.withdrawal.findUnique({
      where: { id: String(req.params.id) },
      include: {
        user: { select: { id: true, telegramId: true, username: true, firstName: true, status: true } },
        reviewedBy: { select: { id: true, name: true, email: true } },
        paidBy: { select: { id: true, name: true, email: true } },
      },
    });
    if (!w) throw new NotFoundError('Withdrawal not found.');
    res.json({ success: true, data: serializeJson({ withdrawal: { ...w, amountTon: nanoToTon(w.amountNano) } }) });
  } catch (err) {
    next(err);
  }
});

adminRouter.post(
  '/withdrawals/:id/approve',
  requireRole('ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const body = withdrawalApproveRejectSchema.parse(req.body);
      const updated = await transitionWithdrawal({
        withdrawalId: String(req.params.id),
        targetStatus: 'APPROVED',
        adminId: req.admin!.sub,
        adminNote: body.adminNote,
        ipAddress: req.ip ?? null,
      });
      res.json({ success: true, data: serializeJson({ withdrawal: { ...updated, amountTon: nanoToTon(updated.amountNano) } }) });
    } catch (err) {
      next(err);
    }
  },
);

adminRouter.post(
  '/withdrawals/:id/reject',
  requireRole('ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const body = withdrawalApproveRejectSchema.parse(req.body);
      const updated = await transitionWithdrawal({
        withdrawalId: String(req.params.id),
        targetStatus: 'REJECTED',
        adminId: req.admin!.sub,
        adminNote: body.adminNote,
        ipAddress: req.ip ?? null,
      });
      res.json({ success: true, data: serializeJson({ withdrawal: { ...updated, amountTon: nanoToTon(updated.amountNano) } }) });
    } catch (err) {
      next(err);
    }
  },
);

adminRouter.post(
  '/withdrawals/:id/mark-paid',
  requireRole('ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const body = withdrawalMarkPaidSchema.parse(req.body);
      const updated = await transitionWithdrawal({
        withdrawalId: String(req.params.id),
        targetStatus: 'PAID',
        adminId: req.admin!.sub,
        txReference: body.txReference,
        paymentNote: body.paymentNote,
        ipAddress: req.ip ?? null,
      });
      res.json({ success: true, data: serializeJson({ withdrawal: { ...updated, amountTon: nanoToTon(updated.amountNano) } }) });
    } catch (err) {
      next(err);
    }
  },
);

// ---- Referrals & Leaderboard ----
adminRouter.get('/referrals', requireRole('SUPPORT'), async (req, res, next) => {
  try {
    const query = paginationQuerySchema.parse(req.query);
    const [total, items] = await Promise.all([
      prisma.referral.count(),
      prisma.referral.findMany({
        orderBy: { createdAt: query.sortOrder },
        skip: (query.page - 1) * query.limit,
        take: query.limit,
        include: {
          referrer: { select: { id: true, username: true, telegramId: true, referralCode: true } },
          referred: { select: { id: true, username: true, telegramId: true, status: true } },
        },
      }),
    ]);

    res.json({
      success: true,
      data: serializeJson({
        items: items.map((r) => ({ ...r, rewardTonSnapshot: nanoToTon(r.rewardNanoSnapshot) })),
        pagination: {
          page: query.page,
          limit: query.limit,
          total,
          totalPages: Math.ceil(total / query.limit) || 1,
        },
      }),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.get('/leaderboard', requireRole('SUPPORT'), async (req, res, next) => {
  try {
    const limit = Math.min(Math.max(Number(req.query.limit || 20), 1), 100);
    const items = await getQualifiedReferralLeaderboard(limit);
    res.json({ success: true, data: { items } });
  } catch (err) {
    next(err);
  }
});

// ---- Campaign Settings ----
adminRouter.get('/settings', requireRole('SUPPORT'), async (_req, res, next) => {
  try {
    const settings = await getOrCreateCampaignSettings(prisma);
    res.json({ success: true, data: serializeJson({ settings: formatSettingsResponse(settings) }) });
  } catch (err) {
    next(err);
  }
});

adminRouter.patch(
  '/settings',
  requireRole('SUPER_ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const body = updateCampaignSettingsSchema.parse(req.body);
      await getOrCreateCampaignSettings(prisma);

      const updated = await prisma.campaignSettings.update({
        where: { id: 1 },
        data: {
          ...(body.campaignName !== undefined ? { campaignName: body.campaignName } : {}),
          ...(body.welcomeRewardTon !== undefined
            ? { welcomeRewardNano: tonToNano(body.welcomeRewardTon) }
            : {}),
          ...(body.referralRewardTon !== undefined
            ? { referralRewardNano: tonToNano(body.referralRewardTon) }
            : {}),
          ...(body.minWithdrawalTon !== undefined
            ? { minWithdrawalNano: tonToNano(body.minWithdrawalTon) }
            : {}),
          ...(body.displayRewardPoolTon !== undefined
            ? { displayRewardPoolNano: tonToNano(body.displayRewardPoolTon) }
            : {}),
          ...(body.contestPrizePoolTon !== undefined
            ? { contestPrizePoolNano: tonToNano(body.contestPrizePoolTon) }
            : {}),
          ...(body.contestWinnerCount !== undefined
            ? { contestWinnerCount: body.contestWinnerCount }
            : {}),
          ...(body.requireTaskForReferralQualification !== undefined
            ? { requireTaskForReferralQualification: body.requireTaskForReferralQualification }
            : {}),
          ...(body.minTasksForReferralQualification !== undefined
            ? { minTasksForReferralQualification: body.minTasksForReferralQualification }
            : {}),
          ...(body.minTasksForWelcomeReward !== undefined
            ? { minTasksForWelcomeReward: body.minTasksForWelcomeReward }
            : {}),
          ...(body.welcomeMessage !== undefined ? { welcomeMessage: body.welcomeMessage } : {}),
          ...(body.rulesMessage !== undefined ? { rulesMessage: body.rulesMessage } : {}),
          ...(body.payoutNoticeMessage !== undefined
            ? { payoutNoticeMessage: body.payoutNoticeMessage }
            : {}),
          ...(body.isPoolFundingVerified !== undefined
            ? { isPoolFundingVerified: body.isPoolFundingVerified }
            : {}),
          ...(body.fundingVerificationNote !== undefined
            ? { fundingVerificationNote: body.fundingVerificationNote }
            : {}),
        },
      });

      // Historical RewardLedgerEntry records are intentionally NEVER modified when settings change.
      await recordAdminAudit(prisma, {
        adminId: req.admin!.sub,
        action: 'SETTINGS_UPDATED',
        entityType: 'CAMPAIGN_SETTINGS',
        entityId: '1',
        ipAddress: req.ip ?? null,
        details: body,
      });

      res.json({ success: true, data: serializeJson({ settings: formatSettingsResponse(updated) }) });
    } catch (err) {
      next(err);
    }
  },
);

// ---- Contests ----
adminRouter.get('/contests', requireRole('SUPPORT'), async (_req, res, next) => {
  try {
    const contests = await prisma.contest.findMany({
      orderBy: { createdAt: 'desc' },
      include: {
        winners: {
          orderBy: { rank: 'asc' },
          include: { user: { select: { id: true, username: true, firstName: true } } },
        },
        approvedBy: { select: { id: true, name: true, email: true } },
      },
    });
    res.json({
      success: true,
      data: serializeJson({
        items: contests.map((c) => ({
          ...c,
          prizePoolTon: nanoToTon(c.prizePoolNano),
          winners: c.winners.map((w) => ({ ...w, prizeTon: nanoToTon(w.prizeNano) })),
        })),
      }),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.post(
  '/contests',
  requireRole('SUPER_ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const body = createContestSchema.parse(req.body);
      const contest = await prisma.contest.create({
        data: {
          title: body.title,
          description: body.description ?? null,
          prizePoolNano: tonToNano(body.prizePoolTon),
          winnerCount: body.winnerCount,
          startsAt: new Date(body.startsAt),
          endsAt: new Date(body.endsAt),
          eligibilityRule: body.eligibilityRule ?? null,
          prizeAllocationJson: body.prizeAllocationJson,
          status: 'DRAFT',
        },
      });

      await recordAdminAudit(prisma, {
        adminId: req.admin!.sub,
        action: 'CONTEST_CREATED',
        entityType: 'CONTEST',
        entityId: contest.id,
        ipAddress: req.ip ?? null,
        details: body,
      });

      res.status(201).json({ success: true, data: serializeJson({ contest }) });
    } catch (err) {
      next(err);
    }
  },
);

adminRouter.post(
  '/contests/:id/approve',
  requireRole('SUPER_ADMIN'),
  async (req: AuthenticatedRequest, res, next) => {
    try {
      const contestId = String(req.params.id);
      const result = await prisma.$transaction(async (tx) => {
        const contest = await tx.contest.findUnique({ where: { id: contestId } });
        if (!contest) throw new NotFoundError('Contest not found.');
        if (contest.status === 'APPROVED' || contest.status === 'PAID') {
          throw new ConflictError('Contest results have already been approved.');
        }

        const leaders = await getQualifiedReferralLeaderboard(contest.winnerCount, tx as typeof prisma, {
          startsAt: contest.startsAt,
          endsAt: contest.endsAt,
        });

        const weightsRaw = Array.isArray(contest.prizeAllocationJson)
          ? (contest.prizeAllocationJson as number[])
          : leaders.map(() => 1);
        const totalWeight = weightsRaw.slice(0, leaders.length).reduce((a, b) => a + b, 0) || 1;

        const createdWinners = [];
        for (let i = 0; i < leaders.length; i++) {
          const leader = leaders[i]!;
          const weight = weightsRaw[i] ?? 0;
          // Exact integer BigInt division with scaled weight (x10000) to avoid float precision issues
          const scaledWeight = BigInt(Math.round(weight * 10_000));
          const scaledTotal = BigInt(Math.round(totalWeight * 10_000));
          const prizeNano = (contest.prizePoolNano * scaledWeight) / scaledTotal;

          const ledgerRes = await createLedgerEntryOnce(tx, {
            userId: leader.userId,
            type: 'CONTEST_PRIZE',
            amountNano: prizeNano,
            idempotencyKey: `contest:${contest.id}:winner:${leader.userId}`,
            description: `Contest prize (Rank #${leader.rank}): ${contest.title}`,
            referenceType: 'CONTEST',
            referenceId: contest.id,
          });

          const winner = await tx.contestWinner.create({
            data: {
              contestId: contest.id,
              userId: leader.userId,
              rank: leader.rank,
              qualifiedReferrals: leader.qualifiedReferrals,
              prizeNano,
              creditedLedgerId: ledgerRes.entry.id,
            },
          });
          createdWinners.push(winner);
        }

        const updatedContest = await tx.contest.update({
          where: { id: contest.id },
          data: {
            status: 'APPROVED',
            approvedById: req.admin!.sub,
            approvedAt: new Date(),
          },
        });

        await recordAdminAudit(tx, {
          adminId: req.admin!.sub,
          action: 'CONTEST_APPROVED',
          entityType: 'CONTEST',
          entityId: contest.id,
          ipAddress: req.ip ?? null,
          details: { winnerCount: createdWinners.length },
        });

        return { contest: updatedContest, winners: createdWinners };
      });

      res.json({ success: true, data: serializeJson(result) });
    } catch (err) {
      next(err);
    }
  },
);

// ---- Audit Logs ----
adminRouter.get('/audit-logs', requireRole('ADMIN'), async (req, res, next) => {
  try {
    const query = paginationQuerySchema.parse(req.query);
    const [total, items] = await Promise.all([
      prisma.adminAuditLog.count(),
      prisma.adminAuditLog.findMany({
        orderBy: { createdAt: query.sortOrder },
        skip: (query.page - 1) * query.limit,
        take: query.limit,
        include: { admin: { select: { id: true, name: true, email: true, role: true } } },
      }),
    ]);

    res.json({
      success: true,
      data: serializeJson({
        items,
        pagination: {
          page: query.page,
          limit: query.limit,
          total,
          totalPages: Math.ceil(total / query.limit) || 1,
        },
      }),
    });
  } catch (err) {
    next(err);
  }
});
