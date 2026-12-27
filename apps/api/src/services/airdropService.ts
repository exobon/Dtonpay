import crypto from 'node:crypto';
import { prisma, type PrismaClient, type WithdrawalStatus } from '@dtonpay/database';
import {
  ConflictError,
  ForbiddenError,
  nanoToTon,
  NotFoundError,
  tonToNano,
  validateTonAddress,
  ValidationError,
  WITHDRAWAL_ALLOWED_TRANSITIONS,
} from '@dtonpay/shared';
import { recordAdminAudit } from './auditService.js';
import { getOrCreateCampaignSettings } from './campaignService.js';
import { createLedgerEntryOnce, getUserBalanceSummary } from './ledgerService.js';

export function generateReferralCode(telegramId: bigint): string {
  const random = crypto.randomBytes(3).toString('hex').toUpperCase();
  const tail = telegramId.toString(36).toUpperCase().slice(-4);
  return `TON${tail}${random}`;
}

export interface RegisterUserInput {
  telegramId: string;
  username?: string | null;
  firstName?: string | null;
  lastName?: string | null;
  languageCode?: string | null;
  referralCode?: string | null;
}

/**
 * Registers a Telegram user idempotently, attributes valid referrals (blocking self-referral
 * and duplicate attribution), and awards the welcome reward at most once.
 */
export async function registerUser(input: RegisterUserInput, db: PrismaClient = prisma) {
  const tgId = BigInt(input.telegramId);
  const rawRefCode = input.referralCode?.trim().replace(/^ref_/i, '') || null;

  return db.$transaction(async (tx) => {
    const settings = await getOrCreateCampaignSettings(tx);
    let user = await tx.user.findUnique({ where: { telegramId: tgId } });
    const isNewUser = !user;
    let referralAttributed = false;
    let referralRejectedReason: string | null = null;

    if (!user) {
      let referrerId: string | null = null;
      if (rawRefCode) {
        const referrer = await tx.user.findUnique({
          where: { referralCode: rawRefCode },
        });
        if (!referrer) {
          referralRejectedReason = 'REFERRAL_CODE_NOT_FOUND';
        } else if (referrer.telegramId === tgId) {
          referralRejectedReason = 'SELF_REFERRAL_REJECTED';
        } else if (referrer.status !== 'ACTIVE') {
          referralRejectedReason = 'REFERRER_INACTIVE';
        } else {
          referrerId = referrer.id;
        }
      }

      const referralCode = generateReferralCode(tgId);
      user = await tx.user.create({
        data: {
          telegramId: tgId,
          username: input.username ?? null,
          firstName: input.firstName ?? null,
          lastName: input.lastName ?? null,
          languageCode: input.languageCode ?? null,
          referralCode,
          referredById: referrerId,
          status: 'ACTIVE',
          lastActiveAt: new Date(),
        },
      });

      if (referrerId) {
        // Basic anti-abuse heuristic: flag if referrer received > 20 referrals in the last hour
        const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
        const recentRefCount = await tx.referral.count({
          where: { referrerId, createdAt: { gte: oneHourAgo } },
        });
        const flagReason =
          recentRefCount >= 20
            ? 'High referral velocity (>20/hour) — flagged for manual review'
            : null;

        await tx.referral.create({
          data: {
            referrerId,
            referredId: user.id,
            status: flagReason ? 'FLAGGED' : 'PENDING',
            flagReason,
          },
        });
        referralAttributed = true;
      }

      // Queue welcome notification
      await tx.botNotification.create({
        data: {
          userId: user.id,
          telegramId: tgId,
          eventType: 'WELCOME',
          message: settings.welcomeMessage,
        },
      });
    } else {
      // Existing user: update profile metadata, never re-attribute referral
      if (rawRefCode && rawRefCode !== user.referralCode) {
        referralRejectedReason = 'DUPLICATE_REFERRAL_PREVENTED';
      } else if (rawRefCode && rawRefCode === user.referralCode) {
        referralRejectedReason = 'SELF_REFERRAL_REJECTED';
      }
      user = await tx.user.update({
        where: { id: user.id },
        data: {
          username: input.username ?? user.username,
          firstName: input.firstName ?? user.firstName,
          lastName: input.lastName ?? user.lastName,
          languageCode: input.languageCode ?? user.languageCode,
          lastActiveAt: new Date(),
        },
      });
    }

    // Award welcome reward once (idempotent via unique idempotencyKey)
    let welcomeRewardCredited = false;
    if (
      user.status === 'ACTIVE' &&
      !user.welcomeRewardedAt &&
      settings.welcomeRewardNano > 0n &&
      settings.minTasksForWelcomeReward === 0
    ) {
      const ledgerRes = await createLedgerEntryOnce(tx, {
        userId: user.id,
        type: 'WELCOME_REWARD',
        amountNano: settings.welcomeRewardNano,
        idempotencyKey: `welcome:${user.id}`,
        description: `Welcome reward (${nanoToTon(settings.welcomeRewardNano, { suffix: true })})`,
        referenceType: 'USER',
        referenceId: user.id,
      });

      if (ledgerRes.created) {
        welcomeRewardCredited = true;
        user = await tx.user.update({
          where: { id: user.id },
          data: { welcomeRewardedAt: new Date() },
        });
        await tx.botNotification.create({
          data: {
            userId: user.id,
            telegramId: tgId,
            eventType: 'REWARD_CREDITED',
            message: `Welcome reward credited: ${nanoToTon(settings.welcomeRewardNano, { suffix: true })}.`,
          },
        });
      }
    }

    // If referrals do not require tasks, qualify immediately on signup
    if (
      isNewUser &&
      referralAttributed &&
      user.referredById &&
      !settings.requireTaskForReferralQualification
    ) {
      await tryQualifyReferral(tx, user.id, settings);
    }

    const balance = await getUserBalanceSummary(tx, user.id);

    return {
      isNewUser,
      user,
      referralAttributed,
      referralRejectedReason,
      welcomeRewardCredited,
      balance,
      settings,
    };
  });
}

/**
 * Checks if a user's pending referral now meets qualification rules and credits the referrer once.
 */
async function tryQualifyReferral(
  tx: Parameters<Parameters<PrismaClient['$transaction']>[0]>[0],
  referredUserId: string,
  settings: {
    referralRewardNano: bigint;
    requireTaskForReferralQualification: boolean;
    minTasksForReferralQualification: number;
  },
) {
  const referral = await tx.referral.findUnique({
    where: { referredId: referredUserId },
    include: { referrer: true },
  });

  if (!referral || referral.status !== 'PENDING') {
    return { qualified: false };
  }

  if (referral.referrer.status !== 'ACTIVE') {
    return { qualified: false };
  }

  if (settings.requireTaskForReferralQualification) {
    const completedCount = await tx.taskCompletion.count({
      where: { userId: referredUserId, status: 'COMPLETED' },
    });
    if (completedCount < settings.minTasksForReferralQualification) {
      return { qualified: false };
    }
  }

  const rewardNano = settings.referralRewardNano;
  const ledgerRes = await createLedgerEntryOnce(tx, {
    userId: referral.referrerId,
    type: 'REFERRAL_REWARD',
    amountNano: rewardNano,
    idempotencyKey: `referral:${referral.id}`,
    description: `Qualified referral reward (${nanoToTon(rewardNano, { suffix: true })})`,
    referenceType: 'REFERRAL',
    referenceId: referral.id,
  });

  if (!ledgerRes.created) {
    return { qualified: false };
  }

  await tx.referral.update({
    where: { id: referral.id },
    data: {
      status: 'QUALIFIED',
      qualifiedAt: new Date(),
      rewardNanoSnapshot: rewardNano,
    },
  });

  await tx.botNotification.create({
    data: {
      userId: referral.referrerId,
      telegramId: referral.referrer.telegramId,
      eventType: 'REFERRAL_QUALIFIED',
      message: `A friend you invited has qualified! You earned ${nanoToTon(rewardNano, { suffix: true })}.`,
    },
  });

  return { qualified: true, rewardNano };
}

export interface VerifyTaskInput {
  telegramId: string;
  taskId: string;
  evidence?: string;
  memberStatus?: string;
  telegramCheckPassed?: boolean;
}

/**
 * Verifies/records a task completion once per user per task.
 * - Telegram tasks require `telegramCheckPassed === true` from the bot's `getChatMember` check.
 * - X tasks are honestly recorded with `SELF_ATTESTATION` unless an official integration exists.
 */
export async function verifyAndCompleteTask(input: VerifyTaskInput, db: PrismaClient = prisma) {
  const tgId = BigInt(input.telegramId);

  return db.$transaction(async (tx) => {
    const user = await tx.user.findUnique({ where: { telegramId: tgId } });
    if (!user) throw new NotFoundError('User not found. Please send /start first.');
    if (user.status !== 'ACTIVE') {
      throw new ForbiddenError('Your account is suspended and cannot claim tasks.');
    }

    const task = await tx.task.findUnique({ where: { id: input.taskId } });
    if (!task || task.isArchived || !task.isActive) {
      throw new NotFoundError('Task not found or no longer active.');
    }

    const existing = await tx.taskCompletion.findUnique({
      where: { userId_taskId: { userId: user.id, taskId: task.id } },
    });
    if (existing) {
      throw new ConflictError('You have already completed this task.');
    }

    let evidence = input.evidence?.trim() || null;

    if (task.verificationMethod === 'TELEGRAM_GET_CHAT_MEMBER') {
      if (!input.telegramCheckPassed) {
        throw new ValidationError(
          'Telegram membership could not be verified. Please join the channel and try again. Note: the bot needs suitable channel access/permissions for getChatMember.',
        );
      }
      evidence = evidence ?? `getChatMember:${input.memberStatus || 'member'}`;
    } else if (task.verificationMethod === 'SELF_ATTESTATION') {
      evidence =
        evidence ??
        'SELF_ATTESTED_BY_USER (not automatically verified via official X API)';
    }

    const completion = await tx.taskCompletion.create({
      data: {
        userId: user.id,
        taskId: task.id,
        verificationMethod: task.verificationMethod,
        status: task.verificationMethod === 'MANUAL_REVIEW' ? 'PENDING_REVIEW' : 'COMPLETED',
        evidence,
        rewardNanoSnapshot: task.rewardNano,
      },
    });

    let taskRewardCredited = false;
    if (completion.status === 'COMPLETED' && task.rewardNano > 0n) {
      const ledgerRes = await createLedgerEntryOnce(tx, {
        userId: user.id,
        type: 'TASK_REWARD',
        amountNano: task.rewardNano,
        idempotencyKey: `task:${user.id}:${task.id}`,
        description:
          task.verificationMethod === 'SELF_ATTESTATION'
            ? `Task reward (self-attested): ${task.title}`
            : `Task reward: ${task.title}`,
        referenceType: 'TASK_COMPLETION',
        referenceId: completion.id,
      });
      taskRewardCredited = ledgerRes.created;
    }

    const settings = await getOrCreateCampaignSettings(tx);
    let referralQualified = false;
    if (completion.status === 'COMPLETED') {
      const refResult = await tryQualifyReferral(tx, user.id, settings);
      referralQualified = refResult.qualified;

      await tx.botNotification.create({
        data: {
          userId: user.id,
          telegramId: user.telegramId,
          eventType: 'TASK_COMPLETED',
          message:
            task.verificationMethod === 'SELF_ATTESTATION'
              ? `Task recorded (self-attestation): "${task.title}". Reward: ${nanoToTon(task.rewardNano, { suffix: true })}. Note: X tasks are not automatically verified.`
              : `Task verified: "${task.title}". Reward: ${nanoToTon(task.rewardNano, { suffix: true })}.`,
        },
      });
    }

    const balance = await getUserBalanceSummary(tx, user.id);

    return {
      completion,
      task,
      taskRewardCredited,
      referralQualified,
      balance,
    };
  });
}

export interface RequestWithdrawalInput {
  telegramId: string;
  amountTon: string;
  walletAddress: string;
}

/**
 * Atomically checks balance, reserves the withdrawal amount in the immutable ledger,
 * and creates a PENDING withdrawal request for manual admin review.
 */
export async function requestWithdrawal(
  input: RequestWithdrawalInput,
  db: PrismaClient = prisma,
) {
  const tgId = BigInt(input.telegramId);
  const amountNano = tonToNano(input.amountTon);
  const addressValidation = validateTonAddress(input.walletAddress);
  if (!addressValidation.valid || !addressValidation.normalized) {
    throw new ValidationError(addressValidation.reason ?? 'Invalid TON wallet address.');
  }
  const normalizedAddress = addressValidation.normalized;

  return db.$transaction(async (tx) => {
    const user = await tx.user.findUnique({ where: { telegramId: tgId } });
    if (!user) throw new NotFoundError('User not found. Please send /start first.');
    if (user.status !== 'ACTIVE') {
      throw new ForbiddenError('Your account is suspended and cannot request withdrawals.');
    }

    const settings = await getOrCreateCampaignSettings(tx);
    if (amountNano < settings.minWithdrawalNano) {
      throw new ValidationError(
        `Minimum withdrawal is ${nanoToTon(settings.minWithdrawalNano, { suffix: true })}.`,
      );
    }

    // Prevent overlapping PENDING withdrawal requests from the same user
    const openPending = await tx.withdrawal.count({
      where: { userId: user.id, status: 'PENDING' },
    });
    if (openPending > 0) {
      throw new ConflictError(
        'You already have a pending withdrawal request awaiting admin review. Please wait until it is processed.',
      );
    }

    const balance = await getUserBalanceSummary(tx, user.id);
    if (amountNano > balance.availableNano) {
      throw new ValidationError(
        `Insufficient available balance. Available: ${balance.availableTon} TON.`,
      );
    }

    // Flag shared wallet address across distinct users for manual review (never confiscates balance)
    const otherUsersWithSameWallet = await tx.withdrawal.findFirst({
      where: {
        walletAddress: normalizedAddress,
        userId: { not: user.id },
      },
      select: { id: true },
    });
    const flaggedReason = otherUsersWithSameWallet
      ? 'Wallet address previously used by another account — manual review recommended.'
      : null;

    const idempotencyKey = `wd_req:${user.id}:${crypto.randomUUID()}`;
    const withdrawal = await tx.withdrawal.create({
      data: {
        userId: user.id,
        amountNano,
        walletAddress: normalizedAddress,
        status: 'PENDING',
        idempotencyKey,
        flaggedReason,
      },
    });

    await createLedgerEntryOnce(tx, {
      userId: user.id,
      type: 'WITHDRAWAL_RESERVE',
      amountNano: -amountNano,
      idempotencyKey: `wd_reserve:${withdrawal.id}`,
      description: `Withdrawal reserved (PENDING manual review): ${nanoToTon(amountNano, { suffix: true })}`,
      referenceType: 'WITHDRAWAL',
      referenceId: withdrawal.id,
    });

    await tx.botNotification.create({
      data: {
        userId: user.id,
        telegramId: user.telegramId,
        eventType: 'WITHDRAWAL_SUBMITTED',
        message: `Withdrawal request submitted for ${nanoToTon(amountNano, { suffix: true })} to ${normalizedAddress}.\nStatus: PENDING.\nAll withdrawals are processed manually by an administrator — this is NOT an instant transfer.`,
      },
    });

    const updatedBalance = await getUserBalanceSummary(tx, user.id);
    return { withdrawal, balance: updatedBalance };
  });
}

export interface TransitionWithdrawalInput {
  withdrawalId: string;
  targetStatus: WithdrawalStatus;
  adminId: string;
  adminNote?: string;
  txReference?: string;
  paymentNote?: string;
  ipAddress?: string | null;
}

/**
 * Transitions a withdrawal request safely according to WITHDRAWAL_ALLOWED_TRANSITIONS.
 * - REJECTED releases the reserved balance via a WITHDRAWAL_RELEASE ledger entry.
 * - PAID requires a real external txReference and paymentNote, and NEVER double-debits.
 */
export async function transitionWithdrawal(
  input: TransitionWithdrawalInput,
  db: PrismaClient = prisma,
) {
  return db.$transaction(async (tx) => {
    const withdrawal = await tx.withdrawal.findUnique({
      where: { id: input.withdrawalId },
      include: { user: true },
    });
    if (!withdrawal) {
      throw new NotFoundError('Withdrawal request not found.');
    }

    const allowed = WITHDRAWAL_ALLOWED_TRANSITIONS[withdrawal.status] ?? [];
    if (!allowed.includes(input.targetStatus)) {
      throw new ConflictError(
        `Invalid withdrawal status transition from ${withdrawal.status} to ${input.targetStatus}.`,
      );
    }

    if (input.targetStatus === 'PAID') {
      if (!input.txReference || input.txReference.trim().length < 6) {
        throw new ValidationError(
          'A valid external transaction hash/reference is required before marking a withdrawal as PAID.',
        );
      }
      if (!input.paymentNote || input.paymentNote.trim().length < 2) {
        throw new ValidationError('A payment note is required when marking a withdrawal as PAID.');
      }
    }

    const now = new Date();
    const updated = await tx.withdrawal.update({
      where: { id: withdrawal.id },
      data: {
        status: input.targetStatus,
        ...(input.targetStatus === 'APPROVED' || input.targetStatus === 'REJECTED'
          ? {
              adminNote: input.adminNote?.trim() || null,
              reviewedById: input.adminId,
              reviewedAt: now,
            }
          : {}),
        ...(input.targetStatus === 'PAID'
          ? {
              txReference: input.txReference!.trim(),
              paymentNote: input.paymentNote!.trim(),
              paidById: input.adminId,
              paidAt: now,
            }
          : {}),
      },
    });

    if (input.targetStatus === 'REJECTED') {
      await createLedgerEntryOnce(tx, {
        userId: withdrawal.userId,
        type: 'WITHDRAWAL_RELEASE',
        amountNano: withdrawal.amountNano,
        idempotencyKey: `wd_release:${withdrawal.id}`,
        description: `Withdrawal rejected — reserved balance released: ${nanoToTon(withdrawal.amountNano, { suffix: true })}`,
        referenceType: 'WITHDRAWAL',
        referenceId: withdrawal.id,
      });
    }

    await recordAdminAudit(tx, {
      adminId: input.adminId,
      action: `WITHDRAWAL_${input.targetStatus}`,
      entityType: 'WITHDRAWAL',
      entityId: withdrawal.id,
      ipAddress: input.ipAddress ?? null,
      details: {
        previousStatus: withdrawal.status,
        newStatus: input.targetStatus,
        amountNano: withdrawal.amountNano.toString(),
        walletAddress: withdrawal.walletAddress,
        adminNote: input.adminNote ?? null,
        txReference: input.txReference ?? null,
        paymentNote: input.paymentNote ?? null,
      },
    });

    let notificationMessage = '';
    if (input.targetStatus === 'APPROVED') {
      notificationMessage = `Your withdrawal request (${nanoToTon(withdrawal.amountNano, { suffix: true })}) has been APPROVED for manual payout.\nNote: Funds have NOT been sent yet. You will be notified once an admin confirms the external transfer with a transaction reference.`;
    } else if (input.targetStatus === 'REJECTED') {
      notificationMessage = `Your withdrawal request (${nanoToTon(withdrawal.amountNano, { suffix: true })}) was REJECTED.\nReason: ${input.adminNote || 'Not specified'}.\nThe reserved amount has been returned to your available balance.`;
    } else if (input.targetStatus === 'PAID') {
      notificationMessage = `Your withdrawal (${nanoToTon(withdrawal.amountNano, { suffix: true })}) has been marked PAID by an admin.\nTx Reference: ${input.txReference}\nNote: ${input.paymentNote}`;
    }

    if (notificationMessage) {
      await tx.botNotification.create({
        data: {
          userId: withdrawal.userId,
          telegramId: withdrawal.user.telegramId,
          eventType: `WITHDRAWAL_${input.targetStatus}`,
          message: notificationMessage,
        },
      });
    }

    return updated;
  });
}
