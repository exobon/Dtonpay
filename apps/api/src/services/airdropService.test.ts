import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import type { PrismaClient } from '@dtonpay/database';
import {
  registerUser,
  requestWithdrawal,
  transitionWithdrawal,
  verifyAndCompleteTask,
} from './airdropService.js';
import { getUserBalanceSummary } from './ledgerService.js';

const VALID_WALLET = '0:' + 'b'.repeat(64);
const VALID_WALLET_2 = '0:' + 'c'.repeat(64);

function createInMemoryDb() {
  const users: any[] = [];
  const tasks: any[] = [];
  const taskCompletions: any[] = [];
  const referrals: any[] = [];
  const ledger: any[] = [];
  const withdrawals: any[] = [];
  const auditLogs: any[] = [];
  const notifications: any[] = [];

  let settings: any = {
    id: 1,
    campaignName: 'Dtonpay TON Airdrop',
    welcomeRewardNano: 3_000_000n,
    referralRewardNano: 5_000_000n,
    minWithdrawalNano: 3_000_000n,
    displayRewardPoolNano: 1_000_000_000_000n,
    contestPrizePoolNano: 150_000_000_000n,
    contestWinnerCount: 10,
    requireTaskForReferralQualification: true,
    minTasksForReferralQualification: 1,
    minTasksForWelcomeReward: 0,
    welcomeMessage: 'Welcome!',
    rulesMessage: 'Rules!',
    payoutNoticeMessage: 'Manual admin processing',
    isPoolFundingVerified: false,
    fundingVerificationNote: null,
    updatedAt: new Date(),
  };

  const tx: any = {
    campaignSettings: {
      upsert: async () => settings,
      update: async ({ data }: any) => {
        settings = { ...settings, ...data, updatedAt: new Date() };
        return settings;
      },
    },
    user: {
      findUnique: async ({ where }: any) =>
        users.find((u) =>
          where.id !== undefined
            ? u.id === where.id
            : where.telegramId !== undefined
              ? u.telegramId === where.telegramId
              : u.referralCode === where.referralCode,
        ) ?? null,
      create: async ({ data }: any) => {
        const row = { id: crypto.randomUUID(), ...data, createdAt: new Date(), updatedAt: new Date() };
        users.push(row);
        return row;
      },
      update: async ({ where, data }: any) => {
        const idx = users.findIndex((u) => u.id === where.id);
        users[idx] = { ...users[idx], ...data, updatedAt: new Date() };
        return users[idx];
      },
    },
    task: {
      findUnique: async ({ where }: any) => tasks.find((t) => t.id === where.id) ?? null,
    },
    taskCompletion: {
      findUnique: async ({ where }: any) =>
        taskCompletions.find(
          (c) => c.userId === where.userId_taskId.userId && c.taskId === where.userId_taskId.taskId,
        ) ?? null,
      count: async ({ where }: any) =>
        taskCompletions.filter((c) => c.userId === where.userId && c.status === where.status).length,
      create: async ({ data }: any) => {
        const row = { id: crypto.randomUUID(), ...data, completedAt: new Date() };
        taskCompletions.push(row);
        return row;
      },
    },
    referral: {
      findUnique: async ({ where, include }: any) => {
        const r = referrals.find((x) => x.referredId === where.referredId) ?? null;
        if (!r) return null;
        if (include?.referrer) {
          return { ...r, referrer: users.find((u) => u.id === r.referrerId) };
        }
        return r;
      },
      count: async ({ where }: any) =>
        referrals.filter((r) => r.referrerId === where.referrerId).length,
      create: async ({ data }: any) => {
        const row = { id: crypto.randomUUID(), ...data, createdAt: new Date(), updatedAt: new Date() };
        referrals.push(row);
        return row;
      },
      update: async ({ where, data }: any) => {
        const idx = referrals.findIndex((r) => r.id === where.id);
        referrals[idx] = { ...referrals[idx], ...data, updatedAt: new Date() };
        return referrals[idx];
      },
    },
    rewardLedgerEntry: {
      findUnique: async ({ where }: any) =>
        ledger.find((e) => e.idempotencyKey === where.idempotencyKey) ?? null,
      findMany: async ({ where }: any) => ledger.filter((e) => e.userId === where.userId),
      create: async ({ data }: any) => {
        const row = { id: crypto.randomUUID(), ...data, createdAt: new Date() };
        ledger.push(row);
        return row;
      },
    },
    withdrawal: {
      findUnique: async ({ where, include }: any) => {
        const w = withdrawals.find((x) => x.id === where.id) ?? null;
        if (!w) return null;
        if (include?.user) {
          return { ...w, user: users.find((u) => u.id === w.userId) };
        }
        return w;
      },
      findFirst: async ({ where }: any) =>
        withdrawals.find(
          (w) =>
            w.walletAddress === where.walletAddress &&
            (!where.userId?.not || w.userId !== where.userId.not),
        ) ?? null,
      count: async ({ where }: any) =>
        withdrawals.filter((w) => w.userId === where.userId && w.status === where.status).length,
      aggregate: async ({ where }: any) => {
        const sum = withdrawals
          .filter((w) => w.userId === where.userId && where.status.in.includes(w.status))
          .reduce((acc, w) => acc + w.amountNano, 0n);
        return { _sum: { amountNano: sum } };
      },
      create: async ({ data }: any) => {
        const row = { id: crypto.randomUUID(), ...data, createdAt: new Date(), updatedAt: new Date() };
        withdrawals.push(row);
        return row;
      },
      update: async ({ where, data }: any) => {
        const idx = withdrawals.findIndex((w) => w.id === where.id);
        withdrawals[idx] = { ...withdrawals[idx], ...data, updatedAt: new Date() };
        return withdrawals[idx];
      },
    },
    adminAuditLog: {
      create: async ({ data }: any) => {
        const row = { id: crypto.randomUUID(), ...data, createdAt: new Date() };
        auditLogs.push(row);
        return row;
      },
    },
    botNotification: {
      create: async ({ data }: any) => {
        const row = { id: crypto.randomUUID(), ...data, status: 'PENDING', createdAt: new Date() };
        notifications.push(row);
        return row;
      },
    },
  };

  const db = {
    ...tx,
    $transaction: async <T>(fn: (client: any) => Promise<T>) => fn(tx),
  } as unknown as PrismaClient;

  return { db, users, tasks, taskCompletions, referrals, ledger, withdrawals, auditLogs, notifications, setSettings: (s: any) => { settings = { ...settings, ...s }; } };
}

describe('Airdrop business logic (registration, referrals, tasks, ledger, withdrawals)', () => {
  it('registers a user idempotently and awards welcome reward only once', async () => {
    const store = createInMemoryDb();
    const first = await registerUser({ telegramId: '1001', username: 'alice' }, store.db);
    expect(first.isNewUser).toBe(true);
    expect(first.welcomeRewardCredited).toBe(true);
    expect(first.balance.availableNano).toBe(3_000_000n);

    // Repeat /start
    const second = await registerUser({ telegramId: '1001', username: 'alice' }, store.db);
    expect(second.isNewUser).toBe(false);
    expect(second.welcomeRewardCredited).toBe(false);
    expect(second.balance.availableNano).toBe(3_000_000n);
    expect(store.ledger.filter((e) => e.type === 'WELCOME_REWARD')).toHaveLength(1);
  });

  it('rejects self-referral and duplicate referral attribution', async () => {
    const store = createInMemoryDb();
    const alice = await registerUser({ telegramId: '1001', username: 'alice' }, store.db);
    const selfAttempt = await registerUser(
      { telegramId: '1001', referralCode: alice.user.referralCode },
      store.db,
    );
    expect(selfAttempt.referralRejectedReason).toBe('SELF_REFERRAL_REJECTED');

    const bob = await registerUser(
      { telegramId: '1002', username: 'bob', referralCode: `ref_${alice.user.referralCode}` },
      store.db,
    );
    expect(bob.referralAttributed).toBe(true);
    expect(store.referrals).toHaveLength(1);
    expect(store.referrals[0].status).toBe('PENDING');

    const charlie = await registerUser({ telegramId: '1003', username: 'charlie' }, store.db);
    const dupAttempt = await registerUser(
      { telegramId: '1002', referralCode: charlie.user.referralCode },
      store.db,
    );
    expect(dupAttempt.referralRejectedReason).toBe('DUPLICATE_REFERRAL_PREVENTED');
    expect(store.referrals).toHaveLength(1);
  });

  it('enforces Telegram verification, honestly labels X self-attestation, prevents duplicates, and qualifies referrals once', async () => {
    const store = createInMemoryDb();
    const tgTask = {
      id: crypto.randomUUID(),
      title: 'Join @golden_age_MD',
      type: 'TELEGRAM_CHANNEL',
      verificationMethod: 'TELEGRAM_GET_CHAT_MEMBER',
      telegramChatId: '@golden_age_MD',
      rewardNano: 1_000_000n,
      isActive: true,
      isArchived: false,
    };
    const xTask = {
      id: crypto.randomUUID(),
      title: 'Follow @5CentsToADollar',
      type: 'X_FOLLOW',
      verificationMethod: 'SELF_ATTESTATION',
      rewardNano: 0n,
      isActive: true,
      isArchived: false,
    };
    store.tasks.push(tgTask, xTask);

    const alice = await registerUser({ telegramId: '2001', username: 'alice' }, store.db);
    await registerUser(
      { telegramId: '2002', username: 'bob', referralCode: alice.user.referralCode },
      store.db,
    );

    // Telegram task fails if telegramCheckPassed is false
    await expect(
      verifyAndCompleteTask({ telegramId: '2002', taskId: tgTask.id, telegramCheckPassed: false }, store.db),
    ).rejects.toThrow(/could not be verified/i);

    // Telegram task succeeds -> qualifies referral
    const tgDone = await verifyAndCompleteTask(
      { telegramId: '2002', taskId: tgTask.id, telegramCheckPassed: true, memberStatus: 'member' },
      store.db,
    );
    expect(tgDone.taskRewardCredited).toBe(true);
    expect(tgDone.referralQualified).toBe(true);

    // Duplicate task claim rejected
    await expect(
      verifyAndCompleteTask(
        { telegramId: '2002', taskId: tgTask.id, telegramCheckPassed: true },
        store.db,
      ),
    ).rejects.toThrow(/already completed/i);

    // Alice received welcome (0.003) + referral (0.005) = 0.008 TON
    const aliceBal = await getUserBalanceSummary(store.db, alice.user.id);
    expect(aliceBal.availableNano).toBe(8_000_000n);
    expect(aliceBal.referralRewardsNano).toBe(5_000_000n);

    // X self-attestation records honest label
    const xDone = await verifyAndCompleteTask({ telegramId: '2002', taskId: xTask.id }, store.db);
    expect(xDone.completion.verificationMethod).toBe('SELF_ATTESTATION');
    expect(xDone.completion.evidence).toContain('SELF_ATTESTED');
  });

  it('enforces min withdrawal, atomic reservation, reject release, and paid txReference without double debit', async () => {
    const store = createInMemoryDb();
    const alice = await registerUser({ telegramId: '3001', username: 'alice' }, store.db);

    // Below minimum withdrawal
    await expect(
      requestWithdrawal({ telegramId: '3001', amountTon: '0.001', walletAddress: VALID_WALLET }, store.db),
    ).rejects.toThrow(/Minimum withdrawal/i);

    // Exceeds available balance
    await expect(
      requestWithdrawal({ telegramId: '3001', amountTon: '0.01', walletAddress: VALID_WALLET }, store.db),
    ).rejects.toThrow(/Insufficient/i);

    // Valid withdrawal reserves balance atomically
    const req1 = await requestWithdrawal(
      { telegramId: '3001', amountTon: '0.003', walletAddress: VALID_WALLET },
      store.db,
    );
    expect(req1.withdrawal.status).toBe('PENDING');
    expect(req1.balance.availableNano).toBe(0n);
    expect(req1.balance.pendingWithdrawalNano).toBe(3_000_000n);

    // Overlapping pending request blocked
    await expect(
      requestWithdrawal({ telegramId: '3001', amountTon: '0.003', walletAddress: VALID_WALLET }, store.db),
    ).rejects.toThrow(/already have a pending withdrawal/i);

    // Reject releases reserved balance
    const rejected = await transitionWithdrawal(
      { withdrawalId: req1.withdrawal.id, targetStatus: 'REJECTED', adminId: 'admin-1', adminNote: 'Test reject' },
      store.db,
    );
    expect(rejected.status).toBe('REJECTED');
    const afterRejectBal = await getUserBalanceSummary(store.db, alice.user.id);
    expect(afterRejectBal.availableNano).toBe(3_000_000n);

    // New withdrawal -> APPROVE -> cannot skip txReference on PAID
    const req2 = await requestWithdrawal(
      { telegramId: '3001', amountTon: '0.003', walletAddress: VALID_WALLET_2 },
      store.db,
    );
    // Cannot jump PENDING -> PAID directly
    await expect(
      transitionWithdrawal(
        { withdrawalId: req2.withdrawal.id, targetStatus: 'PAID', adminId: 'admin-1', txReference: 'tx_123456', paymentNote: 'Paid' },
        store.db,
      ),
    ).rejects.toThrow(/Invalid withdrawal status transition/i);

    await transitionWithdrawal(
      { withdrawalId: req2.withdrawal.id, targetStatus: 'APPROVED', adminId: 'admin-1', adminNote: 'Approved' },
      store.db,
    );

    await expect(
      transitionWithdrawal(
        { withdrawalId: req2.withdrawal.id, targetStatus: 'PAID', adminId: 'admin-1', txReference: '', paymentNote: 'Paid' },
        store.db,
      ),
    ).rejects.toThrow(/transaction hash\/reference is required/i);

    const paid = await transitionWithdrawal(
      {
        withdrawalId: req2.withdrawal.id,
        targetStatus: 'PAID',
        adminId: 'admin-1',
        txReference: 'ton_tx_abc123456',
        paymentNote: 'Sent manually',
      },
      store.db,
    );
    expect(paid.status).toBe('PAID');

    // No double debit on PAID
    const finalBal = await getUserBalanceSummary(store.db, alice.user.id);
    expect(finalBal.availableNano).toBe(0n);
    expect(store.auditLogs.length).toBeGreaterThanOrEqual(3);
  });

  it('does not alter historical ledger entries when campaign settings change', async () => {
    const store = createInMemoryDb();
    const alice = await registerUser({ telegramId: '4001', username: 'alice' }, store.db);
    expect(alice.balance.availableNano).toBe(3_000_000n);

    // Change welcome reward to 0.010 TON
    store.setSettings({ welcomeRewardNano: 10_000_000n });

    // Alice's historical entry stays 0.003 TON
    const aliceBal = await getUserBalanceSummary(store.db, alice.user.id);
    expect(aliceBal.availableNano).toBe(3_000_000n);

    // New user gets the new 0.010 TON welcome reward
    const bob = await registerUser({ telegramId: '4002', username: 'bob' }, store.db);
    expect(bob.balance.availableNano).toBe(10_000_000n);
  });
});
