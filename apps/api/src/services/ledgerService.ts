import { type LedgerEntryType, type Prisma, type PrismaClient } from '@dtonpay/database';
import { nanoToTon } from '@dtonpay/shared';

type DbClient = PrismaClient | Prisma.TransactionClient;

export interface BalanceSummary {
  availableNano: bigint;
  pendingWithdrawalNano: bigint;
  lifetimeRewardsNano: bigint;
  referralRewardsNano: bigint;
  availableTon: string;
  pendingWithdrawalTon: string;
  lifetimeRewardsTon: string;
  referralRewardsTon: string;
}

/**
 * Computes a user's exact TON balance summary from the immutable RewardLedgerEntry table
 * and active Withdrawal records. Never uses floating-point arithmetic.
 */
export async function getUserBalanceSummary(
  db: DbClient,
  userId: string,
): Promise<BalanceSummary> {
  const entries = await db.rewardLedgerEntry.findMany({
    where: { userId },
    select: { type: true, amountNano: true },
  });

  let availableNano = 0n;
  let lifetimeRewardsNano = 0n;
  let referralRewardsNano = 0n;

  for (const entry of entries) {
    availableNano += entry.amountNano;
    if (
      entry.amountNano > 0n &&
      entry.type !== 'WITHDRAWAL_RELEASE'
    ) {
      lifetimeRewardsNano += entry.amountNano;
    }
    if (entry.type === 'REFERRAL_REWARD' && entry.amountNano > 0n) {
      referralRewardsNano += entry.amountNano;
    }
  }

  const pendingWithdrawals = await db.withdrawal.aggregate({
    where: {
      userId,
      status: { in: ['PENDING', 'APPROVED'] },
    },
    _sum: { amountNano: true },
  });

  const pendingWithdrawalNano = pendingWithdrawals._sum.amountNano ?? 0n;

  return {
    availableNano,
    pendingWithdrawalNano,
    lifetimeRewardsNano,
    referralRewardsNano,
    availableTon: nanoToTon(availableNano),
    pendingWithdrawalTon: nanoToTon(pendingWithdrawalNano),
    lifetimeRewardsTon: nanoToTon(lifetimeRewardsNano),
    referralRewardsTon: nanoToTon(referralRewardsNano),
  };
}

export interface CreditRewardInput {
  userId: string;
  type: LedgerEntryType;
  amountNano: bigint;
  idempotencyKey: string;
  description: string;
  referenceType?: string;
  referenceId?: string;
  metadata?: Prisma.InputJsonValue;
}

/**
 * Creates an immutable ledger entry if `idempotencyKey` has not been used yet.
 * Returns `{ created: false, entry }` when the reward was already credited.
 */
export async function createLedgerEntryOnce(
  tx: Prisma.TransactionClient,
  input: CreditRewardInput,
) {
  const existing = await tx.rewardLedgerEntry.findUnique({
    where: { idempotencyKey: input.idempotencyKey },
  });
  if (existing) {
    return { created: false as const, entry: existing };
  }

  const entry = await tx.rewardLedgerEntry.create({
    data: {
      userId: input.userId,
      type: input.type,
      amountNano: input.amountNano,
      idempotencyKey: input.idempotencyKey,
      description: input.description,
      referenceType: input.referenceType,
      referenceId: input.referenceId,
      metadata: input.metadata,
    },
  });

  return { created: true as const, entry };
}
