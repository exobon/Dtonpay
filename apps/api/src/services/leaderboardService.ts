import { prisma, type PrismaClient } from '@dtonpay/database';

export interface LeaderboardEntry {
  rank: number;
  userId: string;
  displayName: string;
  qualifiedReferrals: number;
}

/**
 * Returns the top referrers ranked strictly by QUALIFIED referrals (never raw clicks).
 * Excludes suspended users and never exposes private Telegram IDs or wallet addresses.
 */
export async function getQualifiedReferralLeaderboard(
  limit = 10,
  db: PrismaClient = prisma,
  dateRange?: { startsAt: Date; endsAt: Date },
): Promise<LeaderboardEntry[]> {
  const safeLimit = Math.min(Math.max(limit, 1), 100);

  const grouped = await db.referral.groupBy({
    by: ['referrerId'],
    where: {
      status: 'QUALIFIED',
      referrer: { status: 'ACTIVE' },
      ...(dateRange
        ? {
            qualifiedAt: {
              gte: dateRange.startsAt,
              lte: dateRange.endsAt,
            },
          }
        : {}),
    },
    _count: { id: true },
    orderBy: { _count: { id: 'desc' } },
    take: safeLimit,
  });

  if (grouped.length === 0) {
    return [];
  }

  const users = await db.user.findMany({
    where: { id: { in: grouped.map((g) => g.referrerId) } },
    select: { id: true, username: true, firstName: true },
  });
  const userMap = new Map(users.map((u) => [u.id, u]));

  return grouped.map((row, idx) => {
    const u = userMap.get(row.referrerId);
    const displayName = u?.username
      ? `@${u.username}`
      : u?.firstName
        ? u.firstName
        : `User #${idx + 1}`;
    return {
      rank: idx + 1,
      userId: row.referrerId,
      displayName,
      qualifiedReferrals: row._count.id,
    };
  });
}
