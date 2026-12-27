import 'dotenv/config';
import {
  INITIAL_CAMPAIGN_DEFAULTS,
  INITIAL_TELEGRAM_CHANNELS,
  INITIAL_X_ACCOUNTS,
} from '@dtonpay/shared';
import { prisma } from './index.js';

async function main() {
  console.log('Seeding Dtonpay campaign settings and initial tasks (no fake users/payouts)...');

  await prisma.campaignSettings.upsert({
    where: { id: 1 },
    update: {},
    create: {
      id: 1,
      campaignName: INITIAL_CAMPAIGN_DEFAULTS.campaignName,
      welcomeRewardNano: INITIAL_CAMPAIGN_DEFAULTS.welcomeRewardNano,
      referralRewardNano: INITIAL_CAMPAIGN_DEFAULTS.referralRewardNano,
      minWithdrawalNano: INITIAL_CAMPAIGN_DEFAULTS.minWithdrawalNano,
      displayRewardPoolNano: INITIAL_CAMPAIGN_DEFAULTS.displayRewardPoolNano,
      contestPrizePoolNano: INITIAL_CAMPAIGN_DEFAULTS.contestPrizePoolNano,
      contestWinnerCount: INITIAL_CAMPAIGN_DEFAULTS.contestWinnerCount,
      requireTaskForReferralQualification:
        INITIAL_CAMPAIGN_DEFAULTS.requireTaskForReferralQualification,
      minTasksForReferralQualification:
        INITIAL_CAMPAIGN_DEFAULTS.minTasksForReferralQualification,
      minTasksForWelcomeReward: INITIAL_CAMPAIGN_DEFAULTS.minTasksForWelcomeReward,
      isPoolFundingVerified: false,
    },
  });

  // Seed initial Telegram channel tasks idempotently by telegramChatId
  for (let i = 0; i < INITIAL_TELEGRAM_CHANNELS.length; i++) {
    const ch = INITIAL_TELEGRAM_CHANNELS[i]!;
    const existing = await prisma.task.findFirst({
      where: { telegramChatId: ch.handle, type: 'TELEGRAM_CHANNEL' },
    });
    if (!existing) {
      await prisma.task.create({
        data: {
          title: ch.title,
          description: ch.description,
          instructions:
            'Open the channel, join it, then tap "Verify Membership". Note: Telegram requires the bot to have suitable access/permissions in the channel to verify membership via getChatMember.',
          type: 'TELEGRAM_CHANNEL',
          verificationMethod: 'TELEGRAM_GET_CHAT_MEMBER',
          targetUrl: ch.url,
          telegramChatId: ch.handle,
          rewardNano: 0n,
          sortOrder: i + 1,
          isActive: true,
        },
      });
    }
  }

  // Seed initial X (Twitter) tasks idempotently by targetUrl
  for (let i = 0; i < INITIAL_X_ACCOUNTS.length; i++) {
    const x = INITIAL_X_ACCOUNTS[i]!;
    const existing = await prisma.task.findFirst({
      where: { targetUrl: x.url, type: 'X_FOLLOW' },
    });
    if (!existing) {
      await prisma.task.create({
        data: {
          title: x.title,
          description: x.description,
          instructions:
            'Follow the account on X, then confirm using self-attestation. This task is recorded as SELF_ATTESTATION and is NOT automatically verified unless an official X API integration is configured.',
          type: 'X_FOLLOW',
          verificationMethod: 'SELF_ATTESTATION',
          targetUrl: x.url,
          rewardNano: 0n,
          sortOrder: INITIAL_TELEGRAM_CHANNELS.length + i + 1,
          isActive: true,
        },
      });
    }
  }

  // Seed an initial DRAFT contest configuration if none exists
  const existingContest = await prisma.contest.findFirst();
  if (!existingContest) {
    const now = new Date();
    const endsAt = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
    await prisma.contest.create({
      data: {
        title: 'Top Referrer Contest — Season 1',
        description:
          'Top 10 eligible users ranked by qualified referrals share a displayed 150 TON prize pool (configurable display target; not proof of on-chain funding). Prizes require manual admin review and approval.',
        prizePoolNano: INITIAL_CAMPAIGN_DEFAULTS.contestPrizePoolNano,
        winnerCount: INITIAL_CAMPAIGN_DEFAULTS.contestWinnerCount,
        startsAt: now,
        endsAt,
        status: 'DRAFT',
        eligibilityRule: 'Ranked strictly by qualified referrals. Suspended users are excluded.',
        // Equal default weights (%) for top 10 — editable in admin dashboard
        prizeAllocationJson: [25, 18, 13, 10, 8, 7, 6, 5, 4, 4],
      },
    });
  }

  console.log('Seed completed cleanly.');
}

main()
  .catch((err) => {
    console.error('Seed failed:', err);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
