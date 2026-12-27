import { type Prisma, type PrismaClient } from '@dtonpay/database';
import { INITIAL_CAMPAIGN_DEFAULTS, nanoToTon } from '@dtonpay/shared';

type DbClient = PrismaClient | Prisma.TransactionClient;

export async function getOrCreateCampaignSettings(db: DbClient) {
  return db.campaignSettings.upsert({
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
}

export function formatSettingsResponse(settings: {
  id: number;
  campaignName: string;
  welcomeRewardNano: bigint;
  referralRewardNano: bigint;
  minWithdrawalNano: bigint;
  displayRewardPoolNano: bigint;
  contestPrizePoolNano: bigint;
  contestWinnerCount: number;
  requireTaskForReferralQualification: boolean;
  minTasksForReferralQualification: number;
  minTasksForWelcomeReward: number;
  welcomeMessage: string;
  rulesMessage: string;
  payoutNoticeMessage: string;
  isPoolFundingVerified: boolean;
  fundingVerificationNote: string | null;
  updatedAt: Date;
}) {
  return {
    ...settings,
    welcomeRewardNano: settings.welcomeRewardNano.toString(),
    referralRewardNano: settings.referralRewardNano.toString(),
    minWithdrawalNano: settings.minWithdrawalNano.toString(),
    displayRewardPoolNano: settings.displayRewardPoolNano.toString(),
    contestPrizePoolNano: settings.contestPrizePoolNano.toString(),
    welcomeRewardTon: nanoToTon(settings.welcomeRewardNano),
    referralRewardTon: nanoToTon(settings.referralRewardNano),
    minWithdrawalTon: nanoToTon(settings.minWithdrawalNano),
    displayRewardPoolTon: nanoToTon(settings.displayRewardPoolNano),
    contestPrizePoolTon: nanoToTon(settings.contestPrizePoolNano),
    payoutMethodLabel: INITIAL_CAMPAIGN_DEFAULTS.payoutMethodLabel,
    fundingDisclaimer: settings.isPoolFundingVerified
      ? 'Funding marked verified by admin note.'
      : 'Displayed pool amounts are configurable campaign targets and are NOT proof of on-chain funding.',
  };
}
