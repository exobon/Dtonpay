export const INITIAL_CAMPAIGN_DEFAULTS = {
  campaignName: 'Dtonpay TON Airdrop',
  welcomeRewardNano: 3_000_000n, // 0.003 TON
  referralRewardNano: 5_000_000n, // 0.005 TON
  minWithdrawalNano: 3_000_000n, // 0.003 TON
  displayRewardPoolNano: 1_000_000_000_000n, // 1000 TON (display value only, not proof of funding)
  contestPrizePoolNano: 150_000_000_000n, // 150 TON (display value only, not proof of funding)
  contestWinnerCount: 10,
  requireTaskForReferralQualification: true,
  minTasksForReferralQualification: 1,
  minTasksForWelcomeReward: 0,
  isPoolFundingVerified: false,
  payoutMethodLabel: 'Manual admin processing',
} as const;

export const INITIAL_TELEGRAM_CHANNELS = [
  {
    handle: '@golden_age_MD',
    title: 'Join @golden_age_MD',
    url: 'https://t.me/golden_age_MD',
    description: 'Join the official @golden_age_MD Telegram channel and verify membership.',
  },
  {
    handle: '@crypyooooo',
    title: 'Join @crypyooooo',
    url: 'https://t.me/crypyooooo',
    description: 'Join the @crypyooooo Telegram channel and verify membership.',
  },
  {
    handle: '@AirdropsBrotherOfficial',
    title: 'Join @AirdropsBrotherOfficial',
    url: 'https://t.me/AirdropsBrotherOfficial',
    description: 'Join @AirdropsBrotherOfficial on Telegram and verify membership.',
  },
  {
    handle: '@PayoutsHelper',
    title: 'Join @PayoutsHelper',
    url: 'https://t.me/PayoutsHelper',
    description: 'Join @PayoutsHelper on Telegram and verify membership.',
  },
] as const;

export const INITIAL_X_ACCOUNTS = [
  {
    title: 'Follow @5CentsToADollar on X',
    url: 'https://x.com/5CentsToADollar',
    description:
      'Visit X and follow @5CentsToADollar, then confirm below via self-attestation. Note: X tasks are self-attested unless an official verification API is configured.',
  },
  {
    title: 'Follow @TigerGroup_UAE on X',
    url: 'https://x.com/TigerGroup_UAE',
    description:
      'Visit X and follow @TigerGroup_UAE, then confirm below via self-attestation. Note: X tasks are self-attested unless an official verification API is configured.',
  },
  {
    title: 'Follow @SatsumeOfficial on X',
    url: 'https://x.com/SatsumeOfficial',
    description:
      'Visit X and follow @SatsumeOfficial, then confirm below via self-attestation. Note: X tasks are self-attested unless an official verification API is configured.',
  },
] as const;

export const WITHDRAWAL_ALLOWED_TRANSITIONS: Record<string, readonly string[]> = {
  PENDING: ['APPROVED', 'REJECTED'],
  APPROVED: ['PAID', 'REJECTED'],
  REJECTED: [],
  PAID: [],
} as const;

export const ADMIN_ROLES = ['SUPER_ADMIN', 'ADMIN', 'SUPPORT'] as const;
export type AdminRoleType = (typeof ADMIN_ROLES)[number];

export const ROLE_HIERARCHY: Record<AdminRoleType, number> = {
  SUPPORT: 1,
  ADMIN: 2,
  SUPER_ADMIN: 3,
};

export const HONESTY_DISCLOSURES = {
  POOL_NOT_FUNDED:
    'The displayed reward pool and contest pool are configurable campaign display values and are NOT proof that funds are deposited or available on-chain.',
  MANUAL_PAYOUT:
    'All withdrawals are processed manually by an administrator. Requests are NOT instant and are only paid after manual review and confirmation of a real external transfer.',
  X_SELF_ATTESTATION:
    'X (Twitter) tasks are recorded through honest user self-attestation and are NOT automatically verified unless an official X API integration is configured.',
  SYBIL_LIMITATIONS:
    'Automated heuristics only flag suspicious patterns (such as repeated wallet addresses or rapid referrals) for manual review. They do not guarantee perfect Sybil/bot detection and never automatically confiscate user balances.',
} as const;
