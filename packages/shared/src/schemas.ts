import { z } from 'zod';
import { tonToNano, validateTonAddress } from './ton.js';

export const tonDecimalStringSchema = z
  .string()
  .trim()
  .min(1, 'Amount is required')
  .refine(
    (value) => {
      try {
        tonToNano(value);
        return true;
      } catch {
        return false;
      }
    },
    {
      message:
        'Must be a non-negative decimal TON string with at most 9 decimal places (no rounding allowed).',
    },
  );

export const positiveTonDecimalStringSchema = tonDecimalStringSchema.refine(
  (value) => {
    try {
      return tonToNano(value) > 0n;
    } catch {
      return false;
    }
  },
  { message: 'TON amount must be greater than 0.' },
);

export const tonWalletAddressSchema = z
  .string()
  .trim()
  .min(1, 'TON wallet address is required')
  .superRefine((value, ctx) => {
    const result = validateTonAddress(value);
    if (!result.valid) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: result.reason ?? 'Invalid TON wallet address',
      });
    }
  });

export const paginationQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  search: z.string().trim().max(120).optional(),
  sortOrder: z.enum(['asc', 'desc']).default('desc'),
});

export const adminLoginSchema = z.object({
  email: z.string().trim().email('Valid email is required'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
});

export const createTaskSchema = z.object({
  title: z.string().trim().min(2).max(120),
  description: z.string().trim().min(2).max(1000),
  instructions: z.string().trim().max(1000).optional().nullable(),
  type: z.enum(['TELEGRAM_CHANNEL', 'TELEGRAM_GROUP', 'X_FOLLOW', 'X_POST', 'CUSTOM']),
  verificationMethod: z.enum(['TELEGRAM_GET_CHAT_MEMBER', 'SELF_ATTESTATION', 'MANUAL_REVIEW']),
  targetUrl: z.string().trim().url('Target URL must be a valid URL').optional().nullable(),
  telegramChatId: z.string().trim().max(128).optional().nullable(),
  rewardTon: tonDecimalStringSchema,
  sortOrder: z.coerce.number().int().min(0).max(10000).default(0),
  isActive: z.boolean().default(true),
});

export const updateTaskSchema = createTaskSchema.partial().extend({
  isArchived: z.boolean().optional(),
});

export const updateUserStatusSchema = z.object({
  status: z.enum(['ACTIVE', 'SUSPENDED']),
  reason: z.string().trim().max(500).optional(),
});

export const withdrawalApproveRejectSchema = z.object({
  adminNote: z.string().trim().min(1, 'Admin note is required').max(1000),
});

export const withdrawalMarkPaidSchema = z.object({
  txReference: z
    .string()
    .trim()
    .min(6, 'A real external transaction hash/reference is required (min 6 characters)')
    .max(200),
  paymentNote: z.string().trim().min(2, 'Payment note is required').max(1000),
});

export const updateCampaignSettingsSchema = z.object({
  campaignName: z.string().trim().min(2).max(120).optional(),
  welcomeRewardTon: tonDecimalStringSchema.optional(),
  referralRewardTon: tonDecimalStringSchema.optional(),
  minWithdrawalTon: positiveTonDecimalStringSchema.optional(),
  displayRewardPoolTon: tonDecimalStringSchema.optional(),
  contestPrizePoolTon: tonDecimalStringSchema.optional(),
  contestWinnerCount: z.coerce.number().int().min(1).max(100).optional(),
  requireTaskForReferralQualification: z.boolean().optional(),
  minTasksForReferralQualification: z.coerce.number().int().min(0).max(50).optional(),
  minTasksForWelcomeReward: z.coerce.number().int().min(0).max(50).optional(),
  welcomeMessage: z.string().trim().min(1).max(2000).optional(),
  rulesMessage: z.string().trim().min(1).max(3000).optional(),
  payoutNoticeMessage: z.string().trim().min(1).max(1000).optional(),
  isPoolFundingVerified: z.boolean().optional(),
  fundingVerificationNote: z.string().trim().max(1000).optional().nullable(),
});

export const createContestSchema = z.object({
  title: z.string().trim().min(2).max(160),
  description: z.string().trim().max(1000).optional().nullable(),
  prizePoolTon: tonDecimalStringSchema,
  winnerCount: z.coerce.number().int().min(1).max(100),
  startsAt: z.string().datetime(),
  endsAt: z.string().datetime(),
  eligibilityRule: z.string().trim().max(500).optional().nullable(),
  prizeAllocationJson: z.array(z.number().positive()).optional(),
});

export const botRegisterSchema = z.object({
  telegramId: z.string().regex(/^\d+$/, 'Telegram ID must be numeric'),
  username: z.string().trim().max(64).optional().nullable(),
  firstName: z.string().trim().max(128).optional().nullable(),
  lastName: z.string().trim().max(128).optional().nullable(),
  languageCode: z.string().trim().max(16).optional().nullable(),
  referralCode: z.string().trim().max(32).optional().nullable(),
});

export const botTaskVerifySchema = z.object({
  telegramId: z.string().regex(/^\d+$/),
  taskId: z.string().uuid(),
  evidence: z.string().trim().max(500).optional(),
  memberStatus: z.string().trim().max(64).optional(),
  telegramCheckPassed: z.boolean().optional(),
});

export const botWithdrawSchema = z.object({
  telegramId: z.string().regex(/^\d+$/),
  amountTon: positiveTonDecimalStringSchema,
  walletAddress: tonWalletAddressSchema,
});
