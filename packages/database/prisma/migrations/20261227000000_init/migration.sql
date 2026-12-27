-- CreateEnum
CREATE TYPE "UserStatus" AS ENUM ('ACTIVE', 'SUSPENDED');
CREATE TYPE "AdminRole" AS ENUM ('SUPER_ADMIN', 'ADMIN', 'SUPPORT');
CREATE TYPE "TaskType" AS ENUM ('TELEGRAM_CHANNEL', 'TELEGRAM_GROUP', 'X_FOLLOW', 'X_POST', 'CUSTOM');
CREATE TYPE "VerificationMethod" AS ENUM ('TELEGRAM_GET_CHAT_MEMBER', 'SELF_ATTESTATION', 'MANUAL_REVIEW');
CREATE TYPE "TaskCompletionStatus" AS ENUM ('COMPLETED', 'PENDING_REVIEW', 'REJECTED');
CREATE TYPE "ReferralStatus" AS ENUM ('PENDING', 'QUALIFIED', 'FLAGGED', 'REJECTED');
CREATE TYPE "LedgerEntryType" AS ENUM ('WELCOME_REWARD', 'TASK_REWARD', 'REFERRAL_REWARD', 'CONTEST_PRIZE', 'WITHDRAWAL_RESERVE', 'WITHDRAWAL_RELEASE', 'ADMIN_ADJUSTMENT');
CREATE TYPE "WithdrawalStatus" AS ENUM ('PENDING', 'APPROVED', 'REJECTED', 'PAID');
CREATE TYPE "ContestStatus" AS ENUM ('DRAFT', 'ACTIVE', 'ENDED', 'APPROVED', 'PAID');
CREATE TYPE "NotificationStatus" AS ENUM ('PENDING', 'SENT', 'FAILED');

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "telegramId" BIGINT NOT NULL,
    "username" TEXT,
    "firstName" TEXT,
    "lastName" TEXT,
    "languageCode" TEXT,
    "referralCode" TEXT NOT NULL,
    "referredById" TEXT,
    "status" "UserStatus" NOT NULL DEFAULT 'ACTIVE',
    "flaggedReason" TEXT,
    "welcomeRewardedAt" TIMESTAMP(3),
    "lastActiveAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "AdminUser" (
    "id" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "role" "AdminRole" NOT NULL DEFAULT 'SUPPORT',
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "lastLoginAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AdminUser_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "Task" (
    "id" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "instructions" TEXT,
    "type" "TaskType" NOT NULL,
    "verificationMethod" "VerificationMethod" NOT NULL,
    "targetUrl" TEXT,
    "telegramChatId" TEXT,
    "rewardNano" BIGINT NOT NULL DEFAULT 0,
    "sortOrder" INTEGER NOT NULL DEFAULT 0,
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "isArchived" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Task_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "TaskCompletion" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "taskId" TEXT NOT NULL,
    "verificationMethod" "VerificationMethod" NOT NULL,
    "status" "TaskCompletionStatus" NOT NULL DEFAULT 'COMPLETED',
    "evidence" TEXT,
    "rewardNanoSnapshot" BIGINT NOT NULL DEFAULT 0,
    "completedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "TaskCompletion_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "Referral" (
    "id" TEXT NOT NULL,
    "referrerId" TEXT NOT NULL,
    "referredId" TEXT NOT NULL,
    "status" "ReferralStatus" NOT NULL DEFAULT 'PENDING',
    "rewardNanoSnapshot" BIGINT NOT NULL DEFAULT 0,
    "flagReason" TEXT,
    "qualifiedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Referral_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "RewardLedgerEntry" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "type" "LedgerEntryType" NOT NULL,
    "amountNano" BIGINT NOT NULL,
    "idempotencyKey" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "referenceType" TEXT,
    "referenceId" TEXT,
    "metadata" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RewardLedgerEntry_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "Withdrawal" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "amountNano" BIGINT NOT NULL,
    "walletAddress" TEXT NOT NULL,
    "status" "WithdrawalStatus" NOT NULL DEFAULT 'PENDING',
    "adminNote" TEXT,
    "txReference" TEXT,
    "paymentNote" TEXT,
    "idempotencyKey" TEXT NOT NULL,
    "reviewedById" TEXT,
    "reviewedAt" TIMESTAMP(3),
    "paidById" TEXT,
    "paidAt" TIMESTAMP(3),
    "flaggedReason" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Withdrawal_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "CampaignSettings" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "campaignName" TEXT NOT NULL DEFAULT 'Dtonpay TON Airdrop',
    "welcomeRewardNano" BIGINT NOT NULL DEFAULT 3000000,
    "referralRewardNano" BIGINT NOT NULL DEFAULT 5000000,
    "minWithdrawalNano" BIGINT NOT NULL DEFAULT 3000000,
    "displayRewardPoolNano" BIGINT NOT NULL DEFAULT 1000000000000,
    "contestPrizePoolNano" BIGINT NOT NULL DEFAULT 150000000000,
    "contestWinnerCount" INTEGER NOT NULL DEFAULT 10,
    "requireTaskForReferralQualification" BOOLEAN NOT NULL DEFAULT true,
    "minTasksForReferralQualification" INTEGER NOT NULL DEFAULT 1,
    "minTasksForWelcomeReward" INTEGER NOT NULL DEFAULT 0,
    "welcomeMessage" TEXT NOT NULL DEFAULT 'Welcome to Dtonpay TON Airdrop! Complete tasks, invite friends, and track your rewards transparently.',
    "rulesMessage" TEXT NOT NULL DEFAULT 'Rules: 1) One account per person. 2) Referral rewards require qualification. 3) X tasks use honest self-attestation unless an API is configured. 4) All withdrawals are manually reviewed and processed by admins. 5) Displayed reward pools are campaign targets, not proof of on-chain funding.',
    "payoutNoticeMessage" TEXT NOT NULL DEFAULT 'Manual admin processing: Withdrawals are NOT instant. Requests remain PENDING until an administrator reviews them and confirms a real external transfer.',
    "isPoolFundingVerified" BOOLEAN NOT NULL DEFAULT false,
    "fundingVerificationNote" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "CampaignSettings_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "Contest" (
    "id" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT,
    "prizePoolNano" BIGINT NOT NULL,
    "winnerCount" INTEGER NOT NULL DEFAULT 10,
    "startsAt" TIMESTAMP(3) NOT NULL,
    "endsAt" TIMESTAMP(3) NOT NULL,
    "status" "ContestStatus" NOT NULL DEFAULT 'DRAFT',
    "eligibilityRule" TEXT,
    "prizeAllocationJson" JSONB,
    "approvedById" TEXT,
    "approvedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Contest_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ContestWinner" (
    "id" TEXT NOT NULL,
    "contestId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "rank" INTEGER NOT NULL,
    "qualifiedReferrals" INTEGER NOT NULL,
    "prizeNano" BIGINT NOT NULL,
    "creditedLedgerId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ContestWinner_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "AdminAuditLog" (
    "id" TEXT NOT NULL,
    "adminId" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "entityType" TEXT NOT NULL,
    "entityId" TEXT,
    "details" JSONB,
    "ipAddress" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AdminAuditLog_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "BotNotification" (
    "id" TEXT NOT NULL,
    "userId" TEXT,
    "telegramId" BIGINT NOT NULL,
    "eventType" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "status" "NotificationStatus" NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "lastError" TEXT,
    "sentAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "BotNotification_pkey" PRIMARY KEY ("id")
);

-- Indexes
CREATE UNIQUE INDEX "User_telegramId_key" ON "User"("telegramId");
CREATE UNIQUE INDEX "User_referralCode_key" ON "User"("referralCode");
CREATE INDEX "User_status_idx" ON "User"("status");
CREATE INDEX "User_referredById_idx" ON "User"("referredById");
CREATE INDEX "User_createdAt_idx" ON "User"("createdAt");

CREATE UNIQUE INDEX "AdminUser_email_key" ON "AdminUser"("email");
CREATE INDEX "AdminUser_role_idx" ON "AdminUser"("role");
CREATE INDEX "AdminUser_isActive_idx" ON "AdminUser"("isActive");

CREATE INDEX "Task_isActive_isArchived_sortOrder_idx" ON "Task"("isActive", "isArchived", "sortOrder");
CREATE INDEX "Task_type_idx" ON "Task"("type");

CREATE UNIQUE INDEX "TaskCompletion_userId_taskId_key" ON "TaskCompletion"("userId", "taskId");
CREATE INDEX "TaskCompletion_taskId_idx" ON "TaskCompletion"("taskId");
CREATE INDEX "TaskCompletion_completedAt_idx" ON "TaskCompletion"("completedAt");

CREATE UNIQUE INDEX "Referral_referredId_key" ON "Referral"("referredId");
CREATE INDEX "Referral_referrerId_status_idx" ON "Referral"("referrerId", "status");
CREATE INDEX "Referral_status_idx" ON "Referral"("status");
CREATE INDEX "Referral_createdAt_idx" ON "Referral"("createdAt");

CREATE UNIQUE INDEX "RewardLedgerEntry_idempotencyKey_key" ON "RewardLedgerEntry"("idempotencyKey");
CREATE INDEX "RewardLedgerEntry_userId_createdAt_idx" ON "RewardLedgerEntry"("userId", "createdAt");
CREATE INDEX "RewardLedgerEntry_type_idx" ON "RewardLedgerEntry"("type");
CREATE INDEX "RewardLedgerEntry_referenceType_referenceId_idx" ON "RewardLedgerEntry"("referenceType", "referenceId");

CREATE UNIQUE INDEX "Withdrawal_idempotencyKey_key" ON "Withdrawal"("idempotencyKey");
CREATE INDEX "Withdrawal_userId_status_idx" ON "Withdrawal"("userId", "status");
CREATE INDEX "Withdrawal_status_createdAt_idx" ON "Withdrawal"("status", "createdAt");
CREATE INDEX "Withdrawal_walletAddress_idx" ON "Withdrawal"("walletAddress");

CREATE INDEX "Contest_status_startsAt_endsAt_idx" ON "Contest"("status", "startsAt", "endsAt");

CREATE UNIQUE INDEX "ContestWinner_contestId_userId_key" ON "ContestWinner"("contestId", "userId");
CREATE UNIQUE INDEX "ContestWinner_contestId_rank_key" ON "ContestWinner"("contestId", "rank");
CREATE INDEX "ContestWinner_userId_idx" ON "ContestWinner"("userId");

CREATE INDEX "AdminAuditLog_adminId_createdAt_idx" ON "AdminAuditLog"("adminId", "createdAt");
CREATE INDEX "AdminAuditLog_entityType_entityId_idx" ON "AdminAuditLog"("entityType", "entityId");
CREATE INDEX "AdminAuditLog_action_idx" ON "AdminAuditLog"("action");

CREATE INDEX "BotNotification_status_createdAt_idx" ON "BotNotification"("status", "createdAt");
CREATE INDEX "BotNotification_userId_idx" ON "BotNotification"("userId");

-- Foreign Keys
ALTER TABLE "User" ADD CONSTRAINT "User_referredById_fkey" FOREIGN KEY ("referredById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "TaskCompletion" ADD CONSTRAINT "TaskCompletion_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "TaskCompletion" ADD CONSTRAINT "TaskCompletion_taskId_fkey" FOREIGN KEY ("taskId") REFERENCES "Task"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "Referral" ADD CONSTRAINT "Referral_referrerId_fkey" FOREIGN KEY ("referrerId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "Referral" ADD CONSTRAINT "Referral_referredId_fkey" FOREIGN KEY ("referredId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "RewardLedgerEntry" ADD CONSTRAINT "RewardLedgerEntry_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "Withdrawal" ADD CONSTRAINT "Withdrawal_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "Withdrawal" ADD CONSTRAINT "Withdrawal_reviewedById_fkey" FOREIGN KEY ("reviewedById") REFERENCES "AdminUser"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "Withdrawal" ADD CONSTRAINT "Withdrawal_paidById_fkey" FOREIGN KEY ("paidById") REFERENCES "AdminUser"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "Contest" ADD CONSTRAINT "Contest_approvedById_fkey" FOREIGN KEY ("approvedById") REFERENCES "AdminUser"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "ContestWinner" ADD CONSTRAINT "ContestWinner_contestId_fkey" FOREIGN KEY ("contestId") REFERENCES "Contest"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ContestWinner" ADD CONSTRAINT "ContestWinner_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "AdminAuditLog" ADD CONSTRAINT "AdminAuditLog_adminId_fkey" FOREIGN KEY ("adminId") REFERENCES "AdminUser"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "BotNotification" ADD CONSTRAINT "BotNotification_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
