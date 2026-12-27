# Architecture

## Overview

Dtonpay is a TypeScript-first `pnpm` monorepo separating concerns across three runnable apps and two shared packages:

- **`packages/shared`**: Zero-runtime-DB pure utilities shared by API, Bot, and Admin (exact `BigInt` nanoTON conversion/formatting, CRC16 TON wallet validation, Zod request schemas, role hierarchy, honesty disclosures).
- **`packages/database`**: Prisma schema (`postgresql`), initial SQL migration, singleton `PrismaClient` export, idempotent campaign/task seed script, and secure `SUPER_ADMIN` bootstrap CLI.
- **`apps/api`**: Express 4 backend owning all database writes, transactions, authentication, RBAC, immutable ledger rules, rate limiting, audit logs, and OpenAPI 3.0.3 spec.
- **`apps/bot`**: grammY Telegram bot acting as a thin client against `/api/v1/bot/*` protected by a constant-time shared secret (`INTERNAL_API_SECRET`). Handles Telegram-native calls (`getChatMember`) and polls the `BotNotification` outbox.
- **`apps/admin`**: Next.js 15 App Router dashboard communicating with `/api/v1/auth/*` and `/api/v1/admin/*` using HttpOnly session cookies and/or Bearer JWT.

## Financial & Ledger Model

1. **Integer nanoTON only**: `1 TON = 1,000,000,000 nanoTON` stored as PostgreSQL `BIGINT` (`BigInt` in TypeScript). Floating-point arithmetic is never used.
2. **Append-only `RewardLedgerEntry`**: Balances are derived from ledger entries rather than mutating a balance column.
3. **Idempotency**: Every credit (`welcome:<userId>`, `task:<userId>:<taskId>`, `referral:<referralId>`, `contest:<contestId>:winner:<userId>`) and withdrawal operation (`wd_reserve:<id>`, `wd_release:<id>`) uses a unique `idempotencyKey`.
4. **Atomic withdrawals**: Requesting a withdrawal atomically checks available balance, rejects overlapping `PENDING` requests, creates the `Withdrawal`, and inserts a negative `WITHDRAWAL_RESERVE` ledger entry. Rejecting inserts a positive `WITHDRAWAL_RELEASE` entry. Marking `PAID` requires a real external `txReference` + `paymentNote` and never double-debits.
5. **Immutable history**: Updating `CampaignSettings` never alters existing `RewardLedgerEntry` rows.
