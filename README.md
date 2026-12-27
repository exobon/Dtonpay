# Dtonpay — TON Airdrop Telegram Bot & Web Admin Dashboard

> **Phase 1 Scope:** Application source code, PostgreSQL/Prisma schema & migration, automated tests, and documentation only. **No deployment and no real TON blockchain transactions are performed in this phase.**

## Features

- **Telegram Bot (`apps/bot`, grammY)** — `/start` with referral deep links (`ref_<code>`), main menu, task list & verification (`getChatMember` for Telegram channels, honest `SELF_ATTESTATION` for X tasks), balance & immutable ledger history, referral stats, qualified-referral leaderboard, manual withdrawal request flow, and outbox notifications.
- **REST API (`apps/api`, Express + Zod)** — Centralized error handling, Helmet, CORS, rate limiting, HttpOnly cookie/JWT admin auth, server-side RBAC (`SUPER_ADMIN`, `ADMIN`, `SUPPORT`), constant-time bot internal secret auth, immutable BigInt nanoTON ledger, atomic withdrawal reservation/release/paid state machine, and OpenAPI 3.0.3 spec at `/api/docs.json`.
- **Web Admin Dashboard (`apps/admin`, Next.js 15 + Tailwind CSS)** — Protected console for overview metrics, user search/suspend, task CRUD/archive, manual withdrawal approval/rejection/paid confirmation, referral leaderboard & contest approval, campaign settings, and audit logs.
- **Shared Package (`packages/shared`)** — Exact `BigInt` nanoTON conversion (`1 TON = 1,000,000,000 nanoTON`), CRC16 TON wallet address validation, Zod schemas, constants, and honesty disclosures.
- **Database Package (`packages/database`, Prisma + PostgreSQL)** — Normalized schema, initial SQL migration, idempotent campaign seed (zero fake users/transactions), and env-driven super admin bootstrap CLI.

## Important Honesty & Campaign Disclosures

- The initial `1000 TON` campaign reward pool and `150 TON` contest pool are **configurable display values only**, not proof of on-chain deposits.
- Payouts use **manual admin processing**. Requests are never instant and require an admin-entered external transaction reference before being marked `PAID`.
- X (Twitter) tasks use **honest self-attestation** unless a real official verification API integration is added and configured.
- No fake users, fake balances, fake transaction hashes, or fake funding records are seeded.

## Repository Structure

```text
apps/
  api/          Express REST API + business services + OpenAPI spec + Supertest/Vitest tests
  bot/          grammY Telegram bot + getChatMember verifier + notification worker
  admin/        Next.js 15 App Router web admin dashboard
packages/
  shared/       BigInt nanoTON math, TON address validator, Zod schemas, constants
  database/     Prisma schema, SQL migration, seed script, admin bootstrap CLI
docs/
  architecture.md
  setup.md
  bot-configuration.md
  admin-guide.md
  security.md
  deployment-plan.md
  api.md
.env.example
docker-compose.yml
```

## Quick Local Start

Prerequisites: Node.js `>= 20`, `pnpm`, PostgreSQL 16 (or Docker).

```bash
# 1. Install dependencies
pnpm install

# 2. Configure environment
cp .env.example .env
# Edit .env with your DATABASE_URL, JWT_SECRET, INTERNAL_API_SECRET, TELEGRAM_BOT_TOKEN, etc.

# 3. Start local PostgreSQL (optional helper)
docker compose up -d postgres

# 4. Generate Prisma client, apply migrations, and seed initial config/tasks
pnpm db:generate
pnpm db:migrate:deploy
pnpm db:seed

# 5. Bootstrap initial SUPER_ADMIN from env vars
pnpm db:bootstrap-admin

# 6. Build shared packages and run apps (in separate terminals)
pnpm build:packages
pnpm dev:api      # http://localhost:4000 (OpenAPI: /api/docs.json)
pnpm dev:bot      # Long-polling mode by default
pnpm dev:admin    # http://localhost:3000
```

## Quality Checks

```bash
pnpm db:validate
pnpm typecheck
pnpm lint
pnpm test
pnpm build
```

See [docs/setup.md](docs/setup.md), [docs/security.md](docs/security.md), and [docs/deployment-plan.md](docs/deployment-plan.md) for full guidance.
