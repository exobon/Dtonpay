# Local Setup Guide

## Prerequisites

- Node.js 20 or later (Node 22 recommended)
- `pnpm` (v10+ or v12+)
- PostgreSQL 16+ (local install or via `docker compose up -d postgres`)

## Step-by-Step

1. **Install dependencies**:
   ```bash
   pnpm install
   ```
2. **Create `.env`**:
   ```bash
   cp .env.example .env
   ```
   Generate strong secrets for `JWT_SECRET` and `INTERNAL_API_SECRET`:
   ```bash
   openssl rand -hex 32
   ```
3. **Start PostgreSQL**:
   ```bash
   docker compose up -d postgres
   ```
4. **Validate schema, generate client, and run migrations**:
   ```bash
   pnpm db:validate
   pnpm db:generate
   pnpm db:migrate:deploy
   ```
5. **Seed initial campaign configuration & tasks** (idempotent; creates NO fake users or payouts):
   ```bash
   pnpm db:seed
   ```
6. **Bootstrap initial `SUPER_ADMIN`**:
   Set `ADMIN_BOOTSTRAP_EMAIL`, `ADMIN_BOOTSTRAP_PASSWORD` (min 12 chars), and `ADMIN_BOOTSTRAP_NAME` in `.env`, then run:
   ```bash
   pnpm db:bootstrap-admin
   ```
7. **Start services locally**:
   ```bash
   pnpm build:packages
   pnpm dev:api
   pnpm dev:bot
   pnpm dev:admin
   ```

## Troubleshooting

- **Prisma cannot connect**: Verify `DATABASE_URL` matches your running PostgreSQL instance.
- **Bot `getChatMember` fails**: Confirm the bot is added as an administrator (or has member-read permission) in each configured Telegram channel.
- **Admin login fails**: Ensure `pnpm db:bootstrap-admin` succeeded and `NEXT_PUBLIC_API_URL` points to `http://localhost:4000/api/v1`.
