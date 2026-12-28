# Dtonpay — TON Airdrop, Telegram Mini App & Admin Control Center

Dtonpay runs in production on **Cloudflare Workers + D1** (zero VPS, zero runtime dependencies) serving the public landing page, Telegram bot webhook, Telegram Mini App (`/app`), and Apple SaaS-style Admin Control Center (`/admin`).

## Active Production Stack

- **`apps/cloudflare-worker/` (ACTIVE — Production)**
  - **`worker.mjs`** — Slim ES module entrypoint delegating to modular route handlers.
  - **`src/crypto.mjs`** — `BigInt` nanoTON math (`1 TON = 1,000,000,000 nanoTON`), CRC16-XMODEM TON wallet validation, PBKDF2-SHA256 hashing, HS256 JWT (`>= 32` char secret enforced), constant-time comparisons, and Telegram WebApp `initData` HMAC-SHA256 verification.
  - **`src/http.mjs`** — Security headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `CSP_PUBLIC` with `X-Frame-Options: DENY`, `CSP_TMA` with Telegram `frame-ancestors`), rate limiter (optional `RL_*` bindings with bounded in-memory sliding-window fallback), and response helpers.
  - **`src/db.mjs`** — Parameterized D1 SQLite query helpers.
  - **`src/telegram.mjs`** — Telegram Bot webhook handler, dynamic D1 task verification (`getChatMember` for Telegram channels, honest `SELF_ATTESTATION` for X/Instagram), daily check-ins, and campaign message builders.
  - **`src/templates.mjs`** — Public landing page (`/`) and legal pages (`/privacy`, `/terms`) with active tasks rendered dynamically from D1.
  - **`src/routes/{public,admin,tma}.mjs`** — Public stats/leaderboard/health, RBAC-protected admin API (`/api/v1/admin/*`), and anti-cheat-protected Mini App API (`/api/v1/tma/*`).
  - **`admin.html`** — Apple SaaS Admin Control Center (stored in D1 `app_assets` as `admin_html_v3` for `/admin`).
  - **`tma.html`** — 5-tab Telegram Mini App (`Home`, `Game`, `Tasks`, `Friends`, `Wallet`) with Tap Game, Lucky Spin, Flappy TON, and AdsGram/Monetag waterfall slots (stored in D1 `app_assets` as `tma_html_v1` for `/app`).
  - **`worker.security.test.mjs`** — Automated security & anti-cheat test suite (`node --test`).
- **`apps/landing/` (ACTIVE — Static Landing Assets / Reference)** — Static landing page assets (`ton-hero.jpg`, `ton-trophy.jpg`, etc.).

## Legacy / Alternative Node Stack

The following packages are maintained as the alternative self-hosted Node.js + PostgreSQL stack (not used by the active Cloudflare Workers production deployment):

- **`apps/api/` (Legacy / Alternative)** — Express 4 + Zod REST API with OpenAPI spec at `/api/docs.json` and Vitest/Supertest tests.
- **`apps/bot/` (Legacy / Alternative)** — Standalone grammY Telegram bot.
- **`apps/admin/` (Legacy / Alternative)** — Next.js 15 App Router admin dashboard.
- **`packages/shared/` (Shared)** — `BigInt` nanoTON conversion, CRC16 TON address validation, Zod schemas, constants, and honesty disclosures.
- **`packages/database/` (Legacy / Alternative)** — Prisma + PostgreSQL schema, migration, seed script, and super admin bootstrap CLI.

## Important Honesty & Campaign Disclosures

- The initial `1000 TON` campaign reward pool and `150 TON` Top-10 Referrer Contest pool are **configurable display targets only**, not proof of on-chain deposits.
- Payouts use **manual admin processing**. Requests are never instant and require an admin-entered external transaction reference before being marked `PAID`.
- X (Twitter) and Instagram follow tasks use **honest self-attestation** unless an official verification API integration is configured.
- No fake users, fake balances, fake transaction hashes, or fake funding records are seeded.

## Repository Structure

```text
apps/
  cloudflare-worker/   ACTIVE production Worker (modular ESM + D1 + TMA + Admin + tests)
  landing/             Static landing page assets
  api/                 Legacy/alt Express 4 REST API
  bot/                 Legacy/alt grammY Telegram bot
  admin/               Legacy/alt Next.js 15 admin dashboard
packages/
  shared/              BigInt nanoTON math, TON address validator, Zod schemas
  database/            Legacy/alt Prisma + PostgreSQL schema & seed
docs/                  Architecture, setup, bot config, admin guide, security & deployment docs
```

## Cloudflare Worker Local Dev & Deploy

```bash
cd apps/cloudflare-worker

# Local development (uses local D1 emulator)
npx wrangler dev

# Dry-run bundle verification
npx wrangler deploy --dry-run

# Production deploy (requires authenticated wrangler session)
npx wrangler deploy

# Environment-specific deploy (see [env.dev] / [env.prod] comments in wrangler.toml)
npx wrangler deploy --env dev
npx wrangler deploy --env prod
```

### Required Worker Secrets

Set via `npx wrangler secret put <NAME>` or the Cloudflare Dashboard (never commit real values):

- `JWT_SECRET` — random string (`>= 32` chars enforced; 64-char hex recommended)
- `INTERNAL_API_SECRET` — random 64-char hex string
- `TELEGRAM_BOT_TOKEN` — bot token from `@BotFather`
- `TELEGRAM_WEBHOOK_SECRET` — random secret token for verifying `X-Telegram-Bot-Api-Secret-Token`
- `HEALTH_TOKEN` — optional bearer token for detailed `GET /health` diagnostics

Optional public vars: `TELEGRAM_BOT_USERNAME`, `SUPPORT_LINK`, `ADSGRAM_BLOCK_ID`, `MONETAG_ZONE_ID`, `MONETAG_SDK_URL`.
Optional Rate Limiting bindings: `RL_AUTH`, `RL_WITHDRAW`, `RL_GAME` (Worker falls back to a bounded in-memory sliding window if unset).

## Verification & Quality Checks

```bash
# Cloudflare Worker syntax & security tests
node --test apps/cloudflare-worker/worker.security.test.mjs

# Monorepo checks
pnpm typecheck
pnpm test
pnpm lint
```

## Legacy Node/PostgreSQL Quick Start

```bash
pnpm install
cp .env.example .env
docker compose up -d postgres
pnpm db:generate && pnpm db:migrate:deploy && pnpm db:seed
pnpm db:bootstrap-admin
pnpm build:packages
pnpm dev:api   # http://localhost:4000
pnpm dev:bot   # Long-polling mode
pnpm dev:admin # http://localhost:3000
```

See [docs/setup.md](docs/setup.md), [docs/security.md](docs/security.md), and [docs/deployment-plan.md](docs/deployment-plan.md) for additional documentation.
