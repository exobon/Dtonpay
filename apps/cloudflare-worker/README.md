# Dtonpay — Cloudflare Workers + D1 Deployment

This directory contains the zero-dependency Cloudflare Worker (`worker.mjs`) powering Dtonpay **without a VPS** on Cloudflare's free tier:

- `/` — Responsive public landing page with BigInt reward calculator & honesty notices
- `/admin` — Protected Web Admin Console (RBAC, PBKDF2 password hashing, HMAC-SHA256 JWT)
- `/health` — Real D1 database health check
- `/api/docs.json` — OpenAPI 3.0.3 spec
- `/api/v1/public/stats` — Public campaign configuration & task count
- `/api/v1/auth/*` & `/api/v1/admin/*` — Admin API backed by D1
- `/telegram/webhook` — Native Telegram Bot webhook handler (requires `TELEGRAM_BOT_TOKEN` & `TELEGRAM_WEBHOOK_SECRET` secrets)

## Required Worker Secrets (Set in Cloudflare Dashboard → Workers → Settings → Variables & Secrets)

- `JWT_SECRET` (random 64-char hex string)
- `INTERNAL_API_SECRET` (random 64-char hex string)
- `TELEGRAM_BOT_TOKEN` (from `@BotFather`)
- `TELEGRAM_BOT_USERNAME` (without `@`)
- `TELEGRAM_WEBHOOK_SECRET` (random secret string)

## D1 Database

- Name: `dtonpay-db`
- Binding: `DB`
