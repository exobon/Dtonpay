# Phase 2: VPS Deployment Plan (Not Executed in Phase 1)

> This document outlines the planned deployment steps for Phase 2 after repository review. **None of these steps have been performed in Phase 1.**

1. **Provision hardened Ubuntu VPS**
   - Create non-root deploy user with SSH key auth only.
   - Configure UFW firewall (allow 22, 80, 443 only; keep PostgreSQL 5432 and API 4000 bound to localhost).
2. **Install runtime & database**
   - Install Node.js 20/22 LTS, `pnpm`, PostgreSQL 16 (or managed Postgres), and Caddy/Nginx for TLS.
   - Enable automated daily encrypted PostgreSQL backups with restore testing.
3. **Configure production secrets**
   - Create `.env` on the server (never committed to Git).
   - Set strong unique `JWT_SECRET`, `INTERNAL_API_SECRET`, `TELEGRAM_WEBHOOK_SECRET`, `DATABASE_URL`, `COOKIE_SECURE=true`, and exact `CORS_ORIGIN`.
4. **Build & migrate**
   - Clone repository, run `pnpm install --frozen-lockfile`, `pnpm build`, `pnpm db:migrate:deploy`, `pnpm db:seed`, and `pnpm db:bootstrap-admin` (then remove bootstrap password from `.env`).
5. **Run services under systemd or Docker Compose**
   - `dtonpay-api` bound to `127.0.0.1:4000`.
   - `dtonpay-admin` bound to `127.0.0.1:3000`.
   - `dtonpay-bot` in `webhook` mode behind HTTPS reverse proxy forwarding `/telegram/webhook`.
6. **Observability & payout readiness**
   - Set up log rotation, uptime monitoring against `/health`, and error alerting.
   - Verify Telegram bot admin permissions in every configured channel.
   - Only after explicit business/security approval, design and audit any future automated TON payout integration separately.
