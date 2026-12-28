# Dtonpay — Cloudflare Workers + D1 Deployment

This directory contains the zero-dependency Cloudflare Worker (`worker.mjs`) powering Dtonpay **without a VPS** on Cloudflare's free tier:

- `/` — Responsive TON-blue Refer & Earn landing page (with Reward Calculator, Link Preview, Live Leaderboard, FAQ, and categorized tasks)
- `/privacy` — Lightweight Privacy Policy page
- `/terms` — Lightweight Terms of Service page
- `/admin` — Protected Web Admin Console (accessible by direct URL only; accessible labels + password show/hide toggle)
- `/health` — Hardened health endpoint (returns `{ "status": "ok" }` publicly; detailed diagnostics require `Authorization: Bearer <HEALTH_TOKEN>` or a valid admin session)
- `/api/v1/public/stats` — Public campaign configuration & counts (cold-start aware)
- `/api/v1/public/leaderboard` — Public qualified referral leaderboard
- `/api/v1/auth/*` & `/api/v1/admin/*` — Admin API backed by D1
- `/telegram/webhook` — Native Telegram Bot webhook handler (includes idempotent **Daily Check-In Streak** with UTC daily reset and exact nanoTON ledger credits)

## Public Environment Variables (Cloudflare Dashboard → Workers → Settings → Variables)

- `TELEGRAM_BOT_USERNAME` — Set to `[YOUR_BOT_USERNAME]` (without `@`). Wired dynamically into all CTAs, deep links, and the Reward Calculator preview. Zero hardcoded `your_bot_username` fallback is emitted.
- `SUPPORT_LINK` — Set to `[YOUR_SUPPORT_LINK]` (full `https://t.me/...` URL for official channel / support in the footer).

## Required Worker Secrets (`wrangler secret put <NAME>` or Cloudflare Dashboard)

```bash
wrangler secret put JWT_SECRET
wrangler secret put INTERNAL_API_SECRET
wrangler secret put TELEGRAM_BOT_TOKEN
wrangler secret put TELEGRAM_WEBHOOK_SECRET
wrangler secret put HEALTH_TOKEN   # optional bearer token for detailed GET /health diagnostics
```

## D1 Database

- Config file: [wrangler.toml](wrangler.toml)
- Database name: `dtonpay-db`
- Binding: `DB`
- Tables include `daily_checkins` (`id`, `user_id`, `check_date`, `streak`, `reward_nano`, `idempotency_key` unique, `created_at`) for the bot's Daily Check-In Streak feature.

