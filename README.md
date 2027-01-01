# Dtonpay USA — USD Rewards Mini App, Games & Admin Control Center

Dtonpay USA is the English, USD edition of the Dtonpay Telegram Mini App. It runs on **Cloudflare Workers + D1** (zero VPS, zero runtime dependencies) and serves:

- Public landing page `/` + `/privacy` + `/terms`
- Telegram bot webhook + `/app` Telegram Mini App (5 tabs: Home, Game, Tasks, Friends, Wallet)
- Admin Control Center `/admin` (dark/light theme, blue `#164FD8` / orange `#FE801D` palette)

## What is in the USA edition

| Area | Details |
|---|---|
| Currency | USD displayed everywhere (`$0.10`, `$5.00`). Ledger stores exact micro-USD integers (`1 USD = 1,000,000,000` units) using `BigInt`. |
| Payouts | Manual PayPal payouts to the user's PayPal email. Minimum withdrawal default **$5.00**, configurable in `/admin`. |
| Rewards (defaults, editable in `/admin`) | Welcome `$0.10`, referral `$0.25` per qualified friend, daily check-in `$0.01 → $0.10` on Day 7, rewarded ad `$0.01` (max 10/day, 30s cooldown), tap redeem `1,000 pts = $0.01` (max 5/day). |
| Games | Tap game (server-synced), Daily Lucky Spin, Flappy Bird (server-issued `runId` + anti-cheat timing check). |
| Tasks | Telegram channel join verified with `getChatMember`; X / Instagram follow via honest self-attestation. Paid task rewards supported. |
| Ads waterfall | **Monetag (primary) → AdsGram (fallback) → Adsterra (reserved for later)**. Rewarded ad button stays disabled until a network ID is configured. |
| Theme | Light/dark toggle in both Mini App and Admin. |

## Ad network setup (needed to turn rewarded ads ON)

Set these as Worker variables/secrets in the Cloudflare dashboard (or `[vars]` in `wrangler.toml`):

| Variable | Where to get it | Notes |
|---|---|---|
| `MONETAG_ZONE_ID` | Monetag dashboard → create a Telegram Mini App zone (Rewarded Interstitial / Rewarded Popup) | Primary provider. SDK loaded from `https://libtl.com/sdk.js` (`show_<zoneId>()`). |
| `MONETAG_SDK_URL` | Optional override | Defaults to `https://libtl.com/sdk.js`. |
| `ADSGRAM_BLOCK_ID` | AdsGram dashboard (`@AdsgramBot`) → rewarded video block ID | Fallback if Monetag fails or is empty. |
| `ADSTERRA_*` | Reserved | Adsterra has no rewarded TMA SDK; planned as an extra banner/interstitial layer later. |

Without these IDs the app still works fully; `GET /api/v1/tma/me` returns `ads.configured = false` and the Watch Ad button shows “Soon”.

## Verification

```bash
cd apps/cloudflare-worker
node --test worker.security.test.mjs
```

## Deploy

```bash
cd apps/cloudflare-worker
npx wrangler deploy
```

Required Worker secrets (already set in production): `JWT_SECRET` (>= 32 chars), `INTERNAL_API_SECRET`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, optional `HEALTH_TOKEN`.
Public vars: `TELEGRAM_BOT_USERNAME`, `SUPPORT_LINK`, optional ad vars above.

D1 database: `dtonpay-usa-db` (schema + seed in `apps/cloudflare-worker/schema.sql`). Mini App HTML is served from D1 `app_assets` keys `tma_html_v1` and `admin_html_v3`.

## Honesty disclosures

- Displayed campaign pool ($10,000) and Top-10 contest pool ($1,000) are configurable display targets, not proof of funding.
- All PayPal payouts are manually reviewed and processed by admins; requests are never instant.
- X and Instagram follow tasks use honest self-attestation.
- No fake users, fake balances, or fake payment references are seeded.

## Legacy Node stack

`apps/api`, `apps/bot`, `apps/admin`, `packages/shared`, `packages/database` remain from the original monorepo as an alternative self-hosted Node.js + PostgreSQL stack and are not used by the active Cloudflare Workers deployment.
