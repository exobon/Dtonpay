# Telegram Bot Configuration

## 1. Create the Bot with BotFather

1. Open `@BotFather` on Telegram and send `/newbot`.
2. Copy the bot token into `TELEGRAM_BOT_TOKEN` in `.env`.
3. Copy the bot username (without `@`) into `TELEGRAM_BOT_USERNAME`.

## 2. Channel Membership Verification (`getChatMember`)

The initial seeded Telegram channel tasks are:
- `@golden_age_MD`
- `@crypyooooo`
- `@AirdropsBrotherOfficial`
- `@PayoutsHelper`

For Telegram's `getChatMember` API to reliably report whether a user has joined a channel:
- Add your bot as an **administrator** in each target channel (minimal permissions are fine).
- If the bot lacks access, the bot honestly reports that membership could not be verified due to channel permissions rather than faking a pass.

## 3. X (Twitter) Tasks

The initial seeded X tasks are:
- `https://x.com/5CentsToADollar`
- `https://x.com/TigerGroup_UAE`
- `https://x.com/SatsumeOfficial`

In Phase 1, `X_VERIFICATION_MODE=self_attestation`. These tasks are **honestly labeled** as user self-attestation in both the bot UI and the database (`verificationMethod = SELF_ATTESTATION`). Do not claim automatic X verification without implementing an official X API integration.

## 4. Polling vs. Webhook Mode

- **Local development**: `TELEGRAM_BOT_MODE=polling` (default).
- **Production (Phase 2)**: `TELEGRAM_BOT_MODE=webhook` with HTTPS `TELEGRAM_WEBHOOK_URL` and a strong random `TELEGRAM_WEBHOOK_SECRET` (verified by grammY's `webhookCallback`).
