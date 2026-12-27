# Security & Known Limitations

## Implemented Security Controls

- **Input validation**: Every API payload and env file is validated with Zod.
- **Password hashing**: Admin passwords are hashed with `bcryptjs` (configurable cost factor, default `12`). No default production password is hard-coded anywhere.
- **Session security**: Admin JWTs can be issued via `HttpOnly`, `SameSite` cookies (with `COOKIE_SECURE=true` in HTTPS production) and/or `Authorization: Bearer` tokens.
- **Server-side RBAC**: Every `/api/v1/admin/*` route enforces role hierarchy (`SUPPORT` < `ADMIN` < `SUPER_ADMIN`).
- **Bot-to-API authentication**: Internal `/api/v1/bot/*` endpoints require `x-internal-secret` verified with `crypto.timingSafeEqual`.
- **Telegram webhook verification**: Webhook mode verifies `TELEGRAM_WEBHOOK_SECRET` via grammY's `secretToken` check.
- **HTTP hardening**: `helmet`, explicit `CORS_ORIGIN`, JSON body size cap (`256kb`), and `express-rate-limit` on general, auth, and withdrawal endpoints.
- **Financial safety**: Exact integer `BigInt` nanoTON arithmetic, append-only `RewardLedgerEntry`, unique idempotency keys, atomic withdrawal reserve/release, mandatory `txReference` for `PAID`, and immutable `AdminAuditLog`.
- **SQL injection defense**: All DB access uses parameterized Prisma queries and validated inputs.

## Anti-Abuse Heuristics & Limitations

- High referral velocity (`> 20` referrals in 1 hour) sets `Referral.status = 'FLAGGED'` for manual review.
- Wallet addresses shared across multiple user accounts set `Withdrawal.flaggedReason` for manual review.
- **Balances are never automatically confiscated** based on heuristics alone.
- **Known limitation**: Heuristics do **not** guarantee perfect Sybil or bot detection. Sophisticated multi-account abuse still requires human review.

## Phase 1 Limitations

- No automated TON blockchain payout broadcasting (by design).
- No wallet seed phrases or private keys are accepted, stored, or requested.
- X (Twitter) tasks rely on user self-attestation unless an official X API integration is configured later.
- Displayed campaign/contest pools are not verified on-chain automatically.
- In-memory rate limiting is single-instance; Phase 2 production deployment should use Redis-backed rate limiting if horizontally scaled.
