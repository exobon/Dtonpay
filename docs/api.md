# API Documentation

The machine-readable OpenAPI 3.0.3 specification is served live at:

```text
GET /api/docs.json
```

## Response Envelope

All endpoints return a consistent JSON shape:

```json
{ "success": true, "data": { ... } }
```

Errors return:

```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Human-readable description",
    "details": []
  }
}
```

## Endpoint Groups

- **Health**: `GET /health`
- **Auth**: `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`
- **Admin (JWT/cookie + RBAC)**:
  - `GET /api/v1/admin/summary` (`SUPPORT+`)
  - `GET /api/v1/admin/users`, `GET /api/v1/admin/users/:id` (`SUPPORT+`)
  - `PATCH /api/v1/admin/users/:id/status` (`ADMIN+`)
  - `GET /api/v1/admin/tasks` (`SUPPORT+`)
  - `POST /api/v1/admin/tasks`, `PATCH /api/v1/admin/tasks/:id`, `DELETE /api/v1/admin/tasks/:id` (`ADMIN+`)
  - `GET /api/v1/admin/withdrawals`, `GET /api/v1/admin/withdrawals/:id` (`SUPPORT+`)
  - `POST /api/v1/admin/withdrawals/:id/approve`, `.../reject`, `.../mark-paid` (`ADMIN+`)
  - `GET /api/v1/admin/referrals`, `GET /api/v1/admin/leaderboard` (`SUPPORT+`)
  - `GET /api/v1/admin/settings` (`SUPPORT+`), `PATCH /api/v1/admin/settings` (`SUPER_ADMIN`)
  - `GET /api/v1/admin/contests` (`SUPPORT+`), `POST /api/v1/admin/contests`, `POST /api/v1/admin/contests/:id/approve` (`SUPER_ADMIN`)
  - `GET /api/v1/admin/audit-logs` (`ADMIN+`)
- **Bot Internal (`x-internal-secret`)**:
  - `POST /api/v1/bot/register`
  - `GET /api/v1/bot/settings`
  - `GET /api/v1/bot/users/:telegramId/balance`
  - `GET /api/v1/bot/users/:telegramId/referrals`
  - `GET /api/v1/bot/users/:telegramId/tasks`
  - `POST /api/v1/bot/tasks/verify`
  - `GET /api/v1/bot/leaderboard`
  - `POST /api/v1/bot/withdrawals`
  - `GET /api/v1/bot/users/:telegramId/withdrawals`
  - `GET /api/v1/bot/notifications/pending`
  - `POST /api/v1/bot/notifications/:id/ack`
