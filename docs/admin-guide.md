# Admin Dashboard Guide

## Roles & Permissions

Permissions are enforced strictly on the backend API:

| Role | Capabilities |
|---|---|
| `SUPPORT` | Read-only access to overview, users, tasks, withdrawals, referrals, leaderboard, contests, settings. |
| `ADMIN` | All `SUPPORT` access + suspend/reactivate users, create/edit/archive tasks, approve/reject/mark-paid withdrawals, view audit logs. |
| `SUPER_ADMIN` | All `ADMIN` access + update campaign settings & reward values, create & approve contest results. |

## Manual Withdrawal Workflow

1. **`PENDING`**: User requested withdrawal; funds are atomically reserved in the ledger (`WITHDRAWAL_RESERVE`).
2. **`APPROVED`**: Admin reviewed and approved the request for manual payout. Funds have **not** been sent yet.
3. **`REJECTED`**: Admin rejected the request with a mandatory reason. The reserved amount is atomically released via `WITHDRAWAL_RELEASE`.
4. **`PAID`**: Admin manually sent TON externally, then entered the real external `txReference` and `paymentNote`. The API records confirmation and queues an honest notification. **No blockchain broadcast is performed in Phase 1.**

## Archiving Tasks

Deleting a task in the dashboard archives it (`isActive = false`, `isArchived = true`) so historical `TaskCompletion` records remain intact for auditing.

## Settings Changes

Updating welcome/referral rewards or minimum withdrawal applies only to **future** operations. Historical `RewardLedgerEntry` rows are never modified.
