export const openApiSpec = {
  openapi: '3.0.3',
  info: {
    title: 'Dtonpay TON Airdrop API',
    version: '1.0.0',
    description:
      'REST API for the Dtonpay TON Airdrop Telegram Bot and Web Admin Dashboard (Phase 1 — no automated on-chain payouts).',
  },
  servers: [{ url: '/api/v1' }],
  paths: {
    '/health': {
      get: { summary: 'Health & database readiness check', responses: { '200': { description: 'Healthy' } } },
    },
    '/auth/login': {
      post: { summary: 'Admin login (sets HttpOnly session cookie and returns JWT)', responses: { '200': { description: 'Authenticated' }, '401': { description: 'Invalid credentials' } } },
    },
    '/auth/logout': {
      post: { summary: 'Admin logout', responses: { '200': { description: 'Logged out' } } },
    },
    '/auth/me': {
      get: { summary: 'Current authenticated admin profile', responses: { '200': { description: 'OK' } } },
    },
    '/admin/summary': {
      get: { summary: 'Dashboard summary metrics (SUPPORT+)', responses: { '200': { description: 'OK' } } },
    },
    '/admin/users': {
      get: { summary: 'Paginated user list with search and balance summary (SUPPORT+)', responses: { '200': { description: 'OK' } } },
    },
    '/admin/users/{id}': {
      get: { summary: 'Detailed user view with ledger, referrals, and withdrawals (SUPPORT+)', responses: { '200': { description: 'OK' } } },
    },
    '/admin/users/{id}/status': {
      patch: { summary: 'Suspend or reactivate a user (ADMIN+)', responses: { '200': { description: 'OK' } } },
    },
    '/admin/tasks': {
      get: { summary: 'List tasks (SUPPORT+)', responses: { '200': { description: 'OK' } } },
      post: { summary: 'Create task (ADMIN+)', responses: { '201': { description: 'Created' } } },
    },
    '/admin/tasks/{id}': {
      patch: { summary: 'Update task (ADMIN+)', responses: { '200': { description: 'OK' } } },
      delete: { summary: 'Archive task safely preserving completions (ADMIN+)', responses: { '200': { description: 'Archived' } } },
    },
    '/admin/withdrawals': {
      get: { summary: 'Paginated withdrawal requests filtered by status (SUPPORT+)', responses: { '200': { description: 'OK' } } },
    },
    '/admin/withdrawals/{id}/approve': {
      post: { summary: 'Approve a PENDING withdrawal (ADMIN+)', responses: { '200': { description: 'Approved' } } },
    },
    '/admin/withdrawals/{id}/reject': {
      post: { summary: 'Reject a PENDING/APPROVED withdrawal and release reserve (ADMIN+)', responses: { '200': { description: 'Rejected' } } },
    },
    '/admin/withdrawals/{id}/mark-paid': {
      post: { summary: 'Mark an APPROVED withdrawal PAID with required txReference (ADMIN+)', responses: { '200': { description: 'Paid' } } },
    },
    '/admin/referrals': {
      get: { summary: 'Paginated referral list (SUPPORT+)', responses: { '200': { description: 'OK' } } },
    },
    '/admin/leaderboard': {
      get: { summary: 'Top referrers ranked by qualified referrals (SUPPORT+)', responses: { '200': { description: 'OK' } } },
    },
    '/admin/settings': {
      get: { summary: 'Read campaign settings (SUPPORT+)', responses: { '200': { description: 'OK' } } },
      patch: { summary: 'Update campaign settings (SUPER_ADMIN)', responses: { '200': { description: 'Updated' } } },
    },
    '/admin/contests': {
      get: { summary: 'List contests and winners (SUPPORT+)', responses: { '200': { description: 'OK' } } },
      post: { summary: 'Create draft contest (SUPER_ADMIN)', responses: { '201': { description: 'Created' } } },
    },
    '/admin/contests/{id}/approve': {
      post: { summary: 'Approve contest results and credit winner prizes once (SUPER_ADMIN)', responses: { '200': { description: 'Approved' } } },
    },
    '/admin/audit-logs': {
      get: { summary: 'Paginated admin audit logs (ADMIN+)', responses: { '200': { description: 'OK' } } },
    },
    '/bot/register': {
      post: { summary: 'Internal bot endpoint: idempotent user registration', responses: { '200': { description: 'OK' } } },
    },
    '/bot/tasks/verify': {
      post: { summary: 'Internal bot endpoint: record verified Telegram or self-attested X task', responses: { '200': { description: 'OK' } } },
    },
    '/bot/withdrawals': {
      post: { summary: 'Internal bot endpoint: atomic withdrawal reservation', responses: { '201': { description: 'Created' } } },
    },
  },
} as const;
