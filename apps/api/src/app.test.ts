import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from './app.js';
import { signAdminToken } from './middleware/auth.js';

describe('Express API security & RBAC', () => {
  const app = createApp();

  it('serves OpenAPI specification at GET /api/docs.json', async () => {
    const res = await request(app).get('/api/docs.json');
    expect(res.status).toBe(200);
    expect(res.body.openapi).toBe('3.0.3');
    expect(res.body.paths['/admin/withdrawals/{id}/mark-paid']).toBeDefined();
  });

  it('rejects unauthenticated requests to admin endpoints with 401', async () => {
    const res = await request(app).get('/api/v1/admin/summary');
    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
  });

  it('enforces RBAC: SUPPORT cannot create tasks or update settings', async () => {
    const supportToken = signAdminToken({
      sub: 'support-1',
      email: 'support@example.com',
      name: 'Support User',
      role: 'SUPPORT',
    });

    const taskRes = await request(app)
      .post('/api/v1/admin/tasks')
      .set('Authorization', `Bearer ${supportToken}`)
      .send({ title: 'Test' });
    expect(taskRes.status).toBe(403);

    const settingsRes = await request(app)
      .patch('/api/v1/admin/settings')
      .set('Authorization', `Bearer ${supportToken}`)
      .send({ campaignName: 'Hacked' });
    expect(settingsRes.status).toBe(403);
  });

  it('enforces RBAC: ADMIN cannot update SUPER_ADMIN campaign settings', async () => {
    const adminToken = signAdminToken({
      sub: 'admin-1',
      email: 'admin@example.com',
      name: 'Admin User',
      role: 'ADMIN',
    });

    const res = await request(app)
      .patch('/api/v1/admin/settings')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ campaignName: 'Changed' });
    expect(res.status).toBe(403);
  });

  it('rejects bot internal endpoint calls without valid x-internal-secret', async () => {
    const res = await request(app)
      .post('/api/v1/bot/register')
      .set('x-internal-secret', 'wrong-secret')
      .send({ telegramId: '123' });
    expect(res.status).toBe(401);
  });

  it('returns 404 JSON for unknown routes', async () => {
    const res = await request(app).get('/api/v1/does-not-exist');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('NOT_FOUND');
  });
});
