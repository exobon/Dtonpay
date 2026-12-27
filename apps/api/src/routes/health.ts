import { Router } from 'express';
import { prisma } from '@dtonpay/database';

export const healthRouter = Router();

healthRouter.get('/health', async (_req, res) => {
  let dbStatus: 'ok' | 'unavailable' = 'ok';
  try {
    await prisma.$queryRaw`SELECT 1`;
  } catch {
    dbStatus = 'unavailable';
  }

  res.status(dbStatus === 'ok' ? 200 : 503).json({
    success: dbStatus === 'ok',
    service: 'dtonpay-api',
    phase: 'phase-1-no-live-payouts',
    database: dbStatus,
    timestamp: new Date().toISOString(),
  });
});
