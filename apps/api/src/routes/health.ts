import { Router } from 'express';
import crypto from 'node:crypto';
import { prisma } from '@dtonpay/database';
import jwt from 'jsonwebtoken';
import { getEnv } from '../config/env.js';
import { ADMIN_COOKIE_NAME, extractToken } from '../middleware/auth.js';

export const healthRouter = Router();

function isAuthorizedHealthRequest(req: Parameters<Parameters<typeof healthRouter.get>[1]>[0]): boolean {
  const authHeader = req.headers.authorization;
  const healthToken = process.env.HEALTH_TOKEN;
  if (authHeader?.startsWith('Bearer ') && healthToken && healthToken.length >= 16) {
    const provided = Buffer.from(authHeader.slice(7).trim());
    const expected = Buffer.from(healthToken);
    if (provided.length === expected.length && crypto.timingSafeEqual(provided, expected)) {
      return true;
    }
  }
  const token = extractToken(req) || (req.cookies?.[ADMIN_COOKIE_NAME] as string | undefined);
  if (token) {
    try {
      jwt.verify(token, getEnv().JWT_SECRET);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

healthRouter.get('/health', async (req, res) => {
  let dbOk = true;
  try {
    await prisma.$queryRaw`SELECT 1`;
  } catch {
    dbOk = false;
  }

  if (!isAuthorizedHealthRequest(req)) {
    res.status(dbOk ? 200 : 503).json({
      status: dbOk ? 'ok' : 'error',
    });
    return;
  }

  res.status(dbOk ? 200 : 503).json({
    status: dbOk ? 'ok' : 'error',
    service: 'dtonpay-api',
    database: dbOk ? 'ok' : 'unavailable',
    timestamp: new Date().toISOString(),
  });
});
