import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { prisma } from '@dtonpay/database';
import { adminLoginSchema, UnauthorizedError } from '@dtonpay/shared';
import { getEnv } from '../config/env.js';
import {
  ADMIN_COOKIE_NAME,
  type AuthenticatedRequest,
  requireAdminAuth,
  signAdminToken,
} from '../middleware/auth.js';
import { createAuthRateLimiter } from '../middleware/rateLimit.js';
import { recordAdminAudit } from '../services/auditService.js';

export const authRouter = Router();

authRouter.post('/login', createAuthRateLimiter(), async (req, res, next) => {
  try {
    const body = adminLoginSchema.parse(req.body);
    const email = body.email.toLowerCase();

    const admin = await prisma.adminUser.findUnique({ where: { email } });
    if (!admin || !admin.isActive) {
      throw new UnauthorizedError('Invalid email or password.');
    }

    const passwordValid = await bcrypt.compare(body.password, admin.passwordHash);
    if (!passwordValid) {
      throw new UnauthorizedError('Invalid email or password.');
    }

    const token = signAdminToken({
      sub: admin.id,
      email: admin.email,
      name: admin.name,
      role: admin.role,
    });

    await prisma.adminUser.update({
      where: { id: admin.id },
      data: { lastLoginAt: new Date() },
    });

    await recordAdminAudit(prisma, {
      adminId: admin.id,
      action: 'ADMIN_LOGIN',
      entityType: 'ADMIN_USER',
      entityId: admin.id,
      ipAddress: req.ip ?? null,
    });

    const env = getEnv();
    res.cookie(ADMIN_COOKIE_NAME, token, {
      httpOnly: true,
      secure: env.COOKIE_SECURE,
      sameSite: env.COOKIE_SAME_SITE,
      maxAge: 12 * 60 * 60 * 1000,
      path: '/',
    });

    res.json({
      success: true,
      data: {
        token,
        admin: {
          id: admin.id,
          email: admin.email,
          name: admin.name,
          role: admin.role,
        },
      },
    });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/logout', (_req, res) => {
  const env = getEnv();
  res.clearCookie(ADMIN_COOKIE_NAME, {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: env.COOKIE_SAME_SITE,
    path: '/',
  });
  res.json({ success: true, data: { message: 'Logged out.' } });
});

authRouter.get('/me', requireAdminAuth, async (req: AuthenticatedRequest, res, next) => {
  try {
    const admin = await prisma.adminUser.findUnique({
      where: { id: req.admin!.sub },
      select: { id: true, email: true, name: true, role: true, isActive: true, lastLoginAt: true },
    });
    if (!admin || !admin.isActive) {
      throw new UnauthorizedError('Admin account is no longer active.');
    }
    res.json({ success: true, data: { admin } });
  } catch (err) {
    next(err);
  }
});
