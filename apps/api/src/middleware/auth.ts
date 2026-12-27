import type { NextFunction, Request, Response } from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import {
  type AdminRoleType,
  ForbiddenError,
  ROLE_HIERARCHY,
  UnauthorizedError,
} from '@dtonpay/shared';
import { getEnv } from '../config/env.js';

export interface AdminAuthPayload {
  sub: string;
  email: string;
  name: string;
  role: AdminRoleType;
}

export interface AuthenticatedRequest extends Request {
  admin?: AdminAuthPayload;
}

export const ADMIN_COOKIE_NAME = 'dtonpay_admin_session';

export function signAdminToken(payload: AdminAuthPayload): string {
  const env = getEnv();
  return jwt.sign(payload, env.JWT_SECRET, {
    expiresIn: env.JWT_EXPIRES_IN as jwt.SignOptions['expiresIn'],
  });
}

export function extractToken(req: Request): string | null {
  const cookieToken = req.cookies?.[ADMIN_COOKIE_NAME] as string | undefined;
  if (cookieToken) {
    return cookieToken;
  }
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return null;
}

export function requireAdminAuth(
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction,
): void {
  try {
    const token = extractToken(req);
    if (!token) {
      throw new UnauthorizedError('Admin authentication token missing.');
    }
    const env = getEnv();
    const decoded = jwt.verify(token, env.JWT_SECRET) as AdminAuthPayload;
    if (!decoded?.sub || !decoded?.role) {
      throw new UnauthorizedError('Invalid authentication token payload.');
    }
    req.admin = decoded;
    next();
  } catch (err) {
    if (err instanceof UnauthorizedError) {
      next(err);
      return;
    }
    next(new UnauthorizedError('Invalid or expired authentication session.'));
  }
}

export function requireRole(minimumRole: AdminRoleType) {
  return (req: AuthenticatedRequest, _res: Response, next: NextFunction): void => {
    if (!req.admin) {
      next(new UnauthorizedError('Authentication required.'));
      return;
    }
    const currentLevel = ROLE_HIERARCHY[req.admin.role] ?? 0;
    const requiredLevel = ROLE_HIERARCHY[minimumRole];
    if (currentLevel < requiredLevel) {
      next(
        new ForbiddenError(
          `Role ${minimumRole} or higher is required. Current role: ${req.admin.role}.`,
        ),
      );
      return;
    }
    next();
  };
}

export function requireInternalBotSecret(req: Request, _res: Response, next: NextFunction): void {
  const provided = req.headers['x-internal-secret'];
  if (typeof provided !== 'string' || !provided) {
    next(new UnauthorizedError('Missing internal API secret.'));
    return;
  }
  const expected = getEnv().INTERNAL_API_SECRET;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    next(new UnauthorizedError('Invalid internal API secret.'));
    return;
  }
  next();
}
