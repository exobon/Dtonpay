import { type Prisma, type PrismaClient } from '@dtonpay/database';

type DbClient = PrismaClient | Prisma.TransactionClient;

export interface AuditLogInput {
  adminId: string;
  action: string;
  entityType: string;
  entityId?: string | null;
  details?: Prisma.InputJsonValue;
  ipAddress?: string | null;
}

export async function recordAdminAudit(db: DbClient, input: AuditLogInput) {
  return db.adminAuditLog.create({
    data: {
      adminId: input.adminId,
      action: input.action,
      entityType: input.entityType,
      entityId: input.entityId ?? null,
      details: input.details,
      ipAddress: input.ipAddress ?? null,
    },
  });
}
