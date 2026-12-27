import 'dotenv/config';
import bcrypt from 'bcryptjs';
import { prisma } from './index.js';

async function main() {
  const email = process.env.ADMIN_BOOTSTRAP_EMAIL?.trim().toLowerCase();
  const password = process.env.ADMIN_BOOTSTRAP_PASSWORD;
  const name = process.env.ADMIN_BOOTSTRAP_NAME?.trim() || 'Platform Super Admin';
  const rounds = Number(process.env.BCRYPT_SALT_ROUNDS || '12');

  if (!email || !email.includes('@')) {
    console.error('ERROR: Set a valid ADMIN_BOOTSTRAP_EMAIL environment variable.');
    process.exit(1);
  }
  if (!password || password.length < 12) {
    console.error(
      'ERROR: ADMIN_BOOTSTRAP_PASSWORD must be set and at least 12 characters long.',
    );
    process.exit(1);
  }
  if (password.includes('replace_with_')) {
    console.error('ERROR: Replace the placeholder ADMIN_BOOTSTRAP_PASSWORD before bootstrapping.');
    process.exit(1);
  }

  const passwordHash = await bcrypt.hash(password, Number.isFinite(rounds) ? rounds : 12);

  const admin = await prisma.adminUser.upsert({
    where: { email },
    update: {
      name,
      role: 'SUPER_ADMIN',
      isActive: true,
    },
    create: {
      email,
      name,
      passwordHash,
      role: 'SUPER_ADMIN',
      isActive: true,
    },
  });

  console.log(`Super admin ready: ${admin.email} (id=${admin.id}, role=${admin.role})`);
  console.log('Note: Password is only set on initial creation. To rotate, use a dedicated flow.');
}

main()
  .catch((err) => {
    console.error('Admin bootstrap failed:', err);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
