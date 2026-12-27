import 'dotenv/config';
import { z } from 'zod';

const botEnvSchema = z.object({
  TELEGRAM_BOT_TOKEN: z.string().min(10, 'TELEGRAM_BOT_TOKEN is required'),
  TELEGRAM_BOT_USERNAME: z.string().default('your_bot_username'),
  TELEGRAM_BOT_MODE: z.enum(['polling', 'webhook']).default('polling'),
  TELEGRAM_WEBHOOK_URL: z.string().optional(),
  TELEGRAM_WEBHOOK_SECRET: z.string().optional(),
  API_PUBLIC_URL: z.string().url().default('http://localhost:4000'),
  INTERNAL_API_SECRET: z
    .string()
    .min(16)
    .default('dev-only-internal-bot-secret-change-in-prod'),
  NOTIFICATION_POLL_INTERVAL_MS: z.coerce.number().int().positive().default(5000),
  BOT_NOTIFICATIONS_ENABLED: z
    .string()
    .optional()
    .transform((v) => v !== 'false'),
});

export type BotEnv = z.infer<typeof botEnvSchema>;

export function loadBotEnv(): BotEnv {
  return botEnvSchema.parse(process.env);
}
