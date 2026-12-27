import http from 'node:http';
import { webhookCallback } from 'grammy';
import { BotApiClient } from './apiClient.js';
import { createTelegramBot } from './bot.js';
import { loadBotEnv } from './config.js';

async function startNotificationWorker(
  bot: ReturnType<typeof createTelegramBot>,
  api: BotApiClient,
  intervalMs: number,
) {
  setInterval(async () => {
    try {
      const { items } = await api.getPendingNotifications();
      for (const note of items) {
        try {
          await bot.api.sendMessage(note.telegramId, note.message);
          await api.ackNotification(note.id, true);
        } catch (err) {
          await api.ackNotification(note.id, false, err instanceof Error ? err.message : String(err));
        }
      }
    } catch {
      // Silently retry on next interval when API is temporarily unavailable
    }
  }, intervalMs);
}

async function main() {
  const env = loadBotEnv();
  const api = new BotApiClient(env.API_PUBLIC_URL, env.INTERNAL_API_SECRET);
  const bot = createTelegramBot(env.TELEGRAM_BOT_TOKEN, api);

  if (env.BOT_NOTIFICATIONS_ENABLED) {
    void startNotificationWorker(bot, api, env.NOTIFICATION_POLL_INTERVAL_MS);
  }

  if (env.TELEGRAM_BOT_MODE === 'webhook') {
    if (!env.TELEGRAM_WEBHOOK_URL || !env.TELEGRAM_WEBHOOK_SECRET) {
      throw new Error(
        'TELEGRAM_WEBHOOK_URL and TELEGRAM_WEBHOOK_SECRET are required in webhook mode.',
      );
    }
    const handleUpdate = webhookCallback(bot, 'http', {
      secretToken: env.TELEGRAM_WEBHOOK_SECRET,
    });
    const port = Number(process.env.BOT_WEBHOOK_PORT || 4100);
    http
      .createServer((req, res) => {
        if (req.url === '/telegram/webhook' && req.method === 'POST') {
          void handleUpdate(req, res);
          return;
        }
        res.writeHead(404);
        res.end('Not Found');
      })
      .listen(port, () => {
        console.log(`Dtonpay Bot webhook server listening on port ${port}`);
      });
    await bot.api.setWebhook(env.TELEGRAM_WEBHOOK_URL, {
      secret_token: env.TELEGRAM_WEBHOOK_SECRET,
    });
  } else {
    console.log('Starting Dtonpay Bot in long-polling mode...');
    await bot.start();
  }
}

main().catch((err) => {
  console.error('Bot failed to start:', err);
  process.exit(1);
});
