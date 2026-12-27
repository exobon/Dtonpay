import { describe, expect, it } from 'vitest';
import { checkTelegramMembership } from './telegramVerifier.js';

describe('checkTelegramMembership (mock Telegram API)', () => {
  it('returns verified=true for member, administrator, and creator', async () => {
    for (const status of ['member', 'administrator', 'creator']) {
      const outcome = await checkTelegramMembership(
        { getChatMember: async () => ({ status }) },
        '@golden_age_MD',
        123456,
      );
      expect(outcome.verified).toBe(true);
      expect(outcome.status).toBe(status);
    }
  });

  it('returns verified=false for left or kicked users', async () => {
    for (const status of ['left', 'kicked']) {
      const outcome = await checkTelegramMembership(
        { getChatMember: async () => ({ status }) },
        '@crypyooooo',
        123456,
      );
      expect(outcome.verified).toBe(false);
      expect(outcome.userMessage).toContain(status);
    }
  });

  it('returns honest permission notice when Telegram API throws', async () => {
    const outcome = await checkTelegramMembership(
      {
        getChatMember: async () => {
          throw new Error('Bad Request: member list is inaccessible');
        },
      },
      '@PayoutsHelper',
      123456,
    );
    expect(outcome.verified).toBe(false);
    expect(outcome.userMessage).toContain('administrator or suitable access permissions');
  });
});
