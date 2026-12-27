export interface ChatMemberChecker {
  getChatMember(chatId: string, userId: number): Promise<{ status: string }>;
}

const VALID_MEMBER_STATUSES = new Set(['creator', 'administrator', 'member']);

export interface TelegramMembershipOutcome {
  verified: boolean;
  status?: string;
  userMessage: string;
}

/**
 * Checks Telegram channel/group membership via Telegram's `getChatMember` API.
 * Fails honestly with a clear message if the user hasn't joined or if the bot lacks channel permissions.
 */
export async function checkTelegramMembership(
  checker: ChatMemberChecker,
  chatId: string,
  userId: number,
): Promise<TelegramMembershipOutcome> {
  try {
    const member = await checker.getChatMember(chatId, userId);
    if (VALID_MEMBER_STATUSES.has(member.status)) {
      return {
        verified: true,
        status: member.status,
        userMessage: `Membership verified (status: ${member.status}).`,
      };
    }
    return {
      verified: false,
      status: member.status,
      userMessage: `You do not appear to be a member of ${chatId} yet (status: ${member.status}). Please join and try again.`,
    };
  } catch (err) {
    const raw = err instanceof Error ? err.message : String(err);
    return {
      verified: false,
      userMessage:
        `Unable to verify membership in ${chatId} via Telegram API right now. ` +
        `Note: the bot may need administrator or suitable access permissions in that channel to call getChatMember. (${raw})`,
    };
  }
}
