export class BotApiClient {
  constructor(
    private readonly baseUrl: string,
    private readonly internalSecret: string,
  ) {}

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await fetch(`${this.baseUrl}/api/v1/bot${path}`, {
      method,
      headers: {
        'Content-Type': 'application/json',
        'x-internal-secret': this.internalSecret,
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });

    const json = (await res.json()) as {
      success: boolean;
      data?: T;
      error?: { code: string; message: string };
    };

    if (!res.ok || !json.success) {
      throw new Error(json.error?.message || `API request failed with status ${res.status}`);
    }

    return json.data as T;
  }

  register(payload: {
    telegramId: string;
    username?: string | null;
    firstName?: string | null;
    lastName?: string | null;
    languageCode?: string | null;
    referralCode?: string | null;
  }) {
    return this.request<{
      isNewUser: boolean;
      welcomeRewardCredited: boolean;
      referralAttributed: boolean;
      referralRejectedReason: string | null;
      balance: { availableTon: string };
      settings: {
        campaignName: string;
        welcomeMessage: string;
        rulesMessage: string;
        payoutNoticeMessage: string;
        displayRewardPoolTon: string;
        contestPrizePoolTon: string;
        minWithdrawalTon: string;
        welcomeRewardTon: string;
        referralRewardTon: string;
        isPoolFundingVerified: boolean;
      };
    }>('POST', '/register', payload);
  }

  getSettings() {
    return this.request<{
      settings: {
        campaignName: string;
        rulesMessage: string;
        payoutNoticeMessage: string;
        displayRewardPoolTon: string;
        contestPrizePoolTon: string;
        minWithdrawalTon: string;
        welcomeRewardTon: string;
        referralRewardTon: string;
        isPoolFundingVerified: boolean;
      };
    }>('GET', '/settings');
  }

  getBalance(telegramId: string) {
    return this.request<{
      balance: {
        availableTon: string;
        pendingWithdrawalTon: string;
        lifetimeRewardsTon: string;
        referralRewardsTon: string;
      };
      history: Array<{
        id: string;
        type: string;
        amountTon: string;
        description: string;
        createdAt: string;
      }>;
    }>('GET', `/users/${telegramId}/balance`);
  }

  getReferrals(telegramId: string) {
    return this.request<{
      referralCode: string;
      referralLink: string;
      totalInvited: number;
      qualifiedReferrals: number;
      referralRewardsTon: string;
    }>('GET', `/users/${telegramId}/referrals`);
  }

  getTasks(telegramId: string) {
    return this.request<{
      tasks: Array<{
        id: string;
        title: string;
        description: string;
        instructions: string | null;
        type: string;
        verificationMethod: string;
        targetUrl: string | null;
        telegramChatId: string | null;
        rewardTon: string;
        completed: boolean;
        completionStatus: string | null;
      }>;
    }>('GET', `/users/${telegramId}/tasks`);
  }

  verifyTask(payload: {
    telegramId: string;
    taskId: string;
    evidence?: string;
    memberStatus?: string;
    telegramCheckPassed?: boolean;
  }) {
    return this.request<{
      taskRewardCredited: boolean;
      referralQualified: boolean;
      balance: { availableTon: string };
    }>('POST', '/tasks/verify', payload);
  }

  getLeaderboard() {
    return this.request<{
      leaderboard: Array<{
        rank: number;
        displayName: string;
        qualifiedReferrals: number;
      }>;
      contest: {
        title: string;
        status: string;
        prizePoolTon: string;
        winnerCount: number;
      } | null;
      displayContestPoolTon: string;
      fundingNote: string;
    }>('GET', '/leaderboard');
  }

  requestWithdrawal(payload: { telegramId: string; amountTon: string; walletAddress: string }) {
    return this.request<{
      withdrawal: { id: string; amountTon: string; walletAddress: string; status: string };
      balance: { availableTon: string };
    }>('POST', '/withdrawals', payload);
  }

  getWithdrawals(telegramId: string) {
    return this.request<{
      items: Array<{
        id: string;
        amountTon: string;
        walletAddress: string;
        status: string;
        txReference: string | null;
        adminNote: string | null;
        createdAt: string;
      }>;
    }>('GET', `/users/${telegramId}/withdrawals`);
  }

  getPendingNotifications() {
    return this.request<{
      items: Array<{ id: string; telegramId: string; eventType: string; message: string }>;
    }>('GET', '/notifications/pending');
  }

  ackNotification(id: string, success: boolean, error?: string) {
    return this.request('POST', `/notifications/${id}/ack`, { success, error });
  }
}
