CREATE TABLE users (
  id TEXT PRIMARY KEY,
  telegram_id TEXT NOT NULL UNIQUE,
  username TEXT,
  first_name TEXT,
  last_name TEXT,
  language_code TEXT,
  referral_code TEXT NOT NULL UNIQUE,
  referred_by_id TEXT REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED')),
  flagged_reason TEXT,
  welcome_rewarded_at TEXT,
  last_active_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_users_status ON users(status);
CREATE INDEX idx_users_referred_by ON users(referred_by_id);
CREATE TABLE admin_users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'SUPPORT' CHECK (role IN ('SUPER_ADMIN','ADMIN','SUPPORT')),
  is_active INTEGER NOT NULL DEFAULT 1,
  last_login_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE tasks (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  instructions TEXT,
  type TEXT NOT NULL,
  verification_method TEXT NOT NULL,
  target_url TEXT,
  telegram_chat_id TEXT,
  reward_nano INTEGER NOT NULL DEFAULT 0,
  sort_order INTEGER NOT NULL DEFAULT 0,
  is_active INTEGER NOT NULL DEFAULT 1,
  is_archived INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_tasks_active ON tasks(is_active, is_archived, sort_order);
CREATE TABLE task_completions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  task_id TEXT NOT NULL REFERENCES tasks(id),
  verification_method TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'COMPLETED',
  evidence TEXT,
  reward_nano_snapshot INTEGER NOT NULL DEFAULT 0,
  completed_at TEXT NOT NULL,
  UNIQUE(user_id, task_id)
);
CREATE TABLE referrals (
  id TEXT PRIMARY KEY,
  referrer_id TEXT NOT NULL REFERENCES users(id),
  referred_id TEXT NOT NULL UNIQUE REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','QUALIFIED','FLAGGED','REJECTED')),
  reward_nano_snapshot INTEGER NOT NULL DEFAULT 0,
  flag_reason TEXT,
  qualified_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_referrals_referrer_status ON referrals(referrer_id, status);
CREATE TABLE reward_ledger_entries (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  type TEXT NOT NULL,
  amount_nano INTEGER NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL,
  reference_type TEXT,
  reference_id TEXT,
  metadata_json TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX idx_ledger_user ON reward_ledger_entries(user_id, created_at);
CREATE TABLE withdrawals (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  amount_nano INTEGER NOT NULL,
  wallet_address TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','APPROVED','REJECTED','PAID')),
  admin_note TEXT,
  tx_reference TEXT,
  payment_note TEXT,
  idempotency_key TEXT NOT NULL UNIQUE,
  reviewed_by_id TEXT REFERENCES admin_users(id),
  reviewed_at TEXT,
  paid_by_id TEXT REFERENCES admin_users(id),
  paid_at TEXT,
  flagged_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_withdrawals_status ON withdrawals(status, created_at);
CREATE INDEX idx_withdrawals_wallet ON withdrawals(wallet_address);
CREATE TABLE campaign_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_name TEXT NOT NULL DEFAULT 'Dtonpay — USD Rewards',
  welcome_reward_nano INTEGER NOT NULL DEFAULT 100000000,
  referral_reward_nano INTEGER NOT NULL DEFAULT 250000000,
  min_withdrawal_nano INTEGER NOT NULL DEFAULT 5000000000,
  display_reward_pool_nano INTEGER NOT NULL DEFAULT 10000000000000,
  contest_prize_pool_nano INTEGER NOT NULL DEFAULT 1000000000000,
  contest_winner_count INTEGER NOT NULL DEFAULT 10,
  require_task_for_referral INTEGER NOT NULL DEFAULT 1,
  min_tasks_for_referral INTEGER NOT NULL DEFAULT 1,
  welcome_message TEXT NOT NULL DEFAULT 'Welcome to Dtonpay! Play games, complete tasks, invite friends, and cash out via PayPal from $5.',
  rules_message TEXT NOT NULL DEFAULT 'Rules: 1) One account per person. 2) Referral rewards require qualification. 3) Social follow tasks use honest self-attestation unless an API is configured. 4) All PayPal payouts are manually reviewed and processed by admins. 5) Displayed reward pools are campaign targets, not proof of funding.',
  payout_notice_message TEXT NOT NULL DEFAULT 'Manual PayPal payouts: withdrawals are NOT instant. Requests stay PENDING until an administrator reviews them and confirms a real PayPal payment.',
  is_pool_funding_verified INTEGER NOT NULL DEFAULT 0,
  funding_verification_note TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE contests (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT,
  prize_pool_nano INTEGER NOT NULL,
  winner_count INTEGER NOT NULL DEFAULT 10,
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'DRAFT',
  eligibility_rule TEXT,
  prize_allocation_json TEXT,
  approved_by_id TEXT REFERENCES admin_users(id),
  approved_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE contest_winners (
  id TEXT PRIMARY KEY,
  contest_id TEXT NOT NULL REFERENCES contests(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  rank INTEGER NOT NULL,
  qualified_referrals INTEGER NOT NULL,
  prize_nano INTEGER NOT NULL,
  credited_ledger_id TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(contest_id, user_id),
  UNIQUE(contest_id, rank)
);
CREATE TABLE admin_audit_logs (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admin_users(id),
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT,
  details_json TEXT,
  ip_address TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE withdraw_sessions (
  telegram_id TEXT PRIMARY KEY,
  stage TEXT NOT NULL,
  amount_usd TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE daily_checkins (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      check_date TEXT NOT NULL,
      streak INTEGER NOT NULL,
      reward_nano INTEGER NOT NULL,
      idempotency_key TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL
    );
CREATE INDEX idx_daily_checkins_user_date ON daily_checkins (user_id, check_date DESC);
CREATE TABLE app_assets (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE task_verify_sessions (
        telegram_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        platform TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
CREATE TABLE ad_views (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        view_date TEXT NOT NULL,
        provider TEXT NOT NULL,
        reward_nano INTEGER NOT NULL,
        idempotency_key TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
      );
CREATE INDEX idx_ad_views_user_date ON ad_views (user_id, view_date);
CREATE TABLE user_game_state (
      user_id TEXT PRIMARY KEY,
      points INTEGER NOT NULL DEFAULT 0,
      energy INTEGER NOT NULL DEFAULT 100,
      max_energy INTEGER NOT NULL DEFAULT 100,
      taps_today INTEGER NOT NULL DEFAULT 0,
      tap_date TEXT NOT NULL,
      last_energy_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
CREATE TABLE point_redemptions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      points_spent INTEGER NOT NULL,
      reward_nano INTEGER NOT NULL,
      redeem_date TEXT NOT NULL,
      idempotency_key TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL
    );
CREATE INDEX idx_point_redemptions_user_date ON point_redemptions (user_id, redeem_date);
CREATE TABLE game_spins (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        spin_date TEXT NOT NULL,
        reward_pts INTEGER NOT NULL,
        source TEXT NOT NULL,
        idempotency_key TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
      );
CREATE INDEX idx_game_spins_user_date ON game_spins (user_id, spin_date);
CREATE TABLE flappy_plays (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        play_date TEXT NOT NULL,
        score INTEGER NOT NULL,
        reward_pts INTEGER NOT NULL,
        source TEXT NOT NULL,
        idempotency_key TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
      );
CREATE INDEX idx_flappy_plays_user_date ON flappy_plays (user_id, play_date);

INSERT OR IGNORE INTO campaign_settings (id, updated_at) VALUES (1, datetime('now'));

INSERT OR IGNORE INTO tasks (id, title, description, instructions, type, verification_method, target_url, telegram_chat_id, reward_nano, sort_order, is_active, is_archived, created_at, updated_at) VALUES
('task-tg-rewardsboys', 'Join @RewardsBoys', 'Join the official @RewardsBoys Telegram community and verify membership.', 'Open the channel, join it, then tap Verify Membership.', 'TELEGRAM_CHANNEL', 'TELEGRAM_GET_CHAT_MEMBER', 'https://t.me/RewardsBoys', '@RewardsBoys', 50000000, 1, 1, 0, datetime('now'), datetime('now')),
('task-x-digiably365', 'Follow @Digiably365 on X', 'Visit X and follow @Digiably365, then confirm below via self-attestation.', 'Self-attested only — not automatically verified via official X API.', 'X_FOLLOW', 'SELF_ATTESTATION', 'https://x.com/Digiably365', NULL, 30000000, 2, 1, 0, datetime('now'), datetime('now')),
('task-ig-digiably', 'Follow @digiably on Instagram', 'Visit Instagram and follow @digiably, then confirm below via self-attestation.', 'Self-attested only — Instagram API does not allow automatic follower checks.', 'INSTAGRAM_FOLLOW', 'SELF_ATTESTATION', 'https://www.instagram.com/digiably', NULL, 30000000, 3, 1, 0, datetime('now'), datetime('now'));
