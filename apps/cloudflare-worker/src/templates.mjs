// HTML templates for public landing and legal pages (active tasks loaded dynamically from D1).

import { escapeHtml, getBotConfig } from './http.mjs';

export function renderLandingHtml(env, stats, activeTasks = []) {
  const cfg = getBotConfig(env);
  const botUrlEsc = escapeHtml(cfg.botUrl);
  const botUserEsc = escapeHtml(cfg.botUsername);
  const supportUrlEsc = escapeHtml(cfg.supportUrl);
  const botTargetAttr = cfg.botUsername ? ' target="_blank" rel="noopener noreferrer"' : '';
  const supportTargetAttr = cfg.supportConfigured || cfg.botUsername ? ' target="_blank" rel="noopener noreferrer"' : '';
  const year = new Date().getUTCFullYear();

  const initialWelcome = escapeHtml(stats?.welcomeRewardTon || '0.003');
  const initialRef = escapeHtml(stats?.referralRewardTon || '0.005');
  const initialMin = escapeHtml(stats?.minWithdrawalTon || '0.003');
  const initialUsers = Number(stats?.totalUsers ?? 0);
  const heroCommunityStat = initialUsers >= 10 ? String(initialUsers) : 'Early Access';
  const heroCommunityLabel = initialUsers >= 10 ? 'Registered Users' : 'Launch Cohort Live';
  const setupNotice = cfg.botUsername
    ? ''
    : '<div class="setup-banner" role="status"><strong>Bot link pending configuration:</strong> Set <code>TELEGRAM_BOT_USERNAME</code> and <code>TELEGRAM_BOT_TOKEN</code> in your Cloudflare Worker environment to activate live Telegram CTAs.</div>';

  const tasks = Array.isArray(activeTasks) ? activeTasks : [];
  const safeHref = (u) => {
    const s = String(u || '').trim();
    return /^https?:\/\//i.test(s) ? escapeHtml(s) : '#tasks';
  };
  const tgTasks = tasks.filter((t) => String(t.type || '').toUpperCase() === 'TELEGRAM_CHANNEL');
  const socialTasks = tasks.filter((t) => String(t.type || '').toUpperCase() !== 'TELEGRAM_CHANNEL');

  const tgIconSvg = '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/></svg>';
  const xIconSvg = '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>';
  const igIconSvg = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1" fill="currentColor" stroke="none"/></svg>';
  const linkIconSvg = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>';

  const renderTaskCard = (t, isTg) => {
    const type = String(t.type || '').toUpperCase();
    const title = escapeHtml(t.title || 'Campaign Task');
    const sub = escapeHtml(t.description || (isTg ? 'Official Channel • Required to Qualify • Instant Check' : 'Official Account • Follow'));
    const href = safeHref(t.target_url);
    const isIg = type === 'INSTAGRAM_FOLLOW' || /instagram\.com/i.test(String(t.target_url || ''));
    const isX = type === 'X_FOLLOW' || /(?:x|twitter)\.com/i.test(String(t.target_url || ''));
    const iconHtml = isTg
      ? `<span class="t-icon tg">${tgIconSvg}</span>`
      : isIg
        ? `<span class="t-icon" style="background:linear-gradient(135deg,#f58529,#dd2a7b,#8134af);color:#fff">${igIconSvg}</span>`
        : isX
          ? `<span class="t-icon x">${xIconSvg}</span>`
          : `<span class="t-icon tg">${linkIconSvg}</span>`;
    const badgeHtml = isTg
      ? '<span class="badge badge-ton">TG Verify</span>'
      : '<span class="badge badge-self">Self-Attest</span>';
    return `<a class="t-card" href="${href}" target="_blank" rel="noopener noreferrer">
              <div class="t-left">
                ${iconHtml}
                <div style="min-width:0">
                  <div class="t-title">${title}</div>
                  <div class="t-sub">${sub}</div>
                </div>
              </div>
              ${badgeHtml}
            </a>`;
  };

  const tgTasksHtml = tgTasks.length
    ? tgTasks.map((t) => renderTaskCard(t, true)).join('\n            ')
    : '<div class="t-card" style="opacity:.75"><div class="t-left"><div style="min-width:0"><div class="t-title">No active Telegram tasks</div><div class="t-sub">Configure tasks in the Admin Console.</div></div></div><span class="badge badge-ton">Pending</span></div>';

  const socialTasksHtml = socialTasks.length
    ? socialTasks.map((t) => renderTaskCard(t, false)).join('\n            ')
    : '<div class="t-card" style="opacity:.75"><div class="t-left"><div style="min-width:0"><div class="t-title">No active social tasks</div><div class="t-sub">Configure tasks in the Admin Console.</div></div></div><span class="badge badge-self">Pending</span></div>';

  return `<!doctype html>
<html lang="en" class="scroll-smooth">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link
      rel="icon"
      type="image/svg+xml"
      href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230098EA'/%3E%3Cpath d='M16 25.6L6.6 10c-.7-1.1.1-2.5 1.4-2.5h16c1.3 0 2.1 1.4 1.4 2.5L16 25.6z' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linejoin='round'/%3E%3Cpath d='M16 7.5v18.1' stroke='%23fff' stroke-width='2.1' stroke-linecap='round'/%3E%3C/svg%3E"
    />
    <title>Dtonpay — Refer &amp; Earn TON Rewards on Telegram</title>
    <meta
      name="description"
      content="Join the Dtonpay TON &amp; Telegram Refer &amp; Earn reward program. Complete community tasks, invite qualified friends, compete in the 150 TON Top-10 contest, and track exact TON balances transparently."
    />
    <meta property="og:title" content="Dtonpay — Refer &amp; Earn TON Rewards on Telegram" />
    <meta
      property="og:description"
      content="1,000 TON total campaign reward pool, including a dedicated 150 TON Top-10 Referrer Contest. Safe one-time registration, exact balance tracking, and manual admin payout review."
    />
    <meta
      property="og:image"
      content="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-hero.jpg"
    />
    <meta property="og:type" content="website" />
    <meta name="twitter:card" content="summary_large_image" />
    <meta name="twitter:title" content="Dtonpay — Refer &amp; Earn TON Rewards on Telegram" />
    <meta
      name="twitter:description"
      content="Complete Telegram &amp; social tasks, invite qualified friends, and track exact TON rewards with transparent rules."
    />
    <meta
      name="twitter:image"
      content="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-hero.jpg"
    />
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link
      href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@500;600&family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@600;700;800&display=swap"
      rel="stylesheet"
    />
    <style>
      :root {
        --bg: #f7fafd;
        --paper: #ffffff;
        --inset: #eef6fc;
        --dark: #071426;
        --dark-card: #0b192c;
        --dark-bar: #0f223b;
        --ink: #071426;
        --muted: #4b5d73;
        --line: #d4e2ee;
        --line-strong: #b6cde0;
        --ton: #0098ea;
        --ton-dark: #0077c2;
        --tg: #2aabee;
        --tg-grad: linear-gradient(135deg, #2aabee 0%, #0088cc 100%);
        --ton-soft: #e6f5fe;
        --ton-soft-border: #bae0fc;
        --green: #0f9f6e;
        --green-bg: #dcfce7;
        --amber-bg: #fef3c7;
        --amber-tx: #92400e;
        --amber-bd: #f59e0b;
      }

      [data-theme="dark"] {
        --bg: #07111e;
        --paper: #0e1c2f;
        --inset: #13253d;
        --dark: #050c16;
        --dark-card: #0b1829;
        --dark-bar: #10233b;
        --ink: #ecf3fb;
        --muted: #9eb3cc;
        --line: rgba(186, 224, 252, 0.14);
        --line-strong: rgba(186, 224, 252, 0.28);
        --ton-soft: rgba(0, 152, 234, 0.18);
        --ton-soft-border: rgba(56, 189, 248, 0.35);
        --ton-dark: #38bdf8;
        --green-bg: rgba(15, 159, 110, 0.2);
        --amber-bg: rgba(245, 158, 11, 0.16);
        --amber-tx: #fbbf24;
        --amber-bd: #d97706;
      }

      body { transition: background-color 0.22s ease, color 0.22s ease; }
      [data-theme="dark"] body { background: var(--bg); color: var(--ink); }
      [data-theme="dark"] .site-header,
      [data-theme="dark"] header { background: rgba(7, 17, 30, 0.92) !important; border-color: var(--line) !important; }
      [data-theme="dark"] .mobile-cta-dock { background: rgba(7, 17, 30, 0.96) !important; border-top-color: var(--line) !important; }
      [data-theme="dark"] .step-card,
      [data-theme="dark"] .neo-card,
      [data-theme="dark"] .lb-card,
      [data-theme="dark"] .payout-card,
      [data-theme="dark"] .pillar-card,
      [data-theme="dark"] .t-card,
      [data-theme="dark"] details.faq-item,
      [data-theme="dark"] .lb-item,
      [data-theme="dark"] .stat-card { background: var(--paper) !important; border-color: var(--line) !important; color: var(--ink) !important; }
      [data-theme="dark"] .neo-card { border-color: var(--ton-soft-border) !important; box-shadow: 7px 7px 0 rgba(0, 152, 234, 0.45) !important; }
      [data-theme="dark"] .trophy-banner,
      [data-theme="dark"] .pool-explain { background: var(--inset) !important; border-color: var(--line) !important; color: var(--muted) !important; }
      [data-theme="dark"] .neo-callout { background: rgba(0, 152, 234, 0.14) !important; border-color: var(--ton-soft-border) !important; color: #bae6fd !important; }
      [data-theme="dark"] .t-icon.x { background: #1e293b !important; color: #f8fafc !important; }
      [data-theme="dark"] .badge-neutral { background: #1e293b !important; color: #cbd5e1 !important; border-color: #334155 !important; }
      [data-theme="dark"] .badge-dark { background: #13253d !important; color: #38bdf8 !important; border-color: var(--ton-soft-border) !important; }
      [data-theme="dark"] .badge-green { border-color: rgba(16, 185, 129, 0.35) !important; color: #34d399 !important; }
      [data-theme="dark"] .btn-primary { background: #1e293b !important; color: #f8fafc !important; border-color: var(--line-strong) !important; }
      [data-theme="dark"] .btn-outline,
      [data-theme="dark"] .btn-ghost { background: var(--inset) !important; color: var(--ink) !important; border-color: var(--line-strong) !important; }
      [data-theme="dark"] .hero-title,
      [data-theme="dark"] h1,
      [data-theme="dark"] h2,
      [data-theme="dark"] h3,
      [data-theme="dark"] summary,
      [data-theme="dark"] .t-title { color: var(--ink); }
      [data-theme="dark"] .t-sub,
      [data-theme="dark"] .faq-item p,
      [data-theme="dark"] .nav-link { color: var(--muted); }
      [data-theme="dark"] .nav-link:hover { color: #38bdf8; }
      [data-theme="dark"] .lb-empty { background: var(--inset) !important; border-color: var(--line-strong) !important; }
      .theme-btn {
        width: 38px; height: 38px; border-radius: 11px; border: 1.5px solid var(--line);
        background: var(--paper); color: var(--ink); display: inline-grid; place-items: center;
        cursor: pointer; flex-shrink: 0; font-size: 16px; transition: transform 0.15s ease, border-color 0.15s ease;
      }
      .theme-btn:hover { transform: translateY(-1px); border-color: var(--ton); }

      * {
        box-sizing: border-box;
        margin: 0;
        padding: 0;
      }

      html,
      body {
        overflow-x: clip;
        max-width: 100%;
      }

      body {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        background: var(--bg);
        color: var(--ink);
        line-height: 1.5;
      }

      h1,
      h2,
      h3,
      .display {
        font-family: 'Space Grotesk', 'Inter', sans-serif;
      }

      .mono {
        font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      }

      .wrap {
        max-width: 1180px;
        margin: 0 auto;
        padding: 0 22px;
      }

      /* Keyframes */
      @keyframes pulse {
        0%,
        100% {
          box-shadow: 0 0 0 0 rgba(15, 159, 110, 0.45);
        }
        50% {
          box-shadow: 0 0 0 7px rgba(15, 159, 110, 0);
        }
      }
      @keyframes floatY {
        0%,
        100% {
          transform: translateY(0px);
        }
        50% {
          transform: translateY(-7px);
        }
      }
      @keyframes floatChip {
        0%,
        100% {
          transform: translateY(0px);
        }
        50% {
          transform: translateY(-4px);
        }
      }
      @keyframes shimmer {
        0% {
          transform: translateX(-120%) skewX(-20deg);
        }
        100% {
          transform: translateX(220%) skewX(-20deg);
        }
      }
      @keyframes glowDrift {
        0%,
        100% {
          transform: translate(0, 0) scale(1);
          opacity: 0.72;
        }
        50% {
          transform: translate(12px, -10px) scale(1.04);
          opacity: 0.95;
        }
      }
      @keyframes gentleZoom {
        0%,
        100% {
          transform: scale(1.01);
        }
        50% {
          transform: scale(1.045);
        }
      }

      .reveal {
        opacity: 0;
        transform: translateY(18px);
        transition: opacity 0.6s cubic-bezier(0.22, 1, 0.36, 1),
          transform 0.6s cubic-bezier(0.22, 1, 0.36, 1);
      }
      .reveal.visible {
        opacity: 1;
        transform: translateY(0);
      }
      .delay-1 {
        transition-delay: 0.06s;
      }
      .delay-2 {
        transition-delay: 0.14s;
      }
      .delay-3 {
        transition-delay: 0.22s;
      }

      /* Sticky frosted header */
      header {
        position: sticky;
        top: 0;
        z-index: 50;
        height: 64px;
        background: rgba(247, 250, 253, 0.9);
        backdrop-filter: blur(16px);
        -webkit-backdrop-filter: blur(16px);
        border-bottom: 1px solid var(--line);
      }

      nav {
        display: flex;
        align-items: center;
        justify-content: space-between;
        height: 64px;
        gap: 12px;
      }

      .brand {
        display: inline-flex;
        align-items: center;
        gap: 10px;
        text-decoration: none;
        color: var(--ink);
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 18px;
        letter-spacing: -0.02em;
        flex-shrink: 0;
      }

      .brand-mark {
        width: 34px;
        height: 34px;
        border-radius: 10px;
        background: var(--tg-grad);
        display: grid;
        place-items: center;
        box-shadow: 0 4px 12px rgba(0, 152, 234, 0.3);
      }

      .nav-right {
        display: flex;
        align-items: center;
        gap: 18px;
      }

      .nav-link {
        text-decoration: none;
        color: var(--muted);
        font-size: 13.5px;
        font-weight: 600;
        transition: color 0.15s;
        white-space: nowrap;
      }
      .nav-link:hover {
        color: var(--ton);
      }

      /* Pill Buttons */
      .btn {
        position: relative;
        overflow: hidden;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        padding: 10px 18px;
        border-radius: 999px;
        font-family: 'Space Grotesk', 'Inter', sans-serif;
        font-size: 13.5px;
        font-weight: 700;
        text-decoration: none;
        cursor: pointer;
        border: 1.5px solid transparent;
        transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1),
          box-shadow 0.2s cubic-bezier(0.22, 1, 0.36, 1), background 0.15s;
        white-space: nowrap;
      }
      .btn:hover {
        transform: translateY(-2px);
      }
      .btn-primary {
        background: var(--ink);
        color: #ffffff;
        border-color: var(--ink);
      }
      .btn-ton {
        background: var(--tg-grad);
        color: #ffffff;
        border-color: var(--ton-dark);
        box-shadow: 0 6px 18px rgba(0, 152, 234, 0.28);
      }
      .btn-ton::after {
        content: '';
        position: absolute;
        top: 0;
        left: 0;
        width: 45%;
        height: 100%;
        background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.3), transparent);
        animation: shimmer 3.8s ease-in-out infinite;
      }
      .btn-outline {
        background: var(--paper);
        color: var(--ink);
        border-color: var(--line-strong);
      }
      .btn-outline:hover {
        border-color: var(--ton);
        color: var(--ton-dark);
      }

      /* Setup Notice */
      .setup-banner {
        margin-bottom: 18px;
        background: var(--amber-bg);
        border: 1px solid var(--amber-bd);
        color: var(--amber-tx);
        border-radius: 12px;
        padding: 10px 14px;
        font-size: 12.5px;
      }

      /* Split Hero (overflow clipped inside dedicated glow wrapper) */
      .hero {
        position: relative;
        overflow-x: clip;
        padding: 44px 0 52px;
        background-image: radial-gradient(rgba(0, 152, 234, 0.13) 1px, transparent 1px);
        background-size: 26px 26px;
      }

      .hero-bg-layer {
        position: absolute;
        inset: 0;
        overflow: hidden;
        pointer-events: none;
        z-index: 0;
      }

      .hglow {
        position: absolute;
        top: -90px;
        right: -80px;
        width: min(460px, 60vw);
        height: min(460px, 60vw);
        border-radius: 50%;
        background: radial-gradient(circle, rgba(42, 171, 238, 0.22), transparent 68%);
        animation: glowDrift 8s ease-in-out infinite;
      }

      .hero-grid {
        position: relative;
        z-index: 1;
        display: grid;
        grid-template-columns: minmax(0, 1fr) minmax(0, 1.06fr);
        gap: 34px;
        align-items: center;
      }

      .eyebrow {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 6px 13px;
        border-radius: 999px;
        border: 1px solid var(--ton-soft-border);
        background: var(--ton-soft);
        font-size: 11.5px;
        font-weight: 700;
        color: var(--ton-dark);
        margin-bottom: 18px;
        letter-spacing: 0.02em;
      }

      .live-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: var(--green);
        animation: pulse 2s infinite;
        flex-shrink: 0;
      }

      .hero h1 {
        font-size: clamp(31px, 4.4vw, 52px);
        font-weight: 800;
        line-height: 1.06;
        letter-spacing: -0.035em;
        margin-bottom: 16px;
      }

      .hero h1 .accent {
        background: linear-gradient(135deg, #0098ea 0%, #2aabee 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
      }

      .hero-sub {
        font-size: 15.8px;
        color: var(--muted);
        max-width: 510px;
        margin-bottom: 24px;
      }

      .hero-ctas {
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin-bottom: 28px;
      }

      .kpi-strip {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 12px;
        padding-top: 20px;
        border-top: 1px solid var(--line);
      }

      .kpi-val {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 18px;
        font-weight: 800;
        color: var(--ink);
        letter-spacing: -0.02em;
      }

      .kpi-lbl {
        font-size: 11.5px;
        color: var(--muted);
        margin-top: 2px;
      }

      /* Dark Hero Stage */
      .stage {
        background: var(--dark);
        border-radius: 22px;
        overflow: hidden;
        box-shadow: 0 26px 56px rgba(7, 20, 38, 0.22);
        border: 1px solid #163052;
      }

      .stage-media {
        position: relative;
        aspect-ratio: 16 / 9;
        overflow: hidden;
        background: var(--dark);
      }

      .stage-media img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
        animation: gentleZoom 11s ease-in-out infinite;
      }

      .stage-overlay {
        position: absolute;
        inset: 0;
        background: linear-gradient(180deg, rgba(7, 20, 38, 0.12) 0%, rgba(7, 20, 38, 0.82) 100%);
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        padding: 16px;
      }

      .chip-row {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 8px;
        flex-wrap: wrap;
      }

      .float-chip {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 6px 11px;
        border-radius: 999px;
        background: rgba(7, 20, 38, 0.78);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(42, 171, 238, 0.35);
        color: #e0f2fe;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        font-weight: 600;
        animation: floatChip 4.5s ease-in-out infinite;
      }

      .float-chip.right {
        animation-delay: 1.5s;
        border-color: rgba(16, 185, 129, 0.45);
        color: #a7f3d0;
      }

      .stage-caption {
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        gap: 12px;
        color: #fff;
      }

      .stage-caption-title {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 18px;
        font-weight: 800;
      }

      .stage-caption-sub {
        font-size: 12px;
        color: #b6cde4;
      }

      .stage-caption-val {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 17px;
        font-weight: 600;
        color: #38bdf8;
        white-space: nowrap;
      }

      .stage-bar {
        background: var(--dark-bar);
        border-top: 1px solid #1a3354;
        padding: 12px 14px;
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        align-items: center;
        justify-content: space-between;
      }

      .stage-pills {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
      }

      .s-pill {
        background: rgba(255, 255, 255, 0.08);
        color: #cde0f5;
        border: 1px solid rgba(255, 255, 255, 0.14);
        border-radius: 999px;
        padding: 6px 12px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
        transition: 0.15s;
      }

      .s-pill.active,
      .s-pill:hover {
        background: var(--tg);
        color: #ffffff;
        border-color: var(--tg);
      }

      /* Sections */
      section.block {
        padding: 48px 0;
        border-top: 1px solid var(--line);
      }

      .sec-head {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: flex-end;
        gap: 16px;
        margin-bottom: 24px;
      }

      .sec-head h2 {
        font-size: clamp(22px, 2.8vw, 30px);
        font-weight: 800;
        letter-spacing: -0.025em;
      }

      .sec-head p {
        color: var(--muted);
        font-size: 14.5px;
        margin-top: 4px;
      }

      /* Shared Semantic Badge Pill */
      .badge {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 4px 10px;
        border-radius: 999px;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        font-weight: 600;
        line-height: 1.2;
        letter-spacing: 0.02em;
        border: 1px solid transparent;
        white-space: nowrap;
        flex-shrink: 0;
      }

      .badge-ton {
        background: var(--ton-soft);
        color: var(--ton-dark);
        border-color: var(--ton-soft-border);
      }

      .badge-dark {
        background: var(--ink);
        color: #38bdf8;
        border-color: var(--ink);
      }

      .badge-green {
        background: var(--green-bg);
        color: var(--green);
        border-color: #a7f3d0;
      }

      .badge-self {
        background: var(--amber-bg);
        color: var(--amber-tx);
        border-color: var(--amber-bd);
      }

      .badge-neutral {
        background: #f1f5f9;
        color: #334155;
        border-color: #cbd5e1;
      }

      /* 3-Step Flow */
      .steps-grid {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 16px;
      }

      .step-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 16px;
        padding: 22px;
        transition: transform 0.25s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s,
          box-shadow 0.25s;
      }

      .step-card:hover {
        transform: translateY(-4px);
        border-color: var(--ton);
        box-shadow: 0 12px 26px rgba(0, 152, 234, 0.1);
      }

      .step-icon {
        width: 44px;
        height: 44px;
        border-radius: 12px;
        background: var(--ton-soft);
        border: 1px solid var(--ton-soft-border);
        color: var(--ton-dark);
        display: grid;
        place-items: center;
        margin-bottom: 14px;
      }

      .step-card h3 {
        font-size: 17px;
        font-weight: 800;
        margin-bottom: 6px;
      }

      .step-card p {
        font-size: 13.5px;
        color: var(--muted);
      }

      /* Dark Calculator Spotlight */
      .dark-banner {
        background: var(--dark-card);
        border: 1px solid #1a3354;
        border-radius: 22px;
        padding: 28px;
        display: grid;
        grid-template-columns: minmax(0, 0.95fr) minmax(0, 1.05fr);
        gap: 28px;
        align-items: center;
        color: #fff;
      }

      .dark-preview {
        background: #071426;
        border: 1px solid rgba(42, 171, 238, 0.22);
        border-radius: 14px;
        padding: 22px;
      }

      .calc-range {
        width: 100%;
        accent-color: var(--tg);
        margin: 12px 0;
        cursor: pointer;
      }

      .dark-banner h2 {
        font-size: clamp(23px, 3vw, 31px);
        font-weight: 800;
        letter-spacing: -0.02em;
        margin: 12px 0 10px;
      }

      .dark-banner p {
        color: #a9bdd4;
        font-size: 14.5px;
        margin-bottom: 14px;
      }

      .ref-gen-box {
        display: flex;
        gap: 8px;
        margin-top: 14px;
        flex-wrap: wrap;
      }

      .ref-input {
        flex: 1;
        min-width: 180px;
        padding: 10px 14px;
        border-radius: 999px;
        border: 1px solid rgba(255, 255, 255, 0.22);
        background: rgba(255, 255, 255, 0.08);
        color: #fff;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 12.5px;
      }
      .ref-input::placeholder {
        color: #8ba5c4;
      }

      /* Balanced Contest + Leaderboard Two-Column Grid */
      .dual-grid {
        display: grid;
        grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr);
        gap: 22px;
        align-items: stretch;
      }

      .right-stack {
        display: flex;
        flex-direction: column;
        gap: 18px;
      }

      .neo-card {
        background: var(--paper);
        border: 2.5px solid var(--ink);
        border-radius: 22px;
        box-shadow: 7px 7px 0 var(--ton);
        padding: 26px;
        display: flex;
        flex-direction: column;
        justify-content: space-between;
      }

      .trophy-banner {
        border-radius: 14px;
        overflow: hidden;
        border: 1px solid var(--line);
        background: #f0f7fc;
        margin-bottom: 16px;
        display: flex;
        align-items: center;
        padding: 8px 16px 8px 8px;
        gap: 14px;
      }

      .trophy-banner img {
        width: 132px;
        height: 99px;
        object-fit: cover;
        border-radius: 10px;
        animation: floatY 5s ease-in-out infinite;
        flex-shrink: 0;
      }

      .neo-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 9px 0;
        font-size: 14px;
        border-bottom: 1px dashed var(--line);
        gap: 10px;
      }

      .neo-row-left {
        display: flex;
        align-items: center;
        gap: 10px;
      }

      .check-circle {
        width: 22px;
        height: 22px;
        border-radius: 50%;
        background: var(--ton-soft);
        border: 1.5px solid var(--ton);
        color: var(--ton-dark);
        display: grid;
        place-items: center;
        font-size: 11px;
        font-weight: 800;
        flex-shrink: 0;
      }

      .pool-explain {
        margin-top: 12px;
        font-size: 12.8px;
        color: var(--muted);
        background: #f8fbfe;
        border: 1px solid var(--line);
        border-radius: 10px;
        padding: 10px 12px;
      }

      .tier-grid {
        display: grid;
        grid-template-columns: repeat(5, minmax(0, 1fr));
        gap: 8px;
        margin-top: 12px;
      }

      .tier-box {
        background: var(--bg);
        border: 1px solid var(--line);
        border-radius: 10px;
        padding: 9px 6px;
        text-align: center;
      }

      .tier-rank {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        color: var(--muted);
      }

      .tier-pct {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 14px;
        color: var(--ton-dark);
      }

      .neo-callout {
        background: var(--inset);
        border: 1.5px solid var(--ton-soft-border);
        border-radius: 12px;
        padding: 12px 14px;
        font-size: 12.5px;
        color: #1e3a5f;
        margin-top: 16px;
      }

      .lb-card,
      .payout-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 20px;
        padding: 24px;
      }

      .lb-empty {
        background: var(--bg);
        border: 1.5px dashed var(--line-strong);
        border-radius: 14px;
        padding: 20px 16px;
        text-align: center;
      }

      .lb-empty p {
        font-size: 13.5px;
        color: var(--muted);
        margin-bottom: 12px;
      }

      .lb-item {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 11px 12px;
        border-radius: 12px;
        background: var(--bg);
        border: 1px solid var(--line);
        margin-top: 9px;
        font-size: 13.5px;
      }

      .payout-steps {
        display: grid;
        gap: 10px;
        margin-top: 12px;
      }

      .payout-step {
        display: flex;
        gap: 12px;
        align-items: flex-start;
        font-size: 13px;
        color: var(--muted);
      }

      .payout-num {
        width: 24px;
        height: 24px;
        border-radius: 50%;
        background: var(--ton-soft);
        color: var(--ton-dark);
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 12px;
        display: grid;
        place-items: center;
        flex-shrink: 0;
        margin-top: 1px;
      }

      /* 4-Column Rates */
      .price-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 14px;
      }

      .p-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 16px;
        padding: 20px;
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        transition: transform 0.25s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s,
          box-shadow 0.25s;
      }
      .p-card:hover {
        transform: translateY(-4px);
        border-color: var(--ton);
        box-shadow: 0 12px 26px rgba(0, 152, 234, 0.1);
      }
      .p-card.featured {
        border-color: var(--ton);
        background: linear-gradient(180deg, #ebf7ff 0%, #ffffff 45%);
      }
      .p-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 12px;
        gap: 8px;
      }
      .p-name {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 15px;
      }
      .p-price {
        font-family: 'Space Grotesk', sans-serif;
        font-size: 26px;
        font-weight: 800;
        letter-spacing: -0.02em;
        margin-bottom: 10px;
      }
      .p-price span {
        font-size: 12.5px;
        font-weight: 500;
        color: var(--muted);
      }
      .p-list {
        font-size: 12.8px;
        color: var(--muted);
        list-style: none;
        display: grid;
        gap: 5px;
        margin-bottom: 18px;
      }

      /* Categorized Balanced Task Rows (4 TG + 3 X) */
      .task-group-title {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        margin: 22px 0 12px;
        font-size: 15px;
        font-weight: 700;
        color: var(--ink);
      }

      .task-grid-tg {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 12px;
      }

      .task-grid-x {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 12px;
      }

      .t-card {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 14px;
        padding: 15px 16px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        text-decoration: none;
        color: var(--ink);
        transition: transform 0.2s, border-color 0.2s, box-shadow 0.2s;
        min-width: 0;
      }
      .t-card:hover {
        transform: translateY(-3px);
        border-color: var(--ton);
        box-shadow: 0 10px 22px rgba(0, 152, 234, 0.1);
      }
      .t-left {
        display: flex;
        align-items: center;
        gap: 12px;
        min-width: 0;
      }
      .t-icon {
        width: 38px;
        height: 38px;
        border-radius: 10px;
        display: grid;
        place-items: center;
        flex-shrink: 0;
      }
      .t-icon.tg {
        background: var(--ton-soft);
        color: var(--ton);
      }
      .t-icon.x {
        background: #f1f5f9;
        color: #0f172a;
      }
      .t-title {
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 700;
        font-size: 14px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .t-sub {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 11px;
        color: var(--muted);
        margin-top: 2px;
      }

      /* FAQ Accordion */
      .faq-list {
        max-width: 820px;
        display: grid;
        gap: 12px;
      }

      details.faq-item {
        background: var(--paper);
        border: 1.5px solid var(--line);
        border-radius: 14px;
        padding: 16px 20px;
      }

      details.faq-item summary {
        cursor: pointer;
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 700;
        font-size: 15px;
        list-style: none;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
      }

      details.faq-item summary::after {
        content: '+';
        font-family: 'IBM Plex Mono', monospace;
        color: var(--ton);
        font-size: 18px;
      }

      details.faq-item[open] summary::after {
        content: '−';
      }

      details.faq-item p {
        margin-top: 10px;
        font-size: 13.8px;
        color: var(--muted);
      }

      /* Multi-Column Compliance Footer */
      footer {
        background: var(--dark);
        color: #cde0f5;
        margin-top: 24px;
        padding: 44px 0 32px;
        border-top: 1px solid #163052;
      }

      .footer-grid {
        display: grid;
        grid-template-columns: 1.4fr 1fr 1fr;
        gap: 28px;
        padding-bottom: 28px;
        border-bottom: 1px solid #1a3354;
      }

      .footer-brand {
        display: inline-flex;
        align-items: center;
        gap: 10px;
        color: #ffffff;
        text-decoration: none;
        font-family: 'Space Grotesk', sans-serif;
        font-weight: 800;
        font-size: 18px;
        margin-bottom: 10px;
      }

      .footer-desc {
        font-size: 13.5px;
        color: #93afc9;
        max-width: 340px;
      }

      .footer-col h3 {
        font-size: 13px;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #ffffff;
        margin-bottom: 12px;
      }

      .footer-links {
        list-style: none;
        display: grid;
        gap: 9px;
      }

      .footer-links a {
        color: #93afc9;
        text-decoration: none;
        font-size: 13.5px;
        transition: color 0.15s;
      }

      .footer-links a:hover {
        color: #38bdf8;
      }

      .footer-bottom {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        padding-top: 20px;
        font-size: 12.5px;
        color: #7c99b8;
      }

      /* Mobile-only docked bottom CTA (hidden on desktop >= 768px) */
      .mobile-cta-dock {
        display: none;
      }

      @media (prefers-reduced-motion: reduce) {
        *,
        *::before,
        *::after {
          animation: none !important;
          transition: none !important;
        }
        .reveal {
          opacity: 1;
          transform: none;
        }
      }

      @media (max-width: 1024px) {
        .hero-grid,
        .dark-banner,
        .dual-grid {
          grid-template-columns: 1fr;
        }
        .price-grid {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .task-grid-x,
        .steps-grid {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .footer-grid {
          grid-template-columns: 1fr 1fr;
        }
      }

      @media (max-width: 767px) {
        body {
          padding-bottom: 88px;
        }
        .nav-link {
          display: none;
        }
        .mobile-cta-dock {
          position: fixed;
          left: 0;
          right: 0;
          bottom: 0;
          z-index: 60;
          display: flex;
          padding: 10px 16px calc(12px + env(safe-area-inset-bottom));
          background: rgba(247, 250, 253, 0.96);
          backdrop-filter: blur(12px);
          border-top: 1px solid var(--line);
        }
        .mobile-cta-dock .btn {
          width: 100%;
          padding: 12px 18px;
        }
      }

      @media (max-width: 600px) {
        .kpi-strip,
        .price-grid,
        .task-grid-tg,
        .task-grid-x,
        .steps-grid,
        .footer-grid {
          grid-template-columns: 1fr;
        }
        .tier-grid {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .trophy-banner {
          flex-direction: column;
          text-align: center;
          padding: 14px;
        }
        .neo-card {
          padding: 18px;
          box-shadow: 4px 4px 0 var(--ton);
        }
        .lb-card,
        .payout-card {
          padding: 18px;
        }
        .neo-row {
          flex-wrap: wrap;
        }
      }
    </style>
    <script>
      (function () {
        var t = localStorage.getItem('dt_theme') || (window.matchMedia && window.matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light');
        document.documentElement.setAttribute('data-theme', t);
      })();
    </script>
  </head>
  <body>
    <header>
      <div class="wrap">
        <nav aria-label="Primary navigation">
          <a href="/" class="brand">
            <span class="brand-mark" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
                <path
                  d="M12 20.4L4.6 7.5C4.05 6.65 4.74 5.5 5.83 5.5H18.17C19.26 5.5 19.95 6.65 19.4 7.6L12 20.4Z"
                  stroke="#FFFFFF"
                  stroke-width="2.1"
                  stroke-linejoin="round"
                />
                <path d="M12 5.5V20.4" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" />
              </svg>
            </span>
            Dtonpay
          </a>
          <div class="nav-right">
            <a href="#how" class="nav-link">Refer &amp; Earn</a>
            <a href="#calculator" class="nav-link">Calculator</a>
            <a href="#leaderboard" class="nav-link">Leaderboard</a>
            <a href="#tasks" class="nav-link">Tasks</a>
            <a href="#faq" class="nav-link">FAQ</a>
            <button type="button" id="themeToggle" class="theme-btn" title="Switch Dark / Light mode" aria-label="Switch dark or light mode">🌙</button>
            <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/>
              </svg>
              Open Bot
            </a>
          </div>
        </nav>
      </div>
    </header>

    <main>
      <!-- Split Hero -->
      <section class="hero" id="bot-setup">
        <div class="hero-bg-layer" aria-hidden="true">
          <div class="hglow"></div>
        </div>
        <div class="wrap">
          ${setupNotice}
          <div class="hero-grid">
            <div>
              <div class="eyebrow">
                <span class="live-dot"></span>
                TON &amp; TELEGRAM REFER &amp; EARN REWARD PROGRAM
              </div>
              <h1>
                Refer friends. Earn <span class="accent">TON rewards</span> transparently.
              </h1>
              <p class="hero-sub">
                Invite friends with your personal Telegram referral link, complete simple community
                tasks, and track every balance entry with exact TON precision.
              </p>
              <div class="hero-ctas">
                <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                    <path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/>
                  </svg>
                  Start on Telegram
                </a>
                <a href="#leaderboard" class="btn btn-primary">150 TON Contest</a>
                <a href="#faq" class="btn btn-outline">Payout Rules</a>
              </div>
              <div class="kpi-strip">
                <div>
                  <div class="kpi-val" id="kpiWelcome">${initialWelcome} TON</div>
                  <div class="kpi-lbl">Welcome Reward</div>
                </div>
                <div>
                  <div class="kpi-val" id="kpiRef">${initialRef} TON</div>
                  <div class="kpi-lbl">Per Qualified Ref</div>
                </div>
                <div>
                  <div class="kpi-val" id="kpiMin">${initialMin} TON</div>
                  <div class="kpi-lbl">Min Withdrawal</div>
                </div>
                <div>
                  <div class="kpi-val" id="kpiUsers">${heroCommunityStat}</div>
                  <div class="kpi-lbl" id="kpiUsersLabel">${heroCommunityLabel}</div>
                </div>
              </div>
            </div>

            <!-- Dark Hero Visual with Custom 3D TON Artwork -->
            <div class="stage">
              <div class="stage-media">
                <img
                  src="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-hero.jpg"
                  alt="3D TON crystal diamond surrounded by Telegram paper planes and orbital rings"
                  loading="eager"
                />
                <div class="stage-overlay">
                  <div class="chip-row">
                    <span class="float-chip" id="stageTag">● SAFE ONE-TIME REGISTRATION</span>
                    <span class="float-chip right">✓ Exact Balance Tracking</span>
                  </div>
                  <div class="stage-caption">
                    <div>
                      <div class="stage-caption-title" id="stageTitle">Welcome Bonus on Start</div>
                      <div class="stage-caption-sub" id="stageDesc">
                        One-time welcome credit &amp; your personal referral link
                      </div>
                    </div>
                    <div class="stage-caption-val" id="stageVal">+${initialWelcome} TON</div>
                  </div>
                </div>
              </div>
              <div class="stage-bar">
                <div class="stage-pills">
                  <button type="button" class="s-pill active" data-stage="start">/start</button>
                  <button type="button" class="s-pill" data-stage="refer">Refer &amp; Earn</button>
                  <button type="button" class="s-pill" data-stage="withdraw">Withdraw</button>
                </div>
                <a href="#tasks" class="btn btn-ton" style="padding: 6px 13px; font-size: 12px">
                  View Tasks →
                </a>
              </div>
            </div>
          </div>
        </div>
      </section>

      <div class="wrap">
        <!-- 3-Step Refer & Earn Program Flow -->
        <section class="block reveal" id="how">
          <div class="sec-head">
            <div>
              <h2>How the Refer &amp; Earn Program Works</h2>
              <p>Bonuses are credited once per qualified friend — never from raw link clicks.</p>
            </div>
            <span class="badge badge-ton">Exact Balance Tracking</span>
          </div>

          <div class="steps-grid">
            <div class="step-card reveal delay-1">
              <div class="step-icon">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true">
                  <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
                  <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
                </svg>
              </div>
              <h3>1. Share Your Unique Link</h3>
              <p>
                Tap <strong>Invite Friends</strong> inside the Telegram bot to get your personal
                referral link (<code class="mono">?start=ref_CODE</code>).
              </p>
            </div>
            <div class="step-card reveal delay-2">
              <div class="step-icon">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
                  <polyline points="22 4 12 14.01 9 11.01"/>
                </svg>
              </div>
              <h3>2. Friend Qualifies</h3>
              <p>
                Your friend joins the bot and completes at least <strong>1 active task</strong>.
                Self-referrals and duplicate accounts are automatically blocked.
              </p>
            </div>
            <div class="step-card reveal delay-3">
              <div class="step-icon">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" aria-hidden="true">
                  <path d="M21 12V7H5a2 2 0 0 1 0-4h14v4"/>
                  <path d="M3 5v14a2 2 0 0 0 2 2h16v-5"/>
                  <path d="M18 12a2 2 0 0 0 0 4h4v-4Z"/>
                </svg>
              </div>
              <h3>3. Earn &amp; Request Payout</h3>
              <p>
                <strong>${initialRef} TON</strong> is added to your balance and counts toward the
                <strong>Top 10 Contest</strong>. Request manual withdrawal starting at
                <strong>${initialMin} TON</strong>.
              </p>
            </div>
          </div>
        </section>

        <!-- Dark Spotlight Banner: Reward Calculator + Referral Link Preview -->
        <section class="block reveal" id="calculator">
          <div class="dark-banner">
            <div class="dark-preview">
              <div style="display: flex; justify-content: space-between; align-items: baseline">
                <label for="rs" style="font-size: 13px; color: #a9bdd4">Qualified Referrals</label>
                <span class="mono" id="rc" style="color: #38bdf8; font-size: 20px; font-weight: 600">10</span>
              </div>
              <input type="range" id="rs" class="calc-range" min="0" max="200" value="10" />
              <label style="display: flex; align-items: center; gap: 8px; font-size: 13px; color: #cde0f5; margin: 6px 0 16px; cursor: pointer">
                <input type="checkbox" id="wt" checked style="accent-color: #2aabee" />
                Include one-time welcome reward (${initialWelcome} TON)
              </label>
              <div style="border-top: 1px solid rgba(255,255,255,0.12); padding-top: 14px; display: flex; justify-content: space-between; align-items: flex-end; gap: 10px">
                <div>
                  <div style="font-size: 11px; color: #8ba5c4; text-transform: uppercase">Estimated Total</div>
                  <div class="mono" id="cn" style="font-size: 11px; color: #6482a6">53,000,000 nanoTON</div>
                </div>
                <div class="mono" id="ct" style="font-size: 26px; font-weight: 600; color: #38bdf8">0.053 TON</div>
              </div>
            </div>

            <div>
              <span class="badge" style="background: rgba(42,171,238,0.16); color: #7dd3fc; border-color: rgba(42,171,238,0.35)">
                EXACT TON PRECISION
              </span>
              <h2>Reward Calculator &amp; Link Preview</h2>
              <p>
                Estimate your rewards from qualified referrals with exact TON precision and preview
                how your personal Telegram invite link looks before sharing it.
              </p>
              <div class="ref-gen-box">
                <input
                  type="text"
                  id="rci"
                  class="ref-input"
                  aria-label="Referral code"
                  placeholder="Enter your referral code (e.g. TON7X9A)"
                />
                <button type="button" id="cpb" class="btn btn-ton">Copy Link</button>
              </div>
              <div class="mono" id="rpv" style="font-size: 11.5px; color: #7dd3fc; margin-top: 10px; word-break: break-all">
                ${cfg.botUsername ? `https://t.me/${botUserEsc}?start=ref_YOURCODE` : 'Configure TELEGRAM_BOT_USERNAME to generate live invite links'}
              </div>
            </div>
          </div>
        </section>

        <!-- Balanced Two-Column Contest & Leaderboard Section -->
        <section class="block reveal" id="leaderboard">
          <div class="dual-grid">
            <div class="neo-card">
              <div>
                <div class="trophy-banner">
                  <img
                    src="https://cdn.jsdelivr.net/gh/exobon/Dtonpay@main/apps/landing/assets/ton-trophy.jpg"
                    alt="3D glass blue trophy and TON diamond reward badge"
                    loading="lazy"
                  />
                  <div style="flex: 1">
                    <span class="badge badge-dark">SEASON 1 CONTEST</span>
                    <h2 style="font-size: 22px; font-weight: 800; margin-top: 6px; line-height: 1.15">
                      Top-Referrer Contest
                    </h2>
                    <div class="mono" style="font-size: 11.5px; color: var(--muted); margin-top: 4px">
                      150 TON Contest Share • Top 10 Eligible
                    </div>
                  </div>
                </div>

                <div class="neo-row">
                  <div class="neo-row-left">
                    <span class="check-circle">✓</span>
                    <span>Total Campaign Reward Pool</span>
                  </div>
                  <span class="badge badge-ton">1,000 TON</span>
                </div>
                <div class="neo-row">
                  <div class="neo-row-left">
                    <span class="check-circle">✓</span>
                    <span>Dedicated Top-10 Contest</span>
                  </div>
                  <span class="badge badge-ton">150 TON</span>
                </div>
                <div class="neo-row">
                  <div class="neo-row-left">
                    <span class="check-circle">✓</span>
                    <span>Ranking Rule</span>
                  </div>
                  <span class="badge badge-ton">Qualified Only</span>
                </div>

                <p class="pool-explain">
                  <strong>How the pools relate:</strong> 1,000 TON total campaign reward pool,
                  including a dedicated 150 TON Top-10 Referrer Contest.
                </p>

                <h3 style="font-size: 12px; font-weight: 700; color: var(--muted); margin-top: 14px; text-transform: uppercase; letter-spacing: 0.04em">
                  Configured Prize Split (Top 10 %)
                </h3>
                <div class="tier-grid">
                  <div class="tier-box"><div class="tier-rank">#1</div><div class="tier-pct">25%</div></div>
                  <div class="tier-box"><div class="tier-rank">#2</div><div class="tier-pct">18%</div></div>
                  <div class="tier-box"><div class="tier-rank">#3</div><div class="tier-pct">13%</div></div>
                  <div class="tier-box"><div class="tier-rank">#4</div><div class="tier-pct">10%</div></div>
                  <div class="tier-box"><div class="tier-rank">#5</div><div class="tier-pct">8%</div></div>
                  <div class="tier-box"><div class="tier-rank">#6</div><div class="tier-pct">7%</div></div>
                  <div class="tier-box"><div class="tier-rank">#7</div><div class="tier-pct">6%</div></div>
                  <div class="tier-box"><div class="tier-rank">#8</div><div class="tier-pct">5%</div></div>
                  <div class="tier-box"><div class="tier-rank">#9</div><div class="tier-pct">4%</div></div>
                  <div class="tier-box"><div class="tier-rank">#10</div><div class="tier-pct">4%</div></div>
                </div>
              </div>

              <div class="neo-callout">
                <strong>Transparency Notice:</strong> Displayed reward pools are configurable
                targets and are <em>not</em> proof of on-chain deposits. Contest prizes and
                withdrawals require manual admin approval and an enforced external transaction
                reference.
              </div>
            </div>

            <div class="right-stack">
              <div class="lb-card">
                <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; margin-bottom: 12px">
                  <div>
                    <h2 style="font-size: 20px; font-weight: 800">Live Qualified Leaderboard</h2>
                    <p style="font-size: 12.5px; color: var(--muted)">
                      Real-time standings based strictly on qualified referrals.
                    </p>
                  </div>
                  <span class="badge badge-green">● Live Campaign Stats</span>
                </div>
                <div id="lbl">
                  <div class="lb-empty">
                    <p>
                      Leaderboard opens as soon as the first referrals qualify — claim an early
                      top-10 spot now.
                    </p>
                    <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton" style="padding: 8px 16px; font-size: 12.5px">
                      Start Referring →
                    </a>
                  </div>
                </div>
                <div style="margin-top: 14px; display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); gap: 8px; flex-wrap: wrap">
                  <span id="lbq">Early Access Open</span>
                  <a href="${botUrlEsc}"${botTargetAttr} style="color: var(--ton-dark); font-weight: 700; text-decoration: none">
                    Climb the board →
                  </a>
                </div>
              </div>

              <div class="payout-card">
                <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px">
                  <h3 style="font-size: 17px; font-weight: 800">How Prizes Are Paid</h3>
                  <span class="badge badge-neutral">Manual Review</span>
                </div>
                <div class="payout-steps">
                  <div class="payout-step">
                    <span class="payout-num">1</span>
                    <div><strong>Automatic TON Wallet Validation:</strong> Submit your TON address in the bot (checked before saving).</div>
                  </div>
                  <div class="payout-step">
                    <span class="payout-num">2</span>
                    <div><strong>Protected Payout Reservation:</strong> Requested funds are held safely so your balance can never be double-spent.</div>
                  </div>
                  <div class="payout-step">
                    <span class="payout-num">3</span>
                    <div><strong>Admin Verification &amp; Delivery:</strong> After review, payouts are sent manually to your TON wallet with an enforced external transaction reference.</div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 4-Column Rates -->
        <section class="block reveal" id="rewards">
          <div class="sec-head">
            <div>
              <h2>Rewards &amp; Payout Rules</h2>
              <p>Clear reward rates designed for fair participation and sustainable distribution.</p>
            </div>
            <a href="#faq" class="btn btn-outline">Read Full FAQ →</a>
          </div>

          <div class="price-grid">
            <div class="p-card featured">
              <div>
                <div class="p-top">
                  <span class="p-name">Referral Bonus</span>
                  <span class="badge badge-ton">TOP EARN</span>
                </div>
                <div class="p-price">${initialRef} <span>TON / ref</span></div>
                <ul class="p-list">
                  <li>• Qualified referrals only</li>
                  <li>• Self-referral blocked</li>
                  <li>• Safe one-time credit</li>
                </ul>
              </div>
              <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton" style="width: 100%">
                Get Link →
              </a>
            </div>

            <div class="p-card">
              <div>
                <div class="p-top">
                  <span class="p-name">Welcome Reward</span>
                  <span class="badge badge-green">ONCE</span>
                </div>
                <div class="p-price">${initialWelcome} <span>TON once</span></div>
                <ul class="p-list">
                  <li>• Credited on /start</li>
                  <li>• Safe one-time registration</li>
                  <li>• Exact balance tracking</li>
                </ul>
              </div>
              <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-outline" style="width: 100%">
                Claim /start →
              </a>
            </div>

            <div class="p-card">
              <div>
                <div class="p-top">
                  <span class="p-name">Min Withdrawal</span>
                  <span class="badge badge-dark">MANUAL</span>
                </div>
                <div class="p-price">${initialMin} <span>TON min</span></div>
                <ul class="p-list">
                  <li>• Protected payout reservation</li>
                  <li>• Automatic TON wallet validation</li>
                  <li>• Real Tx Ref required</li>
                </ul>
              </div>
              <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-outline" style="width: 100%">
                Check Status in Bot →
              </a>
            </div>

            <div class="p-card">
              <div>
                <div class="p-top">
                  <span class="p-name">Total Pool</span>
                  <span class="badge badge-self">TARGET</span>
                </div>
                <div class="p-price">1,000 <span>TON cap</span></div>
                <ul class="p-list">
                  <li>• Includes 150 TON contest</li>
                  <li>• Not proof of deposit</li>
                  <li>• Verified only by admin</li>
                </ul>
              </div>
              <a href="#leaderboard" class="btn btn-outline" style="width: 100%">
                View Contest →
              </a>
            </div>
          </div>
        </section>

        <!-- Categorized Balanced Task Grids (No Orphan Cards) -->
        <section class="block reveal" id="tasks">
          <div class="sec-head">
            <div>
              <h2>Active Campaign Tasks</h2>
              <p>Every task clearly states how it is verified and its qualification purpose.</p>
            </div>
            <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">Verify in Bot →</a>
          </div>

          <h3 class="task-group-title">
            <span>Telegram Channel Tasks</span>
            <span class="badge badge-ton">Instant Telegram Verification</span>
          </h3>
          <div class="task-grid-tg" style="grid-template-columns: ${tgTasks.length === 1 ? '1fr' : 'repeat(auto-fit, minmax(260px, 1fr))'}">
            ${tgTasksHtml}
          </div>

          <h3 class="task-group-title" style="margin-top: 28px">
            <span>X &amp; Instagram Follow Tasks</span>
            <span class="badge badge-self">Self-Attested</span>
          </h3>
          <div class="task-grid-x" style="grid-template-columns: repeat(auto-fit, minmax(260px, 1fr))">
            ${socialTasksHtml}
          </div>
        </section>

        <!-- FAQ Section -->
        <section class="block reveal" id="faq">
          <div class="sec-head">
            <div>
              <h2>Frequently Asked Questions</h2>
              <p>Everything you need to know about qualification, balances, and payouts.</p>
            </div>
          </div>
          <div class="faq-list">
            <details class="faq-item" open>
              <summary>Are withdrawals instant?</summary>
              <p>
                No. Every withdrawal request enters <strong>PENDING</strong> status with a
                protected payout reservation so your balance cannot be double-spent. An admin
                manually reviews each request and records an enforced external transaction reference
                before marking it <strong>PAID</strong>.
              </p>
            </details>
            <details class="faq-item">
              <summary>How do the 1,000 TON campaign pool and 150 TON contest work?</summary>
              <p>
                The total campaign reward pool is 1,000 TON, including a dedicated 150 TON Top-10
                Referrer Contest. Both figures are configurable campaign display targets — not proof
                of on-chain deposits — until explicitly verified by an administrator.
              </p>
            </details>
            <details class="faq-item">
              <summary>Why do some tasks say "Self-Attest"?</summary>
              <p>
                Telegram channel joins use instant Telegram verification when bot permissions allow.
                X (Twitter) follow tasks are honestly recorded via user self-attestation unless an
                official X verification API is integrated.
              </p>
            </details>
            <details class="faq-item">
              <summary>How do I check my payout status?</summary>
              <p>
                Open the Telegram bot and tap <strong>Withdraw</strong> or
                <strong>My Balance</strong> to see your latest request status and recorded
                transaction reference.
              </p>
            </details>
          </div>
        </section>
      </div>
    </main>

    <footer>
      <div class="wrap">
        <div class="footer-grid">
          <div>
            <a href="/" class="footer-brand">
              <span class="brand-mark" aria-hidden="true">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
                  <path
                    d="M12 20.4L4.6 7.5C4.05 6.65 4.74 5.5 5.83 5.5H18.17C19.26 5.5 19.95 6.65 19.4 7.6L12 20.4Z"
                    stroke="#FFFFFF"
                    stroke-width="2.1"
                    stroke-linejoin="round"
                  />
                  <path d="M12 5.5V20.4" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" />
                </svg>
              </span>
              Dtonpay
            </a>
            <p class="footer-desc">
              Transparent TON &amp; Telegram Refer &amp; Earn reward program with exact balance
              tracking and manual payout review.
            </p>
          </div>
          <div class="footer-col">
            <h3>Program &amp; Legal</h3>
            <ul class="footer-links">
              <li><a href="#faq">FAQ</a></li>
              <li><a href="/privacy">Privacy Policy</a></li>
              <li><a href="/terms">Terms of Service</a></li>
            </ul>
          </div>
          <div class="footer-col">
            <h3>Community &amp; Support</h3>
            <ul class="footer-links">
              <li><a href="${supportUrlEsc}"${supportTargetAttr}>Official Telegram Channel / Support</a></li>
              <li><a href="${botUrlEsc}"${botTargetAttr}>Open Telegram Bot</a></li>
              <li><a href="#tasks">Active Tasks</a></li>
            </ul>
          </div>
        </div>
        <div class="footer-bottom">
          <div>&copy; ${year} Dtonpay. All rights reserved.</div>
          <div>Manual admin payout processing &bull; Transparent reward rules</div>
        </div>
      </div>
    </footer>

    <!-- Mobile-only docked bottom CTA -->
    <div class="mobile-cta-dock">
      <a href="${botUrlEsc}"${botTargetAttr} class="btn btn-ton">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M21.8 4.6c.3-.9-.5-1.7-1.4-1.4L2.9 9.9c-1 .4-.9 1.8.1 2.1l4.5 1.4 1.7 5.3c.3.9 1.4 1.1 2 .4l2.5-2.5 4.6 3.4c.8.6 1.9.1 2.1-.8L21.8 4.6ZM9.3 13.1l8.6-5.4c.2-.1.4.2.2.3l-7.1 6.4-.3 3.2-1.4-4.5Z"/>
        </svg>
        Open Telegram Bot
      </a>
    </div>

    <script>
      window.__DTONPAY_CONFIG__ = ${JSON.stringify({
        botUsername: cfg.botUsername,
        botUrl: cfg.botUrl,
      })};

      // Scroll-triggered reveal animations
      const obs = new IntersectionObserver(
        (entries) => {
          entries.forEach((e) => {
            if (e.isIntersecting) {
              e.target.classList.add('visible');
              obs.unobserve(e.target);
            }
          });
        },
        { threshold: 0.1 },
      );
      document.querySelectorAll('.reveal').forEach((el) => obs.observe(el));

      // Interactive Hero Stage Switcher
      const stages = {
        start: {
          tag: '● SAFE ONE-TIME REGISTRATION',
          title: 'Welcome Bonus on Start',
          desc: 'One-time welcome credit & your personal referral link',
          val: '+${initialWelcome} TON',
        },
        refer: {
          tag: '● REFER & EARN • QUALIFIED',
          title: 'Qualified Referral Credit',
          desc: 'Awarded once after your friend completes 1 task',
          val: '+${initialRef} TON',
        },
        withdraw: {
          tag: '● PAYOUT • MANUAL REVIEW',
          title: 'Protected Payout Reservation',
          desc: 'Automatic TON wallet validation + enforced Tx Ref',
          val: 'PENDING → PAID',
        },
      };
      document.querySelectorAll('.s-pill').forEach((btn) => {
        btn.addEventListener('click', () => {
          document.querySelectorAll('.s-pill').forEach((b) => b.classList.remove('active'));
          btn.classList.add('active');
          const d = stages[btn.dataset.stage];
          document.getElementById('stageTag').textContent = d.tag;
          document.getElementById('stageTitle').textContent = d.title;
          document.getElementById('stageDesc').textContent = d.desc;
          document.getElementById('stageVal').textContent = d.val;
        });
      });

      // Exact BigInt Reward Calculator
      const rs = document.getElementById('rs');
      const rc = document.getElementById('rc');
      const wt = document.getElementById('wt');
      const ct = document.getElementById('ct');
      const cn = document.getElementById('cn');
      const fmtTon = (n) => {
        const w = n / 1_000_000_000n;
        const f = (n % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
        return w + (f ? '.' + f : '') + ' TON';
      };
      const upd = () => {
        const r = BigInt(rs.value);
        const t = (wt.checked ? 3_000_000n : 0n) + r * 5_000_000n;
        rc.textContent = r.toString();
        ct.textContent = fmtTon(t);
        cn.textContent = t.toLocaleString('en-US') + ' nanoTON';
      };
      rs.addEventListener('input', upd);
      wt.addEventListener('change', upd);
      upd();

      // Referral Link Preview & Copy
      const rci = document.getElementById('rci');
      const rpv = document.getElementById('rpv');
      const cpb = document.getElementById('cpb');
      const botUser = (window.__DTONPAY_CONFIG__ && window.__DTONPAY_CONFIG__.botUsername) || '';
      const buildInviteLink = () => {
        const code = (rci.value || 'YOURCODE').replace(/[^A-Za-z0-9_]/g, '').toUpperCase() || 'YOURCODE';
        return botUser ? 'https://t.me/' + botUser + '?start=ref_' + code : '';
      };
      const syncPreview = () => {
        const link = buildInviteLink();
        rpv.textContent = link || 'Configure TELEGRAM_BOT_USERNAME to generate live invite links';
      };
      rci.addEventListener('input', syncPreview);
      cpb.addEventListener('click', async () => {
        const link = buildInviteLink();
        if (!link) {
          syncPreview();
          return;
        }
        try {
          await navigator.clipboard.writeText(link);
          cpb.textContent = '✓ Copied!';
          setTimeout(() => {
            cpb.textContent = 'Copy Link';
          }, 1500);
        } catch {
          rpv.textContent = link;
        }
      });

      // Live Campaign Stats Hydration (cold-start threshold aware)
      fetch('/api/v1/public/stats')
        .then((r) => (r.ok ? r.json() : null))
        .then((j) => {
          if (!j || !j.success) return;
          const d = j.data;
          if (d.campaign) {
            document.getElementById('kpiWelcome').textContent = d.campaign.welcomeRewardTon + ' TON';
            document.getElementById('kpiRef').textContent = d.campaign.referralRewardTon + ' TON';
            document.getElementById('kpiMin').textContent = d.campaign.minWithdrawalTon + ' TON';
          }
          if (typeof d.totalUsers === 'number' && d.totalUsers >= 10) {
            document.getElementById('kpiUsers').textContent = d.totalUsers.toString();
            document.getElementById('kpiUsersLabel').textContent = 'Registered Users';
          } else {
            document.getElementById('kpiUsers').textContent = 'Early Access';
            document.getElementById('kpiUsersLabel').textContent = 'Launch Cohort Live';
          }
          if (typeof d.qualifiedReferrals === 'number' && d.qualifiedReferrals > 0) {
            document.getElementById('lbq').textContent =
              'Qualified referrals: ' + d.qualifiedReferrals;
          } else {
            document.getElementById('lbq').textContent = 'Early Access Open';
          }
        })
        .catch(() => {});

      fetch('/api/v1/public/leaderboard')
        .then((r) => (r.ok ? r.json() : null))
        .then((j) => {
          const box = document.getElementById('lbl');
          if (!box) return;
          box.textContent = '';
          if (!j || !j.success || !j.data || !j.data.items || !j.data.items.length) {
            const ctaUrl = (window.__DTONPAY_CONFIG__ && window.__DTONPAY_CONFIG__.botUrl) || '#bot-setup';
            const empty = document.createElement('div');
            empty.className = 'lb-empty';
            const p = document.createElement('p');
            p.textContent = 'Leaderboard opens as soon as the first referrals qualify — claim an early top-10 spot now.';
            const a = document.createElement('a');
            a.href = ctaUrl;
            a.className = 'btn btn-ton';
            a.style.cssText = 'padding:8px 16px;font-size:12.5px';
            a.textContent = 'Start Referring →';
            empty.append(p, a);
            box.appendChild(empty);
            return;
          }
          j.data.items.forEach((i) => {
            const row = document.createElement('div');
            row.className = 'lb-item';
            const left = document.createElement('div');
            const rank = document.createElement('strong');
            rank.textContent = '#' + String(i.rank ?? '');
            left.appendChild(rank);
            left.appendChild(document.createTextNode('  ' + String(i.displayName ?? '')));
            const badge = document.createElement('span');
            badge.className = 'badge badge-ton';
            badge.textContent = String(i.qualifiedReferrals ?? 0) + ' qualified';
            row.append(left, badge);
            box.appendChild(row);
          });
        })
        .catch(() => {});

      const themeBtn = document.getElementById('themeToggle');
      const syncThemeIcon = () => {
        if (!themeBtn) return;
        themeBtn.textContent = document.documentElement.getAttribute('data-theme') === 'dark' ? '☀️' : '🌙';
      };
      syncThemeIcon();
      if (themeBtn) {
        themeBtn.addEventListener('click', () => {
          const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
          document.documentElement.setAttribute('data-theme', next);
          try { localStorage.setItem('dt_theme', next); } catch {}
          syncThemeIcon();
        });
      }
    </script>
  </body>
</html>`;
}

export function renderLegalPage(title, sections, env) {
  const cfg = getBotConfig(env);
  const year = new Date().getUTCFullYear();
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230098EA'/%3E%3Cpath d='M16 25.6L6.6 10c-.7-1.1.1-2.5 1.4-2.5h16c1.3 0 2.1 1.4 1.4 2.5L16 25.6z' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linejoin='round'/%3E%3Cpath d='M16 7.5v18.1' stroke='%23fff' stroke-width='2.1' stroke-linecap='round'/%3E%3C/svg%3E" />
    <title>${escapeHtml(title)} — Dtonpay</title>
    <meta name="description" content="${escapeHtml(title)} for the Dtonpay TON &amp; Telegram Refer &amp; Earn program." />
    <style>
      *{box-sizing:border-box;margin:0;padding:0}
      body{font-family:Inter,system-ui,-apple-system,sans-serif;background:#f7fafd;color:#071426;line-height:1.65;padding:32px 20px}
      .wrap{max-width:780px;margin:0 auto;background:#fff;border:1.5px solid #d4e2ee;border-radius:18px;padding:32px}
      h1{font-size:28px;margin-bottom:8px;letter-spacing:-.02em}
      .meta{font-size:13px;color:#4b5d73;margin-bottom:22px}
      h2{font-size:17px;margin:20px 0 8px}
      p{font-size:14.5px;color:#334155;margin-bottom:10px}
      a{color:#0077c2;font-weight:600;text-decoration:none}
      .back{display:inline-block;margin-bottom:16px;font-size:13.5px}
      footer{margin-top:26px;padding-top:16px;border-top:1px solid #d4e2ee;font-size:12.5px;color:#64748b}
    </style>
  </head>
  <body>
    <main class="wrap">
      <a class="back" href="/">← Back to Dtonpay</a>
      <h1>${escapeHtml(title)}</h1>
      <div class="meta">Effective Date: ${year}-01-01 &bull; Dtonpay</div>
      ${sections.map((s) => `<h2>${escapeHtml(s.h)}</h2><p>${escapeHtml(s.p)}</p>`).join('')}
      <footer>
        &copy; ${year} Dtonpay. All rights reserved. &bull;
        <a href="/privacy">Privacy Policy</a> &bull;
        <a href="/terms">Terms of Service</a>
        ${cfg.supportConfigured ? ` &bull; <a href="${escapeHtml(cfg.supportUrl)}" target="_blank" rel="noopener noreferrer">Support</a>` : ''}
      </footer>
    </main>
  </body>
</html>`;
}
