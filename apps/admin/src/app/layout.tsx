import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'Dtonpay Admin Dashboard',
  description: 'TON Airdrop Bot & Rewards Management Console (Phase 1)',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
