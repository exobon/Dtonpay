'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import {
  CheckSquare,
  FileText,
  LayoutDashboard,
  LogOut,
  Settings,
  Trophy,
  Users,
  Wallet,
} from 'lucide-react';
import { apiFetch, cn } from '@/lib/api';

interface AdminInfo {
  id: string;
  email: string;
  name: string;
  role: string;
}

const navItems = [
  { href: '/', label: 'Overview', icon: LayoutDashboard },
  { href: '/users', label: 'Users', icon: Users },
  { href: '/tasks', label: 'Tasks', icon: CheckSquare },
  { href: '/withdrawals', label: 'Withdrawals', icon: Wallet },
  { href: '/referrals', label: 'Referrals & Contest', icon: Trophy },
  { href: '/settings', label: 'Settings', icon: Settings },
  { href: '/audit-logs', label: 'Audit Logs', icon: FileText },
];

export function AdminShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [admin, setAdmin] = useState<AdminInfo | null>(null);

  useEffect(() => {
    apiFetch<{ admin: AdminInfo }>('/auth/me')
      .then((res) => setAdmin(res.admin))
      .catch(() => {
        if (pathname !== '/login') {
          router.replace('/login');
        }
      });
  }, [pathname, router]);

  const handleLogout = async () => {
    try {
      await apiFetch('/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    if (typeof window !== 'undefined') {
      window.localStorage.removeItem('dtonpay_admin_token');
    }
    router.replace('/login');
  };

  return (
    <div className="flex min-h-screen bg-slate-50">
      <aside className="hidden w-64 flex-col bg-slate-900 text-slate-100 md:flex">
        <div className="border-b border-slate-800 px-6 py-5">
          <div className="text-lg font-bold tracking-tight text-white">Dtonpay Admin</div>
          <div className="mt-1 text-xs text-slate-400">Phase 1 · Manual Payouts Only</div>
        </div>
        <nav className="flex-1 space-y-1 p-3">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  'flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                  active
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white',
                )}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </Link>
            );
          })}
        </nav>
        <div className="border-t border-slate-800 p-4">
          {admin && (
            <div className="mb-3 text-xs">
              <div className="font-medium text-white">{admin.name}</div>
              <div className="text-slate-400">
                {admin.email} · {admin.role}
              </div>
            </div>
          )}
          <button
            onClick={handleLogout}
            className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800 hover:text-white"
          >
            <LogOut className="h-4 w-4" />
            Sign Out
          </button>
        </div>
      </aside>

      <main className="flex-1 overflow-x-auto p-6 md:p-8">{children}</main>
    </div>
  );
}
