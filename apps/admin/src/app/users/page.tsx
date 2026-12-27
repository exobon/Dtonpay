'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { AdminShell } from '@/components/AdminShell';
import { Badge, Button, Card } from '@/components/ui';
import { apiFetch } from '@/lib/api';

interface UserRow {
  id: string;
  telegramId: string;
  username: string | null;
  firstName: string | null;
  referralCode: string;
  status: 'ACTIVE' | 'SUSPENDED';
  createdAt: string;
  balance: {
    availableTon: string;
    pendingWithdrawalTon: string;
    lifetimeRewardsTon: string;
  };
  _count: {
    taskCompletions: number;
    referralsSent: number;
    withdrawals: number;
  };
}

export default function UsersPage() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [error, setError] = useState<string | null>(null);

  const loadUsers = useCallback(() => {
    const params = new URLSearchParams({ limit: '50' });
    if (search.trim()) params.set('search', search.trim());
    if (status) params.set('status', status);

    apiFetch<{ items: UserRow[] }>(`/admin/users?${params.toString()}`)
      .then((res) => setUsers(res.items))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load users.'));
  }, [search, status]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const toggleStatus = async (user: UserRow) => {
    const nextStatus = user.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE';
    try {
      await apiFetch(`/admin/users/${user.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({
          status: nextStatus,
          reason: nextStatus === 'SUSPENDED' ? 'Suspended via admin dashboard' : undefined,
        }),
      });
      loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status.');
    }
  };

  return (
    <AdminShell>
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-slate-900">Users</h1>
        <p className="text-sm text-slate-500">
          Search users, inspect balances from the immutable ledger, and manage account status.
        </p>
      </div>

      <Card className="mb-4 flex flex-wrap gap-3">
        <input
          type="text"
          placeholder="Search username, Telegram ID, referral code..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="min-w-[240px] flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm"
        />
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
        >
          <option value="">All Statuses</option>
          <option value="ACTIVE">Active</option>
          <option value="SUSPENDED">Suspended</option>
        </select>
        <Button variant="secondary" onClick={loadUsers}>
          Refresh
        </Button>
      </Card>

      {error && (
        <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      <Card className="overflow-x-auto p-0">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">User</th>
              <th className="px-4 py-3">Telegram ID</th>
              <th className="px-4 py-3">Available</th>
              <th className="px-4 py-3">Pending WD</th>
              <th className="px-4 py-3">Tasks / Refs</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {users.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No registered users found yet.
                </td>
              </tr>
            ) : (
              users.map((u) => (
                <tr key={u.id}>
                  <td className="px-4 py-3 font-medium">
                    {u.username ? `@${u.username}` : u.firstName || 'Unnamed'}
                    <div className="text-xs font-normal text-slate-400">{u.referralCode}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">{u.telegramId}</td>
                  <td className="px-4 py-3">{u.balance.availableTon} TON</td>
                  <td className="px-4 py-3">{u.balance.pendingWithdrawalTon} TON</td>
                  <td className="px-4 py-3">
                    {u._count.taskCompletions} / {u._count.referralsSent}
                  </td>
                  <td className="px-4 py-3">
                    <Badge variant={u.status === 'ACTIVE' ? 'success' : 'danger'}>{u.status}</Badge>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <Button
                      size="sm"
                      variant={u.status === 'ACTIVE' ? 'danger' : 'secondary'}
                      onClick={() => toggleStatus(u)}
                    >
                      {u.status === 'ACTIVE' ? 'Suspend' : 'Reactivate'}
                    </Button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </Card>
    </AdminShell>
  );
}
