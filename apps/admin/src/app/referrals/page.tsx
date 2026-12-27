'use client';

import React, { useEffect, useState } from 'react';
import { AdminShell } from '@/components/AdminShell';
import { Badge, Button, Card } from '@/components/ui';
import { apiFetch } from '@/lib/api';

interface LeaderboardRow {
  rank: number;
  displayName: string;
  qualifiedReferrals: number;
}

interface ContestRow {
  id: string;
  title: string;
  status: string;
  prizePoolTon: string;
  winnerCount: number;
  startsAt: string;
  endsAt: string;
}

export default function ReferralsPage() {
  const [leaders, setLeaders] = useState<LeaderboardRow[]>([]);
  const [contests, setContests] = useState<ContestRow[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    Promise.all([
      apiFetch<{ items: LeaderboardRow[] }>('/admin/leaderboard'),
      apiFetch<{ items: ContestRow[] }>('/admin/contests'),
    ])
      .then(([lb, ct]) => {
        setLeaders(lb.items);
        setContests(ct.items);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load data.'));
  };

  useEffect(() => {
    load();
  }, []);

  const approveContest = async (id: string) => {
    if (
      !window.confirm(
        'Approve final contest results and credit prize ledger entries once? This action is audited and cannot be repeated.',
      )
    ) {
      return;
    }
    try {
      await apiFetch(`/admin/contests/${id}/approve`, { method: 'POST' });
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Contest approval failed.');
    }
  };

  return (
    <AdminShell>
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-slate-900">Referrals & Top-Referrer Contest</h1>
        <p className="text-sm text-slate-500">
          Leaderboard is ranked strictly by qualified referrals. Contest prizes require manual
          SUPER_ADMIN approval.
        </p>
      </div>

      {error && (
        <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-900">
            Qualified Referral Leaderboard
          </h2>
          {leaders.length === 0 ? (
            <p className="text-sm text-slate-500">No qualified referrals recorded yet.</p>
          ) : (
            <ul className="divide-y divide-slate-100 text-sm">
              {leaders.map((l) => (
                <li key={l.rank} className="flex items-center justify-between py-2">
                  <span>
                    <strong className="mr-2">#{l.rank}</strong>
                    {l.displayName}
                  </span>
                  <Badge variant="info">{l.qualifiedReferrals} qualified</Badge>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-900">Configured Contests</h2>
          {contests.length === 0 ? (
            <p className="text-sm text-slate-500">No contests found.</p>
          ) : (
            <div className="space-y-3">
              {contests.map((c) => (
                <div key={c.id} className="rounded-lg border border-slate-200 p-3 text-sm">
                  <div className="flex items-center justify-between">
                    <strong>{c.title}</strong>
                    <Badge variant={c.status === 'APPROVED' ? 'success' : 'warning'}>
                      {c.status}
                    </Badge>
                  </div>
                  <div className="mt-1 text-xs text-slate-500">
                    Display Pool: {c.prizePoolTon} TON · Top {c.winnerCount} winners
                  </div>
                  {c.status !== 'APPROVED' && c.status !== 'PAID' && (
                    <Button
                      size="sm"
                      variant="secondary"
                      className="mt-3"
                      onClick={() => approveContest(c.id)}
                    >
                      Approve Final Results (SUPER_ADMIN)
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </AdminShell>
  );
}
