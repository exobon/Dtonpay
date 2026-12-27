'use client';

import React, { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { AdminShell } from '@/components/AdminShell';
import { Badge, Card } from '@/components/ui';
import { apiFetch } from '@/lib/api';

interface SummaryResponse {
  metrics: {
    totalUsers: number;
    activeUsers: number;
    qualifiedReferrals: number;
    totalRewardsCreditedTon: string;
    pendingWithdrawals: number;
    approvedWithdrawals: number;
    paidWithdrawals: number;
    activeTasks: number;
    contestStatus: string;
    contestTitle: string | null;
  };
  campaign: {
    campaignName: string;
    displayRewardPoolTon: string;
    contestPrizePoolTon: string;
    welcomeRewardTon: string;
    referralRewardTon: string;
    minWithdrawalTon: string;
    isPoolFundingVerified: boolean;
    fundingDisclaimer: string;
  };
  dataSourceNotice: string;
}

export default function OverviewPage() {
  const [data, setData] = useState<SummaryResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<SummaryResponse>('/admin/summary')
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load summary.'));
  }, []);

  const cards = data
    ? [
        { label: 'Total Registered Users', value: data.metrics.totalUsers },
        { label: 'Active Users (7d)', value: data.metrics.activeUsers },
        { label: 'Qualified Referrals', value: data.metrics.qualifiedReferrals },
        { label: 'Total Rewards Credited', value: `${data.metrics.totalRewardsCreditedTon} TON` },
        { label: 'Pending Withdrawals', value: data.metrics.pendingWithdrawals },
        { label: 'Approved Withdrawals', value: data.metrics.approvedWithdrawals },
        { label: 'Paid Withdrawals', value: data.metrics.paidWithdrawals },
        { label: 'Active Tasks', value: data.metrics.activeTasks },
      ]
    : [];

  return (
    <AdminShell>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Dashboard Overview</h1>
          <p className="text-sm text-slate-500">
            Application database metrics (on-chain funding is not auto-verified in Phase 1).
          </p>
        </div>
        {data && (
          <Badge variant={data.campaign.isPoolFundingVerified ? 'success' : 'warning'}>
            {data.campaign.isPoolFundingVerified
              ? 'Funding Verified by Admin'
              : 'Display Pool Unverified'}
          </Badge>
        )}
      </div>

      {error && (
        <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      <div className="mb-6 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
        <div className="flex items-start gap-2">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <strong>Transparency Notice:</strong> Displayed reward pool and contest pool values
            are configurable campaign targets and are <em>not</em> proof of on-chain deposits. All
            withdrawals require <strong>manual admin processing</strong> and a real external
            transaction reference before being marked PAID.
          </div>
        </div>
      </div>

      {!data ? (
        <p className="text-sm text-slate-500">Loading metrics...</p>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {cards.map((c) => (
              <Card key={c.label}>
                <div className="text-xs font-medium uppercase tracking-wide text-slate-500">
                  {c.label}
                </div>
                <div className="mt-2 text-2xl font-bold text-slate-900">{c.value}</div>
              </Card>
            ))}
          </div>

          <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Card>
              <h2 className="text-sm font-semibold text-slate-900">Campaign Display Targets</h2>
              <dl className="mt-3 space-y-2 text-sm">
                <div className="flex justify-between">
                  <dt className="text-slate-500">Displayed Reward Pool</dt>
                  <dd className="font-medium">{data.campaign.displayRewardPoolTon} TON</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Contest Prize Pool</dt>
                  <dd className="font-medium">{data.campaign.contestPrizePoolTon} TON</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Welcome Reward</dt>
                  <dd className="font-medium">{data.campaign.welcomeRewardTon} TON</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Referral Reward</dt>
                  <dd className="font-medium">{data.campaign.referralRewardTon} TON</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">Minimum Withdrawal</dt>
                  <dd className="font-medium">{data.campaign.minWithdrawalTon} TON</dd>
                </div>
              </dl>
              <p className="mt-3 text-xs text-slate-500">{data.campaign.fundingDisclaimer}</p>
            </Card>

            <Card>
              <h2 className="text-sm font-semibold text-slate-900">Contest Status</h2>
              <div className="mt-3 flex items-center gap-2">
                <Badge variant="info">{data.metrics.contestStatus}</Badge>
                <span className="text-sm text-slate-700">
                  {data.metrics.contestTitle ?? 'No contest created yet'}
                </span>
              </div>
              <p className="mt-4 text-xs text-slate-500">{data.dataSourceNotice}</p>
            </Card>
          </div>
        </>
      )}
    </AdminShell>
  );
}
