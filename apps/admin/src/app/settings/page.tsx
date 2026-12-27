'use client';

import React, { useEffect, useState } from 'react';
import { AdminShell } from '@/components/AdminShell';
import { Button, Card } from '@/components/ui';
import { apiFetch } from '@/lib/api';

interface SettingsForm {
  campaignName: string;
  welcomeRewardTon: string;
  referralRewardTon: string;
  minWithdrawalTon: string;
  displayRewardPoolTon: string;
  contestPrizePoolTon: string;
  contestWinnerCount: number;
  requireTaskForReferralQualification: boolean;
  minTasksForReferralQualification: number;
  isPoolFundingVerified: boolean;
  welcomeMessage: string;
  rulesMessage: string;
  payoutNoticeMessage: string;
}

export default function SettingsPage() {
  const [form, setForm] = useState<SettingsForm | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{ settings: SettingsForm }>('/admin/settings')
      .then((res) => setForm(res.settings))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load settings.'));
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form) return;
    setMessage(null);
    setError(null);
    try {
      await apiFetch('/admin/settings', {
        method: 'PATCH',
        body: JSON.stringify(form),
      });
      setMessage(
        'Settings saved. Historical RewardLedgerEntry records remain strictly immutable and unchanged.',
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings.');
    }
  };

  return (
    <AdminShell>
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-slate-900">Campaign Settings</h1>
        <p className="text-sm text-slate-500">
          Requires SUPER_ADMIN role. Updating rewards only applies to future events and never
          rewrites historical ledger entries.
        </p>
      </div>

      {error && (
        <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-700">
          {error}
        </div>
      )}
      {message && (
        <div className="mb-4 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-800">
          {message}
        </div>
      )}

      {!form ? (
        <p className="text-sm text-slate-500">Loading settings...</p>
      ) : (
        <Card>
          <form onSubmit={handleSave} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <label className="block text-sm">
                <span className="font-medium text-slate-700">Campaign Name</span>
                <input
                  value={form.campaignName}
                  onChange={(e) => setForm({ ...form, campaignName: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>
              <label className="block text-sm">
                <span className="font-medium text-slate-700">Welcome Reward (TON)</span>
                <input
                  value={form.welcomeRewardTon}
                  onChange={(e) => setForm({ ...form, welcomeRewardTon: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>
              <label className="block text-sm">
                <span className="font-medium text-slate-700">Referral Reward (TON)</span>
                <input
                  value={form.referralRewardTon}
                  onChange={(e) => setForm({ ...form, referralRewardTon: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>
              <label className="block text-sm">
                <span className="font-medium text-slate-700">Minimum Withdrawal (TON)</span>
                <input
                  value={form.minWithdrawalTon}
                  onChange={(e) => setForm({ ...form, minWithdrawalTon: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>
              <label className="block text-sm">
                <span className="font-medium text-slate-700">
                  Displayed Campaign Pool (TON — display only)
                </span>
                <input
                  value={form.displayRewardPoolTon}
                  onChange={(e) => setForm({ ...form, displayRewardPoolTon: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>
              <label className="block text-sm">
                <span className="font-medium text-slate-700">
                  Contest Prize Pool (TON — display only)
                </span>
                <input
                  value={form.contestPrizePoolTon}
                  onChange={(e) => setForm({ ...form, contestPrizePoolTon: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>
            </div>

            <div className="flex flex-wrap gap-6 pt-2 text-sm">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={form.requireTaskForReferralQualification}
                  onChange={(e) =>
                    setForm({ ...form, requireTaskForReferralQualification: e.target.checked })
                  }
                />
                Require task completion for referral qualification
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={form.isPoolFundingVerified}
                  onChange={(e) => setForm({ ...form, isPoolFundingVerified: e.target.checked })}
                />
                Pool funding explicitly verified by admin
              </label>
            </div>

            <label className="block text-sm">
              <span className="font-medium text-slate-700">Welcome Message</span>
              <textarea
                rows={2}
                value={form.welcomeMessage}
                onChange={(e) => setForm({ ...form, welcomeMessage: e.target.value })}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </label>

            <label className="block text-sm">
              <span className="font-medium text-slate-700">Rules Message</span>
              <textarea
                rows={3}
                value={form.rulesMessage}
                onChange={(e) => setForm({ ...form, rulesMessage: e.target.value })}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </label>

            <Button type="submit">Save Campaign Settings</Button>
          </form>
        </Card>
      )}
    </AdminShell>
  );
}
