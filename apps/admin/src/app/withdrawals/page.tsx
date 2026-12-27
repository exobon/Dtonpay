'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { AdminShell } from '@/components/AdminShell';
import { Badge, Button, Card } from '@/components/ui';
import { apiFetch } from '@/lib/api';

interface WithdrawalRow {
  id: string;
  amountTon: string;
  walletAddress: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'PAID';
  adminNote: string | null;
  txReference: string | null;
  flaggedReason: string | null;
  createdAt: string;
  user: { username: string | null; firstName: string | null; telegramId: string };
}

export default function WithdrawalsPage() {
  const [items, setItems] = useState<WithdrawalRow[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [selectedPaid, setSelectedPaid] = useState<WithdrawalRow | null>(null);
  const [txReference, setTxReference] = useState('');
  const [paymentNote, setPaymentNote] = useState('');

  const load = useCallback(() => {
    const params = new URLSearchParams({ limit: '50' });
    if (statusFilter) params.set('status', statusFilter);
    apiFetch<{ items: WithdrawalRow[] }>(`/admin/withdrawals?${params.toString()}`)
      .then((res) => setItems(res.items))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load withdrawals.'));
  }, [statusFilter]);

  useEffect(() => {
    load();
  }, [load]);

  const handleAction = async (id: string, action: 'approve' | 'reject') => {
    const note = window.prompt(
      action === 'approve'
        ? 'Enter approval note (funds are NOT sent yet):'
        : 'Enter rejection reason (reserved balance will be released):',
    );
    if (!note) return;
    try {
      await apiFetch(`/admin/withdrawals/${id}/${action}`, {
        method: 'POST',
        body: JSON.stringify({ adminNote: note }),
      });
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed.');
    }
  };

  const handleMarkPaid = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedPaid) return;
    try {
      await apiFetch(`/admin/withdrawals/${selectedPaid.id}/mark-paid`, {
        method: 'POST',
        body: JSON.stringify({ txReference, paymentNote }),
      });
      setSelectedPaid(null);
      setTxReference('');
      setPaymentNote('');
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to mark paid.');
    }
  };

  const badgeVariant = (s: WithdrawalRow['status']) =>
    s === 'PAID' ? 'success' : s === 'APPROVED' ? 'info' : s === 'REJECTED' ? 'danger' : 'warning';

  return (
    <AdminShell>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Withdrawals Queue</h1>
          <p className="text-sm text-slate-500">
            Manual admin processing only. Marking PAID records your external transfer confirmation
            and does NOT broadcast a blockchain transaction.
          </p>
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
        >
          <option value="">All Statuses</option>
          <option value="PENDING">PENDING</option>
          <option value="APPROVED">APPROVED</option>
          <option value="PAID">PAID</option>
          <option value="REJECTED">REJECTED</option>
        </select>
      </div>

      {error && (
        <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      {selectedPaid && (
        <Card className="mb-6 border-blue-200 bg-blue-50/40">
          <h2 className="mb-2 text-sm font-semibold text-slate-900">
            Confirm Manual Payout ({selectedPaid.amountTon} TON)
          </h2>
          <p className="mb-3 text-xs text-slate-600">
            Only confirm after you have actually transferred funds externally to{' '}
            <code className="font-mono">{selectedPaid.walletAddress}</code>.
          </p>
          <form onSubmit={handleMarkPaid} className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <input
              required
              minLength={6}
              placeholder="External Tx Hash / Reference"
              value={txReference}
              onChange={(e) => setTxReference(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
            />
            <input
              required
              placeholder="Payment Note"
              value={paymentNote}
              onChange={(e) => setPaymentNote(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
            />
            <div className="flex gap-2">
              <Button type="submit">Confirm PAID</Button>
              <Button type="button" variant="secondary" onClick={() => setSelectedPaid(null)}>
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}

      <Card className="overflow-x-auto p-0">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">User</th>
              <th className="px-4 py-3">Amount</th>
              <th className="px-4 py-3">Wallet Address</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Tx Ref / Notes</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {items.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  No withdrawal requests found.
                </td>
              </tr>
            ) : (
              items.map((w) => (
                <tr key={w.id}>
                  <td className="px-4 py-3 font-medium">
                    {w.user.username ? `@${w.user.username}` : w.user.firstName || w.user.telegramId}
                    {w.flaggedReason && (
                      <div className="text-xs font-normal text-amber-700">⚠ {w.flaggedReason}</div>
                    )}
                  </td>
                  <td className="px-4 py-3 font-medium">{w.amountTon} TON</td>
                  <td className="px-4 py-3 font-mono text-xs">{w.walletAddress}</td>
                  <td className="px-4 py-3">
                    <Badge variant={badgeVariant(w.status)}>{w.status}</Badge>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-600">
                    {w.txReference ? `Ref: ${w.txReference}` : w.adminNote || '—'}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex gap-2">
                      {w.status === 'PENDING' && (
                        <>
                          <Button size="sm" onClick={() => handleAction(w.id, 'approve')}>
                            Approve
                          </Button>
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => handleAction(w.id, 'reject')}
                          >
                            Reject
                          </Button>
                        </>
                      )}
                      {w.status === 'APPROVED' && (
                        <>
                          <Button size="sm" onClick={() => setSelectedPaid(w)}>
                            Mark Paid
                          </Button>
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => handleAction(w.id, 'reject')}
                          >
                            Reject
                          </Button>
                        </>
                      )}
                    </div>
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
