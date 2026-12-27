'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { AdminShell } from '@/components/AdminShell';
import { Badge, Button, Card } from '@/components/ui';
import { apiFetch } from '@/lib/api';

interface TaskRow {
  id: string;
  title: string;
  description: string;
  type: string;
  verificationMethod: string;
  targetUrl: string | null;
  telegramChatId: string | null;
  rewardTon: string;
  isActive: boolean;
  isArchived: boolean;
  _count: { completions: number };
}

export default function TasksPage() {
  const [tasks, setTasks] = useState<TaskRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [type, setType] = useState('TELEGRAM_CHANNEL');
  const [verificationMethod, setVerificationMethod] = useState('TELEGRAM_GET_CHAT_MEMBER');
  const [targetUrl, setTargetUrl] = useState('');
  const [telegramChatId, setTelegramChatId] = useState('');
  const [rewardTon, setRewardTon] = useState('0');

  const loadTasks = useCallback(() => {
    apiFetch<{ items: TaskRow[] }>('/admin/tasks?includeArchived=true')
      .then((res) => setTasks(res.items))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load tasks.'));
  }, []);

  useEffect(() => {
    loadTasks();
  }, [loadTasks]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiFetch('/admin/tasks', {
        method: 'POST',
        body: JSON.stringify({
          title,
          description,
          type,
          verificationMethod,
          targetUrl: targetUrl.trim() || null,
          telegramChatId: telegramChatId.trim() || null,
          rewardTon,
          isActive: true,
        }),
      });
      setTitle('');
      setDescription('');
      setTargetUrl('');
      setTelegramChatId('');
      setRewardTon('0');
      loadTasks();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create task.');
    }
  };

  const toggleActive = async (task: TaskRow) => {
    try {
      await apiFetch(`/admin/tasks/${task.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ isActive: !task.isActive }),
      });
      loadTasks();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update task.');
    }
  };

  const archiveTask = async (task: TaskRow) => {
    try {
      await apiFetch(`/admin/tasks/${task.id}`, { method: 'DELETE' });
      loadTasks();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to archive task.');
    }
  };

  return (
    <AdminShell>
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-slate-900">Tasks</h1>
        <p className="text-sm text-slate-500">
          Manage Telegram channel and X (self-attestation) tasks. Archiving preserves completion
          history.
        </p>
      </div>

      {error && (
        <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      <Card className="mb-6">
        <h2 className="mb-3 text-sm font-semibold text-slate-900">Create New Task</h2>
        <form onSubmit={handleCreate} className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <input
            required
            placeholder="Task Title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
          />
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
          >
            <option value="TELEGRAM_CHANNEL">TELEGRAM_CHANNEL</option>
            <option value="TELEGRAM_GROUP">TELEGRAM_GROUP</option>
            <option value="X_FOLLOW">X_FOLLOW</option>
            <option value="X_POST">X_POST</option>
            <option value="CUSTOM">CUSTOM</option>
          </select>
          <select
            value={verificationMethod}
            onChange={(e) => setVerificationMethod(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
          >
            <option value="TELEGRAM_GET_CHAT_MEMBER">TELEGRAM_GET_CHAT_MEMBER</option>
            <option value="SELF_ATTESTATION">SELF_ATTESTATION</option>
            <option value="MANUAL_REVIEW">MANUAL_REVIEW</option>
          </select>
          <input
            placeholder="Target URL (https://...)"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
          />
          <input
            placeholder="Telegram Chat ID (e.g. @channel)"
            value={telegramChatId}
            onChange={(e) => setTelegramChatId(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
          />
          <input
            required
            placeholder="Reward TON (e.g. 0.001)"
            value={rewardTon}
            onChange={(e) => setRewardTon(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
          />
          <input
            required
            placeholder="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm md:col-span-2"
          />
          <Button type="submit">Create Task</Button>
        </form>
      </Card>

      <Card className="overflow-x-auto p-0">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Verification</th>
              <th className="px-4 py-3">Reward</th>
              <th className="px-4 py-3">Completions</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {tasks.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No tasks found. Run <code>pnpm db:seed</code> or create a task above.
                </td>
              </tr>
            ) : (
              tasks.map((t) => (
                <tr key={t.id}>
                  <td className="px-4 py-3 font-medium">
                    {t.title}
                    {t.targetUrl && (
                      <div className="text-xs font-normal text-blue-600">{t.targetUrl}</div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs">{t.type}</td>
                  <td className="px-4 py-3">
                    <Badge
                      variant={
                        t.verificationMethod === 'TELEGRAM_GET_CHAT_MEMBER' ? 'info' : 'warning'
                      }
                    >
                      {t.verificationMethod}
                    </Badge>
                  </td>
                  <td className="px-4 py-3">{t.rewardTon} TON</td>
                  <td className="px-4 py-3">{t._count.completions}</td>
                  <td className="px-4 py-3">
                    {t.isArchived ? (
                      <Badge variant="default">ARCHIVED</Badge>
                    ) : t.isActive ? (
                      <Badge variant="success">ACTIVE</Badge>
                    ) : (
                      <Badge variant="danger">PAUSED</Badge>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    {!t.isArchived && (
                      <div className="inline-flex gap-2">
                        <Button size="sm" variant="secondary" onClick={() => toggleActive(t)}>
                          {t.isActive ? 'Deactivate' : 'Activate'}
                        </Button>
                        <Button size="sm" variant="danger" onClick={() => archiveTask(t)}>
                          Archive
                        </Button>
                      </div>
                    )}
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
