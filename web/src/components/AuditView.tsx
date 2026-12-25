import { useState } from 'react';
import { Activity, Search } from 'lucide-react';
import type { AuditEvent } from '../types';

export function AuditView({ events }: { events: AuditEvent[] }) {
  const [query, setQuery] = useState('');

  const filtered = events.filter((ev) => {
    if (!query.trim()) return true;
    const q = query.toLowerCase();
    return (
      ev.action.toLowerCase().includes(q) ||
      ev.actor.toLowerCase().includes(q) ||
      ev.target_name.toLowerCase().includes(q) ||
      ev.details.toLowerCase().includes(q) ||
      ev.ip_address.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Audit Log
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Immutable record of certificate changes, enrollments, OIDC logins, and sync transitions.
          </p>
        </div>
        <div className="relative w-full sm:w-72">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter action, actor, target..."
            className="w-full pl-9 pr-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-sm text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50"
          />
        </div>
      </div>

      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-12 text-center">
            <Activity className="w-8 h-8 text-slate-300 dark:text-neutral-600 mx-auto mb-3" />
            <p className="text-sm text-slate-500 dark:text-neutral-400">
              No audit events match your filter.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-100 dark:border-neutral-800 text-[11px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                  <th className="py-3 px-5">Time</th>
                  <th className="py-3 px-3">Action</th>
                  <th className="py-3 px-3">Actor</th>
                  <th className="py-3 px-3">Target</th>
                  <th className="py-3 px-3">Details</th>
                  <th className="py-3 px-5 text-right">Source IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80">
                {filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/50">
                    <td className="py-3 px-5 text-slate-500 dark:text-neutral-400 whitespace-nowrap">
                      {new Date(ev.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-3">
                      <span
                        className={`inline-block px-2 py-0.5 rounded-md font-mono font-medium ${
                          ev.action.includes('rejected') ||
                          ev.action.includes('failed') ||
                          ev.action.includes('denied') ||
                          ev.action.includes('deleted')
                            ? 'bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300'
                            : ev.action.includes('enrolled') ||
                                ev.action.includes('created') ||
                                ev.action.includes('oidc_login')
                              ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : 'bg-slate-100 dark:bg-neutral-800 text-slate-700 dark:text-neutral-300'
                        }`}
                      >
                        {ev.action}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-medium text-slate-700 dark:text-neutral-200">
                      {ev.actor}
                    </td>
                    <td className="py-3 px-3 text-slate-700 dark:text-neutral-300">
                      {ev.target_name || ev.target_id || '—'}
                    </td>
                    <td
                      className="py-3 px-3 text-slate-500 dark:text-neutral-400 max-w-md truncate"
                      title={ev.details}
                    >
                      {ev.details || '—'}
                    </td>
                    <td className="py-3 px-5 text-right font-mono text-slate-400 dark:text-neutral-500">
                      {ev.ip_address || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
