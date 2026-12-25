import {
  ShieldCheck,
  Server,
  AlertTriangle,
  FileBadge2,
  ArrowRight,
  Clock,
  CheckCircle2,
  XCircle,
  WifiOff,
  Loader2,
} from 'lucide-react';
import type { AuditEvent, Certificate, DashboardSummary, Endpoint, EndpointStatus } from '../types';
import { daysUntil, formatRelativeTime } from '../api';

export function StatusPill({ status }: { status: EndpointStatus }) {
  const styles: Record<EndpointStatus, { cls: string; label: string; icon: React.ReactNode }> = {
    synced: {
      cls: 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30',
      label: 'Synced',
      icon: <CheckCircle2 className="w-3.5 h-3.5" />,
    },
    drifted: {
      cls: 'bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-500/30',
      label: 'Drifted',
      icon: <AlertTriangle className="w-3.5 h-3.5" />,
    },
    error: {
      cls: 'bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-500/30',
      label: 'Error',
      icon: <XCircle className="w-3.5 h-3.5" />,
    },
    offline: {
      cls: 'bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-400 border-slate-200 dark:border-neutral-700',
      label: 'Offline',
      icon: <WifiOff className="w-3.5 h-3.5" />,
    },
    pending_enrollment: {
      cls: 'bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-100 border-indigo-200 dark:border-neutral-700',
      label: 'Pending',
      icon: <Loader2 className="w-3.5 h-3.5" />,
    },
  };
  const s = styles[status] ?? styles.offline;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border ${s.cls}`}>
      {s.icon}
      {s.label}
    </span>
  );
}

interface DashboardViewProps {
  summary: DashboardSummary | null;
  endpoints: Endpoint[];
  certificates: Certificate[];
  audit: AuditEvent[];
  onNavigate: (tab: 'endpoints' | 'certificates' | 'audit') => void;
  onOpenAddEndpoint: () => void;
  onOpenAddCert: () => void;
}

export function DashboardView({
  summary,
  endpoints,
  certificates,
  audit,
  onNavigate,
  onOpenAddEndpoint,
  onOpenAddCert,
}: DashboardViewProps) {
  const totalEp = summary?.total_endpoints ?? 0;
  const syncedEp = summary?.synced_endpoints ?? 0;
  const attentionEp =
    (summary?.drifted_endpoints ?? 0) +
    (summary?.error_endpoints ?? 0) +
    (summary?.offline_endpoints ?? 0);
  const healthPct = totalEp > 0 ? Math.round((syncedEp / totalEp) * 100) : 100;

  const warningCerts = certificates.filter((c) => c.enabled && (c.expired || c.expiring_soon));

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Trust Overview
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Real-time compliance across your network endpoints and trusted certificates.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={onOpenAddCert}
            className="px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-sm font-medium shadow-2xs transition cursor-pointer"
          >
            + Add Certificate
          </button>
          <button
            onClick={onOpenAddEndpoint}
            className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium shadow-2xs transition cursor-pointer"
          >
            + Add Endpoint
          </button>
        </div>
      </div>

      {/* Certificate expiry warning banner */}
      {warningCerts.length > 0 && (
        <div className="rounded-2xl border border-amber-200 dark:border-amber-500/30 bg-amber-50/80 dark:bg-amber-500/10 p-4 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
          <div className="flex-1 text-sm">
            <p className="font-medium text-amber-900 dark:text-amber-200">
              {warningCerts.length} active certificate{warningCerts.length > 1 ? 's' : ''} require renewal attention
            </p>
            <p className="text-amber-700 dark:text-amber-300/90 mt-0.5">
              {warningCerts
                .map((c) =>
                  c.expired
                    ? `${c.name} (expired)`
                    : `${c.name} (${daysUntil(c.not_after)}d left)`
                )
                .join(' · ')}
            </p>
          </div>
          <button
            onClick={() => onNavigate('certificates')}
            className="text-xs font-medium text-amber-800 dark:text-amber-300 hover:text-amber-950 dark:hover:text-amber-100 underline cursor-pointer"
          >
            Review
          </button>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Fleet Health
            </span>
            <span className="p-2 rounded-xl bg-emerald-50 dark:bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              <ShieldCheck className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {syncedEp}/{totalEp}
            </span>
            <span className="text-xs text-slate-500 dark:text-neutral-400">synced</span>
          </div>
          <div className="mt-3 h-1.5 w-full rounded-full bg-slate-100 dark:bg-neutral-800 overflow-hidden">
            <div
              className="h-full rounded-full bg-emerald-500 transition-all duration-500"
              style={{ width: `${healthPct}%` }}
            />
          </div>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Trusted Certs
            </span>
            <span className="p-2 rounded-xl bg-indigo-50 dark:bg-neutral-800 text-indigo-600 dark:text-neutral-300">
              <FileBadge2 className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {summary?.active_certificates ?? 0}
            </span>
            <span className="text-xs text-slate-500 dark:text-neutral-400">
              of {summary?.total_certificates ?? 0} enabled
            </span>
          </div>
          <p className="mt-2.5 text-xs text-slate-400 dark:text-neutral-500">
            Manifest rev{' '}
            <span className="font-mono text-slate-600 dark:text-neutral-300">
              v{summary?.manifest_version ?? 1}
            </span>{' '}
            · Ed25519 signed
          </p>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Needs Attention
            </span>
            <span
              className={`p-2 rounded-xl ${
                attentionEp > 0
                  ? 'bg-amber-50 dark:bg-amber-500/15 text-amber-600 dark:text-amber-400'
                  : 'bg-slate-100 dark:bg-neutral-800 text-slate-500 dark:text-neutral-400'
              }`}
            >
              <AlertTriangle className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {attentionEp}
            </span>
            <span className="text-xs text-slate-500 dark:text-neutral-400">endpoints</span>
          </div>
          <p className="mt-2.5 text-xs text-slate-400 dark:text-neutral-500">
            {summary?.drifted_endpoints ?? 0} drifted · {summary?.error_endpoints ?? 0} errors ·{' '}
            {summary?.offline_endpoints ?? 0} offline
          </p>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400">
              Poll Interval
            </span>
            <span className="p-2 rounded-xl bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-400">
              <Clock className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 dark:text-neutral-100">
              {summary?.poll_interval_seconds ?? 30}s
            </span>
            <span className="text-xs text-slate-500 dark:text-neutral-400">heartbeat</span>
          </div>
          <p className="mt-2.5 text-xs text-slate-400 dark:text-neutral-500">
            {summary?.pending_endpoints ?? 0} pending enrollment
          </p>
        </div>
      </div>

      {/* Main two-column area */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Live Endpoints Table */}
        <div className="lg:col-span-2 bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-slate-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                Endpoint Status
              </h3>
            </div>
            <button
              onClick={() => onNavigate('endpoints')}
              className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 dark:text-neutral-300 hover:text-indigo-800 dark:hover:text-white cursor-pointer"
            >
              View all <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {endpoints.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                No endpoints enrolled yet
              </p>
              <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1">
                Add your first computer to get a copy-paste Linux, macOS, or Windows install command.
              </p>
              <button
                onClick={onOpenAddEndpoint}
                className="mt-4 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium transition cursor-pointer"
              >
                Add First Endpoint
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-100 dark:border-neutral-800 text-[11px] font-medium uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                    <th className="py-3 px-5">Endpoint</th>
                    <th className="py-3 px-3">Platform</th>
                    <th className="py-3 px-3">Certs</th>
                    <th className="py-3 px-3">Status</th>
                    <th className="py-3 px-5 text-right">Last Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80 text-sm">
                  {endpoints.slice(0, 8).map((ep) => (
                    <tr
                      key={ep.id}
                      onClick={() => onNavigate('endpoints')}
                      className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/50 transition cursor-pointer"
                    >
                      <td className="py-3 px-5">
                        <div className="font-medium text-slate-900 dark:text-neutral-100">
                          {ep.name}
                        </div>
                        <div className="text-xs text-slate-400 dark:text-neutral-500 font-mono">
                          {ep.ip_address || ep.hostname || 'Awaiting agent'}
                        </div>
                      </td>
                      <td className="py-3 px-3 text-xs text-slate-600 dark:text-neutral-300">
                        {ep.os ? `${ep.os}/${ep.arch}` : '—'}
                      </td>
                      <td className="py-3 px-3 text-xs font-mono text-slate-700 dark:text-neutral-300">
                        {ep.installed_count}/{ep.expected_count}
                      </td>
                      <td className="py-3 px-3">
                        <StatusPill status={ep.status} />
                      </td>
                      <td className="py-3 px-5 text-right text-xs text-slate-500 dark:text-neutral-400">
                        {formatRelativeTime(ep.last_seen_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Recent Audit Events */}
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Recent Activity
            </h3>
            <button
              onClick={() => onNavigate('audit')}
              className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 dark:text-neutral-300 hover:text-indigo-800 dark:hover:text-white cursor-pointer"
            >
              Audit log <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-neutral-800/80 max-h-96 overflow-y-auto">
            {audit.length === 0 ? (
              <p className="p-6 text-xs text-slate-400 dark:text-neutral-500 text-center">
                No events recorded yet.
              </p>
            ) : (
              audit.slice(0, 8).map((ev) => (
                <div key={ev.id} className="px-5 py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-slate-700 dark:text-neutral-200">
                      {ev.action}
                    </span>
                    <span className="text-slate-400 dark:text-neutral-500 shrink-0">
                      {formatRelativeTime(ev.created_at)}
                    </span>
                  </div>
                  <p className="text-slate-600 dark:text-neutral-400 mt-0.5 truncate">
                    {ev.target_name || ev.actor}
                    {ev.details ? ` — ${ev.details}` : ''}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
