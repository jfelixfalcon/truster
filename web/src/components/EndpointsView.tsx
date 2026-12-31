import { useEffect, useState } from 'react';
import {
  Plus,
  Search,
  Copy,
  Check,
  Trash2,
  X,
  Terminal,
  KeyRound,
  Tag,
  Server,
  AlertCircle,
  CheckCircle2,
  Clock,
  ShieldAlert,
  Smartphone,
  Download,
  QrCode,
} from 'lucide-react';
import QRCode from 'qrcode';
import { api, formatRelativeTime, shortFP } from '../api';
import type { Endpoint, EndpointStatus, EnrollmentToken, InstallCommands } from '../types';
import { StatusPill } from './DashboardView';

interface EndpointsViewProps {
  endpoints: Endpoint[];
  tokens: EnrollmentToken[];
  onRefresh: () => void;
  openAddSignal: number;
}

export function EndpointsView({
  endpoints,
  tokens,
  onRefresh,
  openAddSignal,
}: EndpointsViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<EndpointStatus | 'all'>('all');
  const [selected, setSelected] = useState<Endpoint | null>(null);
  const [showAddModal, setShowAddModal] = useState(false);
  const [lastSignal, setLastSignal] = useState(openAddSignal);
  const [showTokens, setShowTokens] = useState(false);

  if (openAddSignal !== lastSignal) {
    setLastSignal(openAddSignal);
    setShowAddModal(true);
  }

  const [addMode, setAddMode] = useState<'single' | 'reusable'>('single');
  const [epName, setEpName] = useState('');
  const [epTags, setEpTags] = useState('');
  const [ttlHours, setTtlHours] = useState(24);
  const [maxUses, setMaxUses] = useState(10);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState('');
  const [enrollResult, setEnrollResult] = useState<{
    rawToken: string;
    commands: InstallCommands;
    label: string;
  } | null>(null);
  const [cmdTab, setCmdTab] = useState<'unix' | 'windows' | 'android' | 'manual'>('unix');
  const [copiedKey, setCopiedKey] = useState('');
  const [androidQrDataUrl, setAndroidQrDataUrl] = useState('');

  useEffect(() => {
    const uri = enrollResult?.commands.android;
    if (!uri) {
      setAndroidQrDataUrl('');
      return;
    }
    let active = true;
    QRCode.toDataURL(uri, {
      width: 220,
      margin: 2,
      errorCorrectionLevel: 'M',
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => {
        if (active) setAndroidQrDataUrl(url);
      })
      .catch(() => {
        if (active) setAndroidQrDataUrl('');
      });
    return () => {
      active = false;
    };
  }, [enrollResult]);

  const [editTags, setEditTags] = useState('');
  const [savingTags, setSavingTags] = useState(false);

  const filtered = endpoints.filter((ep) => {
    if (statusFilter !== 'all' && ep.status !== statusFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      ep.name.toLowerCase().includes(q) ||
      ep.hostname.toLowerCase().includes(q) ||
      ep.ip_address.toLowerCase().includes(q) ||
      ep.os.toLowerCase().includes(q) ||
      ep.tags.some((t) => t.toLowerCase().includes(q))
    );
  });

  function copyText(key: string, text: string) {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  }

  function openInspector(ep: Endpoint) {
    setSelected(ep);
    setEditTags(ep.tags.join(', '));
  }

  function resetAddModal() {
    setShowAddModal(false);
    setEnrollResult(null);
    setEpName('');
    setEpTags('');
    setFormError('');
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setFormError('');
    setSubmitting(true);
    const parsedTags = epTags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    try {
      if (addMode === 'single') {
        const res = await api.preRegisterEndpoint({
          name: epName.trim(),
          tags: parsedTags,
          ttl_hours: ttlHours,
        });
        setEnrollResult({
          rawToken: res.raw_token,
          commands: res.commands,
          label: res.endpoint.name,
        });
      } else {
        const res = await api.createEnrollmentToken({
          label: epName.trim() || 'Reusable Fleet Token',
          tags: parsedTags,
          ttl_hours: ttlHours,
          max_uses: maxUses,
        });
        setEnrollResult({
          rawToken: res.raw_token,
          commands: res.commands,
          label: res.token.label,
        });
      }
      onRefresh();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to create enrollment');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSaveTags() {
    if (!selected) return;
    setSavingTags(true);
    try {
      const tags = editTags
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      const updated = await api.updateEndpoint(selected.id, { tags });
      setSelected(updated);
      onRefresh();
    } finally {
      setSavingTags(false);
    }
  }

  async function handleDeleteEndpoint(ep: Endpoint) {
    if (!confirm(`Remove endpoint "${ep.name}" and revoke its agent token?`)) return;
    await api.deleteEndpoint(ep.id);
    if (selected?.id === ep.id) setSelected(null);
    onRefresh();
  }

  async function handleRevokeToken(tok: EnrollmentToken) {
    if (!confirm(`Revoke enrollment token "${tok.label}"?`)) return;
    await api.revokeEnrollmentToken(tok.id);
    onRefresh();
  }

  const liveSelected = selected ? endpoints.find((e) => e.id === selected.id) ?? selected : null;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Endpoints
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Monitor live certificate compliance across Linux, macOS, Windows, and Android devices.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setShowTokens((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-sm font-medium transition cursor-pointer"
          >
            <KeyRound className="w-4 h-4 text-slate-500 dark:text-neutral-400" />
            Tokens ({tokens.filter((t) => !t.revoked).length})
          </button>
          <button
            onClick={() => {
              setEnrollResult(null);
              setShowAddModal(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium shadow-2xs transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            Add Endpoint
          </button>
        </div>
      </div>

      {/* Filter bar */}
      <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center justify-between">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search hostname, IP, OS, or tag..."
            className="w-full pl-9 pr-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 text-sm text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50"
          />
        </div>
        <div className="flex items-center gap-1.5 flex-wrap">
          {(['all', 'synced', 'drifted', 'error', 'offline', 'pending_enrollment'] as const).map(
            (st) => (
              <button
                key={st}
                onClick={() => setStatusFilter(st)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                  statusFilter === st
                    ? 'bg-slate-900 dark:bg-neutral-100 text-white dark:text-neutral-950'
                    : 'bg-white dark:bg-neutral-900 border border-slate-200 dark:border-neutral-700 text-slate-600 dark:text-neutral-300 hover:bg-slate-50 dark:hover:bg-neutral-800'
                }`}
              >
                {st === 'all' ? 'All' : st === 'pending_enrollment' ? 'Pending' : st.charAt(0).toUpperCase() + st.slice(1)}
              </button>
            )
          )}
        </div>
      </div>

      {/* Collapsible Enrollment Tokens panel */}
      {showTokens && (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Enrollment Tokens
            </h3>
            <span className="text-xs text-slate-400 dark:text-neutral-500">
              Raw tokens are shown once at creation
            </span>
          </div>
          {tokens.length === 0 ? (
            <p className="p-6 text-xs text-slate-400 dark:text-neutral-500 text-center">
              No enrollment tokens created yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-100 dark:border-neutral-800 text-slate-400 dark:text-neutral-500 uppercase tracking-wider">
                    <th className="py-2.5 px-5">Label</th>
                    <th className="py-2.5 px-3">Uses</th>
                    <th className="py-2.5 px-3">Tags</th>
                    <th className="py-2.5 px-3">Expires</th>
                    <th className="py-2.5 px-3">State</th>
                    <th className="py-2.5 px-5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80">
                  {tokens.map((tok) => {
                    const expired = new Date(tok.expires_at).getTime() < Date.now();
                    const exhausted = tok.max_uses > 0 && tok.uses >= tok.max_uses;
                    const active = !tok.revoked && !expired && !exhausted;
                    return (
                      <tr key={tok.id}>
                        <td className="py-2.5 px-5 font-medium text-slate-800 dark:text-neutral-200">
                          {tok.label}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-neutral-300">
                          {tok.uses}/{tok.max_uses === 0 ? '∞' : tok.max_uses}
                        </td>
                        <td className="py-2.5 px-3 text-slate-600 dark:text-neutral-300">
                          {tok.tags.length > 0 ? tok.tags.join(', ') : <span className="text-slate-400">none</span>}
                        </td>
                        <td className="py-2.5 px-3 text-slate-500 dark:text-neutral-400">
                          {new Date(tok.expires_at).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded-full font-medium ${
                              active
                                ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                : 'bg-slate-100 dark:bg-neutral-800 text-slate-500 dark:text-neutral-400'
                            }`}
                          >
                            {tok.revoked ? 'Revoked' : expired ? 'Expired' : exhausted ? 'Used' : 'Active'}
                          </span>
                        </td>
                        <td className="py-2.5 px-5 text-right">
                          {active && (
                            <button
                              onClick={() => handleRevokeToken(tok)}
                              className="text-rose-600 dark:text-rose-400 hover:text-rose-800 dark:hover:text-rose-300 font-medium cursor-pointer"
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Endpoints Table */}
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-12 text-center">
            <Server className="w-8 h-8 text-slate-300 dark:text-neutral-600 mx-auto mb-3" />
            <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
              No endpoints match this view
            </p>
            <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1">
              Click "Add Endpoint" to generate an enrollment command for any computer on your network.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-100 dark:border-neutral-800 text-[11px] font-medium uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                  <th className="py-3 px-5">Endpoint</th>
                  <th className="py-3 px-3">Platform</th>
                  <th className="py-3 px-3">Tags</th>
                  <th className="py-3 px-3">Trust Sync</th>
                  <th className="py-3 px-3">Status</th>
                  <th className="py-3 px-3">Last Seen</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80 text-sm">
                {filtered.map((ep) => (
                  <tr
                    key={ep.id}
                    onClick={() => openInspector(ep)}
                    className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/50 transition cursor-pointer"
                  >
                    <td className="py-3.5 px-5">
                      <div className="font-medium text-slate-900 dark:text-neutral-100">
                        {ep.name}
                      </div>
                      <div className="text-xs text-slate-400 dark:text-neutral-500 font-mono">
                        {ep.ip_address || ep.hostname || 'Waiting for agent enrollment'}
                      </div>
                    </td>
                    <td className="py-3.5 px-3">
                      <div className="text-xs font-medium text-slate-700 dark:text-neutral-200">
                        {ep.distro || ep.os || '—'}
                      </div>
                      {ep.arch && (
                        <div className="text-[11px] text-slate-400 dark:text-neutral-500 font-mono">
                          {ep.os}/{ep.arch} {ep.agent_version ? `· v${ep.agent_version}` : ''}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-3">
                      <div className="flex flex-wrap gap-1">
                        {ep.tags.length === 0 ? (
                          <span className="text-xs text-slate-400">—</span>
                        ) : (
                          ep.tags.map((t) => (
                            <span
                              key={t}
                              className="px-2 py-0.5 rounded-md bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 text-[11px] font-medium"
                            >
                              {t}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td className="py-3.5 px-3">
                      <span className="font-mono text-xs text-slate-700 dark:text-neutral-200">
                        {ep.installed_count}/{ep.expected_count} certs
                      </span>
                      {ep.manifest_version > 0 && (
                        <div className="text-[11px] text-slate-400 dark:text-neutral-500 font-mono">
                          rev v{ep.manifest_version}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-3">
                      <StatusPill status={ep.status} />
                    </td>
                    <td className="py-3.5 px-3 text-xs text-slate-500 dark:text-neutral-400">
                      {formatRelativeTime(ep.last_seen_at)}
                    </td>
                    <td
                      className="py-3.5 px-5 text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        onClick={() => handleDeleteEndpoint(ep)}
                        title="Remove endpoint"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add Endpoint / Enrollment Modal */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 bg-black/50 dark:bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200 dark:border-neutral-800 shadow-xl w-full max-w-2xl max-h-[92vh] flex flex-col overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Terminal className="w-5 h-5 text-indigo-600 dark:text-neutral-300" />
                <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
                  {enrollResult ? `Install Agent — ${enrollResult.label}` : 'Add Endpoint'}
                </h3>
              </div>
              <button
                onClick={resetAddModal}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-neutral-200 hover:bg-slate-100 dark:hover:bg-neutral-800 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {!enrollResult ? (
              <form onSubmit={handleCreate} className="p-6 space-y-5">
                <div className="grid grid-cols-2 gap-2 p-1 rounded-xl bg-slate-100 dark:bg-neutral-800">
                  <button
                    type="button"
                    onClick={() => setAddMode('single')}
                    className={`py-2 px-3 rounded-lg text-xs font-medium transition cursor-pointer ${
                      addMode === 'single'
                        ? 'bg-white dark:bg-neutral-700 text-slate-900 dark:text-neutral-100 shadow-2xs'
                        : 'text-slate-600 dark:text-neutral-400'
                    }`}
                  >
                    Single Endpoint (1-use token)
                  </button>
                  <button
                    type="button"
                    onClick={() => setAddMode('reusable')}
                    className={`py-2 px-3 rounded-lg text-xs font-medium transition cursor-pointer ${
                      addMode === 'reusable'
                        ? 'bg-white dark:bg-neutral-700 text-slate-900 dark:text-neutral-100 shadow-2xs'
                        : 'text-slate-600 dark:text-neutral-400'
                    }`}
                  >
                    Reusable Fleet Token
                  </button>
                </div>

                {formError && (
                  <div className="flex items-center gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>{formError}</span>
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                    {addMode === 'single' ? 'Endpoint Name' : 'Token Label'}
                  </label>
                  <input
                    type="text"
                    required
                    value={epName}
                    onChange={(e) => setEpName(e.target.value)}
                    placeholder={addMode === 'single' ? 'e.g. workstation-dev-01 or macbook-pro' : 'e.g. Home Lab Servers'}
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                    Tags (optional, comma-separated)
                  </label>
                  <input
                    type="text"
                    value={epTags}
                    onChange={(e) => setEpTags(e.target.value)}
                    placeholder="e.g. servers, linux, workstation"
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50"
                  />
                  <p className="text-[11px] text-slate-400 dark:text-neutral-500 mt-1">
                    Certificates with no target tags automatically trust on all endpoints.
                  </p>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                      Token Validity (hours)
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={720}
                      value={ttlHours}
                      onChange={(e) => setTtlHours(Number(e.target.value))}
                      className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none"
                    />
                  </div>
                  {addMode === 'reusable' && (
                    <div>
                      <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                        Max Uses (0 = unlimited)
                      </label>
                      <input
                        type="number"
                        min={0}
                        max={1000}
                        value={maxUses}
                        onChange={(e) => setMaxUses(Number(e.target.value))}
                        className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none"
                      />
                    </div>
                  )}
                </div>

                <div className="flex justify-end gap-2.5 pt-2">
                  <button
                    type="button"
                    onClick={resetAddModal}
                    className="px-4 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-sm text-slate-600 dark:text-neutral-300 hover:bg-slate-50 dark:hover:bg-neutral-800 cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-sm font-medium cursor-pointer"
                  >
                    {submitting ? 'Generating...' : 'Generate Install Command'}
                  </button>
                </div>
              </form>
            ) : (
              <div className="p-6 space-y-5 overflow-y-auto">
                <div className="rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 p-3.5 text-xs text-emerald-800 dark:text-emerald-200 flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0" />
                  <div>
                    <p className="font-medium">Enrollment token ready (shown once).</p>
                    <p className="mt-0.5 text-emerald-700 dark:text-emerald-300/90">
                      {cmdTab === 'android'
                        ? 'Install the Truster Android APK and scan the QR code (or open the truster:// link) to pin the server TLS fingerprint and Ed25519 manifest key.'
                        : 'Run the command below on the target machine. It downloads the agent from your server, pins the server TLS fingerprint & Ed25519 manifest key, syncs certificates immediately, and installs a background service.'}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {([
                    ['unix', 'Linux / macOS'],
                    ['windows', 'Windows (Admin PowerShell)'],
                    ['android', 'Android'],
                    ['manual', 'Manual CLI'],
                  ] as const).map(([key, label]) => (
                    <button
                      key={key}
                      onClick={() => setCmdTab(key)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer transition ${
                        cmdTab === key
                          ? 'bg-slate-900 dark:bg-neutral-100 text-white dark:text-neutral-950'
                          : 'bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 hover:bg-slate-200 dark:hover:bg-neutral-700'
                      }`}
                    >
                      {key === 'android' && <Smartphone className="w-3.5 h-3.5" />}
                      {label}
                    </button>
                  ))}
                </div>

                {cmdTab === 'android' ? (
                  <div className="space-y-4">
                    <div className="flex flex-col sm:flex-row gap-4 items-center sm:items-start p-4 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/80 dark:border-neutral-700/70">
                      <div className="shrink-0 bg-white p-2.5 rounded-xl border border-slate-200 shadow-2xs">
                        {androidQrDataUrl ? (
                          <img
                            src={androidQrDataUrl}
                            alt="Android enrollment QR code"
                            className="w-44 h-44 block"
                          />
                        ) : (
                          <div className="w-44 h-44 flex items-center justify-center text-slate-400">
                            <QrCode className="w-10 h-10" />
                          </div>
                        )}
                      </div>
                      <div className="flex-1 min-w-0 space-y-3 text-xs">
                        <div>
                          <div className="font-semibold text-slate-800 dark:text-neutral-100">
                            1. Install the Truster Android App
                          </div>
                          <p className="text-slate-500 dark:text-neutral-400 mt-0.5">
                            Download the APK directly from this server on your Android device (Android 8.0+).
                          </p>
                          <div className="flex flex-wrap items-center gap-2 mt-2">
                            <a
                              href={enrollResult.commands.android_apk_url || '/downloads/truster-android.apk'}
                              download="truster-android.apk"
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 font-medium transition"
                            >
                              <Download className="w-3.5 h-3.5" />
                              Download truster-android.apk
                            </a>
                            <button
                              type="button"
                              onClick={() =>
                                copyText(
                                  'apk',
                                  enrollResult.commands.android_apk_url ||
                                    `${window.location.origin}/downloads/truster-android.apk`
                                )
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 hover:bg-slate-50 dark:hover:bg-neutral-700 cursor-pointer"
                            >
                              {copiedKey === 'apk' ? (
                                <Check className="w-3.5 h-3.5 text-emerald-500" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              Copy APK URL
                            </button>
                          </div>
                        </div>

                        <div>
                          <div className="font-semibold text-slate-800 dark:text-neutral-100">
                            2. Scan QR Code or Open Link
                          </div>
                          <p className="text-slate-500 dark:text-neutral-400 mt-0.5">
                            Open Truster on Android and tap <strong>Scan QR Code</strong>, or paste the enrollment link below.
                          </p>
                        </div>

                        <div className="p-2.5 rounded-lg bg-white dark:bg-neutral-900 border border-slate-200/80 dark:border-neutral-700/80 text-[11px] text-slate-500 dark:text-neutral-400 space-y-1">
                          <div>
                            <strong className="text-slate-700 dark:text-neutral-200">Adaptive trust modes:</strong>{' '}
                            Works out-of-the-box on standard unrooted phones (guided CA install + live{' '}
                            <code className="font-mono">AndroidCAStore</code> verification), or silently automates installs on{' '}
                            <strong>Device Owner (MDM)</strong> and <strong>Rooted / Magisk</strong> devices.
                          </div>
                          <div className="font-mono text-[10px] text-slate-400 dark:text-neutral-500 break-all">
                            MDM setup: adb shell dpm set-device-owner com.truster.android/.dpc.TrusterDeviceAdminReceiver
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="relative">
                      <pre className="p-3.5 pr-12 rounded-xl bg-neutral-900 dark:bg-neutral-950 border border-neutral-800 text-slate-100 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                        {enrollResult.commands.android || ''}
                      </pre>
                      <button
                        onClick={() => copyText('cmd', enrollResult.commands.android || '')}
                        className="absolute top-2.5 right-2.5 p-2 rounded-lg bg-neutral-800 hover:bg-neutral-700 text-neutral-200 cursor-pointer"
                        title="Copy Android enrollment URI"
                      >
                        {copiedKey === 'cmd' ? (
                          <Check className="w-4 h-4 text-emerald-400" />
                        ) : (
                          <Copy className="w-4 h-4" />
                        )}
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="relative">
                    <pre className="p-4 pr-12 rounded-xl bg-neutral-900 dark:bg-neutral-950 border border-neutral-800 text-slate-100 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                      {enrollResult.commands[cmdTab]}
                    </pre>
                    <button
                      onClick={() => copyText('cmd', enrollResult.commands[cmdTab] || '')}
                      className="absolute top-3 right-3 p-2 rounded-lg bg-neutral-800 hover:bg-neutral-700 text-neutral-200 cursor-pointer"
                      title="Copy command"
                    >
                      {copiedKey === 'cmd' ? (
                        <Check className="w-4 h-4 text-emerald-400" />
                      ) : (
                        <Copy className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                )}

                <div className="flex items-center justify-between pt-2">
                  <button
                    onClick={() => copyText('tok', enrollResult.rawToken)}
                    className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-500 dark:text-neutral-400 hover:text-slate-800 dark:hover:text-neutral-200 cursor-pointer"
                  >
                    {copiedKey === 'tok' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                    Copy raw token only
                  </button>
                  <button
                    onClick={resetAddModal}
                    className="px-4 py-2 rounded-xl bg-slate-900 dark:bg-neutral-100 hover:bg-slate-800 dark:hover:bg-white text-white dark:text-neutral-900 text-sm font-medium cursor-pointer"
                  >
                    Done
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Endpoint Inspector Drawer */}
      {liveSelected && (
        <div
          className="fixed inset-0 z-50 bg-black/45 dark:bg-black/70 backdrop-blur-xs flex justify-end"
          onClick={() => setSelected(null)}
        >
          <div
            className="bg-white dark:bg-neutral-900 w-full max-w-lg h-full shadow-2xl border-l border-slate-200 dark:border-neutral-800 flex flex-col overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
                  {liveSelected.name}
                </h3>
                <p className="text-xs font-mono text-slate-400 dark:text-neutral-500">
                  {liveSelected.id}
                </p>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-neutral-200 hover:bg-slate-100 dark:hover:bg-neutral-800 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-6">
              <div className="flex items-center justify-between">
                <StatusPill status={liveSelected.status} />
                <span className="text-xs text-slate-500 dark:text-neutral-400 inline-flex items-center gap-1">
                  <Clock className="w-3.5 h-3.5" />
                  Last seen {formatRelativeTime(liveSelected.last_seen_at)}
                </span>
              </div>

              {liveSelected.last_error && (
                <div className="rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 p-3.5 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" />
                  <span className="break-all">{liveSelected.last_error}</span>
                </div>
              )}

              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
                  <div className="text-slate-400">Hostname</div>
                  <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
                    {liveSelected.hostname || '—'}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
                  <div className="text-slate-400">IP Address</div>
                  <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
                    {liveSelected.ip_address || '—'}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
                  <div className="text-slate-400">Platform</div>
                  <div className="font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
                    {liveSelected.distro || liveSelected.os || '—'}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
                  <div className="text-slate-400">Agent / Manifest</div>
                  <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
                    {liveSelected.agent_version ? `v${liveSelected.agent_version}` : '—'} · rev v{liveSelected.manifest_version}
                  </div>
                </div>
              </div>

              {/* Tags editor */}
              <div className="space-y-2">
                <label className="text-xs font-semibold text-slate-700 dark:text-neutral-200 inline-flex items-center gap-1.5">
                  <Tag className="w-3.5 h-3.5 text-slate-400" />
                  Endpoint Tags
                </label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={editTags}
                    onChange={(e) => setEditTags(e.target.value)}
                    placeholder="servers, linux, office"
                    className="flex-1 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3 py-2 text-xs text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none"
                  />
                  <button
                    onClick={handleSaveTags}
                    disabled={savingTags}
                    className="px-3.5 py-2 rounded-xl bg-slate-900 dark:bg-neutral-100 hover:bg-slate-800 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                  >
                    {savingTags ? 'Saving...' : 'Save'}
                  </button>
                </div>
              </div>

              {/* Per-certificate breakdown */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-semibold text-slate-700 dark:text-neutral-300 uppercase tracking-wider">
                    Certificate Compliance ({liveSelected.installed_count}/{liveSelected.expected_count})
                  </h4>
                </div>
                {liveSelected.cert_statuses.length === 0 ? (
                  <p className="text-xs text-slate-400 dark:text-neutral-500 p-4 rounded-xl bg-slate-50 dark:bg-neutral-800/50 text-center">
                    No certificate sync report received yet.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-100 dark:divide-neutral-800 rounded-xl border border-slate-200/80 dark:border-neutral-800 overflow-hidden">
                    {liveSelected.cert_statuses.map((cs) => (
                      <div key={cs.sha256} className="px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs">
                        <div className="min-w-0">
                          <div className="font-medium text-slate-800 dark:text-neutral-200 truncate">
                            {cs.name}
                          </div>
                          <div className="font-mono text-[11px] text-slate-400 dark:text-neutral-500">
                            {shortFP(cs.sha256)}
                          </div>
                          {cs.error && <div className="text-rose-600 dark:text-rose-400 mt-0.5">{cs.error}</div>}
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded-full font-medium shrink-0 ${
                            cs.state === 'installed'
                              ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : cs.state === 'error'
                                ? 'bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300'
                                : 'bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300'
                          }`}
                        >
                          {cs.state}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="px-6 py-4 border-t border-slate-100 dark:border-neutral-800 flex justify-between items-center bg-slate-50/50 dark:bg-neutral-900/80">
              <button
                onClick={() => handleDeleteEndpoint(liveSelected)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-600 dark:text-rose-400 hover:text-rose-800 dark:hover:text-rose-300 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Remove &amp; Revoke Agent
              </button>
              <button
                onClick={() => setSelected(null)}
                className="px-3.5 py-1.5 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 text-xs font-medium text-slate-700 dark:text-neutral-200 hover:bg-slate-50 dark:hover:bg-neutral-700 cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
