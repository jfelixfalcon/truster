import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Globe,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Pencil,
  Save,
  AlertCircle,
  CheckCircle2,
  FileCode2,
  SlidersHorizontal,
  List,
  X,
  Copy,
  Check,
  Terminal,
  AlertTriangle,
  Settings,
  ArrowRight,
  RotateCcw,
} from 'lucide-react';
import { api, formatRelativeTime } from '../api';
import type {
  DNSConfig,
  DNSLookupResponse,
  DNSRecord,
  DNSRecordInput,
  DNSStatus,
  DNSZoneDetail,
  DNSZoneSummary,
} from '../types';

interface DNSViewProps {
  zones: DNSZoneSummary[];
  status: DNSStatus | null;
  onRefresh: () => void;
  onOpenSettings: () => void;
}

type ZoneSubTab = 'records' | 'soa' | 'raw';

const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'PTR', 'SRV', 'CAA'] as const;

const TYPE_BADGE: Record<string, string> = {
  A: 'bg-indigo-50 dark:bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-200 dark:border-indigo-500/30',
  AAAA: 'bg-violet-50 dark:bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-200 dark:border-violet-500/30',
  CNAME: 'bg-sky-50 dark:bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-200 dark:border-sky-500/30',
  TXT: 'bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-500/30',
  MX: 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30',
  NS: 'bg-teal-50 dark:bg-teal-500/15 text-teal-700 dark:text-teal-300 border-teal-200 dark:border-teal-500/30',
  PTR: 'bg-cyan-50 dark:bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-200 dark:border-cyan-500/30',
  SRV: 'bg-fuchsia-50 dark:bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300 border-fuchsia-200 dark:border-fuchsia-500/30',
  CAA: 'bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-500/30',
};

const inputCls =
  'w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50';

export function DNSView({ zones, status, onRefresh, onOpenSettings }: DNSViewProps) {
  const [dnsConfig, setDnsConfig] = useState<DNSConfig | null>(null);
  const [selectedZoneName, setSelectedZoneName] = useState<string>('');
  const [zoneDetail, setZoneDetail] = useState<DNSZoneDetail | null>(null);
  const [loadingZone, setLoadingZone] = useState(false);
  const [zoneErr, setZoneErr] = useState('');
  const [subTab, setSubTab] = useState<ZoneSubTab>('records');

  const [zoneFilter, setZoneFilter] = useState('');
  const [recordFilter, setRecordFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('ALL');

  const [toast, setToast] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [reloadingAll, setReloadingAll] = useState(false);
  const [reloadingZone, setReloadingZone] = useState(false);
  const [copiedKey, setCopiedKey] = useState('');
  const [showDiag, setShowDiag] = useState(false);

  // Modals
  const [showCreateZone, setShowCreateZone] = useState(false);
  const [recordModal, setRecordModal] = useState<{ mode: 'add' | 'edit'; record?: DNSRecord } | null>(null);
  const [zoneToDelete, setZoneToDelete] = useState<DNSZoneSummary | null>(null);
  const [deleteZoneFile, setDeleteZoneFile] = useState(false);
  const [deletingZone, setDeletingZone] = useState(false);
  const [lookupModal, setLookupModal] = useState<{ name: string; type: string } | null>(null);

  // SOA editor state
  const [soaTTL, setSoaTTL] = useState(3600);
  const [soaNS, setSoaNS] = useState('');
  const [soaEmail, setSoaEmail] = useState('');
  const [soaRefresh, setSoaRefresh] = useState(3600);
  const [soaRetry, setSoaRetry] = useState(900);
  const [soaExpire, setSoaExpire] = useState(1209600);
  const [soaMinimum, setSoaMinimum] = useState(300);
  const [savingSOA, setSavingSOA] = useState(false);

  // Raw editor state
  const [rawDraft, setRawDraft] = useState('');
  const [autoBumpSerial, setAutoBumpSerial] = useState(true);
  const [savingRaw, setSavingRaw] = useState(false);
  const [rawErr, setRawErr] = useState('');

  const showToast = useCallback((kind: 'ok' | 'err', text: string) => {
    setToast({ kind, text });
    setTimeout(() => {
      setToast((cur) => (cur?.text === text ? null : cur));
    }, 5000);
  }, []);

  useEffect(() => {
    api.getDNSConfig().then(setDnsConfig).catch(() => {});
  }, []);

  // Select first zone automatically when zones list arrives.
  useEffect(() => {
    if (zones.length === 0) {
      setSelectedZoneName('');
      setZoneDetail(null);
      return;
    }
    if (!selectedZoneName || !zones.some((z) => z.name === selectedZoneName)) {
      setSelectedZoneName(zones[0].name);
    }
  }, [zones, selectedZoneName]);

  const syncZoneEditors = useCallback((detail: DNSZoneDetail) => {
    setZoneDetail(detail);
    setSoaTTL(detail.default_ttl || 3600);
    setSoaNS(detail.soa?.primary_ns ?? '');
    setSoaEmail(detail.soa?.admin_email ?? '');
    setSoaRefresh(detail.soa?.refresh ?? 3600);
    setSoaRetry(detail.soa?.retry ?? 900);
    setSoaExpire(detail.soa?.expire ?? 1209600);
    setSoaMinimum(detail.soa?.minimum ?? 300);
    setRawDraft(detail.raw_content || '');
    setRawErr('');
  }, []);

  const loadZoneDetail = useCallback(
    async (name: string) => {
      if (!name) return;
      setLoadingZone(true);
      setZoneErr('');
      try {
        const detail = await api.getDNSZone(name);
        syncZoneEditors(detail);
      } catch (err) {
        setZoneErr(err instanceof Error ? err.message : 'Failed to load zone');
        setZoneDetail(null);
      } finally {
        setLoadingZone(false);
      }
    },
    [syncZoneEditors]
  );

  useEffect(() => {
    if (selectedZoneName) {
      loadZoneDetail(selectedZoneName);
    }
  }, [selectedZoneName, loadZoneDetail]);

  const filteredZones = useMemo(() => {
    const q = zoneFilter.trim().toLowerCase();
    if (!q) return zones;
    return zones.filter(
      (z) => z.name.toLowerCase().includes(q) || z.file.toLowerCase().includes(q)
    );
  }, [zones, zoneFilter]);

  const filteredRecords = useMemo(() => {
    if (!zoneDetail) return [];
    const q = recordFilter.trim().toLowerCase();
    return zoneDetail.records.filter((r) => {
      if (typeFilter !== 'ALL' && r.type !== typeFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.type.toLowerCase().includes(q) ||
        r.value.toLowerCase().includes(q) ||
        (r.comment ?? '').toLowerCase().includes(q)
      );
    });
  }, [zoneDetail, recordFilter, typeFilter]);

  const presentTypes = useMemo(() => {
    if (!zoneDetail) return [];
    const set = new Set<string>();
    for (const r of zoneDetail.records) set.add(r.type);
    return Array.from(set).sort();
  }, [zoneDetail]);

  function copyText(key: string, val: string) {
    navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1600);
  }

  async function handleReloadAll() {
    setReloadingAll(true);
    try {
      const res = await api.reloadDNS();
      showToast('ok', res.output || 'BIND9 configuration and zones reloaded.');
      onRefresh();
      if (selectedZoneName) loadZoneDetail(selectedZoneName);
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : 'BIND9 reload failed');
    } finally {
      setReloadingAll(false);
    }
  }

  async function handleReloadZone() {
    if (!zoneDetail) return;
    setReloadingZone(true);
    try {
      const res = await api.reloadDNSZone(zoneDetail.name);
      showToast('ok', res.output || `Zone ${zoneDetail.name} reloaded.`);
      loadZoneDetail(zoneDetail.name);
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : 'Zone reload failed');
    } finally {
      setReloadingZone(false);
    }
  }

  async function handleDeleteRecord(rec: DNSRecord) {
    if (!zoneDetail) return;
    const summary = `${rec.name} ${rec.type} ${formatRecordData(rec)}`;
    if (!confirm(`Delete DNS record?\n\n${summary}\n\nBIND9 will increment the SOA serial and reload ${zoneDetail.name}.`)) {
      return;
    }
    try {
      const res = await api.deleteDNSRecord(zoneDetail.name, rec.id);
      syncZoneEditors(res.zone);
      onRefresh();
      showToast('ok', `Deleted ${rec.name} (${rec.type}) and reloaded ${zoneDetail.name}.`);
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : 'Failed to delete record');
    }
  }

  async function handleSaveSOA(e: React.FormEvent) {
    e.preventDefault();
    if (!zoneDetail) return;
    setSavingSOA(true);
    try {
      const updated = await api.updateDNSZone(zoneDetail.name, {
        default_ttl: soaTTL,
        soa: {
          primary_ns: soaNS.trim(),
          admin_email: soaEmail.trim(),
          refresh: soaRefresh,
          retry: soaRetry,
          expire: soaExpire,
          minimum: soaMinimum,
        },
      });
      syncZoneEditors(updated);
      onRefresh();
      showToast('ok', `SOA & TTL updated for ${zoneDetail.name} (Serial ${updated.soa?.serial ?? ''}).`);
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : 'Failed to update SOA');
    } finally {
      setSavingSOA(false);
    }
  }

  async function handleSaveRaw() {
    if (!zoneDetail) return;
    setSavingRaw(true);
    setRawErr('');
    try {
      const updated = await api.saveRawDNSZone(zoneDetail.name, rawDraft, autoBumpSerial);
      syncZoneEditors(updated);
      onRefresh();
      showToast('ok', `Zone file validated, saved, and reloaded (${zoneDetail.name}).`);
    } catch (err) {
      setRawErr(err instanceof Error ? err.message : 'Failed to save zone file');
    } finally {
      setSavingRaw(false);
    }
  }

  async function handleDeleteZone() {
    if (!zoneToDelete) return;
    setDeletingZone(true);
    try {
      const deletedName = zoneToDelete.name;
      await api.deleteDNSZone(deletedName, deleteZoneFile);
      setZoneToDelete(null);
      setDeleteZoneFile(false);
      if (selectedZoneName === deletedName) {
        setSelectedZoneName('');
        setZoneDetail(null);
      }
      onRefresh();
      showToast('ok', `Zone ${deletedName} removed from BIND9.`);
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : 'Failed to delete zone');
    } finally {
      setDeletingZone(false);
    }
  }

  function fqdnForRecord(zoneName: string, recName: string): string {
    if (recName === '@') return zoneName;
    if (recName.endsWith('.')) return recName.slice(0, -1);
    return `${recName}.${zoneName}`;
  }

  const rawDirty = zoneDetail ? rawDraft !== zoneDetail.raw_content : false;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
              DNS Zones &amp; Records
            </h2>
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-mono bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 border border-slate-200/80 dark:border-neutral-700">
              BIND9 @ {status?.server_host || dnsConfig?.server_host || '192.168.50.162'}
            </span>
            {status && (
              <button
                type="button"
                onClick={() => setShowDiag((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border cursor-pointer transition ${
                  status.bind_healthy && status.warnings.length === 0
                    ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30'
                    : 'bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-500/30'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    status.bind_healthy && status.warnings.length === 0 ? 'bg-emerald-500' : 'bg-amber-500'
                  }`}
                />
                {status.bind_healthy && status.warnings.length === 0
                  ? 'BIND9 Healthy'
                  : `${status.warnings.length || 1} Diagnostic${status.warnings.length === 1 ? '' : 's'}`}
              </button>
            )}
          </div>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Manage local BIND9 primary zones and resource records with automatic{' '}
            <code className="font-mono text-xs">named-checkzone</code> validation, SOA serial increments, and{' '}
            <code className="font-mono text-xs">rndc</code> reloads.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() =>
              setLookupModal({
                name: zoneDetail ? zoneDetail.name : 'truster.emicolabs.com',
                type: 'A',
              })
            }
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-xs font-medium transition cursor-pointer"
          >
            <Terminal className="w-3.5 h-3.5" />
            Live Lookup
          </button>
          <button
            type="button"
            onClick={handleReloadAll}
            disabled={reloadingAll}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 disabled:opacity-60 text-slate-700 dark:text-neutral-200 text-xs font-medium transition cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${reloadingAll ? 'animate-spin' : ''}`} />
            {reloadingAll ? 'Reloading...' : 'Reload BIND9'}
          </button>
          <button
            type="button"
            onClick={onOpenSettings}
            title="Configure BIND9 paths and defaults"
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-900 hover:bg-slate-50 dark:hover:bg-neutral-800 text-slate-700 dark:text-neutral-200 text-xs font-medium transition cursor-pointer"
          >
            <Settings className="w-3.5 h-3.5" />
            Config
          </button>
          <button
            type="button"
            onClick={() => setShowCreateZone(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium shadow-2xs transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            New Zone
          </button>
        </div>
      </div>

      {/* Toast Notification */}
      {toast && (
        <div
          className={`flex items-center justify-between gap-3 px-4 py-3 rounded-xl border text-xs ${
            toast.kind === 'ok'
              ? 'bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
              : 'bg-rose-50 dark:bg-rose-500/10 border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            {toast.kind === 'ok' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <AlertCircle className="w-4 h-4 shrink-0" />
            )}
            <span className="break-words">{toast.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setToast(null)}
            className="p-1 opacity-70 hover:opacity-100 cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Diagnostics Banner */}
      {status && (showDiag || (status.warnings.length > 0 && zones.length === 0)) && (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-amber-200/80 dark:border-amber-500/30 p-5 shadow-2xs space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                BIND9 Host Diagnostics ({status.server_host})
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setShowDiag(false)}
              className="text-xs text-slate-400 hover:text-slate-600 dark:hover:text-neutral-200 cursor-pointer"
            >
              Hide
            </button>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
            <DiagPill label="named.conf" ok={status.named_conf_exists && status.named_conf_writable} detail={status.named_conf_path} />
            <DiagPill label="Zones Dir" ok={status.zones_dir_exists && status.zones_dir_writable} detail={status.zones_dir} />
            <DiagPill label="named-checkzone" ok={status.checkzone_available} />
            <DiagPill label="named-checkconf" ok={status.checkconf_available} />
            <DiagPill label="rndc" ok={status.bind_healthy} />
          </div>
          {status.warnings.length > 0 && (
            <ul className="space-y-1 text-xs text-amber-800 dark:text-amber-300 list-disc pl-5">
              {status.warnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
          )}
          <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/70 border border-slate-200/70 dark:border-neutral-700/70 flex items-center justify-between gap-3 text-xs">
            <div className="min-w-0">
              <div className="text-slate-600 dark:text-neutral-300 font-medium">
                Grant BIND9 permissions on {status.server_host}:
              </div>
              <code className="font-mono text-[11px] text-slate-500 dark:text-neutral-400 block mt-0.5 truncate">
                sudo bash /usr/local/share/truster/setup-bind-permissions.sh
              </code>
            </div>
            <button
              type="button"
              onClick={() =>
                copyText('setup-cmd', 'sudo bash /usr/local/share/truster/setup-bind-permissions.sh')
              }
              className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-neutral-800 border border-slate-200 dark:border-neutral-700 text-slate-600 dark:text-neutral-300 hover:text-slate-900 dark:hover:text-white shrink-0 inline-flex items-center gap-1 cursor-pointer"
            >
              {copiedKey === 'setup-cmd' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
              Copy
            </button>
          </div>
        </div>
      )}

      {/* Main Master-Detail Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left Sidebar: Zones List */}
        <div className="lg:col-span-4 xl:col-span-3 bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
          <div className="p-3.5 border-b border-slate-100 dark:border-neutral-800 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                Zones ({zones.length})
              </span>
              <button
                type="button"
                onClick={onRefresh}
                title="Refresh zone list"
                className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-neutral-200 cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={zoneFilter}
                onChange={(e) => setZoneFilter(e.target.value)}
                placeholder="Filter zones..."
                className="w-full pl-8 pr-3 py-1.5 rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/70 dark:bg-neutral-800/70 text-xs text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>

          {filteredZones.length === 0 ? (
            <div className="p-8 text-center space-y-2">
              <Globe className="w-7 h-7 text-slate-300 dark:text-neutral-600 mx-auto" />
              <p className="text-xs font-medium text-slate-600 dark:text-neutral-300">
                {zones.length === 0 ? 'No BIND9 zones found' : 'No matching zones'}
              </p>
              <p className="text-[11px] text-slate-400 dark:text-neutral-500">
                {zones.length === 0
                  ? 'Create your first zone or check named.conf.local in Config.'
                  : 'Try another search query.'}
              </p>
              {zones.length === 0 && (
                <button
                  type="button"
                  onClick={() => setShowCreateZone(true)}
                  className="mt-2 inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Create Zone
                </button>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-neutral-800/80 max-h-[640px] overflow-y-auto">
              {filteredZones.map((z) => {
                const active = z.name === selectedZoneName;
                return (
                  <div
                    key={z.name}
                    className={`group flex items-stretch transition ${
                      active
                        ? 'bg-indigo-50/80 dark:bg-neutral-800 border-l-2 border-indigo-600 dark:border-neutral-200'
                        : 'hover:bg-slate-50/80 dark:hover:bg-neutral-800/50 border-l-2 border-transparent'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedZoneName(z.name);
                        setSubTab('records');
                        setTypeFilter('ALL');
                        setRecordFilter('');
                      }}
                      className="flex-1 min-w-0 text-left pl-4 pr-2 py-3 cursor-pointer"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium text-slate-900 dark:text-neutral-100 truncate font-mono">
                          {z.name}
                        </span>
                        <span className="px-1.5 py-0.5 rounded-md text-[10px] font-mono bg-slate-100 dark:bg-neutral-700/80 text-slate-600 dark:text-neutral-300 shrink-0">
                          {z.record_count}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 mt-1.5 flex-wrap">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase tracking-wide ${
                            z.managed
                              ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : 'bg-slate-100 dark:bg-neutral-800 text-slate-500 dark:text-neutral-400'
                          }`}
                        >
                          {z.type}
                        </span>
                        {z.reverse && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase tracking-wide bg-cyan-50 dark:bg-cyan-500/15 text-cyan-700 dark:text-cyan-300">
                            PTR
                          </span>
                        )}
                        {z.parse_error && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase tracking-wide bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300">
                            Error
                          </span>
                        )}
                        {z.soa && (
                          <span className="text-[10px] font-mono text-slate-400 dark:text-neutral-500 ml-auto">
                            #{z.soa.serial}
                          </span>
                        )}
                      </div>
                    </button>
                    <div className="flex items-center pr-2">
                      <button
                        type="button"
                        title={`Delete zone ${z.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setDeleteZoneFile(false);
                          setZoneToDelete(z);
                        }}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 opacity-70 sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100 transition cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Panel: Zone Detail */}
        <div className="lg:col-span-8 xl:col-span-9 space-y-4 min-w-0">
          {!selectedZoneName ? (
            <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-12 text-center shadow-2xs">
              <Globe className="w-10 h-10 text-slate-300 dark:text-neutral-600 mx-auto mb-3" />
              <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
                Select a DNS zone or create a new one
              </p>
              <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1 max-w-md mx-auto">
                Zones configured in <code className="font-mono">{status?.named_conf_path || '/etc/bind/named.conf.local'}</code> appear on the left for instant record editing, SOA updates, and raw zone management.
              </p>
            </div>
          ) : loadingZone && !zoneDetail ? (
            <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-12 text-center text-xs text-slate-400">
              Loading zone {selectedZoneName}...
            </div>
          ) : zoneErr ? (
            <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-rose-200 dark:border-rose-500/30 p-6 flex items-center gap-3 text-rose-700 dark:text-rose-300 text-sm">
              <AlertCircle className="w-5 h-5 shrink-0" />
              <span>{zoneErr}</span>
            </div>
          ) : zoneDetail ? (
            <>
              {/* Zone Header Card */}
              <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h3 className="text-lg font-semibold font-mono text-slate-900 dark:text-neutral-100 truncate">
                        {zoneDetail.name}
                      </h3>
                      <span className="px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-200">
                        {zoneDetail.type}
                      </span>
                      {zoneDetail.reverse && (
                        <span className="px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider bg-cyan-50 dark:bg-cyan-500/15 text-cyan-700 dark:text-cyan-300">
                          Reverse Zone
                        </span>
                      )}
                      {!zoneDetail.managed && (
                        <span className="px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider bg-slate-100 dark:bg-neutral-800 text-slate-500 dark:text-neutral-400">
                          Read-only
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-1.5 text-xs text-slate-500 dark:text-neutral-400">
                      <span className="font-mono truncate" title={zoneDetail.file}>
                        {zoneDetail.file || 'No file path declared'}
                      </span>
                      {zoneDetail.soa && (
                        <span className="font-mono">Serial: {zoneDetail.soa.serial}</span>
                      )}
                      <span>Default TTL: {zoneDetail.default_ttl}s</span>
                      {zoneDetail.modified_at && (
                        <span>Updated {formatRelativeTime(zoneDetail.modified_at)}</span>
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={handleReloadZone}
                      disabled={reloadingZone}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 hover:bg-slate-50 dark:hover:bg-neutral-700/70 text-slate-700 dark:text-neutral-200 text-xs font-medium cursor-pointer"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${reloadingZone ? 'animate-spin' : ''}`} />
                      Reload Zone
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setDeleteZoneFile(false);
                        setZoneToDelete(zoneDetail);
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-rose-200 dark:border-rose-500/30 bg-white dark:bg-neutral-900 hover:bg-rose-50 dark:hover:bg-rose-500/10 text-rose-600 dark:text-rose-400 text-xs font-medium cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Delete Zone
                    </button>
                    {zoneDetail.managed && (
                      <button
                        type="button"
                        onClick={() => setRecordModal({ mode: 'add' })}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        Add Record
                      </button>
                    )}
                  </div>
                </div>

                {zoneDetail.parse_error && (
                  <div className="flex items-start gap-2 p-3 rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 text-amber-800 dark:text-amber-300 text-xs">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>
                      Zone parse warning: {zoneDetail.parse_error}. You can inspect or fix it in the{' '}
                      <button
                        type="button"
                        onClick={() => setSubTab('raw')}
                        className="underline font-medium cursor-pointer"
                      >
                        Raw Zone File
                      </button>{' '}
                      tab.
                    </span>
                  </div>
                )}

                {/* Sub-tabs */}
                <div className="flex items-center gap-1 border-t border-slate-100 dark:border-neutral-800 pt-3">
                  <button
                    type="button"
                    onClick={() => setSubTab('records')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                      subTab === 'records'
                        ? 'bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-100'
                        : 'text-slate-500 dark:text-neutral-400 hover:text-slate-800 dark:hover:text-neutral-200'
                    }`}
                  >
                    <List className="w-3.5 h-3.5" />
                    Records ({zoneDetail.records.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setSubTab('soa')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                      subTab === 'soa'
                        ? 'bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-100'
                        : 'text-slate-500 dark:text-neutral-400 hover:text-slate-800 dark:hover:text-neutral-200'
                    }`}
                  >
                    <SlidersHorizontal className="w-3.5 h-3.5" />
                    SOA &amp; Zone Settings
                  </button>
                  <button
                    type="button"
                    onClick={() => setSubTab('raw')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                      subTab === 'raw'
                        ? 'bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-100'
                        : 'text-slate-500 dark:text-neutral-400 hover:text-slate-800 dark:hover:text-neutral-200'
                    }`}
                  >
                    <FileCode2 className="w-3.5 h-3.5" />
                    Raw Zone File
                    {rawDirty && <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />}
                  </button>
                </div>
              </div>

              {/* Sub-tab 1: Structured Records Table */}
              {subTab === 'records' && (
                <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-2xs overflow-hidden">
                  <div className="p-4 border-b border-slate-100 dark:border-neutral-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setTypeFilter('ALL')}
                        className={`px-2.5 py-1 rounded-lg text-xs font-medium transition cursor-pointer ${
                          typeFilter === 'ALL'
                            ? 'bg-slate-900 dark:bg-neutral-100 text-white dark:text-neutral-950'
                            : 'bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 hover:bg-slate-200/70 dark:hover:bg-neutral-700'
                        }`}
                      >
                        All ({zoneDetail.records.length})
                      </button>
                      {presentTypes.map((t) => (
                        <button
                          key={t}
                          type="button"
                          onClick={() => setTypeFilter(t)}
                          className={`px-2.5 py-1 rounded-lg text-xs font-mono font-medium transition cursor-pointer ${
                            typeFilter === t
                              ? 'bg-slate-900 dark:bg-neutral-100 text-white dark:text-neutral-950'
                              : 'bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 hover:bg-slate-200/70 dark:hover:bg-neutral-700'
                          }`}
                        >
                          {t}
                        </button>
                      ))}
                    </div>
                    <div className="relative w-full sm:w-64">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={recordFilter}
                        onChange={(e) => setRecordFilter(e.target.value)}
                        placeholder="Search host, IP, value..."
                        className="w-full pl-8 pr-3 py-1.5 rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/70 dark:bg-neutral-800/70 text-xs text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:border-indigo-500 focus:outline-none"
                      />
                    </div>
                  </div>

                  {filteredRecords.length === 0 ? (
                    <div className="p-10 text-center space-y-2">
                      <p className="text-sm font-medium text-slate-600 dark:text-neutral-300">
                        {zoneDetail.records.length === 0
                          ? 'No DNS records in this zone yet'
                          : 'No records match your filter'}
                      </p>
                      {zoneDetail.managed && zoneDetail.records.length === 0 && (
                        <button
                          type="button"
                          onClick={() => setRecordModal({ mode: 'add' })}
                          className="mt-1 inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          Add First Record
                        </button>
                      )}
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-100 dark:border-neutral-800 text-[11px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                            <th className="py-3 px-4">Name</th>
                            <th className="py-3 px-3">Type</th>
                            <th className="py-3 px-3">TTL</th>
                            <th className="py-3 px-3">Value</th>
                            <th className="py-3 px-3">Comment</th>
                            <th className="py-3 px-4 text-right">Actions</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-neutral-800/80">
                          {filteredRecords.map((rec) => {
                            const formattedVal = formatRecordData(rec);
                            const fqdn = fqdnForRecord(zoneDetail.name, rec.name);
                            return (
                              <tr
                                key={rec.id}
                                className="hover:bg-slate-50/70 dark:hover:bg-neutral-800/40 transition"
                              >
                                <td className="py-3 px-4 align-top">
                                  <div className="font-mono font-semibold text-slate-900 dark:text-neutral-100">
                                    {rec.name}
                                  </div>
                                  <div className="text-[11px] text-slate-400 dark:text-neutral-500 font-mono truncate max-w-[200px]">
                                    {fqdn}
                                  </div>
                                </td>
                                <td className="py-3 px-3 align-top">
                                  <span
                                    className={`inline-block px-2 py-0.5 rounded-md font-mono font-semibold text-[11px] border ${
                                      TYPE_BADGE[rec.type] ??
                                      'bg-slate-100 dark:bg-neutral-800 text-slate-700 dark:text-neutral-300 border-slate-200 dark:border-neutral-700'
                                    }`}
                                  >
                                    {rec.type}
                                  </span>
                                </td>
                                <td className="py-3 px-3 align-top font-mono text-slate-500 dark:text-neutral-400 whitespace-nowrap">
                                  {rec.ttl > 0 ? `${rec.ttl}s` : `${zoneDetail.default_ttl}s`}
                                  {rec.ttl === 0 && (
                                    <span className="ml-1 text-[10px] text-slate-400 dark:text-neutral-500">
                                      (def)
                                    </span>
                                  )}
                                </td>
                                <td className="py-3 px-3 align-top">
                                  <div className="flex items-center gap-1.5 group">
                                    <span className="font-mono text-slate-800 dark:text-neutral-200 break-all max-w-sm">
                                      {formattedVal}
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => copyText(rec.id, formattedVal)}
                                      title="Copy value"
                                      className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-neutral-200 opacity-0 group-hover:opacity-100 transition cursor-pointer shrink-0"
                                    >
                                      {copiedKey === rec.id ? (
                                        <Check className="w-3 h-3 text-emerald-500" />
                                      ) : (
                                        <Copy className="w-3 h-3" />
                                      )}
                                    </button>
                                  </div>
                                </td>
                                <td className="py-3 px-3 align-top text-slate-500 dark:text-neutral-400 max-w-[180px] truncate" title={rec.comment}>
                                  {rec.comment || '—'}
                                </td>
                                <td className="py-3 px-4 align-top text-right whitespace-nowrap">
                                  <div className="inline-flex items-center gap-1">
                                    <button
                                      type="button"
                                      onClick={() =>
                                        setLookupModal({
                                          name: rec.type === 'PTR' ? rec.name : fqdn,
                                          type: rec.type,
                                        })
                                      }
                                      title={`Test lookup ${fqdn} (${rec.type})`}
                                      className="p-1.5 rounded-lg text-slate-400 hover:text-indigo-600 dark:hover:text-neutral-100 hover:bg-slate-100 dark:hover:bg-neutral-800 transition cursor-pointer"
                                    >
                                      <Terminal className="w-3.5 h-3.5" />
                                    </button>
                                    {zoneDetail.managed && (
                                      <>
                                        <button
                                          type="button"
                                          onClick={() => setRecordModal({ mode: 'edit', record: rec })}
                                          title="Edit record"
                                          className="p-1.5 rounded-lg text-slate-400 hover:text-indigo-600 dark:hover:text-neutral-100 hover:bg-slate-100 dark:hover:bg-neutral-800 transition cursor-pointer"
                                        >
                                          <Pencil className="w-3.5 h-3.5" />
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() => handleDeleteRecord(rec)}
                                          title="Delete record"
                                          className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/10 transition cursor-pointer"
                                        >
                                          <Trash2 className="w-3.5 h-3.5" />
                                        </button>
                                      </>
                                    )}
                                  </div>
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

              {/* Sub-tab 2: SOA & Zone Settings */}
              {subTab === 'soa' && (
                <div className="space-y-4">
                  <form
                    onSubmit={handleSaveSOA}
                    className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs space-y-4"
                  >
                    <div className="flex items-center justify-between">
                      <div>
                        <h4 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                          Start of Authority (SOA) &amp; Default TTL
                        </h4>
                        <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5">
                          Saving automatically increments the SOA serial ({zoneDetail.soa?.serial ?? '—'}) and reloads BIND9.
                        </p>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Primary Nameserver (MNAME)
                        </label>
                        <input
                          type="text"
                          required
                          disabled={!zoneDetail.managed}
                          value={soaNS}
                          onChange={(e) => setSoaNS(e.target.value)}
                          placeholder="ns1.emicolabs.com."
                          className={`${inputCls} font-mono`}
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Admin Email (RNAME)
                        </label>
                        <input
                          type="text"
                          required
                          disabled={!zoneDetail.managed}
                          value={soaEmail}
                          onChange={(e) => setSoaEmail(e.target.value)}
                          placeholder="hostmaster.emicolabs.com."
                          className={`${inputCls} font-mono`}
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Default $TTL (seconds)
                        </label>
                        <input
                          type="number"
                          min={30}
                          max={604800}
                          disabled={!zoneDetail.managed}
                          value={soaTTL}
                          onChange={(e) => setSoaTTL(Number(e.target.value))}
                          className={`${inputCls} font-mono`}
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Current SOA Serial
                        </label>
                        <input
                          type="text"
                          disabled
                          value={zoneDetail.soa?.serial ?? '—'}
                          className={`${inputCls} font-mono opacity-70`}
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Refresh (seconds)
                        </label>
                        <input
                          type="number"
                          min={60}
                          disabled={!zoneDetail.managed}
                          value={soaRefresh}
                          onChange={(e) => setSoaRefresh(Number(e.target.value))}
                          className={`${inputCls} font-mono`}
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Retry (seconds)
                        </label>
                        <input
                          type="number"
                          min={60}
                          disabled={!zoneDetail.managed}
                          value={soaRetry}
                          onChange={(e) => setSoaRetry(Number(e.target.value))}
                          className={`${inputCls} font-mono`}
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Expire (seconds)
                        </label>
                        <input
                          type="number"
                          min={300}
                          disabled={!zoneDetail.managed}
                          value={soaExpire}
                          onChange={(e) => setSoaExpire(Number(e.target.value))}
                          className={`${inputCls} font-mono`}
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                          Negative Cache TTL / Minimum (seconds)
                        </label>
                        <input
                          type="number"
                          min={30}
                          disabled={!zoneDetail.managed}
                          value={soaMinimum}
                          onChange={(e) => setSoaMinimum(Number(e.target.value))}
                          className={`${inputCls} font-mono`}
                        />
                      </div>
                    </div>

                    <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/70 dark:border-neutral-700/70 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                      <div>
                        <div className="text-slate-400 dark:text-neutral-500">Declared In</div>
                        <div className="font-mono text-slate-700 dark:text-neutral-200 mt-0.5 break-all">
                          {zoneDetail.config_file}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-400 dark:text-neutral-500">Zone File</div>
                        <div className="font-mono text-slate-700 dark:text-neutral-200 mt-0.5 break-all">
                          {zoneDetail.file || '—'}
                        </div>
                      </div>
                      {zoneDetail.config_options && (
                        <div className="sm:col-span-2">
                          <div className="text-slate-400 dark:text-neutral-500">BIND Zone Options</div>
                          <pre className="font-mono text-[11px] text-slate-700 dark:text-neutral-300 mt-1 whitespace-pre-wrap">
                            {zoneDetail.config_options}
                          </pre>
                        </div>
                      )}
                    </div>

                    {zoneDetail.managed && (
                      <div className="flex justify-end">
                        <button
                          type="submit"
                          disabled={savingSOA}
                          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                        >
                          <Save className="w-3.5 h-3.5" />
                          {savingSOA ? 'Saving & Reloading...' : 'Save SOA & Reload'}
                        </button>
                      </div>
                    )}
                  </form>

                  {/* Danger Zone */}
                  <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-rose-200/80 dark:border-rose-500/30 p-5 shadow-2xs flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                    <div>
                      <h4 className="text-sm font-semibold text-rose-700 dark:text-rose-300">
                        Remove Zone from BIND9
                      </h4>
                      <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5">
                        Removes the <code className="font-mono">zone &quot;{zoneDetail.name}&quot;</code> block from{' '}
                        <code className="font-mono">{zoneDetail.config_file}</code> and runs{' '}
                        <code className="font-mono">rndc reconfig</code>.
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setDeleteZoneFile(false);
                        setZoneToDelete(zoneDetail);
                      }}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-xs font-medium shrink-0 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Delete Zone
                    </button>
                  </div>
                </div>
              )}

              {/* Sub-tab 3: Raw Zone File Editor */}
              {subTab === 'raw' && (
                <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-5 shadow-2xs space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <h4 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                        Raw BIND9 Zone File
                      </h4>
                      <p className="text-xs text-slate-500 dark:text-neutral-400 font-mono mt-0.5">
                        {zoneDetail.file}
                      </p>
                    </div>
                    {zoneDetail.managed && (
                      <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-neutral-300 cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={autoBumpSerial}
                          onChange={(e) => setAutoBumpSerial(e.target.checked)}
                          className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                        />
                        Auto-increment SOA serial on save
                      </label>
                    )}
                  </div>

                  {rawErr && (
                    <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs font-mono whitespace-pre-wrap">
                      <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>{rawErr}</span>
                    </div>
                  )}

                  <textarea
                    value={rawDraft}
                    onChange={(e) => setRawDraft(e.target.value)}
                    disabled={!zoneDetail.managed}
                    spellCheck={false}
                    rows={20}
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-950 text-emerald-300 p-4 font-mono text-xs leading-relaxed focus:border-indigo-500 focus:outline-none"
                  />

                  {zoneDetail.managed && (
                    <div className="flex items-center justify-between gap-3">
                      <span className="text-[11px] text-slate-400 dark:text-neutral-500">
                        Validated with <code className="font-mono">named-checkzone</code> before overwriting disk.
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={!rawDirty}
                          onClick={() => {
                            setRawDraft(zoneDetail.raw_content);
                            setRawErr('');
                          }}
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 disabled:opacity-40 text-slate-600 dark:text-neutral-300 text-xs font-medium cursor-pointer"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          Revert
                        </button>
                        <button
                          type="button"
                          disabled={savingRaw || !rawDirty}
                          onClick={handleSaveRaw}
                          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-50 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
                        >
                          <Save className="w-3.5 h-3.5" />
                          {savingRaw ? 'Validating & Saving...' : 'Validate & Save'}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          ) : null}
        </div>
      </div>

      {/* Create Zone Modal */}
      {showCreateZone && (
        <CreateZoneModal
          defaults={dnsConfig}
          onClose={() => setShowCreateZone(false)}
          onCreated={(created) => {
            setShowCreateZone(false);
            setSelectedZoneName(created.name);
            syncZoneEditors(created);
            onRefresh();
            showToast('ok', `Created primary zone ${created.name} and reconfigured BIND9.`);
          }}
        />
      )}

      {/* Add / Edit Record Modal */}
      {recordModal && zoneDetail && (
        <RecordModal
          zone={zoneDetail}
          mode={recordModal.mode}
          record={recordModal.record}
          onClose={() => setRecordModal(null)}
          onSaved={(updatedZone, msg) => {
            setRecordModal(null);
            syncZoneEditors(updatedZone);
            onRefresh();
            showToast('ok', msg);
          }}
        />
      )}

      {/* Delete Zone Confirmation Modal */}
      {zoneToDelete && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 dark:bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200 dark:border-neutral-800 shadow-xl w-full max-w-md p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-xl bg-rose-50 dark:bg-rose-500/15 text-rose-600 dark:text-rose-400 flex items-center justify-center">
                  <Trash2 className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                    Delete Zone {zoneToDelete.name}?
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-neutral-400">
                    Removes the zone from <code className="font-mono">{zoneToDelete.config_file}</code> and runs <code className="font-mono">rndc reconfig</code>.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setZoneToDelete(null)}
                className="p-1 text-slate-400 hover:text-slate-600 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {zoneToDelete.file && (
              <label className="flex items-start gap-2.5 p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/70 border border-slate-200/70 dark:border-neutral-700 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={deleteZoneFile}
                  onChange={(e) => setDeleteZoneFile(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-rose-600 focus:ring-rose-500"
                />
                <span>
                  <span className="font-medium text-slate-800 dark:text-neutral-200 block">
                    Also delete zone file from disk
                  </span>
                  <span className="text-slate-500 dark:text-neutral-400 font-mono text-[11px] break-all">
                    {zoneToDelete.file}
                  </span>
                </span>
              </label>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setZoneToDelete(null)}
                className="px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-xs font-medium text-slate-600 dark:text-neutral-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deletingZone}
                onClick={handleDeleteZone}
                className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 disabled:opacity-60 text-white text-xs font-medium cursor-pointer"
              >
                {deletingZone ? 'Deleting...' : 'Delete Zone'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Live DNS Lookup Modal */}
      {lookupModal && (
        <LookupModal
          initialName={lookupModal.name}
          initialType={lookupModal.type}
          defaultServer={status?.server_host || dnsConfig?.server_host || '192.168.50.162'}
          onClose={() => setLookupModal(null)}
        />
      )}
    </div>
  );
}

function DiagPill({ label, ok, detail }: { label: string; ok: boolean; detail?: string }) {
  return (
    <div
      title={detail}
      className={`px-2.5 py-2 rounded-xl border flex items-center gap-2 ${
        ok
          ? 'bg-emerald-50/70 dark:bg-emerald-500/10 border-emerald-200/80 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
          : 'bg-rose-50/70 dark:bg-rose-500/10 border-rose-200/80 dark:border-rose-500/30 text-rose-700 dark:text-rose-300'
      }`}
    >
      <span className={`w-2 h-2 rounded-full shrink-0 ${ok ? 'bg-emerald-500' : 'bg-rose-500'}`} />
      <span className="font-mono text-[11px] truncate">{label}</span>
    </div>
  );
}

function formatRecordData(rec: DNSRecord): string {
  switch (rec.type) {
    case 'MX':
      return `${rec.priority ?? 10} ${rec.value}`;
    case 'SRV':
      return `${rec.priority ?? 0} ${rec.weight ?? 0} ${rec.port ?? 0} ${rec.value}`;
    case 'CAA':
      return `${rec.flags ?? 0} ${rec.tag ?? 'issue'} "${rec.value}"`;
    default:
      return rec.value;
  }
}

function CreateZoneModal({
  defaults,
  onClose,
  onCreated,
}: {
  defaults: DNSConfig | null;
  onClose: () => void;
  onCreated: (z: DNSZoneDetail) => void;
}) {
  const [name, setName] = useState('');
  const [primaryNS, setPrimaryNS] = useState(defaults?.default_primary_ns || 'ns1.emicolabs.com.');
  const [primaryNSIP, setPrimaryNSIP] = useState(defaults?.server_host || '192.168.50.162');
  const [adminEmail, setAdminEmail] = useState(defaults?.default_admin_email || 'hostmaster.emicolabs.com.');
  const [defaultTTL, setDefaultTTL] = useState(defaults?.default_ttl || 3600);
  const [allowTransfer, setAllowTransfer] = useState(defaults?.default_allow_transfer || 'none');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const zonesDir = defaults?.zones_dir || '/etc/bind/zones';
  const cleanName = name.trim().toLowerCase().replace(/\.$/, '');
  const isReverse = cleanName.endsWith('.in-addr.arpa') || cleanName.endsWith('.ip6.arpa');

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const created = await api.createDNSZone({
        name: cleanName,
        primary_ns: primaryNS.trim(),
        primary_ns_ip: isReverse ? '' : primaryNSIP.trim(),
        admin_email: adminEmail.trim(),
        default_ttl: defaultTTL,
        allow_transfer: allowTransfer.trim(),
      });
      onCreated(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create zone');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 dark:bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <form
        onSubmit={handleSubmit}
        className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200 dark:border-neutral-800 shadow-xl w-full max-w-lg p-6 space-y-4 max-h-[90vh] overflow-y-auto"
      >
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
              Create Primary DNS Zone
            </h3>
            <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5">
              Provisions a validated zone file, registers it in BIND9, and runs{' '}
              <code className="font-mono">rndc reconfig</code>.
            </p>
          </div>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-slate-600 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        {error && (
          <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <div className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
              Zone Name
            </label>
            <input
              type="text"
              required
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="emicolabs.com or 50.168.192.in-addr.arpa"
              className={`${inputCls} font-mono`}
            />
            {cleanName && (
              <p className="text-[11px] text-slate-400 dark:text-neutral-500 font-mono mt-1">
                File: {zonesDir}/db.{cleanName}
              </p>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Primary Nameserver (NS)
              </label>
              <input
                type="text"
                required
                value={primaryNS}
                onChange={(e) => setPrimaryNS(e.target.value)}
                placeholder="ns1.emicolabs.com."
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Admin Email
              </label>
              <input
                type="text"
                required
                value={adminEmail}
                onChange={(e) => setAdminEmail(e.target.value)}
                placeholder="hostmaster@emicolabs.com"
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>

          {!isReverse && (
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Primary Nameserver Glue IP (optional)
              </label>
              <input
                type="text"
                value={primaryNSIP}
                onChange={(e) => setPrimaryNSIP(e.target.value)}
                placeholder="192.168.50.162"
                className={`${inputCls} font-mono`}
              />
              <p className="text-[11px] text-slate-400 dark:text-neutral-500 mt-1">
                If the primary NS hostname belongs to this zone, an A/AAAA glue record is created automatically.
              </p>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Default TTL (seconds)
              </label>
              <input
                type="number"
                min={30}
                max={604800}
                value={defaultTTL}
                onChange={(e) => setDefaultTTL(Number(e.target.value))}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                allow-transfer ACL
              </label>
              <input
                type="text"
                value={allowTransfer}
                onChange={(e) => setAllowTransfer(e.target.value)}
                placeholder="none"
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-xs font-medium text-slate-600 dark:text-neutral-300 cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            {submitting ? 'Creating Zone...' : 'Create Zone'}
          </button>
        </div>
      </form>
    </div>
  );
}

function RecordModal({
  zone,
  mode,
  record,
  onClose,
  onSaved,
}: {
  zone: DNSZoneDetail;
  mode: 'add' | 'edit';
  record?: DNSRecord;
  onClose: () => void;
  onSaved: (updatedZone: DNSZoneDetail, msg: string) => void;
}) {
  const [name, setName] = useState(record?.name ?? (zone.reverse ? '' : '@'));
  const [type, setType] = useState(record?.type ?? (zone.reverse ? 'PTR' : 'A'));
  const [ttl, setTtl] = useState(record?.ttl ?? 0);
  const [value, setValue] = useState(record?.value ?? '');
  const [priority, setPriority] = useState(record?.priority ?? 10);
  const [weight, setWeight] = useState(record?.weight ?? 0);
  const [port, setPort] = useState(record?.port ?? 443);
  const [flags, setFlags] = useState(record?.flags ?? 0);
  const [tag, setTag] = useState(record?.tag ?? 'issue');
  const [comment, setComment] = useState(record?.comment ?? '');
  const [createPTR, setCreatePTR] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const valueHint = (() => {
    switch (type) {
      case 'A':
        return { label: 'IPv4 Address', placeholder: '192.168.50.162' };
      case 'AAAA':
        return { label: 'IPv6 Address', placeholder: 'fd00::162' };
      case 'CNAME':
        return { label: 'Target Hostname (end with . for FQDN)', placeholder: `truster.${zone.name}.` };
      case 'TXT':
        return { label: 'TXT Value (auto-quoted)', placeholder: 'v=spf1 -all' };
      case 'MX':
        return { label: 'Mail Server Hostname', placeholder: `mail.${zone.name}.` };
      case 'NS':
        return { label: 'Nameserver Hostname', placeholder: `ns1.${zone.name}.` };
      case 'PTR':
        return { label: 'Target FQDN (trailing dot)', placeholder: 'truster.emicolabs.com.' };
      case 'SRV':
        return { label: 'Target Hostname', placeholder: `app.${zone.name}.` };
      case 'CAA':
        return { label: 'CA Domain / Policy Value', placeholder: 'letsencrypt.org' };
      default:
        return { label: 'Record Value', placeholder: '' };
    }
  })();

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const payload: DNSRecordInput = {
        name: name.trim() || '@',
        ttl,
        type,
        value: value.trim(),
        comment: comment.trim(),
      };
      if (type === 'MX') payload.priority = priority;
      if (type === 'SRV') {
        payload.priority = priority;
        payload.weight = weight;
        payload.port = port;
      }
      if (type === 'CAA') {
        payload.flags = flags;
        payload.tag = tag;
      }
      if (mode === 'add' && type === 'A' && !zone.reverse && createPTR) {
        payload.create_ptr = true;
      }

      if (mode === 'add') {
        const res = await api.addDNSRecord(zone.name, payload);
        const note = res.ptr_note ? ` ${res.ptr_note}.` : '';
        onSaved(res.zone, `Added ${res.record.name} (${res.record.type}) and reloaded ${zone.name}.${note}`);
      } else if (record) {
        const res = await api.updateDNSRecord(zone.name, record.id, payload);
        onSaved(res.zone, `Updated ${res.record.name} (${res.record.type}) and reloaded ${zone.name}.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save record');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 dark:bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <form
        onSubmit={handleSubmit}
        className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200 dark:border-neutral-800 shadow-xl w-full max-w-lg p-6 space-y-4 max-h-[90vh] overflow-y-auto"
      >
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
              {mode === 'add' ? 'Add DNS Record' : 'Edit DNS Record'}
            </h3>
            <p className="text-xs text-slate-500 dark:text-neutral-400 font-mono mt-0.5">{zone.name}</p>
          </div>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-slate-600 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        {error && (
          <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <div className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Host / Name
              </label>
              <input
                type="text"
                required
                autoFocus
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={zone.reverse ? '162' : 'truster (or @ for apex)'}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Type
              </label>
              <select
                value={type}
                onChange={(e) => setType(e.target.value)}
                className={`${inputCls} font-mono`}
              >
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {type === 'MX' && (
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Priority
              </label>
              <input
                type="number"
                min={0}
                max={65535}
                value={priority}
                onChange={(e) => setPriority(Number(e.target.value))}
                className={`${inputCls} font-mono`}
              />
            </div>
          )}

          {type === 'SRV' && (
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Priority
                </label>
                <input
                  type="number"
                  min={0}
                  max={65535}
                  value={priority}
                  onChange={(e) => setPriority(Number(e.target.value))}
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Weight
                </label>
                <input
                  type="number"
                  min={0}
                  max={65535}
                  value={weight}
                  onChange={(e) => setWeight(Number(e.target.value))}
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Port
                </label>
                <input
                  type="number"
                  min={0}
                  max={65535}
                  value={port}
                  onChange={(e) => setPort(Number(e.target.value))}
                  className={`${inputCls} font-mono`}
                />
              </div>
            </div>
          )}

          {type === 'CAA' && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Flags
                </label>
                <input
                  type="number"
                  min={0}
                  max={255}
                  value={flags}
                  onChange={(e) => setFlags(Number(e.target.value))}
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Tag
                </label>
                <select value={tag} onChange={(e) => setTag(e.target.value)} className={`${inputCls} font-mono`}>
                  <option value="issue">issue</option>
                  <option value="issuewild">issuewild</option>
                  <option value="iodef">iodef</option>
                </select>
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
              {valueHint.label}
            </label>
            <input
              type="text"
              required
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={valueHint.placeholder}
              className={`${inputCls} font-mono`}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                TTL (0 = Zone Default {zone.default_ttl}s)
              </label>
              <input
                type="number"
                min={0}
                max={604800}
                value={ttl}
                onChange={(e) => setTtl(Number(e.target.value))}
                className={`${inputCls} font-mono`}
              />
              <div className="flex flex-wrap gap-1 mt-1.5">
                {[0, 60, 300, 3600, 86400].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setTtl(preset)}
                    className={`px-2 py-0.5 rounded text-[10px] font-mono border cursor-pointer ${
                      ttl === preset
                        ? 'bg-indigo-50 dark:bg-neutral-700 border-indigo-300 dark:border-neutral-500 text-indigo-700 dark:text-neutral-100'
                        : 'border-slate-200 dark:border-neutral-700 text-slate-500 dark:text-neutral-400'
                    }`}
                  >
                    {preset === 0 ? 'Default' : `${preset}s`}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Comment (optional)
              </label>
              <input
                type="text"
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                placeholder="e.g. Raspberry Pi host"
                className={inputCls}
              />
            </div>
          </div>

          {mode === 'add' && type === 'A' && !zone.reverse && (
            <label className="flex items-start gap-2.5 p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/70 dark:border-neutral-700 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={createPTR}
                onChange={(e) => setCreatePTR(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
              />
              <span>
                <span className="font-medium text-slate-800 dark:text-neutral-200 block">
                  Also update matching reverse PTR record
                </span>
                <span className="text-slate-500 dark:text-neutral-400">
                  If the corresponding <code className="font-mono">.in-addr.arpa</code> zone exists on this BIND9 server, automatically add/update its PTR record.
                </span>
              </span>
            </label>
          )}
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-xs font-medium text-slate-600 dark:text-neutral-300 cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
          >
            <Save className="w-3.5 h-3.5" />
            {submitting ? 'Saving & Reloading...' : mode === 'add' ? 'Add Record' : 'Save Changes'}
          </button>
        </div>
      </form>
    </div>
  );
}

function LookupModal({
  initialName,
  initialType,
  defaultServer,
  onClose,
}: {
  initialName: string;
  initialType: string;
  defaultServer: string;
  onClose: () => void;
}) {
  const [name, setName] = useState(initialName);
  const [type, setType] = useState(initialType === 'CAA' ? 'TXT' : initialType);
  const [server, setServer] = useState(defaultServer);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<DNSLookupResponse | null>(null);
  const [error, setError] = useState('');

  async function runLookup(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const res = await api.lookupDNS({
        name: name.trim(),
        type,
        server: server.trim(),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'DNS lookup failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 dark:bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200 dark:border-neutral-800 shadow-xl w-full max-w-lg p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
              Live BIND9 DNS Lookup
            </h3>
            <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5">
              Queries the configured DNS server directly on UDP/TCP port 53 to verify resolution.
            </p>
          </div>
          <button type="button" onClick={onClose} className="p-1 text-slate-400 hover:text-slate-600 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={runLookup} className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
            <div className="sm:col-span-3">
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                Hostname / Query
              </label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="truster.emicolabs.com"
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                Type
              </label>
              <select value={type} onChange={(e) => setType(e.target.value)} className={`${inputCls} font-mono`}>
                {['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'PTR', 'SRV'].map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex items-end gap-2.5">
            <div className="flex-1">
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                DNS Server
              </label>
              <input
                type="text"
                value={server}
                onChange={(e) => setServer(e.target.value)}
                placeholder="192.168.50.162"
                className={`${inputCls} font-mono`}
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer h-[38px]"
            >
              {loading ? 'Querying...' : 'Query'}
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </form>

        {error && (
          <div className="p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs font-mono">
            {error}
          </div>
        )}

        {result && (
          <div className="p-4 rounded-xl bg-slate-950 text-emerald-300 font-mono text-xs space-y-2">
            <div className="flex items-center justify-between text-slate-400 text-[11px] border-b border-slate-800 pb-2">
              <span>
                ;; SERVER: {result.server} ({result.type})
              </span>
              <span>{result.duration_ms} ms</span>
            </div>
            {result.answers.length === 0 ? (
              <div className="text-slate-400">No answers returned.</div>
            ) : (
              result.answers.map((ans, idx) => (
                <div key={idx} className="break-all">
                  {result.name} &nbsp; IN &nbsp; {result.type} &nbsp; {ans}
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
}
