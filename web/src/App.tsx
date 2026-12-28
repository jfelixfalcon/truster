import { useCallback, useEffect, useState } from 'react';
import {
  ShieldCheck,
  LayoutDashboard,
  Server,
  FileBadge2,
  Globe,
  Activity,
  Settings,
  LogOut,
} from 'lucide-react';
import { api } from './api';
import { useTheme } from './theme';
import type {
  AuditEvent,
  AuthStatus,
  Certificate,
  DashboardSummary,
  DNSStatus,
  DNSZoneSummary,
  Endpoint,
  EnrollmentToken,
  ServerInfo,
} from './types';
import { AuthView } from './components/AuthView';
import { DashboardView } from './components/DashboardView';
import { EndpointsView } from './components/EndpointsView';
import { CertificatesView } from './components/CertificatesView';
import { DNSView } from './components/DNSView';
import { AuditView } from './components/AuditView';
import { SettingsView } from './components/SettingsView';
import { ThemeToggle } from './components/ThemeToggle';
import { SidebarUserCard, UserAvatar } from './components/UserAvatar';

type Tab = 'dashboard' | 'endpoints' | 'certificates' | 'dns' | 'audit' | 'settings';

export default function App() {
  const { theme, setTheme } = useTheme();
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [tab, setTab] = useState<Tab>('dashboard');
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [certificates, setCertificates] = useState<Certificate[]>([]);
  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [serverInfo, setServerInfo] = useState<ServerInfo | null>(null);
  const [dnsZones, setDnsZones] = useState<DNSZoneSummary[]>([]);
  const [dnsStatus, setDnsStatus] = useState<DNSStatus | null>(null);
  const [liveConnected, setLiveConnected] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const [addEndpointSignal, setAddEndpointSignal] = useState(0);
  const [addCertSignal, setAddCertSignal] = useState(0);

  const loadAuth = useCallback(async () => {
    try {
      const st = await api.authStatus();
      setAuth(st);
    } catch {
      setAuth({
        setup_required: false,
        authenticated: false,
        username: '',
        oidc_enabled: false,
        oidc_provider_name: 'OIDC SSO',
        disable_local_login: false,
      });
    }
  }, []);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      const [sum, eps, certs, toks, logs, info, zonesRes, dnsSt] = await Promise.all([
        api.dashboard(),
        api.listEndpoints(),
        api.listCertificates(),
        api.listEnrollmentTokens(),
        api.listAuditLogs(150),
        api.serverInfo(),
        api.listDNSZones().catch(() => [] as DNSZoneSummary[]),
        api.getDNSStatus().catch(() => null),
      ]);
      setSummary(sum);
      setEndpoints(eps);
      setCertificates(certs);
      setTokens(toks);
      setAudit(logs);
      setServerInfo(info);
      setDnsZones(zonesRes);
      setDnsStatus(dnsSt);
    } catch (err) {
      if (err instanceof Error && err.message.toLowerCase().includes('auth')) {
        loadAuth();
      }
    } finally {
      setRefreshing(false);
    }
  }, [loadAuth]);

  useEffect(() => {
    loadAuth();
  }, [loadAuth]);

  useEffect(() => {
    if (!auth?.authenticated) return;
    refreshAll();

    // Live Server-Sent Events stream for instant endpoint & cert updates
    const es = new EventSource('/api/v1/events');
    es.addEventListener('connected', () => setLiveConnected(true));
    es.addEventListener('update', () => {
      refreshAll();
    });
    es.onerror = () => setLiveConnected(false);

    // Periodic fallback refresh so offline transitions update smoothly
    const timer = setInterval(refreshAll, 15000);
    return () => {
      es.close();
      clearInterval(timer);
    };
  }, [auth?.authenticated, refreshAll]);

  async function handleLogout() {
    await api.logout();
    loadAuth();
  }

  if (!auth) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-neutral-950 text-slate-400 text-sm">
        Loading Truster...
      </div>
    );
  }

  if (!auth.authenticated) {
    return (
      <AuthView
        setupRequired={auth.setup_required}
        oidcEnabled={auth.oidc_enabled}
        oidcProviderName={auth.oidc_provider_name}
        disableLocalLogin={auth.disable_local_login}
        theme={theme}
        onThemeChange={setTheme}
        onAuthenticated={(username, user) =>
          setAuth({ ...auth, setup_required: false, authenticated: true, username, user: user ?? null })
        }
      />
    );
  }

  const navItems: { id: Tab; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: 'dashboard', label: 'Overview', icon: <LayoutDashboard className="w-4 h-4" /> },
    {
      id: 'endpoints',
      label: 'Endpoints',
      icon: <Server className="w-4 h-4" />,
      badge: endpoints.length,
    },
    {
      id: 'certificates',
      label: 'Certificates',
      icon: <FileBadge2 className="w-4 h-4" />,
      badge: certificates.filter((c) => c.enabled).length,
    },
    {
      id: 'dns',
      label: 'DNS Zones',
      icon: <Globe className="w-4 h-4" />,
      badge: dnsZones.length,
    },
    { id: 'audit', label: 'Audit Log', icon: <Activity className="w-4 h-4" /> },
    { id: 'settings', label: 'Settings', icon: <Settings className="w-4 h-4" /> },
  ];

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-slate-50 dark:bg-neutral-950 text-slate-900 dark:text-neutral-100 transition-colors duration-150">
      {/* Sidebar */}
      <aside className="w-full md:w-64 bg-white dark:bg-neutral-900 border-b md:border-b-0 md:border-r border-slate-200/80 dark:border-neutral-800 flex flex-col shrink-0">
        <div className="px-5 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-indigo-600 dark:bg-neutral-800 text-white dark:text-neutral-100 dark:border dark:border-neutral-700 flex items-center justify-center shadow-sm shadow-indigo-500/20 dark:shadow-none">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <div className="text-sm font-semibold text-slate-900 dark:text-neutral-100 leading-tight">
                Truster
              </div>
              <div className="text-[11px] text-slate-400 dark:text-neutral-500">
                Cert Trust Authority
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span
              title={liveConnected ? 'Live updates connected' : 'Reconnecting live stream'}
              className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-neutral-400"
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  liveConnected ? 'bg-emerald-500 animate-pulse' : 'bg-slate-300 dark:bg-neutral-600'
                }`}
              />
              {liveConnected ? 'Live' : 'Sync'}
            </span>
            <div className="md:hidden flex items-center gap-2">
              <ThemeToggle theme={theme} onChange={setTheme} />
              <button
                type="button"
                onClick={() => setTab('settings')}
                title={auth.user?.display_name || auth.username}
                className="cursor-pointer"
              >
                <UserAvatar user={auth.user} fallbackName={auth.username} size="sm" />
              </button>
              <button
                type="button"
                onClick={handleLogout}
                title="Sign out"
                className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>

        <nav className="p-3 flex md:flex-col gap-1 overflow-x-auto flex-1">
          {navItems.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`flex items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-xl text-sm font-medium transition whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-100'
                    : 'text-slate-600 dark:text-neutral-400 hover:bg-slate-50 dark:hover:bg-neutral-800/70 hover:text-slate-900 dark:hover:text-neutral-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  {item.label}
                </span>
                {item.badge !== undefined && (
                  <span
                    className={`px-2 py-0.5 rounded-full text-[11px] font-mono ${
                      active
                        ? 'bg-indigo-100 dark:bg-neutral-700 text-indigo-700 dark:text-neutral-200'
                        : 'bg-slate-100 dark:bg-neutral-800 text-slate-500 dark:text-neutral-400'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="hidden md:flex flex-col gap-2.5 px-3 py-3 border-t border-slate-100 dark:border-neutral-800 text-xs text-slate-500 dark:text-neutral-400">
          <div className="flex items-center justify-between px-2">
            <span className="text-[11px] font-medium text-slate-400 dark:text-neutral-500">
              Appearance
            </span>
            <ThemeToggle theme={theme} onChange={setTheme} />
          </div>
          <SidebarUserCard
            user={auth.user}
            fallbackUsername={auth.username}
            refreshing={refreshing}
            onRefresh={refreshAll}
            onOpenSettings={() => setTab('settings')}
            onLogout={handleLogout}
          />
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 p-5 sm:p-8 max-w-7xl w-full mx-auto">
        {tab === 'dashboard' && (
          <DashboardView
            summary={summary}
            endpoints={endpoints}
            certificates={certificates}
            audit={audit}
            onNavigate={(next) => setTab(next)}
            onOpenAddEndpoint={() => {
              setTab('endpoints');
              setAddEndpointSignal((s) => s + 1);
            }}
            onOpenAddCert={() => {
              setTab('certificates');
              setAddCertSignal((s) => s + 1);
            }}
          />
        )}
        {tab === 'endpoints' && (
          <EndpointsView
            endpoints={endpoints}
            tokens={tokens}
            onRefresh={refreshAll}
            openAddSignal={addEndpointSignal}
          />
        )}
        {tab === 'certificates' && (
          <CertificatesView
            certificates={certificates}
            onRefresh={refreshAll}
            openAddSignal={addCertSignal}
          />
        )}
        {tab === 'dns' && (
          <DNSView
            zones={dnsZones}
            status={dnsStatus}
            onRefresh={refreshAll}
            onOpenSettings={() => setTab('settings')}
          />
        )}
        {tab === 'audit' && <AuditView events={audit} />}
        {tab === 'settings' && (
          <SettingsView
            info={serverInfo}
            user={auth.user}
            onUpdated={(next) => setServerInfo(next)}
          />
        )}
      </main>
    </div>
  );
}
