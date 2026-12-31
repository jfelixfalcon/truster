import { useEffect, useState } from 'react';
import {
  Shield,
  Copy,
  Check,
  KeyRound,
  Package,
  Save,
  AlertCircle,
  CheckCircle2,
  Globe,
  Activity,
  Sparkles,
  FlaskConical,
  Building2,
  Clock,
  ShieldCheck,
  Server,
} from 'lucide-react';
import { api, formatRelativeTime } from '../api';
import type {
  DNSConfig,
  DNSStatus,
  OIDCConfigView,
  OIDCDiscoveryResult,
  ServerInfo,
  UserProfile,
} from '../types';
import { ProviderBadge, UserAvatar } from './UserAvatar';

interface SettingsViewProps {
  info: ServerInfo | null;
  user?: UserProfile | null;
  onUpdated: (info: ServerInfo) => void;
}

export function SettingsView({ info, user, onUpdated }: SettingsViewProps) {
  const [serverURL, setServerURL] = useState(info?.server_url ?? '');
  const [pollSec, setPollSec] = useState(info?.poll_interval_seconds ?? 30);
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsMsg, setSettingsMsg] = useState('');
  const [settingsErr, setSettingsErr] = useState('');

  // OIDC SSO config state
  const [oidcLoaded, setOidcLoaded] = useState(false);
  const [oidcEnabled, setOidcEnabled] = useState(false);
  const [oidcProviderName, setOidcProviderName] = useState('Google');
  const [oidcIssuer, setOidcIssuer] = useState('');
  const [oidcClientID, setOidcClientID] = useState('');
  const [oidcClientSecret, setOidcClientSecret] = useState('');
  const [oidcHasSecret, setOidcHasSecret] = useState(false);
  const [oidcRedirectURL, setOidcRedirectURL] = useState('');
  const [oidcComputedRedirect, setOidcComputedRedirect] = useState('');
  const [oidcScopes, setOidcScopes] = useState('openid, email, profile');
  const [oidcAllowedEmails, setOidcAllowedEmails] = useState('');
  const [oidcAllowedDomains, setOidcAllowedDomains] = useState('');
  const [oidcDisableLocal, setOidcDisableLocal] = useState(false);
  const [savingOidc, setSavingOidc] = useState(false);
  const [oidcMsg, setOidcMsg] = useState('');
  const [oidcErr, setOidcErr] = useState('');
  const [testingOidc, setTestingOidc] = useState(false);
  const [discoveryRes, setDiscoveryRes] = useState<OIDCDiscoveryResult | null>(null);

  // Password change state
  const [currPass, setCurrPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [savingPass, setSavingPass] = useState(false);
  const [passMsg, setPassMsg] = useState('');
  const [passErr, setPassErr] = useState('');

  // BIND9 DNS config state
  const [dnsCfg, setDnsCfg] = useState<DNSConfig | null>(null);
  const [dnsStatus, setDnsStatus] = useState<DNSStatus | null>(null);
  const [savingDns, setSavingDns] = useState(false);
  const [dnsMsg, setDnsMsg] = useState('');
  const [dnsErr, setDnsErr] = useState('');

  const [copied, setCopied] = useState('');

  useEffect(() => {
    if (info) {
      setServerURL(info.server_url);
      setPollSec(info.poll_interval_seconds);
    }
  }, [info]);

  useEffect(() => {
    let active = true;
    api
      .getOIDCConfig()
      .then((cfg: OIDCConfigView) => {
        if (!active) return;
        setOidcEnabled(cfg.enabled);
        setOidcProviderName(cfg.provider_name || 'Google');
        setOidcIssuer(cfg.issuer_url || '');
        setOidcClientID(cfg.client_id || '');
        setOidcHasSecret(cfg.has_client_secret);
        setOidcRedirectURL(cfg.redirect_url || '');
        setOidcComputedRedirect(cfg.computed_redirect_url || '');
        setOidcScopes((cfg.scopes ?? ['openid', 'email', 'profile']).join(', '));
        setOidcAllowedEmails((cfg.allowed_emails ?? []).join(', '));
        setOidcAllowedDomains((cfg.allowed_domains ?? []).join(', '));
        setOidcDisableLocal(cfg.disable_local_login);
        setOidcLoaded(true);
      })
      .catch(() => setOidcLoaded(true));
    Promise.all([api.getDNSConfig(), api.getDNSStatus()])
      .then(([cfg, st]) => {
        if (!active) return;
        setDnsCfg(cfg);
        setDnsStatus(st);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  function copy(key: string, val: string) {
    navigator.clipboard.writeText(val);
    setCopied(key);
    setTimeout(() => setCopied(''), 1800);
  }

  function applyGooglePreset() {
    setOidcProviderName('Google');
    setOidcIssuer('https://accounts.google.com');
    setOidcScopes('openid, email, profile');
    setDiscoveryRes(null);
    setOidcErr('');
    setOidcMsg('Google Cloud OIDC preset applied. Enter your OAuth Client ID, Client Secret, and Allowed Emails/Domains.');
  }

  async function handleTestDiscovery() {
    setOidcErr('');
    setOidcMsg('');
    setDiscoveryRes(null);
    if (!oidcIssuer.trim()) {
      setOidcErr('Enter an OIDC Issuer URL first (e.g. https://accounts.google.com).');
      return;
    }
    setTestingOidc(true);
    try {
      const res = await api.testOIDCDiscovery(oidcIssuer.trim());
      setDiscoveryRes(res);
    } catch (err) {
      setOidcErr(err instanceof Error ? err.message : 'Discovery test failed');
    } finally {
      setTestingOidc(false);
    }
  }

  async function handleSaveOIDC(e: React.FormEvent) {
    e.preventDefault();
    setOidcErr('');
    setOidcMsg('');
    setSavingOidc(true);
    try {
      const splitCSV = (v: string) =>
        v
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      const saved = await api.updateOIDCConfig({
        enabled: oidcEnabled,
        provider_name: oidcProviderName.trim() || 'Google',
        issuer_url: oidcIssuer.trim(),
        client_id: oidcClientID.trim(),
        client_secret: oidcClientSecret.trim() || undefined,
        redirect_url: oidcRedirectURL.trim(),
        scopes: splitCSV(oidcScopes),
        allowed_emails: splitCSV(oidcAllowedEmails),
        allowed_domains: splitCSV(oidcAllowedDomains),
        disable_local_login: oidcDisableLocal,
      });
      setOidcHasSecret(saved.has_client_secret);
      setOidcComputedRedirect(saved.computed_redirect_url);
      setOidcClientSecret('');
      setOidcMsg(
        saved.enabled
          ? `OIDC SSO (${saved.provider_name}) saved and active. Client secret stored encrypted at rest.`
          : 'OIDC configuration saved (currently disabled).'
      );
    } catch (err) {
      setOidcErr(err instanceof Error ? err.message : 'Failed to save OIDC settings');
    } finally {
      setSavingOidc(false);
    }
  }

  async function handleSaveSettings(e: React.FormEvent) {
    e.preventDefault();
    setSettingsErr('');
    setSettingsMsg('');
    setSavingSettings(true);
    try {
      const updated = await api.updateSettings({
        server_url: serverURL.trim(),
        poll_interval_seconds: pollSec,
      });
      onUpdated(updated);
      setSettingsMsg('Server settings updated.');
    } catch (err) {
      setSettingsErr(err instanceof Error ? err.message : 'Failed to update settings');
    } finally {
      setSavingSettings(false);
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setPassErr('');
    setPassMsg('');
    setSavingPass(true);
    try {
      await api.changePassword(currPass, newPass);
      setCurrPass('');
      setNewPass('');
      setPassMsg('Password updated successfully.');
    } catch (err) {
      setPassErr(err instanceof Error ? err.message : 'Failed to update password');
    } finally {
      setSavingPass(false);
    }
  }

  async function handleSaveDNS(e: React.FormEvent) {
    e.preventDefault();
    if (!dnsCfg) return;
    setDnsErr('');
    setDnsMsg('');
    setSavingDns(true);
    try {
      const saved = await api.updateDNSConfig(dnsCfg);
      setDnsCfg(saved);
      const st = await api.getDNSStatus();
      setDnsStatus(st);
      setDnsMsg('BIND9 DNS configuration saved.');
    } catch (err) {
      setDnsErr(err instanceof Error ? err.message : 'Failed to save BIND9 configuration');
    } finally {
      setSavingDns(false);
    }
  }

  const inputCls =
    'w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3.5 py-2 text-sm text-slate-900 dark:text-neutral-100 placeholder:text-slate-400 dark:placeholder:text-neutral-500 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50';

  const otelEnvSnippet = `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.example.com:4318\nOTEL_SERVICE_NAME=truster-server`;

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
          Settings &amp; Security
        </h2>
        <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
          Account profile, OIDC Single Sign-On (Google Cloud), OpenTelemetry observability, and cryptographic anchors.
        </p>
      </div>

      {/* Signed-in Enterprise User Profile Card */}
      {user && (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-center gap-4 min-w-0">
            <UserAvatar user={user} size="lg" showOnlineDot />
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100 truncate">
                  {user.display_name || user.username}
                </h3>
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30">
                  <ShieldCheck className="w-3 h-3" />
                  {user.role || 'Administrator'}
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-neutral-400 truncate">
                {user.email || user.username}
              </p>
              <div className="flex flex-wrap items-center gap-2 pt-0.5">
                <ProviderBadge provider={user.auth_provider || 'local'} />
                {user.hosted_domain && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 border border-slate-200/80 dark:border-neutral-700">
                    <Building2 className="w-3 h-3" />
                    {user.hosted_domain}
                  </span>
                )}
                {user.last_login_at && (
                  <span className="inline-flex items-center gap-1 text-[11px] text-slate-400 dark:text-neutral-500">
                    <Clock className="w-3 h-3" />
                    Last sign-in {formatRelativeTime(user.last_login_at)}
                  </span>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* OIDC / Google Cloud SSO */}
      <form
        onSubmit={handleSaveOIDC}
        className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              OIDC Single Sign-On (Google Cloud Ready)
            </h3>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={applyGooglePreset}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-indigo-200 dark:border-neutral-700 bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-200 hover:bg-indigo-100 dark:hover:bg-neutral-700 text-xs font-medium transition cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              Use Google Cloud Preset
            </button>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-neutral-300 cursor-pointer">
              <input
                type="checkbox"
                checked={oidcEnabled}
                onChange={(e) => setOidcEnabled(e.target.checked)}
                className="rounded border-slate-300 dark:border-neutral-600 text-indigo-600 dark:accent-neutral-300 focus:ring-indigo-500 dark:focus:ring-neutral-500"
              />
              Enable OIDC
            </label>
          </div>
        </div>

        {/* Redirect URI callout for Google Cloud Console */}
        <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/70 dark:border-neutral-700/70 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-700 dark:text-neutral-200">
              Authorized Redirect URI (add this in Google Cloud Console → APIs &amp; Services → Credentials → OAuth 2.0 Client)
            </span>
            <button
              type="button"
              onClick={() => copy('oidc-redirect', oidcRedirectURL || oidcComputedRedirect)}
              className="p-1.5 rounded-lg bg-white dark:bg-neutral-800 border border-slate-200 dark:border-neutral-700 text-slate-500 dark:text-neutral-300 hover:text-slate-900 dark:hover:text-white cursor-pointer shrink-0"
              title="Copy Redirect URI"
            >
              {copied === 'oidc-redirect' ? (
                <Check className="w-3.5 h-3.5 text-emerald-500" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
            </button>
          </div>
          <div className="font-mono text-xs text-indigo-700 dark:text-neutral-200 break-all">
            {oidcRedirectURL || oidcComputedRedirect || 'Loading...'}
          </div>
        </div>

        {oidcErr && (
          <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{oidcErr}</span>
          </div>
        )}
        {oidcMsg && (
          <div className="flex items-start gap-2 p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs">
            <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{oidcMsg}</span>
          </div>
        )}
        {discoveryRes && (
          <div className="p-3.5 rounded-xl bg-emerald-50/70 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-xs space-y-1">
            <div className="font-medium text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4" />
              OIDC Discovery succeeded for {discoveryRes.issuer}
            </div>
            <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 break-all">
              Auth: {discoveryRes.authorization_endpoint}
            </div>
            <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 break-all">
              JWKS: {discoveryRes.jwks_uri}
            </div>
          </div>
        )}

        {oidcLoaded && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Provider Display Name
                </label>
                <input
                  type="text"
                  value={oidcProviderName}
                  onChange={(e) => setOidcProviderName(e.target.value)}
                  placeholder="Google"
                  className={inputCls}
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Issuer URL
                </label>
                <div className="flex gap-2">
                  <input
                    type="url"
                    value={oidcIssuer}
                    onChange={(e) => setOidcIssuer(e.target.value)}
                    placeholder="https://accounts.google.com"
                    className={`${inputCls} font-mono`}
                  />
                  <button
                    type="button"
                    onClick={handleTestDiscovery}
                    disabled={testingOidc}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 hover:bg-slate-50 dark:hover:bg-neutral-700 text-slate-700 dark:text-neutral-200 text-xs font-medium shrink-0 cursor-pointer"
                  >
                    <FlaskConical className="w-3.5 h-3.5" />
                    {testingOidc ? 'Testing...' : 'Test'}
                  </button>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  OAuth 2.0 Client ID
                </label>
                <input
                  type="text"
                  value={oidcClientID}
                  onChange={(e) => setOidcClientID(e.target.value)}
                  placeholder="1234567890-abc.apps.googleusercontent.com"
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-xs font-medium text-slate-600 dark:text-neutral-300">
                    OAuth 2.0 Client Secret
                  </label>
                  {oidcHasSecret && (
                    <span className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                      Stored encrypted (AES-256-GCM)
                    </span>
                  )}
                </div>
                <input
                  type="password"
                  value={oidcClientSecret}
                  onChange={(e) => setOidcClientSecret(e.target.value)}
                  placeholder={oidcHasSecret ? 'Leave blank to keep existing secret' : 'GOCSPX-...'}
                  className={`${inputCls} font-mono`}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Allowed Emails (comma-separated)
                </label>
                <input
                  type="text"
                  value={oidcAllowedEmails}
                  onChange={(e) => setOidcAllowedEmails(e.target.value)}
                  placeholder="you@gmail.com, ops@example.com"
                  className={inputCls}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Allowed Google Workspace Domains
                </label>
                <input
                  type="text"
                  value={oidcAllowedDomains}
                  onChange={(e) => setOidcAllowedDomains(e.target.value)}
                  placeholder="yourdomain.com (verifies Google hd claim)"
                  className={inputCls}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Redirect URI Override (optional)
                </label>
                <input
                  type="text"
                  value={oidcRedirectURL}
                  onChange={(e) => setOidcRedirectURL(e.target.value)}
                  placeholder="Auto-computed from Public Server URL"
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                  Scopes
                </label>
                <input
                  type="text"
                  value={oidcScopes}
                  onChange={(e) => setOidcScopes(e.target.value)}
                  className={`${inputCls} font-mono`}
                />
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
              <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-neutral-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={oidcDisableLocal}
                  disabled={!oidcEnabled}
                  onChange={(e) => setOidcDisableLocal(e.target.checked)}
                  className="rounded border-slate-300 dark:border-neutral-600 text-indigo-600 dark:accent-neutral-300 focus:ring-indigo-500 dark:focus:ring-neutral-500 disabled:opacity-40"
                />
                Disable local password login (OIDC only — test SSO sign-in first!)
              </label>

              <button
                type="submit"
                disabled={savingOidc}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer shrink-0"
              >
                <Save className="w-3.5 h-3.5" />
                {savingOidc ? 'Saving OIDC...' : 'Save OIDC Settings'}
              </button>
            </div>
          </div>
        )}
      </form>

      {/* OpenTelemetry Observability */}
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              OpenTelemetry (OTel) Observability
            </h3>
          </div>
          <span
            className={`px-2.5 py-0.5 rounded-full text-xs font-medium border ${
              info?.otel_enabled
                ? 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30'
                : 'bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-400 border-slate-200 dark:border-neutral-700'
            }`}
          >
            {info?.otel_enabled ? 'OTLP Exporting' : 'Standby (W3C Propagation Active)'}
          </span>
        </div>

        <p className="text-xs text-slate-500 dark:text-neutral-400">
          Truster emits OpenTelemetry HTTP/agent traces (with W3C <code className="font-mono text-slate-700 dark:text-neutral-300">traceparent</code> propagation from agents) and live metrics (<code className="font-mono text-slate-700 dark:text-neutral-300">truster.endpoints.count</code>, <code className="font-mono text-slate-700 dark:text-neutral-300">truster.certificates.count</code>, <code className="font-mono text-slate-700 dark:text-neutral-300">truster.manifest.version</code>, <code className="font-mono text-slate-700 dark:text-neutral-300">truster.agent.*</code>, <code className="font-mono text-slate-700 dark:text-neutral-300">truster.auth.events</code>) over OTLP/HTTP.
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
            <div className="text-slate-400">Service Name</div>
            <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
              {info?.otel_service_name || 'truster-server'}
            </div>
          </div>
          <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
            <div className="text-slate-400">Protocol</div>
            <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5">
              {info?.otel_protocol || 'otlp/http'}
            </div>
          </div>
          <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
            <div className="text-slate-400">OTLP Endpoint</div>
            <div className="font-mono font-medium text-slate-800 dark:text-neutral-200 mt-0.5 truncate" title={info?.otel_endpoint || 'Not configured'}>
              {info?.otel_endpoint || 'Not configured'}
            </div>
          </div>
        </div>

        {!info?.otel_enabled && (
          <div className="p-3.5 rounded-xl bg-neutral-900 dark:bg-neutral-950 border border-neutral-800 text-xs text-slate-300 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-slate-400">
                Enable on Raspberry Pi by adding to <code className="font-mono text-slate-200">/etc/truster/server.env</code> and restarting <code className="font-mono text-slate-200">truster.service</code>:
              </span>
              <button
                type="button"
                onClick={() => copy('otel-env', otelEnvSnippet)}
                className="p-1.5 rounded-lg bg-neutral-800 hover:bg-neutral-700 text-neutral-300 cursor-pointer"
              >
                {copied === 'otel-env' ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
              </button>
            </div>
            <pre className="font-mono text-[11px] text-neutral-200 overflow-x-auto">
              {otelEnvSnippet}
            </pre>
          </div>
        )}
      </div>

      {/* Cryptographic Identity */}
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-4">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
            Cryptographic Trust Anchors
          </h3>
        </div>
        <p className="text-xs text-slate-500 dark:text-neutral-400">
          Every enrolled agent pins these cryptographic identities so manifests cannot be tampered with even over untrusted networks.
        </p>

        <div className="space-y-3">
          <CopyField
            label="Ed25519 Manifest Signing Public Key"
            sub={`Key ID: ${info?.manifest_key_id ?? '—'}`}
            value={info?.manifest_public_key ?? '—'}
            copied={copied === 'ed25519'}
            onCopy={() => copy('ed25519', info?.manifest_public_key ?? '')}
          />
          <CopyField
            label="Server TLS SHA-256 Pin"
            sub={info?.tls_enabled ? 'Built-in TLS active' : 'Built-in TLS disabled (reverse proxy mode)'}
            value={info?.tls_fingerprint || 'Not enabled'}
            copied={copied === 'tls'}
            onCopy={() => copy('tls', info?.tls_fingerprint ?? '')}
          />
        </div>
      </div>

      {/* General Server Config */}
      <form
        onSubmit={handleSaveSettings}
        className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-4"
      >
        <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
          Agent &amp; Network Configuration
        </h3>

        {settingsErr && (
          <div className="flex items-center gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4" />
            <span>{settingsErr}</span>
          </div>
        )}
        {settingsMsg && (
          <div className="flex items-center gap-2 p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs">
            <CheckCircle2 className="w-4 h-4" />
            <span>{settingsMsg}</span>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
              Public Server URL (used in install commands &amp; OIDC redirect)
            </label>
            <input
              type="text"
              value={serverURL}
              onChange={(e) => setServerURL(e.target.value)}
              placeholder="https://truster.example.com"
              className={`${inputCls} font-mono`}
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
              Agent Poll Interval (seconds)
            </label>
            <input
              type="number"
              min={10}
              max={3600}
              value={pollSec}
              onChange={(e) => setPollSec(Number(e.target.value))}
              className={`${inputCls} font-mono`}
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={savingSettings}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
          >
            <Save className="w-3.5 h-3.5" />
            {savingSettings ? 'Saving...' : 'Save Configuration'}
          </button>
        </div>
      </form>

      {/* BIND9 DNS Server Configuration */}
      {dnsCfg && (
        <form
          onSubmit={handleSaveDNS}
          className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-4"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-indigo-600 dark:text-neutral-300" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
                  BIND9 DNS Server Integration
                </h3>
                <p className="text-xs text-slate-500 dark:text-neutral-400">
                  Local BIND9 zone files &amp; <code className="font-mono">rndc</code> controls on{' '}
                  <span className="font-mono">{dnsCfg.server_host}</span>.
                </p>
              </div>
            </div>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-neutral-200 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={dnsCfg.enabled}
                onChange={(e) => setDnsCfg({ ...dnsCfg, enabled: e.target.checked })}
                className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
              />
              Enable DNS Management
            </label>
          </div>

          {dnsErr && (
            <div className="flex items-center gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{dnsErr}</span>
            </div>
          )}
          {dnsMsg && (
            <div className="flex items-center gap-2 p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{dnsMsg}</span>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                BIND9 Server Host / IP
              </label>
              <input
                type="text"
                value={dnsCfg.server_host}
                onChange={(e) => setDnsCfg({ ...dnsCfg, server_host: e.target.value })}
                placeholder="192.168.50.162"
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Default Zone TTL (seconds)
              </label>
              <input
                type="number"
                min={30}
                max={604800}
                value={dnsCfg.default_ttl}
                onChange={(e) => setDnsCfg({ ...dnsCfg, default_ttl: Number(e.target.value) })}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                named.conf.local Path
              </label>
              <input
                type="text"
                value={dnsCfg.named_conf_path}
                onChange={(e) => setDnsCfg({ ...dnsCfg, named_conf_path: e.target.value })}
                placeholder="/etc/bind/named.conf.local"
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Zones Directory
              </label>
              <input
                type="text"
                value={dnsCfg.zones_dir}
                onChange={(e) => setDnsCfg({ ...dnsCfg, zones_dir: e.target.value })}
                placeholder="/etc/bind/zones"
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Default Primary NS
              </label>
              <input
                type="text"
                value={dnsCfg.default_primary_ns}
                onChange={(e) => setDnsCfg({ ...dnsCfg, default_primary_ns: e.target.value })}
                placeholder="ns1.emicolabs.com."
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Default Admin Email (SOA RNAME)
              </label>
              <input
                type="text"
                value={dnsCfg.default_admin_email}
                onChange={(e) => setDnsCfg({ ...dnsCfg, default_admin_email: e.target.value })}
                placeholder="hostmaster.emicolabs.com."
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                Default allow-transfer ACL
              </label>
              <input
                type="text"
                value={dnsCfg.default_allow_transfer}
                onChange={(e) => setDnsCfg({ ...dnsCfg, default_allow_transfer: e.target.value })}
                placeholder="none"
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
                rndc Binary
              </label>
              <input
                type="text"
                value={dnsCfg.rndc_bin}
                onChange={(e) => setDnsCfg({ ...dnsCfg, rndc_bin: e.target.value })}
                placeholder="rndc"
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>

          {dnsStatus && (
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/70 dark:border-neutral-700/70 text-xs space-y-1.5">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-600 dark:text-neutral-300">
                <span>
                  Status:{' '}
                  <strong className={dnsStatus.bind_healthy ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}>
                    {dnsStatus.bind_healthy ? 'BIND9 Online' : 'Check Permissions / Host'}
                  </strong>
                </span>
                <span>Zones detected: <strong className="font-mono">{dnsStatus.zone_count}</strong></span>
                <span>named.conf writable: <strong>{dnsStatus.named_conf_writable ? 'Yes' : 'No'}</strong></span>
                <span>Zones dir writable: <strong>{dnsStatus.zones_dir_writable ? 'Yes' : 'No'}</strong></span>
              </div>
              {dnsStatus.rndc_status && (
                <pre className="text-[11px] font-mono text-slate-500 dark:text-neutral-400 whitespace-pre-wrap pt-1 max-h-28 overflow-y-auto">
                  {dnsStatus.rndc_status}
                </pre>
              )}
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={savingDns}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
            >
              <Save className="w-3.5 h-3.5" />
              {savingDns ? 'Saving...' : 'Save BIND9 Settings'}
            </button>
          </div>
        </form>
      )}

      {/* Staged Agent Binaries */}
      <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Package className="w-4 h-4 text-slate-500 dark:text-neutral-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
              Staged Agent Binaries
            </h3>
          </div>
          <span className="text-xs font-mono text-slate-400">Server v{info?.version ?? '0.1.0'}</span>
        </div>
        <p className="text-xs text-slate-500 dark:text-neutral-400">
          Pre-compiled binaries served directly from this Raspberry Pi via{' '}
          <code className="text-slate-700 dark:text-neutral-300">/downloads/</code> for zero-internet LAN onboarding.
        </p>
        {info && info.available_agents.length > 0 ? (
          <div className="flex flex-wrap gap-2 pt-1">
            {info.available_agents.map((bin) => (
              <a
                key={bin}
                href={`/downloads/${encodeURIComponent(bin)}`}
                download={bin}
                className="px-2.5 py-1 rounded-lg bg-emerald-50 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-500/25 text-xs font-mono transition"
              >
                {bin}
              </a>
            ))}
          </div>
        ) : (
          <p className="text-xs text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 rounded-xl p-3">
            No prebuilt agent binaries found in <code className="font-mono">agents-dir</code>. Run{' '}
            <code className="font-mono">make agents</code> / <code className="font-mono">make android</code> (or <code className="font-mono">make deploy-pi</code>) to build Linux, macOS, Windows, and Android clients.
          </p>
        )}
      </div>

      {/* Change Admin Password */}
      <form
        onSubmit={handleChangePassword}
        className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-6 shadow-2xs space-y-4"
      >
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-slate-500 dark:text-neutral-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100">
            Change Local Administrator Password
          </h3>
        </div>

        {passErr && (
          <div className="flex items-center gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4" />
            <span>{passErr}</span>
          </div>
        )}
        {passMsg && (
          <div className="flex items-center gap-2 p-3 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs">
            <CheckCircle2 className="w-4 h-4" />
            <span>{passMsg}</span>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
              Current Password
            </label>
            <input
              type="password"
              required
              value={currPass}
              onChange={(e) => setCurrPass(e.target.value)}
              className={inputCls}
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1.5">
              New Password (min 8 chars)
            </label>
            <input
              type="password"
              required
              minLength={8}
              value={newPass}
              onChange={(e) => setNewPass(e.target.value)}
              className={inputCls}
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={savingPass}
            className="px-4 py-2 rounded-xl bg-slate-900 dark:bg-neutral-100 hover:bg-slate-800 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-900 text-xs font-medium cursor-pointer"
          >
            {savingPass ? 'Updating...' : 'Update Password'}
          </button>
        </div>
      </form>
    </div>
  );
}

function CopyField({
  label,
  sub,
  value,
  copied,
  onCopy,
}: {
  label: string;
  sub: string;
  value: string;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-200/70 dark:border-neutral-700/70 flex items-center justify-between gap-3">
      <div className="min-w-0">
        <div className="text-xs font-medium text-slate-700 dark:text-neutral-200">{label}</div>
        <div className="text-[11px] text-slate-400 dark:text-neutral-500">{sub}</div>
        <div className="font-mono text-xs text-slate-800 dark:text-neutral-200 mt-1 break-all">
          {value}
        </div>
      </div>
      <button
        type="button"
        onClick={onCopy}
        className="p-2 rounded-lg bg-white dark:bg-neutral-800 border border-slate-200 dark:border-neutral-700 text-slate-500 dark:text-neutral-300 hover:text-slate-900 dark:hover:text-white shrink-0 cursor-pointer"
      >
        {copied ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
      </button>
    </div>
  );
}
