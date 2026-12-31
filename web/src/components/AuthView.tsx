import { useEffect, useState } from 'react';
import { Lock, AlertCircle, KeyRound } from 'lucide-react';
import { api } from '../api';
import type { ThemeMode } from '../theme';
import type { UserProfile } from '../types';
import { ThemeToggle } from './ThemeToggle';

interface AuthViewProps {
  setupRequired: boolean;
  oidcEnabled: boolean;
  oidcProviderName: string;
  disableLocalLogin: boolean;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  onAuthenticated: (username: string, user?: UserProfile | null) => void;
}

export function AuthView({
  setupRequired,
  oidcEnabled,
  oidcProviderName,
  disableLocalLogin,
  theme,
  onThemeChange,
  onAuthenticated,
}: AuthViewProps) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  // Surface any OIDC callback error returned via ?auth_error=...
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const authErr = params.get('auth_error');
    if (authErr) {
      setError(authErr);
      params.delete('auth_error');
      const next = params.toString()
        ? `${window.location.pathname}?${params.toString()}`
        : window.location.pathname;
      window.history.replaceState({}, '', next);
    }
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (setupRequired && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setLoading(true);
    try {
      const res = setupRequired
        ? await api.setup(username, password)
        : await api.login(username, password);
      onAuthenticated(res.username, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  }

  const isGoogle = oidcProviderName.toLowerCase().includes('google');

  return (
    <div className="min-h-screen flex items-center justify-center bg-gradient-to-br from-slate-50 via-white to-indigo-50/40 dark:from-neutral-950 dark:via-neutral-950 dark:to-neutral-900 p-6 relative">
      <div className="absolute top-5 right-5">
        <ThemeToggle theme={theme} onChange={onThemeChange} />
      </div>

      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="relative inline-flex items-center justify-center mb-4">
            <div
              aria-hidden="true"
              className="absolute -inset-2 rounded-3xl bg-gradient-to-tr from-cyan-500/25 via-indigo-500/20 to-violet-500/25 blur-xl"
            />
            <img
              src="/truster-logo.png"
              alt="Truster"
              className="relative w-16 h-16 rounded-2xl object-cover ring-1 ring-cyan-400/35 shadow-xl shadow-indigo-950/30 dark:shadow-cyan-500/20"
            />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-neutral-100">
            Truster
          </h1>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-1">
            {setupRequired
              ? 'Create your administrator account to initialize the trust authority.'
              : 'Sign in to manage network root certificates & endpoints.'}
          </p>
        </div>

        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 shadow-sm p-7 space-y-5">
          {error && (
            <div className="flex items-start gap-2.5 p-3.5 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-sm">
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {oidcEnabled && !setupRequired && (
            <a
              href="/api/v1/auth/oidc/login"
              className="w-full flex items-center justify-center gap-2.5 rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800 hover:bg-slate-50 dark:hover:bg-neutral-700/80 text-slate-800 dark:text-neutral-100 font-medium text-sm py-2.5 px-4 shadow-2xs transition"
            >
              {isGoogle ? (
                <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                  <path
                    fill="#4285F4"
                    d="M23.745 12.27c0-.79-.07-1.54-.19-2.27h-11.3v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
                  />
                  <path
                    fill="#34A853"
                    d="M12.255 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96h-3.98v3.09C3.515 21.3 7.565 24 12.255 24z"
                  />
                  <path
                    fill="#FBBC05"
                    d="M5.525 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62h-3.98a11.86 11.86 0 000 10.76l3.98-3.09z"
                  />
                  <path
                    fill="#EA4335"
                    d="M12.255 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C18.205 1.19 15.495 0 12.255 0c-4.69 0-8.74 2.7-10.71 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
                  />
                </svg>
              ) : (
                <KeyRound className="w-4 h-4 text-indigo-500 dark:text-neutral-300" />
              )}
              Sign in with {oidcProviderName || 'OIDC SSO'}
            </a>
          )}

          {oidcEnabled && !setupRequired && !disableLocalLogin && (
            <div className="relative flex items-center py-0.5">
              <div className="flex-grow border-t border-slate-200 dark:border-neutral-800" />
              <span className="shrink mx-3 text-[11px] uppercase tracking-wider text-slate-400 dark:text-neutral-500">
                or local account
              </span>
              <div className="flex-grow border-t border-slate-200 dark:border-neutral-800" />
            </div>
          )}

          {(!disableLocalLogin || setupRequired) && (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                  Username
                </label>
                <input
                  type="text"
                  required
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50 transition"
                  placeholder="admin"
                />
              </div>

              <div>
                <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                  Password
                </label>
                <input
                  type="password"
                  required
                  minLength={setupRequired ? 8 : 1}
                  autoComplete={setupRequired ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50 transition"
                  placeholder={setupRequired ? 'At least 8 characters' : '••••••••'}
                />
              </div>

              {setupRequired && (
                <div>
                  <label className="block text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-neutral-400 mb-1.5">
                    Confirm Password
                  </label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-slate-50/50 dark:bg-neutral-800/70 px-3.5 py-2.5 text-sm text-slate-900 dark:text-neutral-100 focus:bg-white dark:focus:bg-neutral-800 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50 transition"
                    placeholder="Repeat password"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-60 text-white dark:text-neutral-950 font-medium text-sm py-2.5 px-4 shadow-sm transition cursor-pointer"
              >
                <Lock className="w-4 h-4" />
                {loading
                  ? 'Please wait...'
                  : setupRequired
                    ? 'Initialize Truster'
                    : 'Sign In'}
              </button>
            </form>
          )}

          <p className="text-xs text-center text-slate-400 dark:text-neutral-500">
            Protected with Argon2id, OIDC PKCE &amp; Ed25519 signed manifests
          </p>
        </div>
      </div>
    </div>
  );
}
