import type {
  AuditEvent,
  AuthStatus,
  Certificate,
  CreateDNSZoneRequest,
  DashboardSummary,
  DNSConfig,
  DNSLookupResponse,
  DNSRecord,
  DNSRecordInput,
  DNSSOA,
  DNSStatus,
  DNSZoneDetail,
  DNSZoneSummary,
  Endpoint,
  EnrollmentToken,
  InstallCommands,
  OIDCConfigUpdate,
  OIDCConfigView,
  OIDCDiscoveryResult,
  ServerInfo,
  UserProfile,
} from './types';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...init,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  authStatus: () => request<AuthStatus>('/api/v1/auth/status'),
  setup: (username: string, password: string) =>
    request<{ username: string; user?: UserProfile | null }>('/api/v1/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    }),
  login: (username: string, password: string) =>
    request<{ username: string; user?: UserProfile | null }>('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ status: string }>('/api/v1/auth/logout', { method: 'POST' }),
  changePassword: (current_password: string, new_password: string) =>
    request<{ status: string }>('/api/v1/auth/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password, new_password }),
    }),

  dashboard: () => request<DashboardSummary>('/api/v1/dashboard'),
  serverInfo: () => request<ServerInfo>('/api/v1/server/info'),
  updateSettings: (payload: { poll_interval_seconds?: number; server_url?: string }) =>
    request<ServerInfo>('/api/v1/server/settings', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  listCertificates: async () => {
    const res = await request<{ certificates: Certificate[] }>('/api/v1/certificates');
    return res.certificates;
  },
  uploadCertificatePEM: (payload: {
    name: string;
    description: string;
    pem: string;
    enabled: boolean;
    target_tags: string[];
  }) =>
    request<Certificate>('/api/v1/certificates', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  uploadCertificateFile: (formData: FormData) =>
    request<Certificate>('/api/v1/certificates', {
      method: 'POST',
      body: formData,
    }),
  updateCertificate: (
    id: string,
    payload: { name?: string; description?: string; enabled?: boolean; target_tags?: string[] }
  ) =>
    request<Certificate>(`/api/v1/certificates/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteCertificate: (id: string) =>
    request<{ status: string }>(`/api/v1/certificates/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listEndpoints: async () => {
    const res = await request<{ endpoints: Endpoint[] }>('/api/v1/endpoints');
    return res.endpoints;
  },
  preRegisterEndpoint: (payload: { name: string; tags: string[]; ttl_hours: number }) =>
    request<{
      endpoint: Endpoint;
      enrollment_token: EnrollmentToken;
      raw_token: string;
      commands: InstallCommands;
    }>('/api/v1/endpoints', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  updateEndpoint: (id: string, payload: { name?: string; tags?: string[] }) =>
    request<Endpoint>(`/api/v1/endpoints/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteEndpoint: (id: string) =>
    request<{ status: string }>(`/api/v1/endpoints/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listEnrollmentTokens: async () => {
    const res = await request<{ tokens: EnrollmentToken[] }>('/api/v1/enrollment-tokens');
    return res.tokens;
  },
  createEnrollmentToken: (payload: {
    label: string;
    endpoint_id?: string;
    tags: string[];
    ttl_hours: number;
    max_uses: number;
  }) =>
    request<{
      token: EnrollmentToken;
      raw_token: string;
      commands: InstallCommands;
    }>('/api/v1/enrollment-tokens', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  revokeEnrollmentToken: (id: string) =>
    request<{ status: string }>(`/api/v1/enrollment-tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listAuditLogs: async (limit = 100) => {
    const res = await request<{ events: AuditEvent[] }>(`/api/v1/audit?limit=${limit}`);
    return res.events;
  },

  getOIDCConfig: () => request<OIDCConfigView>('/api/v1/oidc/config'),
  updateOIDCConfig: (payload: OIDCConfigUpdate) =>
    request<OIDCConfigView>('/api/v1/oidc/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  testOIDCDiscovery: (issuer_url: string) =>
    request<OIDCDiscoveryResult>('/api/v1/oidc/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ issuer_url }),
    }),

  // BIND9 DNS Management
  getDNSConfig: () => request<DNSConfig>('/api/v1/dns/config'),
  updateDNSConfig: (payload: DNSConfig) =>
    request<DNSConfig>('/api/v1/dns/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  getDNSStatus: () => request<DNSStatus>('/api/v1/dns/status'),
  reloadDNS: () =>
    request<{ status: string; output: string }>('/api/v1/dns/reload', { method: 'POST' }),
  lookupDNS: (payload: { name: string; type: string; server?: string }) =>
    request<DNSLookupResponse>('/api/v1/dns/lookup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  listDNSZones: async () => {
    const res = await request<{ zones: DNSZoneSummary[] }>('/api/v1/dns/zones');
    return res.zones;
  },
  getDNSZone: (zone: string) =>
    request<DNSZoneDetail>(`/api/v1/dns/zones/${encodeURIComponent(zone)}`),
  createDNSZone: (payload: CreateDNSZoneRequest) =>
    request<DNSZoneDetail>('/api/v1/dns/zones', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  updateDNSZone: (zone: string, payload: { default_ttl?: number; soa?: Partial<DNSSOA> }) =>
    request<DNSZoneDetail>(`/api/v1/dns/zones/${encodeURIComponent(zone)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  saveRawDNSZone: (zone: string, raw_content: string, auto_bump_serial = true) =>
    request<DNSZoneDetail>(`/api/v1/dns/zones/${encodeURIComponent(zone)}/raw`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raw_content, auto_bump_serial }),
    }),
  deleteDNSZone: (zone: string, deleteFile = false) =>
    request<{ status: string }>(
      `/api/v1/dns/zones/${encodeURIComponent(zone)}?delete_file=${deleteFile ? 'true' : 'false'}`,
      { method: 'DELETE' }
    ),
  reloadDNSZone: (zone: string) =>
    request<{ status: string; output: string }>(
      `/api/v1/dns/zones/${encodeURIComponent(zone)}/reload`,
      { method: 'POST' }
    ),
  addDNSRecord: (zone: string, payload: DNSRecordInput) =>
    request<{ zone: DNSZoneDetail; record: DNSRecord; ptr_note?: string }>(
      `/api/v1/dns/zones/${encodeURIComponent(zone)}/records`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }
    ),
  updateDNSRecord: (zone: string, id: string, payload: DNSRecordInput) =>
    request<{ zone: DNSZoneDetail; record: DNSRecord }>(
      `/api/v1/dns/zones/${encodeURIComponent(zone)}/records/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }
    ),
  deleteDNSRecord: (zone: string, id: string) =>
    request<{ zone: DNSZoneDetail; record: DNSRecord }>(
      `/api/v1/dns/zones/${encodeURIComponent(zone)}/records/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
};

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const diffSec = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (diffSec < 5) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function daysUntil(iso: string): number {
  return Math.ceil((new Date(iso).getTime() - Date.now()) / (1000 * 60 * 60 * 24));
}

export function shortFP(fp: string, len = 16): string {
  if (!fp) return '—';
  const clean = fp.toUpperCase();
  const sliced = clean.slice(0, len);
  return sliced.match(/.{1,4}/g)?.join(':') ?? sliced;
}
