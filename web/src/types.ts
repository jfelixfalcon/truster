export interface UserProfile {
  id: string;
  username: string;
  display_name: string;
  email: string;
  picture_url: string;
  auth_provider: string;
  hosted_domain: string;
  role: string;
  last_login_at?: string | null;
}

export interface AuthStatus {
  setup_required: boolean;
  authenticated: boolean;
  username: string;
  user?: UserProfile | null;
  oidc_enabled: boolean;
  oidc_provider_name: string;
  disable_local_login: boolean;
}

export interface Certificate {
  id: string;
  name: string;
  description: string;
  pem: string;
  sha256: string;
  sha1: string;
  subject: string;
  issuer: string;
  serial: string;
  not_before: string;
  not_after: string;
  is_ca: boolean;
  dns_names: string[];
  ip_addresses: string[];
  key_algo: string;
  enabled: boolean;
  target_tags: string[];
  created_at: string;
  updated_at: string;
  expired: boolean;
  expiring_soon: boolean;
}

export interface CertSyncStatus {
  sha256: string;
  name: string;
  state: 'installed' | 'missing' | 'error';
  error?: string;
}

export type EndpointStatus =
  | 'synced'
  | 'drifted'
  | 'error'
  | 'offline'
  | 'pending_enrollment';

export interface Endpoint {
  id: string;
  name: string;
  hostname: string;
  os: string;
  arch: string;
  distro: string;
  ip_address: string;
  agent_version: string;
  tags: string[];
  manifest_version: number;
  installed_fingerprints: string[];
  cert_statuses: CertSyncStatus[];
  last_error: string;
  last_seen_at: string | null;
  last_sync_at: string | null;
  enrolled_at: string | null;
  created_at: string;
  updated_at: string;
  status: EndpointStatus;
  online: boolean;
  expected_count: number;
  installed_count: number;
}

export interface EnrollmentToken {
  id: string;
  label: string;
  endpoint_id?: string;
  tags: string[];
  expires_at: string;
  max_uses: number;
  uses: number;
  revoked: boolean;
  created_at: string;
  created_by: string;
  last_used_at?: string | null;
}

export interface InstallCommands {
  unix: string;
  windows: string;
  manual: string;
}

export interface AuditEvent {
  id: number;
  actor: string;
  action: string;
  target_type: string;
  target_id: string;
  target_name: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface DashboardSummary {
  total_endpoints: number;
  synced_endpoints: number;
  drifted_endpoints: number;
  error_endpoints: number;
  offline_endpoints: number;
  pending_endpoints: number;
  total_certificates: number;
  active_certificates: number;
  expiring_soon_certs: number;
  expired_certificates: number;
  manifest_version: number;
  poll_interval_seconds: number;
}

export interface ServerInfo {
  version: string;
  server_url: string;
  tls_enabled: boolean;
  tls_fingerprint: string;
  manifest_public_key: string;
  manifest_key_id: string;
  poll_interval_seconds: number;
  available_agents: string[];
  otel_enabled: boolean;
  otel_service_name: string;
  otel_endpoint: string;
  otel_protocol: string;
}

export interface OIDCConfigView {
  enabled: boolean;
  provider_name: string;
  issuer_url: string;
  client_id: string;
  has_client_secret: boolean;
  redirect_url: string;
  computed_redirect_url: string;
  scopes: string[];
  allowed_emails: string[];
  allowed_domains: string[];
  disable_local_login: boolean;
}

export interface OIDCConfigUpdate {
  enabled: boolean;
  provider_name: string;
  issuer_url: string;
  client_id: string;
  client_secret?: string;
  redirect_url: string;
  scopes: string[];
  allowed_emails: string[];
  allowed_domains: string[];
  disable_local_login: boolean;
}

export interface OIDCDiscoveryResult {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint: string;
}
