# Truster

Lightweight, DevSecOps-hardened network certificate trust manager designed for Raspberry Pi (ARM) with cross-platform pull agents for **Linux**, **macOS**, and **Windows**.

## Features

- **Server (`truster-server`)**: Single statically compiled Go binary with embedded React + Tailwind Web UI (Light / System / Dark mode) and pure-Go SQLite (`modernc.org/sqlite`, WAL mode). Zero external database or runtime required (~20 MB RAM on Raspberry Pi).
- **Pull Agent (`truster-agent`)**: Lightweight, least-privilege Go daemon running on each endpoint.
  - **No inbound admin ports or SSH keys** stored on the Raspberry Pi.
  - **TLS Certificate Pinning**: Agents verify the exact SHA-256 fingerprint of the Truster server TLS certificate.
  - **Ed25519 Signed Manifests**: Every desired-state certificate manifest is cryptographically signed; agents verify signature, expiration, endpoint binding, and certificate SHA-256 before modifying the OS trust store.
  - **OS-Native Trust Stores & Drift Healing**: Manages namespaced `truster-*` certificates across Linux (`update-ca-certificates`, `update-ca-trust`, `trust`), macOS (`System.keychain`), and Windows (`LocalMachine\Root` + native Windows Service).
  - **Private Key Guardrail**: Rejects any upload containing private key material both in the UI and server-side.
- **OIDC Single Sign-On (Google Cloud Ready)**: Authorization Code + PKCE (`S256`) + JWKS ID-token verification, AES-256-GCM encrypted client secret storage, and fail-closed Allowed Email / Google Workspace (`hd`) domain allowlists.
- **OpenTelemetry (OTel) Native**: OTLP/HTTP traces & metrics (`OTEL_EXPORTER_OTLP_ENDPOINT`), W3C `traceparent` propagation from agents to server, and custom fleet compliance gauges (`truster.endpoints.count`, `truster.certificates.count`, `truster.manifest.version`, `truster.agent.*`, `truster.auth.events`).

## Quick Start (Local Development)

```bash
# Build frontend, local server, and all cross-platform agents
make all

# Run the server locally
./dist/truster-server --listen :8443 --data-dir ./data --agents-dir ./dist/agents --server-url https://127.0.0.1:8443
```

Open `https://127.0.0.1:8443` and create your administrator account on first launch.

## Google Cloud OIDC Setup

1. In **Google Cloud Console → APIs & Services → Credentials**, create an **OAuth 2.0 Client ID** (Application type: **Web application**).
2. Add your Truster Redirect URI under **Authorized redirect URIs** (note: Google requires a domain name or `localhost`—for a LAN deployment, point a private DNS hostname such as `truster.example.com` to your server's LAN IP):
   ```text
   https://truster.example.com/api/v1/auth/oidc/callback
   ```
3. In Truster **Settings → OIDC Single Sign-On**, click **Use Google Cloud Preset**, paste your **Client ID** and **Client Secret**, add your **Allowed Emails** (e.g. `you@example.com`) or **Allowed Google Workspace Domains**, click **Test** to verify discovery, enable OIDC, and click **Save OIDC Settings**.

You can also bootstrap OIDC via environment variables (`TRUSTER_OIDC_ENABLED=true`, `TRUSTER_OIDC_ISSUER_URL=https://accounts.google.com`, `TRUSTER_OIDC_CLIENT_ID`, `TRUSTER_OIDC_CLIENT_SECRET`, `TRUSTER_OIDC_ALLOWED_EMAILS`, `TRUSTER_OIDC_ALLOWED_DOMAINS`).

## OpenTelemetry (OTel) Configuration

Truster honors standard OpenTelemetry environment variables or CLI flags (`--otel-endpoint`, `--otel-insecure`, `--otel-service-name`). On your Raspberry Pi, create `/etc/truster/server.env`:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.example.com:4318
OTEL_SERVICE_NAME=truster-server
# Optional headers (e.g. Grafana Cloud / Honeycomb / Google Cloud OTel Collector):
# OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer <token>"
```

Then restart the service: `sudo systemctl restart truster.service`.

## Deploy to Raspberry Pi

```bash
PI_USER=<your-pi-user> PI_HOST=<your-pi-ip> SERVER_URL=https://truster.example.com SSH_KEY=~/.ssh/id_ed25519 ./deploy/deploy-pi.sh
```

## Running Tests

```bash
make test
```
