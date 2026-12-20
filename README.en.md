# API Vault

**API Vault is a lightweight open-source tool for managing API assets only.** It ships as a single Go binary with an embedded admin SPA and embedded database migrations, stores everything in one SQLite file (WAL mode), and exposes an **admin web UI**, a **REST management API**, and an **MCP (Streamable HTTP) endpoint** so AI agents can search and register your API inventory.

> 中文文档：[README.md](README.md)

It is not a debugger, not an API gateway, and not a monitoring system. It does one thing well: keep track of which APIs you have, where their docs live, how their endpoints are called, and what credentials they use (encrypted at rest, masked by default) — and expose that inventory to agents safely.

## Contents

- [Core capabilities](#core-capabilities)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Connect MCP clients](#connect-mcp-clients)
- [Configuration](#configuration)
- [Management API summary](#management-api-summary)
- [Deployment](#deployment)
- [Security notes](#security-notes)
- [Development and testing](#development-and-testing)
- [Project layout](#project-layout)
- [Scope and open items](#scope-and-open-items)
- [License](#license)

---

## Core capabilities

| Capability | Description |
|---|---|
| **Admin SPA** | Embedded Vue 3 SPA (login/setup, service list, service detail, tokens, audit logs, settings). Single admin account with password login and an `HttpOnly; SameSite=Strict` session cookie |
| **Asset registry** | Services (name, website, console URL, docs URL, notes, tags), endpoints (method/URL/param description/notes), credentials (`key` / `bearer` / `basic`, optional expiry date and expiry warnings) |
| **Credential protection** | AES-256-GCM at rest (per-credential random nonce, AAD bound to a fixed context and key version); masked in the UI by default (`first3****last4`); plaintext is only returned by the explicit `reveal` action (auto-hidden after 30s, always audited); exports/imports only carry ciphertext |
| **MCP endpoint** | Single path `POST /mcp`, stateless MCP Streamable HTTP (`Stateless=true`, per-request authentication, protocol 2026-07-28 with automatic fallback for older clients); 5 tools: `search_apis`, `get_api`, `add_service`, `add_endpoint`, `list_tags` (add/search only, no mutation or deletion) |
| **MCP tokens** | High-entropy `avt_`-prefixed tokens; only the prefix and SHA-256 hash are stored, plaintext shown once at creation; rename, toggle "allow credential plaintext read", revoke (effective immediately); per-token token-bucket rate limiting |
| **Audit log** | Admin writes, credential reveals, and every MCP tool call (including failures) are audited; business writes and audit rows share one transaction; no API can delete or modify audit rows; summaries never contain plaintext credentials |
| **Single binary** | Frontend assets and migrations are embedded via `//go:embed`; `CGO_ENABLED=0`; runs on Windows / Linux (amd64, arm64) with zero runtime dependencies |
| **Backup & migration** | `apivault backup --out` performs consistent hot backups via `VACUUM INTO`; JSON export/import (optionally with encrypted credentials); automatic versioned migrations at startup |

## Architecture

```
Browser (admin SPA)                        AI Agent (Claude / Cursor / other MCP clients)
   │  session cookie (sid)                       │  Authorization: Bearer avt_...
   ▼                                             ▼
┌──────────────────── single process apivault (default 127.0.0.1:8080) ────────────────────┐
│  Middleware: RequestID / security headers / access log / auth / CSRF / rate limit / 1 MiB  │
│                                                                                            │
│   /                → embedded SPA assets (history fallback to index.html)                   │
│   /api/v1/*        → admin REST handler ──┐                                                │
│   /mcp             → stateless MCP Streamable HTTP ┤                                       │
│   /healthz,/readyz → liveness/readiness probes      ▼                                      │
│                                    service layer (validation, idempotency, tx, audit, mask) │
│                                              │                                             │
│                                    store layer (parameterized SQL only)                     │
│                                              ▼                                             │
│                              SQLite file (WAL; 1 writer, N-reader pool; cascading FKs)       │
│  Config: env > config.json next to the binary > defaults; master key lives only in env/mem   │
└────────────────────────────────────────────────────────────────────────────────────────────┘
```

All three entry points share the same service layer, so validation, idempotency, masking, and auditing behave identically.

The binary speaks plain HTTP only; any public deployment must terminate TLS with Caddy or Nginx (see [Deployment](#deployment)).

## Quick start

### Option A: download a release binary (recommended)

Grab the file for your platform from GitHub Releases and verify it against `SHA256SUMS.txt`:

| Platform | Artifact |
|---|---|
| Windows x64 | `apivault-windows-amd64.exe` |
| Linux x64 | `apivault-linux-amd64` |
| Linux arm64 | `apivault-linux-arm64` |

### Option B: build from source

Requires Go 1.27+ (see `go.mod`). Prebuilt frontend assets (`internal/web/dist`) are committed, so a plain build works without Node:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o bin/apivault ./cmd/apivault
```

> After changing frontend sources, rebuild them (Node 24): `cd web && npm install && npm run build` (output goes to `internal/web/dist`).

### 1. Generate the master key (once)

```bash
./bin/apivault keygen
# prints one base64 string (32 random bytes)
```

**The master key is the root key for credential encryption.** Store it offline (password manager / secret store) — never in the database, a repository, or backup files. If you lose it, encrypted credentials cannot be recovered.

### 2. Set environment variables and start

Linux / macOS:

```bash
export APIVAULT_MASTER_KEY="<keygen output>"
export APIVAULT_DATA_DIR="./data"
./bin/apivault serve
```

Windows PowerShell:

```powershell
$env:APIVAULT_MASTER_KEY = "<keygen output>"
$env:APIVAULT_DATA_DIR = ".\data"
.\bin\apivault.exe serve
```

By default it listens on `127.0.0.1:8080` and creates `./data/apivault.db` (override with `APIVAULT_DATA_DIR` / `APIVAULT_DB_PATH`).

### 3. First-run setup

On the first start (before setup is completed) the process prints a one-time `setup_token=...` in its startup log. Until setup is completed, every start generates and prints a fresh token for that process (the old one dies with the process); nothing is printed once setup is complete. Open <http://127.0.0.1:8080> in a browser, enter the setup token and choose an admin password (at least 10 characters, containing both letters and digits). After setup, `/api/v1/auth/setup` returns 410.

Alternatively, set `APIVAULT_ADMIN_INITIAL_PASSWORD` before the very first start to initialize the admin password directly (still subject to the password policy); remove the variable right after the first successful start.

### 4. Using the UI

- **Services (`/`)**: keyword search (name/website/docs/notes/tags/endpoint name & URL), tag filter, pagination; deleting a service shows cascading impact (endpoints and credentials affected) and asks for confirmation.
- **Service detail (`/services/:id`)**: edit fields and tags; add/edit/delete endpoints; credentials are masked by default — click "Show" to call `reveal` (auto-hidden after 30 seconds or when leaving the page) and copy; expiring credentials are highlighted.
- **Tokens (`/tokens`)**: plaintext shown once at creation (`avt_...`) with copy; toggle "allow credential plaintext read"; rename; revoke with confirmation; last-used time.
- **Audit log (`/audit`)**: filter by time range, source type (admin/mcp) / token name / action; paginated.
- **Settings (`/settings`)**: change password (requires current password; invalidates other sessions), export JSON (optionally including encrypted credentials), import JSON (client-side pre-check + confirmation), expiry warning days, database path and version info.

### 5. Create an MCP token and verify

Create a token under **Tokens**, save the one-time plaintext `avt_...`, then list tools on `POST /mcp`:

```bash
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer avt_your_token" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

> With raw HTTP, `Accept` must include both `application/json` and `text/event-stream` (required by the MCP Streamable HTTP spec; the SDK returns 400 otherwise). The server always answers with plain JSON. Standard MCP clients handle this automatically. `GET /mcp` returns 405 (POST only).

## Connect MCP clients

The MCP endpoint is `POST https://<your-host>/mcp` using stateless Streamable HTTP with `Authorization: Bearer avt_...`. Non-browser MCP clients usually do not send an `Origin` header and can connect directly. If your client does send `Origin`, add that origin to `APIVAULT_ALLOWED_MCP_ORIGINS`, otherwise the request is rejected with 403.

Generic JSON configuration (accepted by most clients that support remote HTTP MCP servers, e.g. Cursor's `~/.cursor/mcp.json` or project-level `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "apivault": {
      "url": "https://apivault.example.com/mcp",
      "headers": {
        "Authorization": "Bearer avt_your_token"
      }
    }
  }
}
```

Config locations and field names differ between clients and versions — always check your client's docs:

- **Cursor**: `~/.cursor/mcp.json` (Windows: `%USERPROFILE%\.cursor\mcp.json`) or `.cursor/mcp.json` in a project, using the `mcpServers` structure above.
- **Claude Code**: register a remote HTTP server from the CLI:
  ```bash
  claude mcp add --transport http apivault https://apivault.example.com/mcp \
    --header "Authorization: Bearer avt_your_token"
  ```
- **Claude Desktop**: config lives at `%APPDATA%\Claude\claude_desktop_config.json` (Windows) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS). Support for remote HTTP MCP varies by version (Connectors settings or config file); if your version only supports local stdio servers, use a community bridge that proxies stdio to the remote HTTP endpoint.
- **VS Code (`.vscode/mcp.json`)**:
  ```json
  {
    "servers": {
      "apivault": {
        "type": "http",
        "url": "https://apivault.example.com/mcp",
        "headers": { "Authorization": "Bearer avt_your_token" }
      }
    }
  }
  ```

v1 does **not** ship an `apivault mcp-stdio` subcommand (planned as P1); use native remote HTTP configuration instead.

Available tools:

| Tool | Purpose | Notes |
|---|---|---|
| `search_apis` | Search services by keyword / tag | Returns `id/name/tags/website/docs_url/endpoint_count/updated_at`, never credentials; `limit` 1–100, default 20 |
| `get_api` | Get service details by `id` or `name` | Includes endpoints and masked credentials; returns plaintext `value` and `plaintext_exposed: true` (and writes an audit entry) only when the token has "allow credential plaintext read" enabled |
| `add_service` | Register a service | Idempotent by name (case-insensitive, trimmed); returns `created: false` with the existing record when it already exists |
| `add_endpoint` | Register an endpoint | `service` accepts a service name or numeric string id; idempotent on `(service, method, url)`; never auto-creates services |
| `list_tags` | List tags with service counts | Sorted by count descending, then alphabetically |

MCP tools cannot delete or modify anything, manage tokens, or query audit logs. Rate limiting defaults to 60 requests/minute per token with burst 20 (configurable); exceeding it returns HTTP 429 with `Retry-After`.

## Configuration

Precedence: **environment variables > `config.json` next to the binary > defaults**. Invalid configuration stops startup with an error (without echoing the master key).

| Environment variable | `config.json` key | Default | Description |
|---|---|---|---|
| `APIVAULT_LISTEN_ADDR` | `listen_addr` | `127.0.0.1:8080` | Listen address `host:port`; Docker image defaults to `0.0.0.0:8080` |
| `APIVAULT_DATA_DIR` | `data_dir` | `./data` | Data directory (created if missing) |
| `APIVAULT_DB_PATH` | `db_path` | `<DATA_DIR>/apivault.db` | SQLite file path |
| `APIVAULT_MASTER_KEY` | `master_key` | none (required) | Base64-encoded 32-byte master key from `apivault keygen`; never logged |
| `APIVAULT_COOKIE_SECURE` | `cookie_secure` | `false` | Set `true` behind an HTTPS reverse proxy; adds `Secure` to the session cookie |
| `APIVAULT_ALLOWED_MCP_ORIGINS` | `allowed_mcp_origins` | empty | Comma-separated MCP `Origin` allowlist (e.g. `https://app.example.com`); when empty, any `/mcp` request carrying an `Origin` header is rejected |
| `APIVAULT_RATE_LIMIT_RPM` | `rate_limit_rpm` | `60` | MCP requests per minute per token (1–1000000) |
| `APIVAULT_RATE_LIMIT_BURST` | `rate_limit_burst` | `20` | MCP token-bucket burst (1–100000) |
| `APIVAULT_EXPIRY_WARN_DAYS` | `expiry_warn_days` | `14` | Initial credential expiry warning threshold (1–365); database settings take over afterwards |
| `APIVAULT_ADMIN_INITIAL_PASSWORD` | `admin_initial_password` | empty | Only for first-start admin initialization; remove after setup |
| `APIVAULT_TRUST_PROXY` | `trust_proxy` | `false` | Trust `X-Forwarded-For` (first value) as the client IP for login rate limiting and audit; enable only behind a trusted proxy |
| `APIVAULT_LOG_LEVEL` | `log_level` | `info` | `debug` / `info` / `warn` / `error` |
| `APIVAULT_READ_POOL_SIZE` | `read_pool_size` | `4` | SQLite reader pool size (1–64); writer connections are fixed at 1 |

`config.json` is optional and must sit in the **same directory as the executable** (not the working directory); keys are the environment variable names lowercased without the `APIVAULT_` prefix:

```json
{
  "listen_addr": "127.0.0.1:8080",
  "data_dir": "/var/lib/apivault",
  "cookie_secure": true,
  "trust_proxy": true,
  "allowed_mcp_origins": ["https://app.example.com"],
  "rate_limit_rpm": 60,
  "rate_limit_burst": 20,
  "expiry_warn_days": 14,
  "log_level": "info",
  "read_pool_size": 4
}
```

> Do not put `master_key` in `config.json`; inject the master key via environment variables or a protected environment file.

### Subcommands

| Command | Description |
|---|---|
| `apivault serve` | Start the server (default subcommand; `serve` may be omitted) |
| `apivault keygen` | Print a new master key (one base64 line) |
| `apivault version` | Print `apivault <version> (<commit>, <date>)` |
| `apivault backup --out <path>` | Consistent backup via `VACUUM INTO` (loads the normal config, including master key and data dir; an existing target file is removed and overwritten; must not point at the live database file) |
| `apivault mcp-stdio` | **Planned for P1, not available in v1** |
| `apivault service install\|uninstall\|start\|stop` | **Planned for P1, not available in v1** (see [docs/DEPLOY.md](docs/DEPLOY.md) for Windows service workarounds) |

## Management API summary

Prefix `/api/v1`, JSON in/out, 1 MiB request body limit. Everything is session-authenticated except `POST /auth/setup`, `POST /auth/login`, `GET /auth/status`, `GET /healthz`, and `GET /readyz`. All non-GET `/api/v1/*` requests must send `X-Requested-With: XMLHttpRequest`; if an `Origin` header is present, its host must equal `Host`. Errors use `{"error":{"code":"...","message":"..."}}`.

| Group | Endpoints |
|---|---|
| Auth | `GET /auth/status`, `POST /auth/setup`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `PUT /auth/password` |
| Assets | `GET/POST /services`, `GET/PUT/DELETE /services/{id}`, `POST /services/{id}/endpoints`, `PUT/DELETE /endpoints/{id}`, `POST /services/{id}/credentials`, `PUT/DELETE /credentials/{id}`, `POST /credentials/{id}/reveal` |
| Tokens | `GET/POST /tokens`, `PATCH/DELETE /tokens/{id}` |
| Audit & settings | `GET /audit`, `GET/PUT /settings`, `GET /settings/export`, `POST /settings/import` |
| Probes | `GET /healthz` (always 200, unauthenticated), `GET /readyz` (DB readable + master key loaded + migrations complete, else 503) |

For full field lists, status codes, and validation rules see [`docs/技术契约.md`](docs/技术契约.md) §4–§6 (Chinese) and `API管理工具技术需求.md` §6.

## Deployment

The binary only speaks HTTP. **Any public deployment must terminate TLS with Caddy or Nginx**, and set `APIVAULT_COOKIE_SECURE=true` and `APIVAULT_TRUST_PROXY=true`. Step-by-step instructions, upgrades, and backups are in **[docs/DEPLOY.md](docs/DEPLOY.md)** (Chinese).

### systemd (Linux)

```bash
sudo useradd --system --home-dir /var/lib/apivault --shell /usr/sbin/nologin apivault
sudo install -d -o apivault -g apivault -m 0750 /var/lib/apivault
sudo install -d -o root -g apivault -m 0750 /etc/apivault
sudo install -m 0755 apivault /usr/local/bin/apivault
sudo install -m 0644 deploy/apivault.service /etc/systemd/system/apivault.service
sudo install -m 0600 -o root -g root /dev/null /etc/apivault/apivault.env
# edit /etc/apivault/apivault.env:
#   APIVAULT_MASTER_KEY=<keygen output>
#   APIVAULT_DATA_DIR=/var/lib/apivault
#   APIVAULT_LISTEN_ADDR=127.0.0.1:8080
#   APIVAULT_COOKIE_SECURE=true
#   APIVAULT_TRUST_PROXY=true
sudo systemctl daemon-reload
sudo systemctl enable --now apivault
journalctl -u apivault -f
```

The unit file enables hardening options such as `ProtectSystem=strict`, `ReadWritePaths=/var/lib/apivault`, `NoNewPrivileges=true`, and `UMask=0077` — see [`deploy/apivault.service`](deploy/apivault.service).

### Windows service (`sc.exe`)

```powershell
# Run as Administrator; do a first manual `apivault.exe serve` to complete setup
sc.exe create apivault binPath= "\"C:\apivault\apivault.exe\" serve" start= auto DisplayName= "API Vault"
sc.exe description apivault "API Vault - API asset management server"
sc.exe start apivault
```

> **Note**: v1 does not implement Windows Service Control Manager callbacks yet (`service` subcommand is P1), so a service registered directly with `sc.exe` will fail with `Error 1053` (SCM timeout). For v1, wrap `apivault.exe serve` with [NSSM](https://nssm.cc/) or WinSW (e.g. `nssm install apivault C:\apivault\apivault.exe serve`), or use Task Scheduler "At startup". Configuration may live in `config.json` next to `apivault.exe` (restrict NTFS permissions if it contains the master key). See [docs/DEPLOY.md](docs/DEPLOY.md) for details.

### Docker / Docker Compose

```bash
# 1. generate a master key
docker run --rm --entrypoint /apivault ghcr.io/OWNER/REPO:latest keygen
# 2. inject the master key and start (compose binds 127.0.0.1:8080 only; data in volume apivault-data)
export APIVAULT_MASTER_KEY="<keygen output>"
docker compose up -d
docker compose logs -f apivault   # first start prints setup_token
```

The image is built in stages (`node:24-alpine` for the frontend → `golang:1.27-alpine` for the binary → `gcr.io/distroless/static-debian12:nonroot` runtime), runs as non-root (uid 65532), `EXPOSE 8080`, `VOLUME /data`, and defaults to `APIVAULT_LISTEN_ADDR=0.0.0.0:8080` inside the image. CI builds multi-arch images (`linux/amd64`, `linux/arm64`) and pushes them to GHCR on release. See [`Dockerfile`](Dockerfile) and [`docker-compose.yml`](docker-compose.yml).

### TLS reverse proxy

- **Caddy**: [`deploy/Caddyfile`](deploy/Caddyfile) (automatic HTTPS, `request_body max_size 1MB`, forwards `X-Forwarded-For`/`X-Forwarded-Proto`).
- **Nginx**: [`deploy/nginx.conf`](deploy/nginx.conf) (TLS, HTTP→HTTPS redirect, `client_max_body_size 1m`, forwards `X-Forwarded-For`/`X-Forwarded-Proto`/`X-Real-IP`, preserves the original `Host`).

Set `APIVAULT_COOKIE_SECURE=true` and `APIVAULT_TRUST_PROXY=true` in both setups, and keep the app listening on `127.0.0.1:8080`.

### Backup, upgrade, export/import

- Before upgrading: `apivault backup --out /var/lib/apivault/backup-$(date +%F).db` (never copy `apivault.db` directly in WAL mode).
- Upgrade: replace the binary (or pull the new image) and restart; migrations run automatically at startup, with an automatic `*.pre-v<old>.bak` snapshot when an older database is detected.
- JSON export: settings page or `GET /api/v1/settings/export?include_credentials=true|false`; `include_credentials=true` exports ciphertext and nonce only. Restoring on another instance requires the same master key, otherwise credentials show "master key mismatch" (decryption fails gracefully, no crash).

## Security notes

- **Master key**: read only from `APIVAULT_MASTER_KEY` (or a protected `config.json`), used only in process memory; never written to the database, logs, exports, or error messages. Losing it makes credentials unrecoverable. v1 has no key rotation (ciphertexts carry `key_version` for future use).
- **Credentials**: AES-256-GCM at rest; APIs and UI return masked values by default; plaintext is only returned on create/update, explicit UI "Show" (`POST /api/v1/credentials/{id}/reveal`, `Cache-Control: no-store`, audited as `credential.reveal`), or MCP `get_api` with a token that has `allow_cred_read` (audited). Logs, audit summaries, and exports never contain plaintext.
- **Tokens**: only prefix and SHA-256 hash are stored; plaintext shown once; revocable (soft delete via `revoked_at`, immediate effect); audit logs record the token name only; per-token token-bucket rate limit (default 60 RPM / burst 20).
- **Sessions**: `sid` cookie is `HttpOnly; SameSite=Strict; Path=/`; only its SHA-256 hex digest is stored server-side; 12h absolute and 2h sliding idle expiry; changing the password invalidates all other sessions.
- **Login hardening**: passwords need ≥ 10 characters with both letters and digits; stored with argon2id (m=64MiB, t=3, p=2); 5 failed attempts per IP within 15 minutes locks that IP until the window ends (429).
- **CSRF / XSS**: SameSite=Strict cookie + `X-Requested-With` custom header + Origin/Host same-origin check; the SPA never uses `v-html`, never stores sensitive data in `localStorage`/`sessionStorage`, and loads no external CDNs; security headers include CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- **MCP hardening**: per-request Bearer authentication; `Origin` must be in `APIVAULT_ALLOWED_MCP_ORIGINS` (any request with `Origin` is rejected when the list is empty); 1 MiB body limit; tools are add/search only (no delete/modify, token management, or audit access).
- **Transport & deployment**: default listen `127.0.0.1:8080`; public traffic must go through HTTPS with `APIVAULT_COOKIE_SECURE=true`; enable `APIVAULT_TRUST_PROXY=true` only behind a trusted proxy; run as a non-root user; restrict data and backup file permissions to the service account.
- **Audit**: no API can delete or modify audit rows; business writes and audit rows share a transaction.
- **Supply chain**: `go.mod`/`go.sum` pin versions; CI runs `go vet`, `go test -race`, and `govulncheck`.

Threat model and known boundaries: single admin, single process with exclusive ownership of the SQLite file; it does not defend against an attacker who can read host or process memory; running multiple instances against the same SQLite file is unsupported.

## Development and testing

Requires Go 1.27+ (see `go.mod`); Node 24 only when modifying the frontend.

```bash
# frontend (Vue 3 + Vite), output goes to internal/web/dist
cd web
npm install
npm run build
cd ..

# static checks and build
go vet ./...
go build ./...

# tests (-race works on Linux / macOS / systems with gcc)
go test -race ./...

# end-to-end tests (tests/ drive the real binary; build bin/apivault or .exe first)
go test ./tests/... -v
# or use the helper scripts (PowerShell): .\scripts\run-tests.ps1
# benchmark (1,000 services / 10,000 endpoints; skipped by default): .\scripts\bench.ps1
```

Windows PowerShell (no gcc, so no `-race` locally):

```powershell
cd web; npm install; npm run build; cd ..
go vet ./...
go test ./...
$env:CGO_ENABLED = "0"; go build -o bin/apivault.exe ./cmd/apivault
go test ./tests/... -v
```

CI (`.github/workflows/ci.yml`): the Linux job runs `go vet`, `go test -race`, the frontend build, and `go build`; the Windows job runs `go vet`, `go test` (without `-race`), and a `CGO_ENABLED=0` build; a `govulncheck` job scans dependencies. Pushing a `v*` tag builds all three platform binaries, generates `SHA256SUMS.txt`, publishes a GitHub Release, and pushes multi-arch images to GHCR.

## Project layout

```
cmd/apivault/               entry point and subcommands (serve / keygen / version / backup)
internal/config/            config loading & validation (env > config.json > defaults)
internal/crypto/            master key, AES-256-GCM, token/password hashing, masking
internal/store/             SQL repositories & transactions (SQLite, WAL, 1 writer / N readers)
internal/migrate/           embedded migration SQL and runner
internal/audit/             audit write and query helpers
internal/service/           business logic (validation, idempotency, transactions, audit, masking)
internal/httpapi/           admin REST, sessions, middleware, static assets and SPA fallback
internal/mcpserver/         stateless MCP endpoint, 5 tools, Origin check, rate limiting
internal/web/               //go:embed frontend assets (dist/) and embed entry
internal/model/             domain models and export/import structs
internal/apperr/            unified error type
web/                        frontend sources (Vue 3 + Vite)
tests/                      end-to-end tests (real binary + official MCP SDK client)
deploy/                     systemd / Caddy / Nginx examples
docs/                       technical contract, deployment guide, security audit report, QA defects
Dockerfile / docker-compose.yml / .dockerignore
.github/workflows/ci.yml    CI and release workflow
```

## Scope and open items

Per §15 of the technical requirements, v1 behaves as follows:

- **`allow_cred_write` is reserved and has no effect**: the 5 MCP tools contain no credential registration/update tool; credentials are registered in the admin UI only. The toggle is stored and displayed but changes no behavior (a future version may add `add_credential` or drop the toggle).
- **Credentials are in scope for v1 and masked by default for agents**: `get_api` returns plaintext only when the token has "allow credential plaintext read" enabled, and that read is audited.
- **Import is a full overwrite**: `POST /api/v1/settings/import` clears and rebuilds asset data and the expiry warning days inside one transaction; admin password, MCP tokens, sessions, and audit logs are not imported; there is no merge-import mode.
- **Built-in Windows service subcommand (`apivault service ...`) is P1**: v1 ships the `sc.exe`/NSSM documentation approach only.
- **`mcp-stdio` subcommand is P1**: not available in v1; use remote HTTP instead.
- **MCP exposes tools only**: no resources or prompts are registered; `resources/list` and `prompts/list` return empty collections from the SDK (no entries).
- **Master key rotation is out of scope for v1.**
- Non-goals: debugger/request replay, gateway/proxy/mock, monitoring/alerting, usage/cost reports, multi-user RBAC, OAuth, MCP mutation tools, OpenAPI/Postman import, GraphQL/gRPC modeling, and multiple instances sharing one SQLite file.

## License

Intended to be [MIT License](https://opensource.org/licenses/MIT) (final confirmation by the project maintainer).

## References

- [`docs/技术契约.md`](docs/技术契约.md): frozen interface contract (modules, API, schema, MCP tools, error format)
- [`docs/DEPLOY.md`](docs/DEPLOY.md): Linux / Windows / Docker deployment, reverse proxy, upgrade & backup, FAQ
- [`docs/安全审计报告.md`](docs/安全审计报告.md): independent security audit findings and evidence
- `API管理工具技术需求.md`: full technical requirements
