# MCP OAuth Proxy

MCP OAuth Proxy is an open-source OAuth 2.1 proxy server that adds authentication and authorization to MCP (Model Context Protocol) servers.

## What is MCP OAuth Proxy?

MCP OAuth Proxy acts as a bridge between OAuth providers (Google, Microsoft, GitHub) and MCP servers, providing:

- **OAuth 2.1 Compliance** - Full OAuth 2.1 authorization server with PKCE support
- **MCP Integration** - Seamless proxy to MCP servers with user context injection
- **Multi-Provider Support** - Works with any OAuth 2.0 provider via auto-discovery
- **Database Flexibility** - PostgreSQL for production, SQLite for development

## Architecture

The proxy sits in front of your MCP server to handle OAuth 2.1 authentication and validate user identity from external providers.

Here's how it works:

1. **OAuth 2.1 Flow** - When a client needs access, the proxy redirects to an external auth provider (Google, Microsoft, GitHub) to verify user identity
2. **Token Issuance** - Once authentication is complete, the proxy issues an access token back to the client
3. **MCP Auth Compliance** - Follows the MCP authentication specification and works with any compatible MCP client
4. **Request Proxying** - Validates the access token and forwards authenticated requests to your MCP server
5. **User Context** - Sends necessary headers to the MCP server about user identity and access to external services based on the OAuth scopes you configured

## Headers Sent to MCP Server

When proxying requests to your MCP server, the OAuth proxy automatically injects the following headers with user information:

| Header                     | Description                               | Example                |
| -------------------------- | ----------------------------------------- | ---------------------- |
| `X-Forwarded-User`         | User ID from the OAuth provider           | `12345678901234567890` |
| `X-Forwarded-Email`        | User's email address                      | `user@example.com`     |
| `X-Forwarded-Name`         | User's display name                       | `John Doe`             |
| `X-Forwarded-Access-Token` | OAuth access token for external API calls | `ya29.a0ARrdaM...`     |

These headers allow your MCP server to:

- **Identify the user** making the request
- **Personalize responses** based on user information
- **Make authenticated API calls** to external services using the access token
- **Implement user-specific logic** and access controls

## Quick Start

### Prerequisites

- Docker installed on your system
- An OAuth provider account (Google, Microsoft, GitHub, etc.)
- A running MCP server to proxy to

### 1. Setup OAuth Credentials

OAuth credentials (Client ID and Client Secret) are used by the proxy to authenticate with external providers on behalf of your users.

#### Google OAuth

1. Go to [Google Cloud Console](https://console.cloud.google.com/) and create a new project
2. Enable Google+ API in "APIs & Services" > "Library"
3. Configure OAuth consent screen and add authorized users
4. Create OAuth Client:
   - Go to "Credentials" > "Create Credentials" > "OAuth 2.0 Client IDs"
   - Choose "Web application" type
   - Add `http://localhost:8080/callback` as redirect URI
   - Copy your **Client ID** and **Client Secret**

#### Microsoft OAuth

1. Go to [Azure Portal](https://portal.azure.com/) > "Azure Active Directory"
2. Register a new application with redirect URI `http://localhost:8080/callback`
3. Configure API permissions (Microsoft Graph: `User.Read`, `Mail.Read`)
4. Create client secret and copy **Application (client) ID** and **Client Secret**

#### GitHub OAuth

1. Go to GitHub Settings > Developer settings > [OAuth Apps](https://github.com/settings/applications/new)
2. Create OAuth App with callback URL `http://localhost:8080/callback`
3. Copy **Client ID** and generate **Client Secret**

### 2. Setup Your MCP Server

The OAuth proxy requires a streamable HTTP MCP server. Example using Obot's Gmail MCP server:

```bash
git clone https://github.com/obot-platform/tools
cd google/gmail
uv run python -m obot_gmail_mcp.server
```

This starts the server at `http://localhost:9000/mcp/gmail`.

### 3. Run OAuth Proxy

#### Option A: Docker

```bash
docker run -d --name mcp-oauth-proxy -p 8080:8080 \
  -e OAUTH_CLIENT_ID="your-client-id" \
  -e OAUTH_CLIENT_SECRET="your-client-secret" \
  -e OAUTH_AUTHORIZE_URL="https://accounts.google.com" \
  -e SCOPES_SUPPORTED="openid,email,profile,https://www.googleapis.com/auth/gmail.readonly" \
  -e MCP_SERVER_URL="http://localhost:9000/mcp/gmail" \
  -e ENCRYPTION_KEY="your-encryption-key" \
  ghcr.io/obot-platform/mcp-oauth-proxy:latest
```

#### Option B: CLI Binary

1. Download from [GitHub Releases](https://github.com/obot-platform/mcp-oauth-proxy/releases)
2. Run with environment variables:

```bash
export OAUTH_CLIENT_ID="your-client-id"
export OAUTH_CLIENT_SECRET="your-client-secret"
export OAUTH_AUTHORIZE_URL="https://accounts.google.com"
export SCOPES_SUPPORTED="openid,email,profile,https://www.googleapis.com/auth/gmail.readonly"
export MCP_SERVER_URL="http://localhost:9000/mcp/gmail"
export ENCRYPTION_KEY="your-encryption-key"

./mcp-oauth-proxy
```

## Environment Variables

| Variable              | Required | Description                                               |
| --------------------- | -------- | --------------------------------------------------------- |
| `OAUTH_CLIENT_ID`     | ✅       | OAuth client ID from provider                             |
| `OAUTH_CLIENT_SECRET` | ✅       | OAuth client secret                                       |
| `OAUTH_AUTHORIZE_URL` | ✅       | Provider's base URL (e.g., `https://accounts.google.com`) |
| `SCOPES_SUPPORTED`    | ✅       | Comma-separated OAuth scopes                              |
| `MCP_SERVER_URL`      | ✅       | Your MCP server endpoint                                  |
| `DATABASE_DSN`        | ❌       | Database connection string (defaults to SQLite)           |
| `ENCRYPTION_KEY`      | ✅       | Base64-encoded 32-byte AES key                            |
| `OAUTH_JWKS_URL`      | ❌       | Provider JWKS endpoint (enables id_token verification)    |
| `OAUTH_ISSUER_URL`    | ❌       | Expected id_token issuer (`iss`); see Authorization below |
| `ALLOWED_EMAILS`            | ❌ | Comma-separated allowed email addresses                          |
| `ALLOWED_EMAILS_FILE`       | ❌ | Path to a file of allowed emails (one per line)                  |
| `ALLOWED_EMAIL_DOMAINS`     | ❌ | Comma-separated allowed email domains; `*` allows ANY user       |
| `ALLOWED_GROUPS`            | ❌ | Comma-separated allowed groups                                   |
| `GROUPS_CLAIM`              | ❌ | id_token claim carrying groups (default `groups`)                |
| `ALLOWED_GOOGLE_HOSTED_DOMAINS` | ❌ | Comma-separated allowed Google hosted domains (`hd` claim)  |
| `AUTHORIZATION_HEADER_TOKEN` | ❌ | Token to forward on the upstream `Authorization` header: `none` (default), `access_token`, or `id_token`. See "Forwarding the ID token to the upstream" |
| `ID_TOKEN_HEADER`           | ❌ | Custom header to carry the raw verified id_token (no `Bearer ` prefix). When empty and forwarding the id_token, uses `Authorization: Bearer <id_token>` |
| `STRIP_INBOUND_IDENTITY_HEADERS` | ❌ | Strip client-supplied identity / forwarded headers from the upstream request so a caller cannot spoof identity. Default `false`. See "Inbound header hygiene" |
| `COOKIE_EXPIRE`             | ❌ | Access-token / access-cookie lifetime as a Go duration string (e.g. `30m`, `1h`, `2h`). Default `1h`. Must be positive. See "Session & cookie lifetime" |
| `COOKIE_REFRESH`            | ❌ | Refresh-token / refresh-cookie lifetime **and** grant expiry, as a Go duration string (e.g. `720h`). Both slide on every successful refresh (idle timeout). Default `720h` (30 days). Must be positive |
| `COOKIE_SECURE`             | ❌ | Cookie `Secure` attribute policy: `auto` (default; Secure when the request is HTTPS), `true` (always), or `false` (never) |
| `COOKIE_SAMESITE`           | ❌ | Cookie `SameSite` attribute: `lax` (default), `strict`, or `none`. `none` requires `COOKIE_SECURE=true` |
| `HEALTH_PATH`               | ❌ | Liveness probe path. Default `/healthz`. Returns 200 unconditionally. See "Health & metrics" |
| `READY_PATH`                | ❌ | Readiness probe path. Default `/readyz`. Returns 200 when the database is reachable, 503 otherwise |
| `ENABLE_METRICS`            | ❌ | Enable the Prometheus metrics endpoint. Default `false` |
| `METRICS_PATH`              | ❌ | Path for the Prometheus metrics endpoint. Default `/metrics` |
| `METRICS_ADDRESS`           | ❌ | When set (e.g. `:9090`), serve metrics on a **separate** listener at this address instead of the main server. When empty and `ENABLE_METRICS=true`, metrics are served on the main server at `METRICS_PATH` |
| `ENABLE_DYNAMIC_CLIENT_REGISTRATION` | ❌ | Allow clients to self-register via the `/register` endpoint (RFC 7591). Default `false`. When `false`, `/register` returns `403` and the authorization-server metadata omits `registration_endpoint`; existing clients keep working. See "Dynamic Client Registration" |
| `MAX_DYNAMIC_CLIENTS`       | ❌ | Maximum number of Dynamic Client Registration clients allowed at once. When DCR is enabled, `/register` rejects new registrations with `429` once this many DCR clients exist (does not store). **Default `100`** so the anti-DB-fill protection is on by default; set to `0` for **unlimited**. Statically/pre-registered clients are never counted against this cap. See "Dynamic Client Registration" |
| `DYNAMIC_CLIENT_TTL`        | ❌ | Idle lifetime of a DCR-registered client as a Go duration (e.g. `720h`). When `> 0`, a registered client expires at `issued_at + TTL`, extended to `now + TTL` on each successful token grant; recommended `>= COOKIE_REFRESH`. An expired `client_id` is rejected by the `/authorize` and `/token` client lookup (`invalid_client`) and the client is garbage-collected by the periodic cleanup. **Default `0` = no expiry** (back-compat). Statically/pre-registered clients are never given a TTL and are never GC'd. See "Dynamic Client Registration" |
| `DCR_ALLOWED_REDIRECT_HOSTS` | ❌ | Restricts which `https` redirect URI hosts are accepted at `/register` and enforced again at `/authorize`. **Unset (default) = any `https` host** (back-compat). `none` or set-but-empty = reject every `https` redirect (loopback `http` and private-use schemes stay allowed; **recommended for CLI/desktop-only deployments**). Otherwise a comma-separated list of exact hostnames, e.g. `claude.ai,chatgpt.com`: case-insensitive, hostname only (an explicit port on an allowed host is accepted), no wildcard or suffix matching. Internationalized hosts must be listed in punycode (`xn--`) form. Entries with a scheme, path, port or wildcard are rejected at startup. See "Dynamic Client Registration" |
| `EXTERNAL_BASE_URL`         | ❌ | Authoritative external base URL of the proxy (e.g. `https://auth.example.com`). When set, it **overrides and ignores** the client-supplied `X-Mcp-Oauth-Proxy-URL` and `X-Forwarded-Proto` headers entirely when deriving the external base URL (which feeds redirect URIs, OAuth metadata, and the `WWW-Authenticate` `resource_metadata`) **and** the automatic cookie `Secure` decision (the scheme is taken from this URL), **regardless of `TRUST_FORWARDED_HEADERS`**. Must be an absolute `http`/`https` URL with a host and no path/query/fragment (validated at startup). **Recommended** behind a load balancer (e.g. an ALB) that does not strip arbitrary client-supplied headers, since those forwarded headers are otherwise spoofable |
| `XFF_TRUSTED_HOP_COUNT`     | ❌ | Number of trusted proxy hops in front of this server, used to pick the per-IP rate-limit client IP from `X-Forwarded-For` (only when `TRUST_FORWARDED_HEADERS=true`). The `X-Forwarded-For` chain is appended left-to-right, so the **rightmost** entries are added by the closest trusted proxies: with `N` hops the real client IP is the entry `N` positions from the **right**, and spoofed client-supplied entries to the left are ignored. Default `0` trusts **no** `X-Forwarded-For` entry and uses `RemoteAddr`, so a single spoofed `X-Forwarded-For` cannot rotate the rate-limit key. **Warning:** leaving this unset (`0`) behind a trusted load balancer (e.g. an ALB) collapses **all** clients onto a single rate-limit key (the load balancer's `RemoteAddr`), so one heavy user exhausts the shared quota for everyone. Operators behind a trusted LB **must** set this to their hop count (`1` for a single ALB) for correct, non-spoofable per-client keys. `X-Real-IP` is never used for the key. In **proxy** mode the same selection decides the upstream `X-Forwarded-For`: the selected client IP through the rightmost entry, plus the peer IP; entries to its left (client-spoofable), a malformed or too-short chain, or hop count `0` leave just the peer IP. The inbound `Forwarded`, `X-Forwarded-Uri`, `X-Real-IP`, `X-Forwarded-Port`, `X-Forwarded-Prefix` and path-override (`X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI`, `X-Forwarded-Path`, `X-Envoy-Original-Path`) headers are never passed to the upstream |
| `TRUST_FORWARDED_HEADERS`   | ❌ | Trust client-supplied forwarded headers (`X-Mcp-Oauth-Proxy-URL`, `X-Forwarded-Proto`, `X-Forwarded-For`). Default `true` preserves behavior. This toggle governs: (1) the external base URL (which feeds redirect URIs, OAuth metadata, and the `WWW-Authenticate` `resource_metadata`), derived from `X-Mcp-Oauth-Proxy-URL` / `X-Forwarded-Proto` — **unless `EXTERNAL_BASE_URL` is set, which takes precedence**; (2) whether `X-Forwarded-For` is consulted for the per-IP rate-limit client IP for `/authorize`, `/token`, `/register` (the specific entry is selected by `XFF_TRUSTED_HOP_COUNT`, default `0` = use `RemoteAddr`); and (3) the automatic cookie `Secure` decision (`COOKIE_SECURE=auto`), derived from `X-Forwarded-Proto` (or from `EXTERNAL_BASE_URL` when set). Set `false` when the proxy is **not** behind a trusted reverse proxy: the proxy then ignores all of those forwarded headers and instead derives the scheme from the connection (TLS), the host from the request `Host` header, and the rate-limit client IP from `RemoteAddr` — so a client cannot spoof `X-Forwarded-For` to rotate the rate-limit key or spoof `X-Forwarded-Proto` to flip the cookie `Secure` flag. Note that the `Host` header itself should be constrained by a fronting reverse proxy / allowed-host config at the infrastructure layer. **Trust boundary:** only leave this `true` when every request reaches the proxy through an edge proxy that **overwrites** (not appends to or passes through) `X-Mcp-Oauth-Proxy-URL`, `X-Forwarded-Proto` and `X-Forwarded-For`; otherwise a client that reaches the proxy directly can steer the external base URL, the upstream `X-Forwarded-Host` and the rewritten `Location` host. Setting `EXTERNAL_BASE_URL` removes that exposure for the base URL; startup logs a warning when this is `true` and `EXTERNAL_BASE_URL` is unset. See also `EXTERNAL_BASE_URL` and `XFF_TRUSTED_HOP_COUNT` |

You should generate a random 32-byte AES key for the `ENCRYPTION_KEY` environment variable using the following command:

```bash
openssl rand -base64 32
```

### Session & cookie lifetime

The session/cookie lifetimes and cookie security attributes are configurable.
**The defaults reproduce the previous behavior exactly**, so existing deployments
need no changes.

- `COOKIE_EXPIRE` (default `1h`) sets the access-token lifetime, the access
  cookie `Max-Age`, and the `expires_in` value in token responses.
- `COOKIE_REFRESH` (default `720h`, i.e. 30 days) sets the refresh-token
  lifetime, the refresh cookie `Max-Age`, and the authorization grant expiry
  (which mirrors the refresh token). Both slide forward on every successful
  refresh, so `COOKIE_REFRESH` is an idle timeout rather than a fixed deadline:
  a session that refreshes at least once per `COOKIE_REFRESH` is not forced to
  log in again by expiry. There is no absolute session lifetime; the allowlist
  is re-checked on every refresh against the identity stored at login.
- Both accept a Go duration string parsed with
  [`time.ParseDuration`](https://pkg.go.dev/time#ParseDuration) (e.g. `30m`,
  `90m`, `2h`, `720h`). Values must be strictly positive; a non-positive or
  unparseable value is rejected at startup.
- `COOKIE_SECURE` controls the cookie `Secure` attribute: `auto` (default) sets
  `Secure` only when the request is detected as HTTPS (preserving the prior
  behavior), `true` always sets it, and `false` never sets it.
- `COOKIE_SAMESITE` controls the cookie `SameSite` attribute: `lax` (default),
  `strict`, or `none`.

> [!NOTE]
> `COOKIE_SAMESITE=none` requires `COOKIE_SECURE=true`. Browsers reject
> `SameSite=None` cookies that are not also `Secure`, so this combination is
> rejected at startup with a clear error. (`auto` is not sufficient because it
> cannot guarantee the cookie is always marked `Secure`.)

### Health & metrics

Kubernetes-style health probes and optional Prometheus metrics. **The defaults
preserve existing behavior**, so deployments need no changes: the probes are
always on, metrics are off, and the legacy `/health` route keeps working.

**Liveness vs readiness**

- **Liveness** (`HEALTH_PATH`, default `/healthz`) returns `200` with
  `{"status":"ok"}` unconditionally. It performs **no** dependency checks — it
  only reports that the process is up and serving. Use it for the Kubernetes
  liveness probe.
- **Readiness** (`READY_PATH`, default `/readyz`) checks the proxy's critical
  dependency (a database ping with a short timeout). It returns `200` when the
  database is reachable and `503` with a small JSON body when it is not. Use it
  for the Kubernetes readiness probe so traffic is only routed once the data
  store is reachable.

> [!IMPORTANT]
> **Readiness fails closed when id_token verification is configured but cannot
> be initialized.** When OIDC id_token verification is expected (issuer, JWKS
> URL, and client ID all configured) but the verifier cannot be built after
> startup retries, `READY_PATH` returns `503`
> (`{"status":"unavailable","reason":"id_token verification unavailable"}`) so
> the instance takes **no** traffic rather than silently degrading
> authorization to userinfo-email-only with the signed-claim checks
> (`hd`/`groups`/`azp`/`aud`/`iss`) disabled. Liveness (`HEALTH_PATH`) stays
> `200` so the pod is taken out of rotation, not crash-looped — restart or
> recovery of the JWKS endpoint clears the condition. A non-OIDC setup (no JWKS
> URL configured) is unaffected: a nil verifier is legitimate there and
> readiness stays healthy.

The probe endpoints are registered at the **root** (never under `ROUTE_PREFIX`,
mirroring the `.well-known/*` metadata) so probe paths stay stable, and they are
**unauthenticated** and not rate-limited so probes always succeed. They use
exact paths and therefore never fall into the catch-all proxy route.

> [!NOTE]
> The legacy `/health` route is kept as a **back-compat alias of liveness** and
> still returns `200` with `{"status":"ok"}`. Unlike the new probes, `/health`
> remains mounted under `ROUTE_PREFIX` (its historical behavior). When the
> liveness probe is configured to that same path (e.g. `HEALTH_PATH=/health`
> with no prefix) it simply *is* the liveness route — the duplicate legacy
> registration is skipped, so there is no startup collision. Prefer
> `HEALTH_PATH`/`READY_PATH` for new deployments.

**Metrics**

- Set `ENABLE_METRICS=true` to expose Prometheus metrics. Metrics use a private
  (non-default) registry so multiple instances do not collide.
- When `METRICS_ADDRESS` is **empty**, metrics are served on the **main server**
  at `METRICS_PATH` (default `/metrics`).
- When `METRICS_ADDRESS` is **set** (e.g. `:9090`), metrics are served on a
  **separate listener** at that address and `METRICS_PATH`, and are **not**
  mounted on the main server. The separate listener shuts down gracefully
  alongside the main server on `SIGINT`/`SIGTERM`.
- When `ENABLE_METRICS=false` (default), no metrics endpoint is mounted and no
  second listener is started.

Exposed metric names:

- `http_requests_total{code,method}` — total HTTP requests by response code and
  method.
- `http_request_duration_seconds{method}` — request latency histogram by method.
- Standard `go_*` and `process_*` runtime/process collectors.

## Dynamic Client Registration

The proxy implements [RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591)
Dynamic Client Registration (DCR): clients may self-register by POSTing their
metadata to `/register`. This is **disabled by default**. Set
`ENABLE_DYNAMIC_CLIENT_REGISTRATION=true` only when unauthenticated client
self-registration is required. When disabled:

- `POST /register` returns **`403 Forbidden`** with an OAuth error body
  (`{"error":"access_denied","error_description":"dynamic client registration is disabled"}`).
  A `403` is used (rather than `404`) so callers can tell the endpoint exists but
  is switched off.
- The authorization-server metadata
  (`/.well-known/oauth-authorization-server`) **omits** `registration_endpoint`
  (and `registration_endpoint_auth_methods_supported`) so clients do not attempt
  DCR.
- **Existing / already-registered clients keep working.** Disabling DCR only
  blocks *new* self-registration; stored clients continue to authenticate and
  authorize normally.

When DCR is enabled, registrations are still hardened against
consent-phishing / authorization-code interception:

- **Redirect URIs are restricted.** Each `redirect_uris` entry must be either
  `https://` (any host) or loopback `http://` (`127.0.0.1`, `localhost`, or
  `[::1]`, with an optional port/path — what CLI clients such as Claude Code and
  Codex use). Non-loopback `http://`, URL **fragments** (`#…`), **embedded
  credentials** (`user:pass@…`), and **wildcards** (`*`) are rejected with a
  `400` and `invalid_redirect_uri` (RFC 7591).
- **`https` redirect hosts can be allowlisted.** By default any `https` host is
  accepted, so anyone who can reach `/register` could register
  `https://attacker.example/cb` and phish an allowed user into sending the
  authorization code there (PKCE does not help: the attacker chose the
  challenge). Set `DCR_ALLOWED_REDIRECT_HOSTS` to close this:
  - unset: any `https` host (back-compat);
  - `none` (or set but empty): reject every `https` redirect URI; loopback
    `http` and private-use schemes still work. **Recommended for deployments
    that only serve CLI/desktop MCP clients.**
  - a comma-separated host list (e.g. `claude.ai,chatgpt.com`): `https` is
    accepted only on an exact, case-insensitive hostname match (no wildcard or
    suffix matching; the port is ignored, so `https://claude.ai:8443/cb`
    matches `claude.ai`). Internationalized hosts must be listed in punycode
    (`xn--`) form. Malformed entries fail startup.

  The same check runs at `/authorize` and `/callback`, so clients registered before the setting
  was tightened stop working for a disallowed `https` host.
- **PKCE S256 is mandatory for public clients.** A public client (one registered
  with `token_endpoint_auth_method: "none"` or without a usable client secret)
  must send a `code_challenge` with `code_challenge_method=S256` at `/authorize`;
  a missing challenge or `plain` is rejected. The token endpoint also refuses to
  redeem a public-client authorization code that lacks a bound PKCE challenge, so
  PKCE cannot be bypassed. Confidential clients (with a secret) are unaffected.

DCR is also bounded so an unauthenticated caller cannot fill the database:

- **A registration cap is enforced.** `MAX_DYNAMIC_CLIENTS` limits how many
  DCR-registered clients may exist at once. `/register` runs an efficient count
  before storing and, once the cap is reached, rejects new registrations with a
  `429 Too Many Requests` and an `invalid_client_metadata` error **without
  storing**. The **default is `100`** (finite, so the protection is on by
  default); set `MAX_DYNAMIC_CLIENTS=0` for unlimited. Statically/pre-registered
  clients do not count against the cap.
- **An optional idle TTL expires stale clients.** When `DYNAMIC_CLIENT_TTL > 0`,
  each newly registered client is stamped with an expiry of `issued_at + TTL`,
  and every successful `/token` grant (authorization code or refresh) slides it
  to `now + TTL`, so only clients that stop using the proxy expire. An expired
  `client_id` is treated as not-found by the `/authorize` and `/token` client
  lookup (`invalid_client`) and is never revived; a periodic garbage collector
  (the same hourly cleanup that prunes expired tokens) deletes expired clients.
  Set `DYNAMIC_CLIENT_TTL >= COOKIE_REFRESH`, otherwise an agent's client can
  expire while its refresh token is still valid. The **default is `0` = no
  expiry** (back-compat). Only DCR-registered clients get a TTL;
  statically/pre-registered clients (expiry `0`) are never expired or GC'd.
- **`/register` is rate-limited.** The endpoint is behind the same per-IP rate
  limiter as `/authorize` and `/token` (see `TRUST_FORWARDED_HEADERS` /
  `XFF_TRUSTED_HOP_COUNT` for how the client IP is derived).

## Authorization / Allowlist

> [!WARNING]
> **BREAKING CHANGE — DENY-ALL BY DEFAULT.** With **none** of the `ALLOWED_*`
> variables set, the proxy now **denies every authenticated user** (fail-closed,
> for parity with oauth2-proxy). This is a deliberate change from the previous
> "any authenticated user is allowed" behavior. To restore the old open behavior
> explicitly, set `ALLOWED_EMAIL_DOMAINS=*`.

The proxy enforces **who** may use it directly against the verified IdP identity,
in addition to verifying that the user is authenticated. Authorization is decided
**claims-first** off the verified `id_token`, falling back to the provider
userinfo endpoint only for an attribute a configured rule needs but the
`id_token` did not supply. If a required attribute is still missing, the request
is **denied** (fail-closed).

### Rules

If any allow input is set, a request is allowed if it matches **at least one**
rule (rules OR together); otherwise it is denied with a clear `403`
(`access_denied`).

- **`ALLOWED_EMAILS`** / **`ALLOWED_EMAILS_FILE`** — explicit email addresses.
  Matching is case-insensitive and trimmed. The file lists one email per line;
  blank lines and lines starting with `#` are ignored. The file is **merged**
  with `ALLOWED_EMAILS` and loaded **once at startup** (reload requires a
  restart).
- **`ALLOWED_EMAIL_DOMAINS`** — the domain after `@`, case-insensitive. The
  special value `*` allows **any** authenticated user (the escape hatch that
  restores the legacy open behavior; mirrors oauth2-proxy `--email-domain=*`).
- **`ALLOWED_GROUPS`** — allowed if the user's groups intersect this list. The
  groups claim name is configurable via **`GROUPS_CLAIM`** (default `groups`).
- **`ALLOWED_GOOGLE_HOSTED_DOMAINS`** — checked against the OIDC `hd` claim.
  Like the email/domain rules, this also requires a **verified** email.

> [!NOTE]
> **Email verification required.** An email, email-domain, or Google
> hosted-domain (`hd`) rule is satisfied only when the IdP asserts
> `email_verified == true`. An unverified email will NOT match these rules.

> [!NOTE]
> **Multi-audience id_tokens.** When the verified `id_token`'s `aud` claim has
> more than one value, the `azp` (authorized party) claim must be present and
> equal to the OAuth client ID (OIDC Core 3.1.3.7). A single-valued `aud` does
> not require `azp`.

> [!WARNING]
> **Don't combine `ALLOWED_EMAIL_DOMAINS` with `ALLOWED_GOOGLE_HOSTED_DOMAINS`
> expecting both to be required.** Allow rules are OR-combined. The email-domain
> rule matches on the email **suffix**, while the Google hosted-domain rule
> matches the signed, unspoofable `hd` claim. Setting both lets an account whose
> email merely ends in the domain — but which is **not** in the Workspace —
> through. For a hard Workspace boundary use `ALLOWED_GOOGLE_HOSTED_DOMAINS`
> **alone** (or an explicit `ALLOWED_EMAILS` list); do not pair it with
> `ALLOWED_EMAIL_DOMAINS`.

### Re-checked on every refresh

The allowlist is re-evaluated on **every token refresh**. If a previously
allowed user no longer matches (e.g. removed from `ALLOWED_EMAILS`), their
session is revoked on the next refresh and they must re-authenticate (the agent
receives a `401`; browser sessions are sent back through login). When a refresh
returns a fresh `id_token` it is re-verified and the stored claims are updated
before the re-check; otherwise the stored claims (or userinfo) are used.

#### Revocation-latency contract

Re-evaluation happens at refresh time, not on every request, so revocation is
not instantaneous. The latency depends on the client type and on *what* changed:

- **Allowlist config change** (you edit `ALLOWED_EMAILS`/`ALLOWED_*` and
  restart, or change a watched file): for **browser/cookie** clients the
  proxy re-checks when the access token is within ~15 minutes of expiry and on
  the standard `refresh_token` grant, so access ends within roughly the access
  TTL (`COOKIE_EXPIRE`, default 1h). For **bearer (Authorization-header) API**
  clients there is no cookie refresh — the allowlist is re-checked only when the
  proxy refreshes the upstream IdP token (i.e. when the stored IdP access token
  is near expiry), so a de-authorized API client retains access until that IdP
  token's TTL elapses.
- **IdP-side membership change** (a user is removed from a group, or their `hd`
  changes, at the identity provider): this is only observed once **fresh claims**
  arrive, which happens when a refresh returns a new `id_token`. The cookie
  refresh path re-authorizes against the **stored** grant claims, so an IdP group
  removal is not seen until the next IdP-token refresh brings updated claims.

In short: revocation is bounded by the access-token / IdP-token TTLs, not
immediate. For tighter bounds, lower `COOKIE_EXPIRE` (and your IdP's access-token
lifetime). Immediate revocation would require per-request re-validation, which is
intentionally out of scope.

### `OAUTH_ISSUER_URL`

When verifying the IdP `id_token`, the expected issuer (`iss`) defaults to the
origin (`scheme://host`) of `OAUTH_AUTHORIZE_URL`. For providers with a
path-based issuer (e.g. Keycloak `https://host/realms/your-realm`), set
`OAUTH_ISSUER_URL` to the exact issuer string; it overrides the derived value.

The expected issuer is matched **exactly** against the token's `iss`. Set
`OAUTH_ISSUER_URL` to precisely the string your provider emits — validate it
against a real id_token from staging before production. For Google this is
`https://accounts.google.com`; note Google has historically also emitted the
scheme-less form `accounts.google.com`, so if verification fails closed with an
issuer mismatch, confirm the exact `iss` your tenant returns.

### Recipe: drop Keycloak, point at Google directly

```bash
export OAUTH_CLIENT_ID="...apps.googleusercontent.com"
export OAUTH_CLIENT_SECRET="..."
export OAUTH_AUTHORIZE_URL="https://accounts.google.com"
export OAUTH_JWKS_URL="https://www.googleapis.com/oauth2/v3/certs"
export SCOPES_SUPPORTED="openid,profile,email"
# Authorize exactly who may use the proxy:
export ALLOWED_EMAILS="alice@example.com,bob@example.com"
# or by domain / Google hosted domain:
# export ALLOWED_EMAIL_DOMAINS="example.com"
# export ALLOWED_GOOGLE_HOSTED_DOMAINS="example.com"
```

**Different Auth Provider URLs:**

- Google: `https://accounts.google.com`
- Microsoft: `https://login.microsoftonline.com/common/oauth2/v2.0/authorize`
- GitHub: `https://github.com/login/oauth/authorize`

## Graceful re-authentication

When a session/token expires, or an upstream/refresh is rejected, the proxy
recovers cleanly instead of returning a bare `500` or a half-written stream:

- **Agents (non-browser clients)** receive a `401` carrying a
  `WWW-Authenticate` challenge plus a pointer to the protected-resource
  metadata, so they can re-run discovery / PKCE:

  ```
  WWW-Authenticate: Bearer error="invalid_token", error_description="...", resource_metadata="<base-url>/.well-known/oauth-protected-resource<path>"
  ```

  with a JSON body `{"error":"invalid_token","error_description":"..."}`. This is
  the same challenge whether the token is invalid at initial validation, the
  in-request access token expired with no refresh token, or the upstream refresh
  was rejected.
- **Browsers** (a `mozilla` user-agent on a non-MCP path) are redirected back
  through the IdP login flow (`302`, with `X-Redirect-URL` set) rather than
  shown a JSON error.
- **Refresh tokens renew silently**: when a session is within its refresh
  window, the proxy rotates the access/refresh tokens transparently and the
  request proceeds — no full re-login.
- **A user de-authorized mid-session** (removed from the allowlist) is revoked
  and challenged on the next refresh: the whole session is revoked first, then
  the agent receives the `401` challenge above (browsers are sent back to
  login).

## Forwarding the ID token to the upstream

By default the proxy forwards nothing on the upstream `Authorization` header:
the inbound `Authorization` is stripped and the OAuth access token is exposed
only via `X-Forwarded-Access-Token`. Some upstreams want to validate the
**verified OIDC id_token** themselves (for example Grafana's `[auth.jwt]`,
which validates a JWT against the IdP's JWKS). Two settings enable this:

- **`AUTHORIZATION_HEADER_TOKEN`** — `none` (default), `access_token`, or
  `id_token`.
  - `none`: current behavior. No `Authorization` is set on the upstream
    request.
  - `access_token`: sets `Authorization: Bearer <access_token>`.
    `X-Forwarded-Access-Token` is still sent as before.
  - `id_token`: forwards the verified id_token. With no custom header it is
    sent as `Authorization: Bearer <id_token>`.
- **`ID_TOKEN_HEADER`** — optional custom header that carries the **raw**
  id_token (a bare JWT, **no `Bearer ` prefix**), e.g.
  `ID_TOKEN_HEADER=X-Id-Token`. The `Authorization` header always uses the
  `Bearer ` prefix; only custom headers carry the bare JWT.

Example (Grafana validating the id_token via `[auth.jwt]`):

```bash
export OAUTH_JWKS_URL="https://accounts.google.com/.well-known/openid-configuration/jwks"
export AUTHORIZATION_HEADER_TOKEN="id_token"
# or send it on a dedicated header instead of Authorization:
# export ID_TOKEN_HEADER="X-Id-Token"
```

**Startup validation (no silent "one wins").** The proxy refuses to start when
two directives target the same header:

- `AUTHORIZATION_HEADER_TOKEN=id_token` together with a non-empty
  `ID_TOKEN_HEADER` (two directives for the id_token destination — use one).
- `ID_TOKEN_HEADER` resolving to `Authorization` while
  `AUTHORIZATION_HEADER_TOKEN=access_token` (both land on `Authorization`).
- `ID_TOKEN_HEADER` resolving to `X-Forwarded-Access-Token` (collides with the
  proxy's access-token header).
- Any `AUTHORIZATION_HEADER_TOKEN` value outside `none|access_token|id_token`.

**Staleness / refresh caveat.** id_tokens are short-lived. Before forwarding,
the proxy checks the stored id_token's `exp` and **never forwards a stale (or
absent) token** — the header is simply omitted. On an IdP token refresh the
proxy re-verifies and updates the stored id_token; however, **if the IdP does
not issue a fresh id_token on refresh, forwarding stops** (the header is
omitted) rather than sending an expired token. Request a refresh-capable
id_token (e.g. include the `openid` scope and, where required by the provider,
`access_type=offline`) if you rely on continuous id_token forwarding.

## Inbound header hygiene

An upstream MCP server may trust identity headers that the proxy does **not**
otherwise manage (for example `X-Forwarded-Groups` or the oauth2-proxy
`X-Auth-Request-*` family). Without protection, a client could set those headers
on its request and have them pass straight through to the upstream, spoofing an
identity the proxy never asserted.

**Always neutralized (regardless of this setting).** The four proxy-managed
identity headers — `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Name`,
`X-Forwarded-Access-Token` — and `Authorization` are always re-derived from the
verified session (set when a value is available, deleted otherwise), so an
inbound spoofed value for any of these can never reach the upstream.

**`STRIP_INBOUND_IDENTITY_HEADERS`** (default `false`) extends this protection
to the broader identity/forwarded family. When `true`, the proxy DELETES the
following inbound headers from the upstream request **before** writing its own
derived headers, so legitimately-derived values are still sent afterward:

- `Authorization`
- `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Name`,
  `X-Forwarded-Access-Token`
- `X-Forwarded-Groups`, `X-Forwarded-Preferred-Username`,
  `X-Forwarded-Preferred-User`, `X-Forwarded-Auth`
- `X-Auth-Request-User`, `X-Auth-Request-Email`, `X-Auth-Request-Groups`,
  `X-Auth-Request-Preferred-Username`, `X-Auth-Request-Access-Token`,
  `X-Auth-Request-Authorization`, `X-Auth-Request-Redirect`
- `X-Remote-User`, `X-Remote-Email`, `X-Remote-Groups` (nginx/Apache style)
- the configured **`ID_TOKEN_HEADER`** (if set), so a spoofed inbound id_token
  value cannot survive even when no valid id_token is forwarded

Routing/transport headers (`X-Forwarded-Host`, `X-Forwarded-Proto`,
`X-Forwarded-For`, `X-Forwarded-Uri`) are not part of this list. In proxy mode
the proxy is authoritative for them regardless of this setting: it sets
`X-Forwarded-Host`/`X-Forwarded-Proto`, forwards only the trusted suffix of
`X-Forwarded-For` (see `XFF_TRUSTED_HOP_COUNT`), and removes client-supplied
`Forwarded`, `X-Forwarded-Uri`, `X-Real-IP`, `X-Forwarded-Port`,
`X-Forwarded-Prefix` and the path-override headers `X-Original-URL`,
`X-Rewrite-URL`, `X-Original-URI`, `X-Forwarded-Path` and
`X-Envoy-Original-Path`.

**Headers the proxy does not own pass through unchanged.** Any other
client-supplied header reaches the upstream as sent. That includes
client-IP headers (`True-Client-IP`, `CF-Connecting-IP`, `X-Client-IP`,
`X-Cluster-Client-IP`), scheme/host headers (`X-Forwarded-Server`,
`X-Forwarded-Ssl`, `X-Forwarded-Scheme`, `Front-End-Https`, `X-Url-Scheme`,
`X-Original-Host`, `X-Host`) and `X-Http-Method-Override`. Upstreams must not
use these for authorization, client-IP, scheme or routing decisions behind this
proxy; rely on the proxy-managed headers above instead. If an upstream trusts
`X-Remote-*`, `X-Forwarded-Groups`, `X-Auth-Request-*` or similar identity
headers, set `STRIP_INBOUND_IDENTITY_HEADERS=true` (recommended for most
deployments), because with the default `false` client-supplied values for those
headers are forwarded.

In **proxy** mode the strip is applied to the outbound request the proxy makes
to the upstream, so a spoofed client header cannot reach the upstream. In
**forward-auth** mode the proxy only controls the headers it writes onto its own
auth-check response; sanitizing the original client request that the gateway
(nginx, Caddy, etc.) ultimately forwards to the upstream is the **gateway's**
responsibility — configure it to not pass client-supplied identity headers
through.

When `false` (the default), existing behavior is unchanged: only the four
managed headers + `Authorization` are neutralized, and the broader family passes
through.

## VSCode Setup

Create a `.vscode/mcp.json` file in your workspace:

```json
{
  "servers": {
    "oauth-gmail": {
      "type": "http",
      "url": "http://localhost:8080/mcp/gmail"
    }
  }
}
```

**Authentication Flow:**

- VSCode opens browser for OAuth authentication
- Sign in with your account and grant permissions
- VSCode receives access token and communicates with the Gmail MCP server
- Use Copilot panel to interact with your emails

## License

This project is licensed under the Apache License 2.0.
