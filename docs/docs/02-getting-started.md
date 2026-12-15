---
title: Getting Started
---

This guide will help you quickly get MCP OAuth Proxy up and running.

## Prerequisites

- Docker installed on your system
- An OAuth provider account (Google, Microsoft, GitHub, etc.)
- A running MCP server to proxy to

## Quick Start

### 1. Setup OAuth Credentials

OAuth credentials (Client ID and Client Secret) are used by the proxy to authenticate with external providers on behalf of your users. When users sign in, the proxy uses these credentials to verify their identity and obtain access tokens for external services.

#### Google OAuth

1. **Create Project**: Go to [Google Cloud Console](https://console.cloud.google.com/) and create a new project or select an existing one
2. **Enable APIs**: In the API & Services dashboard, click "Enable APIs and Services" and enable:
   - Google+ API (for basic profile info)
   - Any additional APIs your MCP server needs (Gmail, Drive, etc.)
3. **Configure OAuth Consent Screen**:
   - Go to "OAuth consent screen" in the sidebar
   - Go to "Audience"
   - Choose "External" for user type
   - Add users email address that you authorize to use the application
4. **Create OAuth Client**:
   - Go to "Credentials" in the sidebar
   - Click "Create Credentials" > "OAuth 2.0 Client IDs"
   - Choose "Web application" as application type
   - Give your client a name (e.g., "MCP OAuth Proxy")
   - Under "Authorized JavaScript origins", add: `http://localhost:8080`
   - Under "Authorized redirect URIs", add: `http://localhost:8080/callback`
   - Click "Create"
   - A dialog will show your **Client ID** and **Client Secret** - copy both immediately. You will need to use these in the next step.

#### Microsoft OAuth

1. **Azure Portal**: Go to [Azure Portal](https://portal.azure.com/).
2. **App Registration**:
   - Click "App registrations" > "New registration"
   - Name your application
   - Set redirect URI to `http://localhost:8080/callback`
   - Click "Register"
3. **Configure Permissions**:
   - Go to "API permissions"
   - Add permissions for Microsoft Graph (e.g., `User.Read`, `Mail.Read`)
4. **Create Secret**:
   - Go to "Certificates & secrets"
   - Click "New client secret"
   - Copy the **Client Secret** (save immediately - it won't be shown again)
   - Copy the **Application (client) ID** from the Overview page

#### GitHub OAuth

1. **GitHub Settings**: Go to GitHub Settings > Developer settings > [OAuth Apps](https://github.com/settings/applications/new)
2. **Create OAuth App**:
   - **Application name**: Your app name
   - **Homepage URL**: Your application's homepage
   - **Authorization callback URL**: `http://localhost:8080/callback`
   - **Application description**: Optional description
3. **Get Credentials**:
   - Click "Register application"
   - Copy your **Client ID**
   - Generate a **Client Secret** and copy it immediately

### 2. Setup Your MCP Server

The OAuth proxy requires a streamable HTTP MCP server to proxy requests to. Your MCP server must:

- **Support Streamable HTTP transport** - Accept HTTP requests (not just stdio)
- **Be accessible** - Running and reachable from the proxy container

**Example MCP Server Setup:**

```bash
# Example using Obot's Gmail MCP server
git clone https://github.com/obot-platform/tools
cd google/gmail
uv run python -m obot_gmail_mcp.server
```

This will start the server at http://localhost:9000/mcp/gmail.

:::note
If you are using gmail mcp server, make sure you setup google oauth credentials as described in the [Google OAuth](#google-oauth) section.
:::

### 3. Run OAuth Proxy

:::note
Different Auth provider have different authorize urls. Make sure you use the correct one for your auth provider. Here is a list of authorize urls for different auth providers:

- Google: https://accounts.google.com
- Microsoft: https://login.microsoftonline.com/common/oauth2/v2.0/authorize
- GitHub: https://github.com/login/oauth/authorize

Make sure you are supplying the correct authorize url in the environment variables `OAUTH_AUTHORIZE_URL`.

:::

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

1. **Download Latest Release**:

   - Go to [GitHub Releases](https://github.com/obot-platform/mcp-oauth-proxy/releases)
   - Download the appropriate binary for your platform (Linux, macOS, Windows)

2. **Run with Environment Variables**:

   ```bash
   # Set environment variables
   export OAUTH_CLIENT_ID="your-client-id"
   export OAUTH_CLIENT_SECRET="your-client-secret"
   export OAUTH_AUTHORIZE_URL="https://accounts.google.com"
   export SCOPES_SUPPORTED="openid,email,profile,https://www.googleapis.com/auth/gmail.readonly"
   export MCP_SERVER_URL="http://localhost:9000/mcp/gmail"
   export ENCRYPTION_KEY="your-encryption-key"

   # Run the binary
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
| `OAUTH_JWKS_URL`      | ❌       | Provider JWKS endpoint; enables OIDC `id_token` verification (needed for group / Google `hd` allowlist rules) |
| `OAUTH_ISSUER_URL`    | ❌       | Expected `id_token` issuer (`iss`). Overrides the issuer derived from `OAUTH_AUTHORIZE_URL`; required for path-based issuers such as Keycloak (`https://host/realms/x`) |

The options below are all optional and grouped by area; see the dedicated sections that follow for details. Defaults preserve the proxy's previous behavior **except** the authorization allowlist, which is deny-by-default once any allow rule is set.

:::note
You can generate a random encryption key using the following command:

```bash
openssl rand -base64 32
```

Make sure you are storing the encryption key in a secure way.

:::

:::note
By default, you can use the proxy with sqlite database and it will store the db locally in a file called `oauth-proxy.db`.

In production, it is recommended to use postgres database. You can use the following command to create a postgres database:

```bash
docker run -d --name mcp-oauth-proxy-postgres -p 5432:5432 -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=oauth-proxy postgres
```

Then you can set the `DATABASE_DSN` environment variable to the connection string of your postgres database.
For example:

```bash
DATABASE_DSN="postgresql://postgres:postgres@localhost:5432/oauth-proxy"
```

:::

## Authorization & allowlist

By default the proxy forwards **any** user the OAuth provider authenticates. To restrict who may use it, configure one or more allow rules. As soon as **any** rule is set, access becomes **deny-by-default** (oauth2-proxy parity): a request must match at least one rule, otherwise it is rejected with a clear `403`.

| Variable                        | Required | Description                                                                                     |
| ------------------------------- | -------- | ----------------------------------------------------------------------------------------------- |
| `ALLOWED_EMAILS`                | ❌       | Comma-separated list of allowed email addresses (case-insensitive)                              |
| `ALLOWED_EMAILS_FILE`           | ❌       | Path to a file of allowed emails, one per line (blank lines and `#` comments ignored)           |
| `ALLOWED_EMAIL_DOMAINS`         | ❌       | Comma-separated list of allowed email domains. The special value `*` allows **any** authenticated user |
| `ALLOWED_GROUPS`                | ❌       | Comma-separated list of allowed groups (matched against the `id_token` groups claim)            |
| `GROUPS_CLAIM`                  | ❌       | `id_token` claim that carries the user's groups (default `groups`)                              |
| `ALLOWED_GOOGLE_HOSTED_DOMAINS` | ❌       | Comma-separated list of allowed Google hosted domains (checked against the `hd` claim)          |

Rules are OR-combined. Email, domain, and Google hosted-domain (`hd`) rules require a **verified** email (`email_verified == true`). Group and Google hosted-domain rules read claims from the verified OIDC `id_token`, so they require `OAUTH_JWKS_URL` to be set (and `OAUTH_ISSUER_URL` for path-based issuers).

When verifying an `id_token`, a multi-valued `aud` claim additionally requires the `azp` (authorized party) claim to be present and equal to the OAuth client ID (OIDC Core 3.1.3.7); a single-valued `aud` does not require `azp`.

:::warning
**Do not pair `ALLOWED_EMAIL_DOMAINS` with `ALLOWED_GOOGLE_HOSTED_DOMAINS` expecting both to hold.** Allow rules are OR-combined. `ALLOWED_EMAIL_DOMAINS` matches the email **suffix**, while `ALLOWED_GOOGLE_HOSTED_DOMAINS` matches the signed, unspoofable `hd` claim. Setting both admits an account whose email merely ends in the domain but is **not** in the Workspace. For a hard Workspace boundary use `ALLOWED_GOOGLE_HOSTED_DOMAINS` alone (or an explicit `ALLOWED_EMAILS` list).
:::

:::note
**Validate `OAUTH_ISSUER_URL` against a real token.** The expected issuer is matched exactly against the token's `iss`; set it to precisely what your provider emits and confirm with a staging id_token. For Google this is `https://accounts.google.com` (it has historically also emitted the scheme-less `accounts.google.com`), so if logins fail closed with an issuer mismatch, check the exact `iss` your tenant returns.
:::

:::warning
**Breaking change vs. earlier versions.** When no allow rule is configured the proxy now denies all authenticated users. To keep the previous "any authenticated user" behavior, set `ALLOWED_EMAIL_DOMAINS=*` explicitly. An empty allowlist file with no other rule denies everyone (fail-closed).
:::

:::tip Recipe: drop Keycloak, point at Google directly
Set `OAUTH_AUTHORIZE_URL=https://accounts.google.com`, supply your Google `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET`, and add `ALLOWED_EMAILS="you@example.com,teammate@example.com"`. Listed users connect; everyone else gets a `403` — no separate identity broker required.
:::

The allowlist is enforced at login and re-checked on every token refresh, so a user removed from the list loses access on their next refresh.

:::note Revocation-latency contract
Re-evaluation happens at refresh time, not per request, so revocation is bounded by the token TTLs, not instantaneous:

- **Allowlist config change**: browser/cookie clients re-check near access-token expiry and on the `refresh_token` grant (about `COOKIE_EXPIRE`, default 1h). Bearer (Authorization-header) API clients have no cookie refresh, so they are re-checked only when the proxy refreshes the upstream IdP token — a de-authorized API client keeps access until that IdP token's TTL elapses.
- **IdP-side membership change** (group / `hd` removed at the provider): observed only when a refresh returns a fresh `id_token`; the cookie refresh re-authorizes against stored claims until then.

Lower `COOKIE_EXPIRE` (and your IdP's access-token lifetime) for tighter bounds. Immediate, per-request revocation is intentionally out of scope.
:::

## Forwarding identity to the upstream

The proxy always deletes any inbound `Authorization` header and sets the `X-Forwarded-User/Email/Name/Access-Token` headers from the validated session. The options below tune what else is sent.

| Variable                         | Required | Description                                                                                                  |
| -------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------ |
| `AUTHORIZATION_HEADER_TOKEN`     | ❌       | Token to place on the upstream `Authorization` header: `none` (default), `access_token`, or `id_token`        |
| `ID_TOKEN_HEADER`                | ❌       | Custom header to carry the raw verified `id_token` (no `Bearer ` prefix). When empty and forwarding the id_token, `Authorization: Bearer <id_token>` is used |
| `STRIP_INBOUND_IDENTITY_HEADERS` | ❌       | When `true`, strip client-supplied identity headers (`X-Forwarded-*`, `X-Auth-Request-*`, `X-Remote-*`, the configured `ID_TOKEN_HEADER`) before forwarding, so a caller cannot spoof identity. Default `false`. **Recommended `true`** whenever an upstream trusts `X-Remote-*`, `X-Forwarded-Groups`, `X-Auth-Request-*` or similar headers: with `false`, client-supplied values for them are forwarded. Headers the proxy does not own (e.g. `True-Client-IP`, `CF-Connecting-IP`, `X-Forwarded-Ssl`, `X-Original-Host`, `X-Http-Method-Override`) always pass through, so upstreams must not trust them |

Colliding configurations are rejected at startup (e.g. routing two tokens to the same header). A stale/expired `id_token` is never forwarded. Forwarding the `id_token` is useful for upstreams that validate JWTs themselves (e.g. Grafana `[auth.jwt]`).

## Session & cookie lifetime

Token and cookie lifetimes plus cookie security attributes are configurable. Defaults reproduce the previous behavior (1 hour access, 30 day refresh, `Secure` auto-detected, `SameSite=Lax`).

| Variable          | Required | Description                                                                                          |
| ----------------- | -------- | ---------------------------------------------------------------------------------------------------- |
| `COOKIE_EXPIRE`   | ❌       | Access-token / access-cookie lifetime as a Go duration (e.g. `30m`, `1h`). Default `1h`; minimum `1s` |
| `COOKIE_REFRESH`  | ❌       | Refresh-token / refresh-cookie lifetime and grant expiry as a Go duration; both slide on every successful refresh (idle timeout). Default `720h` (30 days) |
| `COOKIE_SECURE`   | ❌       | `Secure` attribute policy: `auto` (default, secure when the request is HTTPS), `true`, or `false`     |
| `COOKIE_SAMESITE` | ❌       | `SameSite` attribute: `lax` (default), `strict`, or `none` (`none` requires `COOKIE_SECURE=true`)     |

## Health & metrics

| Variable          | Required | Description                                                                                       |
| ----------------- | -------- | ------------------------------------------------------------------------------------------------- |
| `HEALTH_PATH`     | ❌       | Liveness probe path, returns `200` unconditionally (default `/healthz`)                            |
| `READY_PATH`      | ❌       | Readiness probe path, returns `200` when ready else `503` (default `/readyz`). See the fail-closed note below |
| `ENABLE_METRICS`  | ❌       | Enable the Prometheus metrics endpoint (default `false`)                                           |
| `METRICS_PATH`    | ❌       | Path for the Prometheus metrics endpoint (default `/metrics`)                                      |
| `METRICS_ADDRESS` | ❌       | When set (e.g. `:9090`), serve metrics on a separate listener at this address instead of the main mux |

Probes are mounted unauthenticated at the root, so they are unaffected by any route prefix; the legacy `/health` endpoint keeps working. Metrics expose `http_requests_total` and `http_request_duration_seconds` plus standard Go/process collectors.

When OIDC id_token verification is configured (issuer, JWKS URL, and client ID all set) but the verifier cannot be initialized after startup retries, `READY_PATH` reports `503` (fail-closed) with `{"status":"unavailable","reason":"id_token verification unavailable"}` so the instance takes no traffic with verification disabled — running without it would silently degrade authorization to userinfo-email-only and drop the signed-claim checks. Liveness stays `200` (the process is up, just out of rotation). A non-OIDC setup is unaffected: a nil verifier is legitimate and readiness stays healthy.

## Advanced configuration

| Variable                             | Required | Description                                                                                                   |
| ------------------------------------ | -------- | ------------------------------------------------------------------------------------------------------------- |
| `ENABLE_DYNAMIC_CLIENT_REGISTRATION` | ❌       | Allow clients to self-register via `/register` (RFC 7591). Default `false`. When `false`, `/register` returns `403`, the metadata omits the registration endpoint, and already-registered clients keep working. When enabled, registered `redirect_uris` are restricted to `https://` or loopback `http://` (`127.0.0.1` / `localhost` / `[::1]`); fragments, embedded credentials, and wildcards are rejected with `invalid_redirect_uri`. Public clients (auth method `none` / no secret) must use PKCE `S256` — a missing or `plain` challenge is rejected at `/authorize`, and the token endpoint will not redeem a public-client code without a bound PKCE challenge |
| `MAX_DYNAMIC_CLIENTS`                | ❌       | Maximum number of Dynamic Client Registration clients allowed at once. When DCR is enabled, `/register` rejects new registrations with `429` once this many DCR clients exist (the count is checked before storing, and the over-cap request is not stored). **Default `100`** so the anti-DB-fill protection is on by default; set to `0` for **unlimited**. Statically/pre-registered clients are never counted against the cap |
| `DYNAMIC_CLIENT_TTL`                 | ❌       | Idle lifetime of a DCR-registered client as a Go duration (e.g. `720h`). When `> 0`, a registered client expires at `issued_at + TTL`, extended to `now + TTL` on each successful token grant; recommended `>= COOKIE_REFRESH`. The expired `client_id` is rejected by the `/authorize` and `/token` client lookup (`invalid_client`) and the client is garbage-collected by the periodic cleanup (the same job that prunes expired tokens). **Default `0` = no expiry** (back-compat). Only DCR-registered clients get a TTL; statically/pre-registered clients are never expired or GC'd |
| `DCR_ALLOWED_REDIRECT_HOSTS`         | ❌       | Restricts which `https` redirect URI hosts are accepted at `/register` and enforced again at `/authorize`. Unset (default) = any `https` host. `none` or set-but-empty = reject every `https` redirect (loopback `http` and private-use schemes stay allowed; recommended for CLI/desktop-only deployments). Otherwise a comma-separated list of exact hostnames (e.g. `claude.ai,chatgpt.com`), case-insensitive, hostname only, no wildcard or suffix matching; internationalized hosts must be in punycode (`xn--`) form; malformed entries fail startup |
| `EXTERNAL_BASE_URL`                  | ❌       | Authoritative external base URL of the proxy (e.g. `https://auth.example.com`). When set, it **overrides and ignores** `X-Mcp-Oauth-Proxy-URL` and `X-Forwarded-Proto` entirely when deriving the external base URL (redirect URIs, metadata, `WWW-Authenticate` `resource_metadata`) **and** the automatic cookie `Secure` scheme, **regardless of `TRUST_FORWARDED_HEADERS`**. Must be an absolute `http`/`https` URL with a host and no path/query/fragment (validated at startup). **Recommended** behind a load balancer (e.g. an ALB) that does not strip arbitrary client-supplied headers, which would otherwise be spoofable |
| `XFF_TRUSTED_HOP_COUNT`              | ❌       | Number of trusted proxy hops in front of this server, used to pick the per-IP rate-limit client IP from `X-Forwarded-For` (only when `TRUST_FORWARDED_HEADERS=true`). The chain is appended left-to-right, so with `N` hops the real client IP is the entry `N` positions from the **right**; spoofed leftmost entries are ignored. Default `0` trusts **no** entry and uses `RemoteAddr`, so a single spoofed `X-Forwarded-For` cannot rotate the rate-limit key. **Warning:** leaving this unset (`0`) behind a trusted load balancer (e.g. an ALB) collapses **all** clients onto a single rate-limit key (the load balancer's `RemoteAddr`), so one heavy user exhausts the shared quota for everyone. Operators behind a trusted LB **must** set this to their hop count (`1` for a single ALB) for correct, non-spoofable per-client keys. `X-Real-IP` is never used for the key. In proxy mode the same selection decides the upstream `X-Forwarded-For` (selected client IP through the rightmost entry, plus the peer IP; otherwise just the peer IP). The inbound `Forwarded`, `X-Forwarded-Uri`, `X-Real-IP`, `X-Forwarded-Port`, `X-Forwarded-Prefix` and path-override (`X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI`, `X-Forwarded-Path`, `X-Envoy-Original-Path`) headers are never passed to the upstream |
| `TRUST_FORWARDED_HEADERS`            | ❌       | Trust client-supplied forwarded headers (`X-Mcp-Oauth-Proxy-URL`, `X-Forwarded-Proto`, `X-Forwarded-For`). Default `true`. Governs (1) the external base URL — redirect URIs, metadata, `WWW-Authenticate` — from `X-Mcp-Oauth-Proxy-URL` / `X-Forwarded-Proto`, **unless `EXTERNAL_BASE_URL` is set, which takes precedence**; (2) whether `X-Forwarded-For` is consulted for the per-IP rate-limit client IP for `/authorize`, `/token`, `/register` (the specific entry is chosen by `XFF_TRUSTED_HOP_COUNT`, default `0` = `RemoteAddr`); and (3) the automatic cookie `Secure` decision (`COOKIE_SECURE=auto`) from `X-Forwarded-Proto` (or from `EXTERNAL_BASE_URL` when set). Set `false` when the proxy is **not** behind a trusted reverse proxy; the scheme is then derived from the connection (TLS), the host from the request `Host`, and the rate-limit client IP from `RemoteAddr`, so a client cannot spoof these headers to rotate the rate-limit key or flip the cookie `Secure` flag. `Host` should itself be constrained at the infrastructure layer. **Trust boundary:** only leave this `true` when every request reaches the proxy through an edge proxy that **overwrites** (not appends to or passes through) `X-Mcp-Oauth-Proxy-URL`, `X-Forwarded-Proto` and `X-Forwarded-For`; otherwise a client that reaches the proxy directly can steer the external base URL, the upstream `X-Forwarded-Host` and the rewritten `Location` host. Setting `EXTERNAL_BASE_URL` removes that exposure for the base URL; startup logs a warning when this is `true` and `EXTERNAL_BASE_URL` is unset. See also `EXTERNAL_BASE_URL` and `XFF_TRUSTED_HOP_COUNT` |

## Verification

You can now test your setup by using vscode MCP.

1. **Create Workspace Configuration**: Create a `.vscode/mcp.json` file in your workspace folder:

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

4. **Authentication Flow**:

- When VSCode first connects, it will open a browser for OAuth authentication
- Sign in with your Google account
- Grant the requested permissions
- VSCode will receive the access token and can now communicate with the Gmail MCP server

5. **Test the Connection**:

- Open copilot panel in vscode
- prompt to get the list of emails
- you should see the list of emails

## Example

These are the example mcp servers that run with the proxy to integrate with external services.

- [Gmail MCP Server](https://github.com/obot-platform/tools/tree/main/google/gmail)
- [Google Drive MCP Server](https://github.com/obot-platform/tools/tree/main/google/drive)
- [Google Calendar MCP Server](https://github.com/obot-platform/tools/tree/main/google/calendar)
- [Google Sheets MCP Server](https://github.com/obot-platform/tools/tree/main/google/sheets)
- [Outlook MCP Server](https://github.com/obot-platform/tools/tree/main/microsoft365/outlook-mcp)
