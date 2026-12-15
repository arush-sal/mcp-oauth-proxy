package cmd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gptscript-ai/cmd"
	"github.com/obot-platform/mcp-oauth-proxy/pkg/proxy"
	"github.com/obot-platform/mcp-oauth-proxy/pkg/types"
	"github.com/spf13/cobra"
)

var (
	version   = "dev"
	buildTime = "unknown"
)

// RootCmd represents the base command when called without any subcommands
type RootCmd struct {
	// Database configuration
	DatabaseDSN string `name:"database-dsn" env:"DATABASE_DSN" usage:"Database connection string (PostgreSQL or SQLite file path). If empty, uses SQLite at data/oauth_proxy.db"`

	// OAuth Provider configuration
	OAuthClientID     string `name:"oauth-client-id" env:"OAUTH_CLIENT_ID" usage:"OAuth client ID from your OAuth provider" required:"true"`
	OAuthClientSecret string `name:"oauth-client-secret" env:"OAUTH_CLIENT_SECRET" usage:"OAuth client secret from your OAuth provider" required:"true"`
	OAuthAuthorizeURL string `name:"oauth-authorize-url" env:"OAUTH_AUTHORIZE_URL" usage:"Authorization endpoint URL from your OAuth provider (e.g., https://accounts.google.com)" required:"true"`
	OAuthJWKSURL      string `name:"oauth-jwks-url" env:"OAUTH_JWKS_URL" usage:"JWKS endpoint URL from your OAuth provider (e.g., https://accounts.google.com/.well-known/openid-configuration/jwks)"`
	OAuthIssuerURL    string `name:"oauth-issuer-url" env:"OAUTH_ISSUER_URL" usage:"Expected id_token issuer (iss). Overrides the issuer derived from the authorize URL; required for path-based issuers like Keycloak (https://host/realms/x)"`

	// Authorization / allowlist (oauth2-proxy parity). WARNING: with none of
	// these set, the proxy DENIES ALL authenticated users (fail-closed default).
	AllowedEmails              string `name:"allowed-emails" env:"ALLOWED_EMAILS" usage:"Comma-separated list of allowed email addresses"`
	AllowedEmailsFile          string `name:"allowed-emails-file" env:"ALLOWED_EMAILS_FILE" usage:"Path to a file of allowed emails, one per line (blank lines and lines starting with # are ignored)"`
	AllowedEmailDomains        string `name:"allowed-email-domains" env:"ALLOWED_EMAIL_DOMAINS" usage:"Comma-separated list of allowed email domains. The special value '*' allows ANY authenticated user"`
	AllowedGroups              string `name:"allowed-groups" env:"ALLOWED_GROUPS" usage:"Comma-separated list of allowed groups"`
	GroupsClaim                string `name:"groups-claim" env:"GROUPS_CLAIM" usage:"id_token claim that carries the user's groups" default:"groups"`
	AllowedGoogleHostedDomains string `name:"allowed-google-hosted-domains" env:"ALLOWED_GOOGLE_HOSTED_DOMAINS" usage:"Comma-separated list of allowed Google hosted domains (checked against the 'hd' claim)"`

	// Upstream token forwarding (F4f). Forward the verified id_token (or the
	// access token) to the upstream MCP server. Default: forward nothing.
	AuthorizationHeaderToken string `name:"authorization-header-token" env:"AUTHORIZATION_HEADER_TOKEN" usage:"Which token to place on the upstream Authorization header: 'none' (default), 'access_token', or 'id_token'" default:"none"`
	IDTokenHeader            string `name:"id-token-header" env:"ID_TOKEN_HEADER" usage:"Optional custom header to carry the raw verified id_token (no 'Bearer ' prefix). When empty and forwarding id_token, uses 'Authorization: Bearer <id_token>'"`

	// Inbound header hygiene (F3). Default false preserves current behavior.
	StripInboundIdentityHeaders bool `name:"strip-inbound-identity-headers" env:"STRIP_INBOUND_IDENTITY_HEADERS" usage:"Strip client-supplied identity/forwarded headers (X-Forwarded-*, X-Auth-Request-*, the configured ID_TOKEN_HEADER) from the upstream request so a caller cannot spoof identity. The four proxy-managed X-Forwarded-* headers + Authorization are always neutralized regardless"`

	// Scopes and MCP configuration
	ScopesSupported string `name:"scopes-supported" env:"SCOPES_SUPPORTED" usage:"Comma-separated list of supported OAuth scopes (e.g., 'openid,profile,email')" required:"true"`
	MCPServerURL    string `name:"mcp-server-url" env:"MCP_SERVER_URL" usage:"URL of the MCP server to proxy requests to" required:"true"`

	// Security configuration
	EncryptionKey string `name:"encryption-key" env:"ENCRYPTION_KEY" usage:"Base64-encoded 32-byte AES-256 key for encrypting sensitive data (optional)"`

	// Session & cookie lifetime / security (F5). Defaults reproduce the prior
	// hardcoded behavior exactly.
	CookieExpire   string `name:"cookie-expire" env:"COOKIE_EXPIRE" usage:"Access-token / access-cookie lifetime as a Go duration (e.g. 30m, 1h, 2h)" default:"1h"`
	CookieRefresh  string `name:"cookie-refresh" env:"COOKIE_REFRESH" usage:"Refresh-token / refresh-cookie lifetime AND grant expiry as a Go duration (e.g. 720h). Both slide on every successful refresh, so this is an idle timeout" default:"720h"`
	CookieSecure   string `name:"cookie-secure" env:"COOKIE_SECURE" usage:"Cookie Secure attribute policy: 'auto' (Secure when request is HTTPS), 'true' (always), or 'false' (never)" default:"auto"`
	CookieSameSite string `name:"cookie-samesite" env:"COOKIE_SAMESITE" usage:"Cookie SameSite attribute: 'lax' (default), 'strict', or 'none' ('none' requires COOKIE_SECURE=true)" default:"lax"`

	// Server configuration
	Port        string `name:"port" env:"PORT" usage:"Port to run the server on" default:"8080"`
	Host        string `name:"host" env:"HOST" usage:"Host to bind the server to" default:"localhost"`
	RoutePrefix string `name:"route-prefix" env:"ROUTE_PREFIX" usage:"Optional prefix for all routes (e.g., '/oauth2')"`

	// Health & metrics (F6). Probes are always on at root paths; metrics are
	// off by default. Defaults preserve existing behavior (legacy /health stays).
	HealthPath     string `name:"health-path" env:"HEALTH_PATH" usage:"Liveness probe path (returns 200 unconditionally)" default:"/healthz"`
	ReadyPath      string `name:"ready-path" env:"READY_PATH" usage:"Readiness probe path (200 when the database is reachable, 503 otherwise)" default:"/readyz"`
	EnableMetrics  bool   `name:"enable-metrics" env:"ENABLE_METRICS" usage:"Enable Prometheus metrics endpoint"`
	MetricsPath    string `name:"metrics-path" env:"METRICS_PATH" usage:"Path for the Prometheus metrics endpoint" default:"/metrics"`
	MetricsAddress string `name:"metrics-address" env:"METRICS_ADDRESS" usage:"When set (e.g. ':9090'), serve metrics on a SEPARATE listener at this address instead of the main mux"`

	// Dynamic Client Registration (DCR) toggle (F2). Default false keeps
	// unauthenticated client registration closed. When false, /register returns
	// 403 and the authorization-server metadata omits the registration endpoint;
	// existing stored clients keep working.
	EnableDynamicClientRegistration bool `name:"enable-dynamic-client-registration" env:"ENABLE_DYNAMIC_CLIENT_REGISTRATION" usage:"Allow clients to self-register via the /register endpoint (RFC 7591). When false, /register returns 403 and metadata omits the registration endpoint; existing clients keep working" default:"false"`

	// DCR abuse bounds (M1). MaxDynamicClients caps how many DCR-registered
	// clients may exist at once; the default is finite so the protection is on by
	// default, and 0 means unlimited. DynamicClientTTL is an idle TTL for
	// DCR-registered clients: expiry is issued_at+TTL and slides to now+TTL on
	// each successful token grant (expired clients are rejected at lookup and
	// garbage-collected); default 0 means no expiry. A negative MaxDynamicClients (the flag default)
	// resolves to the finite built-in default.
	MaxDynamicClients int           `name:"max-dynamic-clients" env:"MAX_DYNAMIC_CLIENTS" usage:"Maximum number of Dynamic Client Registration clients allowed at once. When DCR is enabled, /register rejects new registrations once this many DCR clients exist. 0 means unlimited; the default is finite so the protection is on by default" default:"-1"`
	DynamicClientTTL  time.Duration `name:"dynamic-client-ttl" env:"DYNAMIC_CLIENT_TTL" usage:"Idle TTL of a DCR-registered client (e.g. 720h). When >0, a registered client expires at issued_at+TTL and each successful token grant extends it to now+TTL; once expired it is rejected by the authorize/token lookup and garbage-collected. Set it >= COOKIE_REFRESH so a client never expires before its sessions. Default 0 means no expiry; statically provisioned clients are never expired" default:"0"`

	// DCRAllowedRedirectHosts restricts https redirect URI hosts at /register
	// and /authorize. Unset = any https host (back-compat); "none" or empty =
	// no https redirects; otherwise a comma-separated exact-host list.
	DCRAllowedRedirectHosts string `name:"dcr-allowed-redirect-hosts" env:"DCR_ALLOWED_REDIRECT_HOSTS" usage:"Restrict which https redirect URI hosts are accepted at /register and /authorize. Unset (default) allows any https host. 'none' or an empty value rejects every https redirect (loopback http and private-use schemes stay allowed; recommended for CLI/desktop-only deployments). Otherwise a comma-separated list of exact hostnames (e.g. 'claude.ai,chatgpt.com'; internationalized hosts in punycode xn-- form); matching is case-insensitive on the hostname only (port ignored), with no wildcard or suffix matching"`

	// Trust forwarded headers (follow-up #2). Default true preserves today's
	// behavior (honors X-Mcp-Oauth-Proxy-URL / X-Forwarded-Proto). When false,
	// the proxy does NOT trust those forwarded headers; the external base URL
	// (which feeds redirect URIs, metadata, and the WWW-Authenticate
	// resource_metadata) is derived from the connection (TLS) and the request
	// Host header. Set false when the proxy is NOT behind a trusted reverse
	// proxy. Note: the Host header itself should be constrained by a fronting
	// reverse proxy / allowed-host config at the infrastructure layer.
	TrustForwardedHeaders bool `name:"trust-forwarded-headers" env:"TRUST_FORWARDED_HEADERS" usage:"Trust client-supplied forwarded headers. When true, they govern: the external base URL (X-Mcp-Oauth-Proxy-URL, X-Forwarded-Proto), the per-IP rate-limit client IP (X-Forwarded-For, gated by --xff-trusted-hop-count), the auto cookie-Secure decision (X-Forwarded-Proto, X-Mcp-Oauth-Proxy-URL scheme), and, in proxy mode, whether the trusted suffix of the client X-Forwarded-For chain (selected by --xff-trusted-hop-count) is passed to the upstream. When false, all of those forwarded headers are ignored: the base URL and Secure flag come from the connection (TLS) and the request Host, and the rate-limit IP comes from RemoteAddr; constrain the Host header at the infrastructure layer (fronting reverse proxy / allowed-host config). Only enable behind an edge proxy that overwrites these headers; startup warns when enabled without --external-base-url. See also --external-base-url, which takes precedence for the base URL/scheme regardless of this flag" default:"true"`

	// External base URL override (H3, part A). When set, it is the AUTHORITATIVE
	// external base URL and overrides/ignores X-Mcp-Oauth-Proxy-URL and
	// X-Forwarded-Proto entirely, regardless of --trust-forwarded-headers.
	// Recommended behind a load balancer that does not strip arbitrary
	// client-supplied headers.
	ExternalBaseURL string `name:"external-base-url" env:"EXTERNAL_BASE_URL" usage:"Authoritative external base URL of the proxy (e.g. https://auth.example.com). When set, it overrides and IGNORES the client-supplied X-Mcp-Oauth-Proxy-URL and X-Forwarded-Proto headers entirely when deriving the external base URL (redirect URIs, OAuth metadata, WWW-Authenticate resource_metadata) and the cookie-Secure scheme, regardless of --trust-forwarded-headers. Must be an absolute http/https URL with a host and no path/query/fragment. Recommended behind a load balancer that does not strip arbitrary client-supplied headers"`

	// XFF trusted hop count (H3, part B). Default 0 means RemoteAddr is used for
	// the rate-limit key so a single spoofed X-Forwarded-For cannot rotate it.
	XFFTrustedHopCount int `name:"xff-trusted-hop-count" env:"XFF_TRUSTED_HOP_COUNT" usage:"Number of trusted proxy hops in front of this server, used to pick the per-IP rate-limit client IP from X-Forwarded-For (only when forwarded headers are trusted). The XFF chain is appended left-to-right, so with N hops the real client IP is the entry N positions from the RIGHT; spoofed leftmost entries are ignored. Default 0 trusts no XFF entry and uses RemoteAddr (so a single spoofed XFF cannot rotate the rate-limit key); set to your hop count (1 for a single ALB) for correct per-client keys. In proxy mode the same selection decides the upstream X-Forwarded-For: the selected client IP through the rightmost entry, plus the peer IP; entries to its left are dropped" default:"0"`

	// Logging
	Verbose bool `name:"verbose,v" usage:"Enable verbose logging"`
	Version bool `name:"version" usage:"Show version information"`

	Mode string `name:"mode" env:"MODE" usage:"Mode to run the server in" default:"proxy"`
}

func (c *RootCmd) Run(cobraCmd *cobra.Command, args []string) error {
	if c.Version {
		fmt.Printf("MCP OAuth Proxy\n")
		fmt.Printf("Version: %s\n", version)
		fmt.Printf("Built: %s\n", buildTime)
		return nil
	}

	// Configure logging
	if c.Verbose {
		log.SetFlags(log.LstdFlags | log.Lshortfile)
		log.Println("Verbose logging enabled")
	}

	config := c.buildConfig(cobraCmd)

	// Validate configuration
	if err := c.validateConfig(); err != nil {
		return fmt.Errorf("configuration validation failed: %w", err)
	}

	// Create OAuth proxy
	oauthProxy, err := proxy.NewOAuthProxy(config)
	if err != nil {
		return fmt.Errorf("failed to create OAuth proxy: %w", err)
	}
	defer func() {
		if err := oauthProxy.Close(); err != nil {
			log.Printf("Error closing database: %v", err)
		}
	}()

	// Get HTTP handler
	handler := oauthProxy.GetHandler()

	// Tie the proxy's background lifecycle (token cleanup, JWKS refresh) and the
	// servers below to OS signals so everything shuts down cleanly together.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := oauthProxy.Start(ctx); err != nil {
		return fmt.Errorf("failed to start proxy background tasks: %w", err)
	}

	// Start server
	address := fmt.Sprintf("%s:%s", c.Host, c.Port)
	log.Printf("Starting OAuth proxy server on %s", address)
	log.Printf("OAuth Provider: %s", c.OAuthAuthorizeURL)
	log.Printf("MCP Server: %s", c.MCPServerURL)
	log.Printf("Database: %s", c.getDatabaseType())

	mainServer := &http.Server{Addr: address, Handler: handler}

	// Optionally start a SEPARATE metrics listener (METRICS_ADDRESS). When
	// metrics are enabled but no address is configured, the metrics endpoint is
	// served on the main mux instead and no second listener is started.
	var metricsServer *http.Server
	hmCfg := oauthProxy.HealthMetricsConfig()
	if hmCfg.MetricsOnSeparateListener() {
		metricsMux := http.NewServeMux()
		metricsMux.Handle(hmCfg.MetricsPath, oauthProxy.MetricsHandler())
		metricsServer = &http.Server{Addr: hmCfg.MetricsAddress, Handler: metricsMux}
		go func() {
			log.Printf("Starting metrics server on %s%s", hmCfg.MetricsAddress, hmCfg.MetricsPath)
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("Metrics server error: %v", err)
			}
		}()
	}

	// Run the main server in a goroutine so we can wait on the signal context
	// and shut down gracefully.
	serverErr := make(chan error, 1)
	go func() {
		if err := mainServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	select {
	case err := <-serverErr:
		// The main server exited on its own (e.g. bind failure).
		c.shutdownMetrics(metricsServer)
		return err
	case <-ctx.Done():
		// Signal received: gracefully drain both servers.
		log.Println("Shutdown signal received, draining servers...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := mainServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("Main server shutdown error: %v", err)
		}
		c.shutdownMetricsCtx(shutdownCtx, metricsServer)
		return nil
	}
}

// shutdownMetrics gracefully shuts down the metrics server (if any) with its
// own short timeout. Used when the main server exits unexpectedly.
func (c *RootCmd) shutdownMetrics(metricsServer *http.Server) {
	if metricsServer == nil {
		return
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.shutdownMetricsCtx(shutdownCtx, metricsServer)
}

// shutdownMetricsCtx gracefully shuts down the metrics server (if any) using
// the provided context.
func (c *RootCmd) shutdownMetricsCtx(ctx context.Context, metricsServer *http.Server) {
	if metricsServer == nil {
		return
	}
	if err := metricsServer.Shutdown(ctx); err != nil {
		log.Printf("Metrics server shutdown error: %v", err)
	}
}

// buildConfig converts the CLI config to the internal config format.
func (c *RootCmd) buildConfig(cobraCmd *cobra.Command) *types.Config {
	config := &types.Config{
		DatabaseDSN:       c.DatabaseDSN,
		OAuthClientID:     c.OAuthClientID,
		OAuthClientSecret: c.OAuthClientSecret,
		OAuthAuthorizeURL: c.OAuthAuthorizeURL,
		OAuthJWKSURL:      c.OAuthJWKSURL,
		OAuthIssuerURL:    c.OAuthIssuerURL,
		ScopesSupported:   c.ScopesSupported,
		MCPServerURL:      c.MCPServerURL,
		EncryptionKey:     c.EncryptionKey,
		Mode:              c.Mode,
		RoutePrefix:       c.RoutePrefix,

		AllowedEmails:              parseCommaList(c.AllowedEmails),
		AllowedEmailsFile:          c.AllowedEmailsFile,
		AllowedEmailDomains:        parseCommaList(c.AllowedEmailDomains),
		AllowedGroups:              parseCommaList(c.AllowedGroups),
		GroupsClaim:                c.GroupsClaim,
		AllowedGoogleHostedDomains: parseCommaList(c.AllowedGoogleHostedDomains),

		AuthorizationHeaderToken: c.AuthorizationHeaderToken,
		IDTokenHeader:            c.IDTokenHeader,

		StripInboundIdentityHeaders: c.StripInboundIdentityHeaders,

		CookieExpire:   c.CookieExpire,
		CookieRefresh:  c.CookieRefresh,
		CookieSecure:   c.CookieSecure,
		CookieSameSite: c.CookieSameSite,

		HealthPath:     c.HealthPath,
		ReadyPath:      c.ReadyPath,
		EnableMetrics:  c.EnableMetrics,
		MetricsPath:    c.MetricsPath,
		MetricsAddress: c.MetricsAddress,

		EnableDynamicClientRegistration: &c.EnableDynamicClientRegistration,
		MaxDynamicClients:               c.MaxDynamicClients,
		DynamicClientTTL:                c.DynamicClientTTL,

		TrustForwardedHeaders: &c.TrustForwardedHeaders,

		ExternalBaseURL:    c.ExternalBaseURL,
		XFFTrustedHopCount: c.XFFTrustedHopCount,
	}

	config.DCRAllowedRedirectHosts = c.dcrAllowedRedirectHosts(cobraCmd)
	return config
}

// dcrAllowedRedirectHosts returns nil when DCR_ALLOWED_REDIRECT_HOSTS /
// --dcr-allowed-redirect-hosts is unset (any https host). An env var that is set
// but empty, or an explicitly passed empty flag, is distinct from unset: it
// means "reject every https redirect".
func (c *RootCmd) dcrAllowedRedirectHosts(cobraCmd *cobra.Command) *string {
	if _, envSet := os.LookupEnv("DCR_ALLOWED_REDIRECT_HOSTS"); envSet || cobraCmd.Flags().Changed("dcr-allowed-redirect-hosts") {
		return &c.DCRAllowedRedirectHosts
	}
	return nil
}

// parseCommaList splits a comma-separated string into a trimmed, non-empty
// slice. An empty input yields a nil slice.
func parseCommaList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (c *RootCmd) validateConfig() error {
	if c.OAuthClientID == "" {
		return fmt.Errorf("oauth-client-id is required")
	}
	if c.OAuthClientSecret == "" {
		return fmt.Errorf("oauth-client-secret is required")
	}
	if c.OAuthAuthorizeURL == "" {
		return fmt.Errorf("oauth-authorize-url is required")
	}
	if c.ScopesSupported == "" {
		return fmt.Errorf("scopes-supported is required")
	}
	if c.MCPServerURL == "" {
		return fmt.Errorf("mcp-server-url is required")
	}
	if c.Mode == proxy.ModeProxy {
		if u, err := url.Parse(c.MCPServerURL); err != nil || u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("invalid MCP server URL: %w", err)
		} else if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("MCP server URL must not contain a path, query, or fragment")
		}
	}
	// Reject health/metrics path collisions and malformed paths up front so the
	// process fails with a clear error instead of panicking http.ServeMux during
	// route setup. Validate the RESOLVED policy so defaults are applied first.
	hmCfg := types.ResolveHealthMetricsConfig(&types.Config{
		HealthPath:     c.HealthPath,
		ReadyPath:      c.ReadyPath,
		EnableMetrics:  c.EnableMetrics,
		MetricsPath:    c.MetricsPath,
		MetricsAddress: c.MetricsAddress,
	})
	if err := hmCfg.Validate(c.RoutePrefix); err != nil {
		return fmt.Errorf("invalid health/metrics configuration: %w", err)
	}
	// Reject a malformed EXTERNAL_BASE_URL up front so the process fails with a
	// clear error instead of emitting a garbage base URL at request time.
	if err := (&types.Config{ExternalBaseURL: c.ExternalBaseURL}).ValidateExternalBaseURL(); err != nil {
		return err
	}
	return nil
}

func (c *RootCmd) getDatabaseType() string {
	if c.DatabaseDSN == "" {
		return "SQLite (data/oauth_proxy.db)"
	}
	if len(c.DatabaseDSN) > 10 && (c.DatabaseDSN[:11] == "postgres://" || c.DatabaseDSN[:14] == "postgresql://") {
		return "PostgreSQL"
	}
	return fmt.Sprintf("SQLite (%s)", c.DatabaseDSN)
}

// Customizer interface implementation for additional command customization
func (c *RootCmd) Customize(cobraCmd *cobra.Command) {
	cobraCmd.Use = "mcp-oauth-proxy"
	cobraCmd.Short = "OAuth 2.1 proxy server for MCP (Model Context Protocol)"
	cobraCmd.Long = `MCP OAuth Proxy is a comprehensive OAuth 2.1 proxy server that provides
OAuth authorization server functionality with PostgreSQL/SQLite storage.

This proxy supports multiple OAuth providers (Google, Microsoft, GitHub) and
proxies requests to MCP servers with user context headers.

Examples:
  # Start with environment variables
  export OAUTH_CLIENT_ID="your-google-client-id"
  export OAUTH_CLIENT_SECRET="your-secret"
  export OAUTH_AUTHORIZE_URL="https://accounts.google.com"
  export SCOPES_SUPPORTED="openid,profile,email"
  export MCP_SERVER_URL="http://localhost:3000"
  mcp-oauth-proxy

  # Start with CLI flags
  mcp-oauth-proxy \
    --oauth-client-id="your-google-client-id" \
    --oauth-client-secret="your-secret" \
    --oauth-authorize-url="https://accounts.google.com" \
    --scopes-supported="openid,profile,email" \
    --mcp-server-url="http://localhost:3000"

  # Use PostgreSQL database
  mcp-oauth-proxy \
    --database-dsn="postgres://user:pass@localhost:5432/oauth_db?sslmode=disable" \
    --oauth-client-id="your-client-id" \
    # ... other required flags

Configuration:
  Configuration values are loaded in this order (later values override earlier ones):
  1. Default values
  2. Environment variables
  3. Command line flags

Database Support:
  - PostgreSQL: Full ACID compliance, recommended for production
  - SQLite: Zero configuration, perfect for development and small deployments`

	cobraCmd.Version = version
}

// Execute is the main entry point for the CLI
func Execute() error {
	rootCmd := &RootCmd{}
	cobraCmd := cmd.Command(rootCmd)
	return cobraCmd.Execute()
}
