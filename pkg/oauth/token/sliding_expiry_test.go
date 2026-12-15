package token

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/obot-platform/mcp-oauth-proxy/pkg/authz"
	"github.com/obot-platform/mcp-oauth-proxy/pkg/idtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testClientTTL = 72 * time.Hour

func allowExample(t *testing.T) *authz.Authorizer {
	t.Helper()
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}})
	require.NoError(t, err)
	return a
}

// TestRefreshTokenGrant_SlidesGrantAndClientExpiry proves a successful
// refresh_token grant extends the grant to now+RefreshTTL and touches the
// client with the configured idle TTL, so an active session never hits a fixed
// re-login deadline.
func TestRefreshTokenGrant_SlidesGrantAndClientExpiry(t *testing.T) {
	store := baseStore(t, idtoken.Claims{Email: "user@example.com", EmailVerified: true})
	session := defaultSession()
	h := NewHandler(store, allowExample(t), make([]byte, 32), session, testClientTTL)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRefreshRequest("old-refresh", "client"))

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	require.Contains(t, store.extendedGrants, "grant-1", "refresh must extend the grant")
	assert.InDelta(t, time.Now().Add(session.RefreshTTL).Unix(), store.extendedGrants["grant-1"], 5)
	assert.Equal(t, testClientTTL, store.touchedClients["client"], "refresh must touch the client with the idle TTL")
}

// TestAuthorizationCodeGrant_TouchesClient proves the initial code exchange
// also counts as client activity.
func TestAuthorizationCodeGrant_TouchesClient(t *testing.T) {
	store := authCodeStore(t)
	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), testClientTTL)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newAuthCodeRequest("the-code", "client"))

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, testClientTTL, store.touchedClients["client"])
}

// TestRefreshTokenGrant_ExtendFailuresStillIssueTokens proves the expiry writes
// are best-effort: the new tokens are already stored, so a failed extend/touch
// must be logged, not turned into an error response.
func TestRefreshTokenGrant_ExtendFailuresStillIssueTokens(t *testing.T) {
	store := baseStore(t, idtoken.Claims{Email: "user@example.com", EmailVerified: true})
	store.extendErr = errors.New("db down")
	store.touchErr = errors.New("db down")
	h := NewHandler(store, allowExample(t), make([]byte, 32), defaultSession(), testClientTTL)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRefreshRequest("old-refresh", "client"))

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "access_token")
}

// TestAuthorizationCodeGrant_TouchFailureStillIssuesTokens is the auth-code
// counterpart of the best-effort guarantee.
func TestAuthorizationCodeGrant_TouchFailureStillIssuesTokens(t *testing.T) {
	store := authCodeStore(t)
	store.touchErr = errors.New("db down")
	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), testClientTTL)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newAuthCodeRequest("the-code", "client"))

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "access_token")
}
