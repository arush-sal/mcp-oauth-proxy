package token

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/obot-platform/mcp-oauth-proxy/pkg/authz"
	"github.com/obot-platform/mcp-oauth-proxy/pkg/idtoken"
	"github.com/obot-platform/mcp-oauth-proxy/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pkceS256 returns the base64url(SHA-256(verifier)) PKCE challenge for a verifier.
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// defaultSession returns the default resolved session config (defaults
// reproduce the historical 1h access / 720h refresh behavior).
func defaultSession() types.SessionConfig {
	sc, err := types.ResolveSessionConfig(&types.Config{})
	if err != nil {
		panic(err)
	}
	return sc
}

// fakeStore is an in-memory token.TokenStore for refresh_token grant tests.
type fakeStore struct {
	client *types.ClientInfo
	grant  *types.Grant
	// token rows keyed by refresh token value (plaintext, as the real store
	// returns the original refresh token from GetTokenByRefreshToken).
	tokens map[string]*types.TokenData

	stored        []*types.TokenData
	revoked       []string
	revokedGrants []string
	codeConsumed  bool

	// Sliding-expiry writes recorded by ExtendGrant / TouchClient, and errors
	// they return (to prove a failed extend never fails the request).
	extendedGrants map[string]int64
	touchedClients map[string]time.Duration
	extendErr      error
	touchErr       error
}

func (s *fakeStore) ExtendGrant(grantID, _ string, expiresAt int64) error {
	if s.extendErr != nil {
		return s.extendErr
	}
	if s.extendedGrants == nil {
		s.extendedGrants = map[string]int64{}
	}
	s.extendedGrants[grantID] = expiresAt
	return nil
}
func (s *fakeStore) TouchClient(clientID string, ttl time.Duration) error {
	if s.touchErr != nil {
		return s.touchErr
	}
	if s.touchedClients == nil {
		s.touchedClients = map[string]time.Duration{}
	}
	s.touchedClients[clientID] = ttl
	return nil
}

func (s *fakeStore) GetClient(string) (*types.ClientInfo, error) { return s.client, nil }
func (s *fakeStore) StoreToken(t *types.TokenData) error {
	s.stored = append(s.stored, t)
	if s.tokens == nil {
		s.tokens = map[string]*types.TokenData{}
	}
	// Index the new token so a subsequent refresh with it succeeds.
	cp := *t
	s.tokens[t.RefreshToken] = &cp
	return nil
}
func (s *fakeStore) ValidateAuthCode(string) (string, string, error) {
	return s.grant.ID, s.grant.UserID, nil
}
func (s *fakeStore) ConsumeAuthCode(string) (string, string, error) {
	if s.codeConsumed {
		return "", "", assertNotFound{}
	}
	s.codeConsumed = true
	return s.grant.ID, s.grant.UserID, nil
}
func (s *fakeStore) GetGrant(string, string) (*types.Grant, error) { return s.grant, nil }
func (s *fakeStore) GetTokenByRefreshToken(rt string) (*types.TokenData, error) {
	td, ok := s.tokens[rt]
	if !ok || td.Revoked {
		return nil, assertNotFound{}
	}
	cp := *td
	cp.RefreshToken = rt
	return &cp, nil
}
func (s *fakeStore) RevokeToken(token string) error {
	s.revoked = append(s.revoked, token)
	if td, ok := s.tokens[token]; ok {
		td.Revoked = true
	}
	return nil
}
func (s *fakeStore) RevokeTokensByGrant(grantID string) error {
	s.revokedGrants = append(s.revokedGrants, grantID)
	for _, td := range s.tokens {
		if td.GrantID == grantID {
			td.Revoked = true
		}
	}
	return nil
}

type assertNotFound struct{}

func (assertNotFound) Error() string { return "token not found" }

func grantWithClaims(t *testing.T, claims idtoken.Claims) *types.Grant {
	t.Helper()
	b, err := json.Marshal(&claims)
	require.NoError(t, err)
	return &types.Grant{
		ID:     "grant-1",
		UserID: "user-1",
		// Plaintext props (no "encrypted" flag) pass through DecryptPropsIfNeeded.
		Props: map[string]any{"id_token_claims": string(b)},
	}
}

func newRefreshRequest(refreshToken, clientID string) *http.Request {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", clientID)
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func baseStore(t *testing.T, claims idtoken.Claims) *fakeStore {
	t.Helper()
	return &fakeStore{
		client: &types.ClientInfo{ClientID: "client", TokenEndpointAuthMethod: "none"},
		grant:  grantWithClaims(t, claims),
		tokens: map[string]*types.TokenData{
			"old-refresh": {
				AccessToken:           "old-access",
				RefreshToken:          "old-refresh",
				ClientID:              "client",
				UserID:                "user-1",
				GrantID:               "grant-1",
				ExpiresAt:             time.Now().Add(time.Hour),
				RefreshTokenExpiresAt: time.Now().Add(24 * time.Hour),
			},
		},
	}
}

func newAuthCodeRequest(code, clientID string) *http.Request {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", clientID)
	form.Set("code_verifier", "the-verifier")
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// authCodeStore returns a fakeStore whose grant is usable for the
// authorization_code grant (ValidateAuthCode returns its grantID/userID and the
// grant's ClientID matches "client"). The default client is public ("none") and
// the grant uses S256 PKCE (mandatory for public clients, Blocker 2) whose
// challenge matches the "the-verifier" verifier sent by newAuthCodeRequest.
func authCodeStore(t *testing.T) *fakeStore {
	t.Helper()
	s := &fakeStore{
		client: &types.ClientInfo{ClientID: "client", TokenEndpointAuthMethod: "none"},
		grant: &types.Grant{
			ID:       "grant-1",
			UserID:   "user-1",
			ClientID: "client",
			// PKCE is enabled so redirect_uri is not required (OAuth 2.1). S256 is
			// mandatory for public clients at redemption (Blocker 2).
			CodeChallenge:       pkceS256("the-verifier"),
			CodeChallengeMethod: "S256",
		},
	}
	return s
}

// TestAuthorizationCodeGrant_PublicClientRejectsEmptyChallenge is the H1 Fix 2
// token-side guard: for a public client (auth method "none"), a grant carrying
// an empty CodeChallenge must NOT be redeemable. Before the fix, isPkceEnabled
// was simply grant.CodeChallenge != "", so an empty-challenge public grant
// bypassed PKCE entirely. The code must not be consumed and no token issued.
func TestAuthorizationCodeGrant_PublicClientRejectsEmptyChallenge(t *testing.T) {
	store := authCodeStore(t)
	store.grant.CodeChallenge = ""
	// Keep the method S256 so this test isolates the EMPTY-challenge guard: if it
	// were also empty, the non-S256 guard would reject the request too, masking a
	// regression of the empty-challenge branch.
	store.grant.CodeChallengeMethod = "S256"
	// Register a redirect URI and send it so the request cannot be rejected by
	// the OAuth 2.1 "redirect_uri required when not using PKCE" branch. The only
	// remaining reason to reject is the public-client PKCE enforcement.
	store.client.RedirectUris = []string{"https://app.example/cb"}

	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "the-code")
	form.Set("client_id", "client")
	form.Set("redirect_uri", "https://app.example/cb")
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Empty(t, store.stored, "public client without a code challenge must not receive tokens")
	assert.False(t, store.codeConsumed, "rejected public-client exchange must not consume the code")
}

// TestAuthorizationCodeGrant_PublicClientS256Succeeds proves the happy path is
// untouched: a public-client grant with a valid S256 challenge and matching
// verifier completes the exchange.
func TestAuthorizationCodeGrant_PublicClientS256Succeeds(t *testing.T) {
	store := authCodeStore(t)
	// S256(challenge for "the-verifier") computed by the handler must match.
	store.grant.CodeChallenge = pkceS256("the-verifier")
	store.grant.CodeChallengeMethod = "S256"

	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "the-code")
	form.Set("client_id", "client")
	form.Set("code_verifier", "the-verifier")
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Len(t, store.stored, 1)
	assert.True(t, store.codeConsumed)
}

// TestAuthorizationCodeGrant_PublicClientRejectsPlainPKCE is the H1 Blocker 2
// guard: for a public client (auth method "none"), a grant whose PKCE method is
// "plain" (or anything other than S256) must NOT be redeemable at /token, even
// though it carries a non-empty CodeChallenge. "S256 mandatory for public
// clients" must hold at redemption to defend pre-existing / injected grants.
func TestAuthorizationCodeGrant_PublicClientRejectsPlainPKCE(t *testing.T) {
	store := authCodeStore(t)
	// Downgrade the grant to plain PKCE: a public client must NOT be able to
	// redeem a plain-method grant (Blocker 2).
	store.grant.CodeChallenge = "challenge"
	store.grant.CodeChallengeMethod = "plain"
	store.client.RedirectUris = []string{"https://app.example/cb"}

	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "the-code")
	form.Set("client_id", "client")
	form.Set("redirect_uri", "https://app.example/cb")
	form.Set("code_verifier", "challenge")
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "invalid_grant")
	assert.Empty(t, store.stored, "public client with plain PKCE must not receive tokens")
	assert.False(t, store.codeConsumed, "rejected public-client plain-PKCE exchange must not consume the code")
}

// TestAuthorizationCodeGrant_ConfidentialClientPlainPKCESucceeds is the
// regression guard for Blocker 2: confidential clients keep current behavior, so
// a confidential client with a "plain" PKCE challenge (and matching verifier)
// still completes the exchange.
func TestAuthorizationCodeGrant_ConfidentialClientPlainPKCESucceeds(t *testing.T) {
	store := authCodeStore(t)
	// Make the client confidential (has a secret, not "none").
	store.client.TokenEndpointAuthMethod = "client_secret_post"
	store.client.ClientSecret = "the-secret"
	// Grant uses plain PKCE: verifier must equal the challenge.
	store.grant.CodeChallenge = "challenge"
	store.grant.CodeChallengeMethod = "plain"

	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "the-code")
	form.Set("client_id", "client")
	form.Set("client_secret", "the-secret")
	form.Set("code_verifier", "challenge")
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Len(t, store.stored, 1, "confidential client with plain PKCE must still succeed")
	assert.True(t, store.codeConsumed)
}

// TestAuthorizationCodeGrant_ConfidentialClientNoPKCESucceeds is the regression
// guard proving confidential clients with no PKCE at all are still allowed.
func TestAuthorizationCodeGrant_ConfidentialClientNoPKCESucceeds(t *testing.T) {
	store := authCodeStore(t)
	store.client.TokenEndpointAuthMethod = "client_secret_post"
	store.client.ClientSecret = "the-secret"
	store.grant.CodeChallenge = ""
	store.grant.CodeChallengeMethod = ""
	store.client.RedirectUris = []string{"https://app.example/cb"}

	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "the-code")
	form.Set("client_id", "client")
	form.Set("client_secret", "the-secret")
	form.Set("redirect_uri", "https://app.example/cb")
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Len(t, store.stored, 1, "confidential client without PKCE must still succeed")
	assert.True(t, store.codeConsumed)
}

// TestAuthorizationCodeGrant_LoopbackRedirectAnyPort verifies RFC 8252 section
// 7.3 at the token endpoint: a redirect_uri whose only difference from the
// registered http loopback URI is the port is accepted; a different path is
// rejected with invalid_grant.
func TestAuthorizationCodeGrant_LoopbackRedirectAnyPort(t *testing.T) {
	authCodeReqWithRedirect := func(redirectURI string) *http.Request {
		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("code", "the-code")
		form.Set("client_id", "client")
		form.Set("code_verifier", "the-verifier")
		form.Set("redirect_uri", redirectURI)
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	t.Run("different port accepted", func(t *testing.T) {
		store := authCodeStore(t)
		store.client.RedirectUris = []string{"http://localhost:40001/callback"}
		h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authCodeReqWithRedirect("http://localhost:40002/callback"))

		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.Len(t, store.stored, 1)
		assert.True(t, store.codeConsumed)
	})

	t.Run("different path rejected", func(t *testing.T) {
		store := authCodeStore(t)
		store.client.RedirectUris = []string{"http://localhost:40001/callback"}
		h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authCodeReqWithRedirect("http://localhost:40002/evil"))

		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Contains(t, rec.Body.String(), "invalid_grant")
		assert.Empty(t, store.stored)
		assert.False(t, store.codeConsumed)
	})
}

func TestAuthorizationCodeGrant_RejectsMissingPKCEVerifier(t *testing.T) {
	store := authCodeStore(t)
	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)
	req := newAuthCodeRequest("the-code", "client")
	require.NoError(t, req.ParseForm())
	req.Form.Del("code_verifier")
	req.PostForm.Del("code_verifier")
	req.Body = http.NoBody

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "code_verifier is required")
	assert.Empty(t, store.stored)
	assert.False(t, store.codeConsumed, "failed PKCE validation must not consume the code")
}

func TestAuthorizationCodeGrant_RejectsSecondRedemption(t *testing.T) {
	store := authCodeStore(t)
	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	first := httptest.NewRecorder()
	h.ServeHTTP(first, newAuthCodeRequest("the-code", "client"))
	require.Equal(t, http.StatusOK, first.Code)

	second := httptest.NewRecorder()
	h.ServeHTTP(second, newAuthCodeRequest("the-code", "client"))
	assert.Equal(t, http.StatusBadRequest, second.Code)
	assert.Len(t, store.stored, 1, "only the atomic consume winner may receive tokens")
}

// TestAuthorizationCodeGrant_RefreshTokenExpiresAtHonorsCustomConfig is the
// regression guard for the BLOCKER: handleAuthorizationCodeGrant must set the
// stored TokenData.RefreshTokenExpiresAt from the session RefreshTTL. Before the
// fix it left RefreshTokenExpiresAt zero, so db.StoreToken applied a hardcoded
// 30-day (720h) fallback and a custom COOKIE_REFRESH was silently ignored. A
// non-720h custom value (240h) exposes the bug: red asserts ~720h, green ~240h.
func TestAuthorizationCodeGrant_RefreshTokenExpiresAtHonorsCustomConfig(t *testing.T) {
	store := authCodeStore(t)
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}})
	require.NoError(t, err)

	session, err := types.ResolveSessionConfig(&types.Config{CookieRefresh: "240h"})
	require.NoError(t, err)

	h := NewHandler(store, a, make([]byte, 32), session, 0)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newAuthCodeRequest("the-code", "client"))

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotEmpty(t, store.stored)
	tok := store.stored[len(store.stored)-1]
	assert.InDelta(t, (240 * time.Hour).Seconds(), time.Until(tok.RefreshTokenExpiresAt).Seconds(), 30,
		"auth-code grant must persist RefreshTokenExpiresAt from the custom RefreshTTL, not the 720h fallback")
}

// TestAuthorizationCodeGrant_RefreshTokenExpiresAtDefault proves the default
// session reproduces the historical ~720h refresh expiry on the auth-code grant.
func TestAuthorizationCodeGrant_RefreshTokenExpiresAtDefault(t *testing.T) {
	store := authCodeStore(t)
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}})
	require.NoError(t, err)

	h := NewHandler(store, a, make([]byte, 32), defaultSession(), 0)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newAuthCodeRequest("the-code", "client"))

	require.Equal(t, http.StatusOK, rec.Code)
	require.NotEmpty(t, store.stored)
	tok := store.stored[len(store.stored)-1]
	assert.InDelta(t, (720 * time.Hour).Seconds(), time.Until(tok.RefreshTokenExpiresAt).Seconds(), 30)
}

// TestReauthorizeGrant_NilGrantIsInfraError proves the defensive nil-grant guard
// (LOW-RISK C): a nil grant must not panic and must be an infra error (NOT
// ErrDenied) so the caller preserves the session (CONCERN 2).
func TestReauthorizeGrant_NilGrantIsInfraError(t *testing.T) {
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}})
	require.NoError(t, err)
	h := &Handler{authorizer: a, encryptionKey: make([]byte, 32)}

	err = h.reauthorizeGrant(nil)
	require.Error(t, err)
	assert.NotErrorIs(t, err, authz.ErrDenied, "a nil grant must be an infra error, not an authorization deny")
}

// TestRefreshTokenGrant_DeniesAndRevokesSession proves that when the stored
// identity is no longer authorized, the refresh_token grant returns access_denied,
// revokes the whole session, and issues NO new tokens (BLOCKER 3).
func TestRefreshTokenGrant_DeniesAndRevokesSession(t *testing.T) {
	store := baseStore(t, idtoken.Claims{Email: "user@removed.com", EmailVerified: true})
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}}) // no longer matches
	require.NoError(t, err)

	h := NewHandler(store, a, make([]byte, 32), defaultSession(), 0)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRefreshRequest("old-refresh", "client"))

	assert.Equal(t, http.StatusForbidden, rec.Code)
	var oerr types.OAuthError
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &oerr))
	assert.Equal(t, "access_denied", oerr.Error)

	assert.Contains(t, store.revokedGrants, "grant-1", "the whole session must be revoked")
	assert.Empty(t, store.stored, "no new tokens may be issued on deny")
}

// TestRefreshTokenGrant_NilAuthorizerDenies proves the path fails closed when
// no authorizer is wired (CONCERN 1).
func TestRefreshTokenGrant_NilAuthorizerDenies(t *testing.T) {
	store := baseStore(t, idtoken.Claims{Email: "user@example.com", EmailVerified: true})

	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRefreshRequest("old-refresh", "client"))

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Empty(t, store.stored, "no tokens issued when authorizer is nil")
}

// TestRefreshTokenGrant_RotatesAndRevokesOldToken proves a successful refresh
// issues a new token, revokes the OLD refresh token (not the new one), and the
// new refresh token works while the old one no longer does (BLOCKER 4).
func TestRefreshTokenGrant_RotatesAndRevokesOldToken(t *testing.T) {
	store := baseStore(t, idtoken.Claims{Email: "user@example.com", EmailVerified: true})
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}})
	require.NoError(t, err)

	h := NewHandler(store, a, make([]byte, 32), defaultSession(), 0)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRefreshRequest("old-refresh", "client"))

	require.Equal(t, http.StatusOK, rec.Code)
	var resp types.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.RefreshToken)
	assert.NotEqual(t, "old-refresh", resp.RefreshToken, "a new refresh token must be issued")

	// The OLD refresh token was revoked (BLOCKER 4): it is the one passed to
	// RevokeToken, not the new one.
	assert.Contains(t, store.revoked, "old-refresh")
	assert.NotContains(t, store.revoked, resp.RefreshToken, "the NEW refresh token must not be revoked")

	// The old token is now unusable.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, newRefreshRequest("old-refresh", "client"))
	assert.Equal(t, http.StatusUnauthorized, rec2.Code, "old refresh token must be rejected after rotation")

	// The new token works.
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, newRefreshRequest(resp.RefreshToken, "client"))
	assert.Equal(t, http.StatusOK, rec3.Code, "new refresh token must be usable")
}

// TestRefreshTokenGrant_TTLDefaultsReproduceLegacy proves the refresh_token
// grant issues a token whose ExpiresIn and DB expiries match the historical
// 3600 / 2592000 defaults.
func TestRefreshTokenGrant_TTLDefaultsReproduceLegacy(t *testing.T) {
	store := baseStore(t, idtoken.Claims{Email: "user@example.com", EmailVerified: true})
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}})
	require.NoError(t, err)

	h := NewHandler(store, a, make([]byte, 32), defaultSession(), 0)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRefreshRequest("old-refresh", "client"))

	require.Equal(t, http.StatusOK, rec.Code)
	var resp types.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, 3600, resp.ExpiresIn, "ExpiresIn = default AccessTTL seconds")

	require.NotEmpty(t, store.stored)
	newTok := store.stored[len(store.stored)-1]
	assert.InDelta(t, time.Hour.Seconds(), time.Until(newTok.ExpiresAt).Seconds(), 30)
	assert.InDelta(t, (720 * time.Hour).Seconds(), time.Until(newTok.RefreshTokenExpiresAt).Seconds(), 30)
}

// TestRefreshTokenGrant_TTLHonorsCustomConfig proves a custom session config is
// reflected in ExpiresIn and both DB expiries.
func TestRefreshTokenGrant_TTLHonorsCustomConfig(t *testing.T) {
	store := baseStore(t, idtoken.Claims{Email: "user@example.com", EmailVerified: true})
	a, err := authz.New(authz.Config{EmailDomains: []string{"example.com"}})
	require.NoError(t, err)

	session, err := types.ResolveSessionConfig(&types.Config{CookieExpire: "45m", CookieRefresh: "10h"})
	require.NoError(t, err)

	h := NewHandler(store, a, make([]byte, 32), session, 0)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRefreshRequest("old-refresh", "client"))

	require.Equal(t, http.StatusOK, rec.Code)
	var resp types.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, int((45 * time.Minute).Seconds()), resp.ExpiresIn)

	require.NotEmpty(t, store.stored)
	newTok := store.stored[len(store.stored)-1]
	assert.InDelta(t, (45 * time.Minute).Seconds(), time.Until(newTok.ExpiresAt).Seconds(), 30)
	assert.InDelta(t, (10 * time.Hour).Seconds(), time.Until(newTok.RefreshTokenExpiresAt).Seconds(), 30)
}

// TestAuthorizationCodeGrant_RedirectURIBoundToAuthorizeRequest covers RFC 6749
// 4.1.3: a redirect_uri sent to /token must be identical to the one used at
// /authorize (stored on the grant), not merely any registered or
// loopback-port-equivalent URI. Failed checks must not consume the code.
func TestAuthorizationCodeGrant_RedirectURIBoundToAuthorizeRequest(t *testing.T) {
	const bound = "http://127.0.0.1:5000/cb"
	tests := []struct {
		name         string
		grantURI     string // grant.RedirectURI ("" = legacy grant)
		sent         string // form redirect_uri ("" = omitted)
		confidential bool   // confidential client
		method       string // confidential only: PKCE method ("" = no PKCE)
		wantOK       bool
	}{
		{name: "identical URI succeeds", grantURI: bound, sent: bound, wantOK: true},
		{name: "different loopback port fails", grantURI: bound, sent: "http://127.0.0.1:6000/cb"},
		{name: "different registered URI fails", grantURI: bound, sent: "https://app.example/cb"},
		{name: "case-different scheme fails", grantURI: bound, sent: "HTTP://127.0.0.1:5000/cb"},
		{name: "omitted with PKCE succeeds (OAuth 2.1 10.2)", grantURI: bound, sent: "", wantOK: true},
		{name: "omitted without PKCE fails", grantURI: bound, sent: "", confidential: true},
		{name: "omitted with plain PKCE fails", grantURI: bound, sent: "", confidential: true, method: "plain"},
		{name: "omitted with unknown PKCE method fails", grantURI: bound, sent: "", confidential: true, method: "S512"},
		{name: "plain PKCE with identical URI succeeds", grantURI: bound, sent: bound, confidential: true, method: "plain", wantOK: true},
		{name: "legacy grant accepts any registered URI", grantURI: "", sent: "https://app.example/cb", wantOK: true},
		{name: "legacy grant accepts loopback port variant", grantURI: "", sent: "http://127.0.0.1:6000/cb", wantOK: true},
		{name: "unregistered URI still fails", grantURI: "https://evil.example/cb", sent: "https://evil.example/cb"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := authCodeStore(t)
			store.client.RedirectUris = []string{bound, "https://app.example/cb"}
			store.grant.RedirectURI = tc.grantURI

			form := url.Values{}
			form.Set("grant_type", "authorization_code")
			form.Set("code", "the-code")
			form.Set("client_id", "client")
			if tc.confidential {
				store.client.TokenEndpointAuthMethod = "client_secret_post"
				store.client.ClientSecret = "the-secret"
				store.grant.CodeChallenge = ""
				store.grant.CodeChallengeMethod = tc.method
				if tc.method != "" {
					// Non-S256 methods compare the verifier to the challenge verbatim.
					store.grant.CodeChallenge = "challenge"
					form.Set("code_verifier", "challenge")
				}
				form.Set("client_secret", "the-secret")
			} else {
				form.Set("code_verifier", "the-verifier")
			}
			if tc.sent != "" {
				form.Set("redirect_uri", tc.sent)
			}
			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			rec := httptest.NewRecorder()
			NewHandler(store, nil, make([]byte, 32), defaultSession(), 0).ServeHTTP(rec, req)

			if tc.wantOK {
				require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
				assert.True(t, store.codeConsumed)
				return
			}
			assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
			assert.Empty(t, store.stored, "no tokens may be issued")
			assert.False(t, store.codeConsumed, "a rejected exchange must not consume the code")
		})
	}
}

// TestAuthorizationCodeGrant_RedirectURIMismatchDoesNotBurnCode: a rejected
// mismatch leaves the code redeemable by the legitimate client.
func TestAuthorizationCodeGrant_RedirectURIMismatchDoesNotBurnCode(t *testing.T) {
	const bound = "http://127.0.0.1:5000/cb"
	store := authCodeStore(t)
	store.client.RedirectUris = []string{bound}
	store.grant.RedirectURI = bound
	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	send := func(uri string) *httptest.ResponseRecorder {
		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("code", "the-code")
		form.Set("client_id", "client")
		form.Set("code_verifier", "the-verifier")
		form.Set("redirect_uri", uri)
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := send("http://127.0.0.1:6000/cb")
	require.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "invalid_grant")
	require.False(t, store.codeConsumed)

	rec = send(bound)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.True(t, store.codeConsumed)
	assert.Len(t, store.stored, 1)
}

// TestAuthorizationCodeGrant_BoundGrantWithoutPKCEOmittedRedirect pins the
// error ordering for a bound grant that used no PKCE: omitting redirect_uri is
// rejected by the pre-existing "redirect_uri is required when not using PKCE"
// check (invalid_request) before the binding check runs, and the code is not
// consumed.
func TestAuthorizationCodeGrant_BoundGrantWithoutPKCEOmittedRedirect(t *testing.T) {
	const bound = "https://app.example/cb"
	store := authCodeStore(t)
	store.client.TokenEndpointAuthMethod = "client_secret_post"
	store.client.ClientSecret = "the-secret"
	store.client.RedirectUris = []string{bound}
	store.grant.RedirectURI = bound
	store.grant.CodeChallenge = ""
	store.grant.CodeChallengeMethod = ""
	h := NewHandler(store, nil, make([]byte, 32), defaultSession(), 0)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "the-code")
	form.Set("client_id", "client")
	form.Set("client_secret", "the-secret")
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "invalid_request")
	assert.Contains(t, rec.Body.String(), "redirect_uri is required when not using PKCE")
	assert.False(t, store.codeConsumed)
	assert.Empty(t, store.stored)
}
