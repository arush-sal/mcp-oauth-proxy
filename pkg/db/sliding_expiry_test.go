package db

import (
	"testing"
	"time"

	"github.com/obot-platform/mcp-oauth-proxy/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTouchClientExtendsOnlyLiveExpiringDynamicClients proves TouchClient slides
// the expiry of a live, expiring DCR client and leaves every other kind alone:
// static clients, never-expiring (expires_at = 0) clients, and clients that have
// already expired (an expired client must never be resurrected).
func TestTouchClientExtendsOnlyLiveExpiringDynamicClients(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	soon := now.Add(time.Minute).Unix()
	past := now.Add(-time.Minute).Unix()

	require.NoError(t, store.StoreClient(&types.ClientInfo{ClientID: "live", Dynamic: true, ExpiresAt: soon}))
	require.NoError(t, store.StoreClient(&types.ClientInfo{ClientID: "static", Dynamic: false, ExpiresAt: soon}))
	require.NoError(t, store.StoreClient(&types.ClientInfo{ClientID: "never", Dynamic: true, ExpiresAt: 0}))
	require.NoError(t, store.StoreClient(&types.ClientInfo{ClientID: "expired", Dynamic: true, ExpiresAt: past}))

	for _, id := range []string{"live", "static", "never", "expired"} {
		require.NoError(t, store.TouchClient(id, 24*time.Hour), id)
	}

	got, err := store.rawGetClient("live")
	require.NoError(t, err)
	assert.GreaterOrEqual(t, got.ExpiresAt, now.Add(24*time.Hour).Unix(), "live dynamic client must slide to now+TTL")

	got, err = store.rawGetClient("static")
	require.NoError(t, err)
	assert.Equal(t, soon, got.ExpiresAt, "static clients are never touched")

	got, err = store.rawGetClient("never")
	require.NoError(t, err)
	assert.Equal(t, int64(0), got.ExpiresAt, "a never-expiring client must not become expiring")

	got, err = store.rawGetClient("expired")
	require.NoError(t, err)
	assert.Equal(t, past, got.ExpiresAt, "an expired client must not be resurrected")
}

// TestTouchClientNonPositiveTTLIsNoop proves a disabled TTL never changes a row.
func TestTouchClientNonPositiveTTLIsNoop(t *testing.T) {
	store := newTestStore(t)
	soon := time.Now().Add(time.Minute).Unix()
	require.NoError(t, store.StoreClient(&types.ClientInfo{ClientID: "live", Dynamic: true, ExpiresAt: soon}))

	require.NoError(t, store.TouchClient("live", 0))
	require.NoError(t, store.TouchClient("live", -time.Hour))

	got, err := store.rawGetClient("live")
	require.NoError(t, err)
	assert.Equal(t, soon, got.ExpiresAt)
}

// TestExtendGrantMovesLiveGrantExpiry proves ExtendGrant slides a live grant's
// expiry and that cleanup keeps it while still deleting expired grants.
func TestExtendGrantMovesLiveGrantExpiry(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	require.NoError(t, store.StoreGrant(&types.Grant{ID: "g1", ClientID: "c", UserID: "u1", CreatedAt: now.Add(-2 * time.Hour).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}))
	require.NoError(t, store.StoreGrant(&types.Grant{ID: "g2", ClientID: "c", UserID: "u1", CreatedAt: now.Add(-2 * time.Hour).Unix(), ExpiresAt: now.Add(-time.Minute).Unix()}))

	newExpiry := now.Add(time.Hour).Unix()
	require.NoError(t, store.ExtendGrant("g1", "u1", newExpiry))

	got, err := store.GetGrant("g1", "u1")
	require.NoError(t, err)
	assert.Equal(t, newExpiry, got.ExpiresAt)

	require.NoError(t, store.CleanupExpiredTokens())

	_, err = store.GetGrant("g1", "u1")
	assert.NoError(t, err, "extended grant must survive cleanup")
	var count int64
	require.NoError(t, store.db.Model(&types.Grant{}).Where("id = ?", "g2").Count(&count).Error)
	assert.Zero(t, count, "expired grant is still cleaned up")
}

// TestExtendGrantNeverResurrectsExpiredGrant proves an already-expired grant
// that cleanup has not yet deleted cannot be revived by a refresh.
func TestExtendGrantNeverResurrectsExpiredGrant(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	oldExpiry := now.Add(-time.Minute).Unix()
	require.NoError(t, store.StoreGrant(&types.Grant{ID: "g1", ClientID: "c", UserID: "u1", CreatedAt: now.Add(-2 * time.Hour).Unix(), ExpiresAt: oldExpiry}))

	assert.Error(t, store.ExtendGrant("g1", "u1", now.Add(time.Hour).Unix()))

	var grant types.Grant
	require.NoError(t, store.db.First(&grant, "id = ?", "g1").Error)
	assert.Equal(t, oldExpiry, grant.ExpiresAt, "expired grant must keep its expiry")
}

// TestGetGrantRejectsExpiredGrant proves an expired grant is treated as
// not-found before the hourly cleanup deletes it, so neither a refresh nor an
// access-token check can use it in that window.
func TestGetGrantRejectsExpiredGrant(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	require.NoError(t, store.StoreGrant(&types.Grant{ID: "g1", ClientID: "c", UserID: "u1", CreatedAt: now.Add(-2 * time.Hour).Unix(), ExpiresAt: now.Add(-time.Minute).Unix()}))

	_, err := store.GetGrant("g1", "u1")
	assert.Error(t, err)
}

// TestExtendGrantUnknownGrantErrors proves a missing grant is reported, so the
// caller can log it rather than silently believing the session was extended.
func TestExtendGrantUnknownGrantErrors(t *testing.T) {
	store := newTestStore(t)
	assert.Error(t, store.ExtendGrant("missing", "u1", time.Now().Add(time.Hour).Unix()))
}

// TestUpdateGrantKeepsExpiry proves a props update made from a stale read of
// the grant cannot roll back an expiry a concurrent refresh just extended.
func TestUpdateGrantKeepsExpiry(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	require.NoError(t, store.StoreGrant(&types.Grant{ID: "g1", ClientID: "c", UserID: "u1", CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}))

	stale, err := store.GetGrant("g1", "u1")
	require.NoError(t, err)

	extended := now.Add(time.Hour).Unix()
	require.NoError(t, store.ExtendGrant("g1", "u1", extended))

	stale.Props = map[string]any{"k": "v"}
	require.NoError(t, store.UpdateGrant(stale))

	got, err := store.GetGrant("g1", "u1")
	require.NoError(t, err)
	assert.Equal(t, extended, got.ExpiresAt)
	assert.Equal(t, "v", got.Props["k"])
}
