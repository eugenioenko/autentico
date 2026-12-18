package client

import (
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestAccountLogoOrigins(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Bootstrap.AppURL = "https://auth.example.com" })
	add := func(id, logo string, show bool) {
		t.Helper()
		_, err := CreateClientWithID(id, ClientCreateRequest{
			ClientName: id, ClientType: "public", ShowInAccount: show, LogoURI: logo,
		})
		require.NoError(t, err)
	}
	add("hidden", "https://hidden.test/a", false)
	add(config.AdminClientID, "https://admin.test/a", true)
	add(config.AccountClientID, "https://account.test/a", true)
	add("local", "/logos/a.png", true)
	add("self", "https://auth.example.com/a", true)
	require.Empty(t, AccountLogoOrigins())

	add("one", "https://IMG.test:443/logo?private=secret#hash", true)
	add("two", "https://img.test/other.png", true)
	require.Equal(t, "https://img.test", AccountLogoOrigins())
	require.NoError(t, DeleteClient("two"))
	require.Equal(t, "https://img.test", AccountLogoOrigins())
	require.NoError(t, UpdateClient("one", ClientUpdateRequest{LogoURI: strPtr("https://new.test:8443/logo")}))
	require.Equal(t, "https://new.test:8443", AccountLogoOrigins())
	require.NoError(t, UpdateClient("one", ClientUpdateRequest{IsActive: boolPtr(false)}))
	require.Empty(t, AccountLogoOrigins())
	require.NoError(t, UpdateClient("one", ClientUpdateRequest{IsActive: boolPtr(true)}))
	require.Equal(t, "https://new.test:8443", AccountLogoOrigins())
	require.NoError(t, UpdateClient("one", ClientUpdateRequest{ShowInAccount: boolPtr(false)}))
	require.Empty(t, AccountLogoOrigins())
	require.NoError(t, UpdateClient("hidden", ClientUpdateRequest{ShowInAccount: boolPtr(true)}))
	require.Equal(t, "https://hidden.test", AccountLogoOrigins())
	require.NoError(t, DeleteClient("hidden"))
	require.Empty(t, AccountLogoOrigins())
}

func TestAccountLogoRefreshRevalidatesStoredURLs(t *testing.T) {
	testutils.WithTestDB(t)
	for id, raw := range map[string]string{
		"ok": "https://images.test/path?secret=foo", "bad": "https://*.test/path",
		"invalid": "https://bad;script-src/path", "local": "/logos/test.png",
	} {
		testutils.InsertTestClient(t, id, nil)
		_, err := db.GetDB().Exec("UPDATE clients SET logo_uri=?, show_in_account=1 WHERE client_id=?", raw, id)
		require.NoError(t, err)
	}
	RefreshAccountLogoOrigins()
	require.Equal(t, "https://images.test", AccountLogoOrigins())

	_, err := db.GetDB().Exec("ALTER TABLE clients RENAME TO unavailable")
	require.NoError(t, err)
	require.Equal(t, "https://images.test", AccountLogoOrigins(), "reads use memory")
	RefreshAccountLogoOrigins()
	require.Empty(t, AccountLogoOrigins(), "failed refresh must discard old permissions")
}
