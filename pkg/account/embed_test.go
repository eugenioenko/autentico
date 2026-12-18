package account

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eugenioenko/autentico/pkg/client"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/cspnonce"
	"github.com/eugenioenko/autentico/pkg/middleware"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestDashboardLogoCSP(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Values.Theme.LogoOrigin = "https://theme.test" })
	_, err := client.CreateClientWithID("example", client.ClientCreateRequest{
		ClientName: "Example", ClientType: "public", ShowInAccount: true,
		LogoURI: "https://images.test:8443/logo.svg?private=value",
	})
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.Handle("/account/", Handler())
	for _, route := range []string{"/account/api/apps", "/admin/", "/oauth2/authorize"} {
		mux.HandleFunc(route, func(http.ResponseWriter, *http.Request) {})
	}
	handler := cspnonce.Middleware(middleware.SecurityHeadersMiddleware(mux))

	for path, isPage := range map[string]bool{
		"/account/": true, "/account/callback": true, "/account/security": true,
		"/account/api/apps": false, "/admin/": false, "/oauth2/authorize": false,
	} {
		t.Run(path, func(t *testing.T) {
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			require.Equal(t, http.StatusOK, rr.Code)
			policy := rr.Header().Get("Content-Security-Policy")
			require.Contains(t, policy, "script-src 'self' 'nonce-")
			require.Contains(t, policy, "connect-src 'self';")
			if isPage {
				require.Contains(t, policy, "img-src 'self' data: https://theme.test https://images.test:8443;")
			} else {
				require.Contains(t, policy, "img-src 'self' data: https://theme.test;")
			}
		})
	}
}
