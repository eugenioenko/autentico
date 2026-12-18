package e2e

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClientDeleteRevokesGrants(t *testing.T) {
	f := setupAccessFixture(t)
	const id = "retired-app"
	f.createRestrictedClient(t, id, nil)
	status, tokens := passwordGrant(t, f.ts, id, "acc-direct")
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, tokens["refresh_token"])

	userInfoStatus := func() int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, f.ts.BaseURL+"/oauth2/userinfo", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+tokens["access_token"].(string))
		resp, err := f.ts.Client.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, userInfoStatus())
	status, body := f.adminJSON(t, http.MethodDelete, "/oauth2/register/"+id, nil)
	require.Equal(t, http.StatusNoContent, status, string(body))
	require.Empty(t, body)
	require.Equal(t, http.StatusUnauthorized, userInfoStatus())
	status, _ = postToken(t, f.ts, url.Values{
		"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {tokens["refresh_token"].(string)},
	})
	require.Contains(t, []int{http.StatusBadRequest, http.StatusUnauthorized}, status)
	status, _ = f.adminJSON(t, http.MethodPut, "/admin/api/clients/"+id, map[string]bool{"is_active": true})
	require.Equal(t, http.StatusNotFound, status)
	status, _ = f.adminJSON(t, http.MethodPost, "/admin/api/clients", map[string]any{
		"client_id": id, "client_name": "Replacement", "redirect_uris": []string{accessRedirectURI}, "client_type": "public",
	})
	require.Equal(t, http.StatusConflict, status)
}
