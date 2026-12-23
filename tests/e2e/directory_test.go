package e2e

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/session"
	"github.com/eugenioenko/autentico/pkg/token"
	"github.com/eugenioenko/autentico/pkg/user"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestDirectoryLiveRoleAndCredentials(t *testing.T) {
	ts := startTestServer(t)
	_, admin := createTestAdmin(t, ts, "owner", "password123", "owner@test.com")
	reader := createTestUser(t, "reader", "password123", "reader@test.com")
	login := func() string {
		return obtainTokensViaPasswordGrantForClient(t, ts, config.AdminClientID, reader.Username, "password123").AccessToken
	}
	setRole := func(role string) {
		t.Helper()
		require.NoError(t, user.UpdateUser(reader.ID, user.UserUpdateRequest{Role: role}))
	}
	users := "/admin/api/users"
	check := func(bearer, path string, want int) string {
		t.Helper()
		code, body := doAdminGet(t, ts, bearer, path)
		require.Equal(t, want, code, "%s: %s", path, body)
		return string(body)
	}

	// A single JWT must track both promotions and demotions without a refresh.
	bearer := login()
	check(bearer, users, http.StatusForbidden)
	setRole("directory")
	require.NotContains(t, check(bearer, users, http.StatusOK), `"role"`)
	check(bearer, "/admin/api/settings", http.StatusForbidden)
	check(obtainTokensViaPasswordGrant(t, ts, reader.Username, "password123").AccessToken, users, http.StatusForbidden)
	setRole("admin")
	require.Contains(t, check(bearer, users, http.StatusOK), `"role"`)
	check(bearer, "/admin/api/settings", http.StatusOK)
	setRole("directory")
	require.NotContains(t, check(bearer, users, http.StatusOK), `"totp_verified"`)
	check(bearer, "/admin/api/settings", http.StatusForbidden)
	setRole("user")
	check(bearer, users, http.StatusForbidden)

	setRole("directory")
	bearer = login()
	sess, err := session.SessionByAccessToken(bearer)
	require.NoError(t, err)
	require.NoError(t, session.DeactivateSessionByID(sess.ID))
	check(bearer, users, http.StatusUnauthorized)
	bearer = login()
	require.NoError(t, token.RevokeByTokenValue(bearer))
	check(bearer, "/admin/api/groups", http.StatusUnauthorized)

	bearer = login()
	g := adminCreateGroup(t, ts, admin, "staff", "Staff")
	adminAddMember(t, ts, admin, g.ID, reader.ID)
	target := users + "/" + reader.ID
	require.Contains(t, check(admin, target, http.StatusOK), `"role":"directory"`)
	require.Contains(t, check(bearer, target+"/groups", http.StatusOK), "staff")
	require.NoError(t, user.DeactivateUser(reader.ID))
	check(bearer, users, http.StatusUnauthorized)
	other, err := user.CreateUserWithRole("other", "password123", "other@test.com", "directory")
	require.NoError(t, err)
	bearer = obtainTokensViaPasswordGrantForClient(t, ts, config.AdminClientID, other.Username, "password123").AccessToken
	check(bearer, target, http.StatusNotFound)
	require.Contains(t, check(bearer, "/admin/api/groups", http.StatusOK), `"member_count":0`)
	require.Contains(t, check(admin, "/admin/api/groups", http.StatusOK), `"member_count":1`)
	require.JSONEq(t, `{"data":[]}`, check(bearer, target+"/groups", http.StatusOK))
	require.JSONEq(t, `{"data":[]}`, check(bearer, "/admin/api/groups/"+g.ID+"/members", http.StatusOK))
	require.JSONEq(t, `{"data":{"items":[],"total":0}}`, check(bearer, users+"?group=staff", http.StatusOK))
}

func TestDirectoryRequiresVerifiedEmail(t *testing.T) {
	ts := startTestServer(t)
	testutils.WithConfigOverride(t, func() { config.Values.RequireEmailVerification = true })
	usr, err := user.CreateUserWithRole("reader", "password123", "reader@test.com", "directory")
	require.NoError(t, err)
	resp, err := ts.Client.PostForm(ts.BaseURL+"/oauth2/token", url.Values{
		"grant_type": {"password"}, "client_id": {config.AdminClientID}, "username": {"reader"}, "password": {"password123"},
	})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	verified := true
	require.NoError(t, user.UpdateUser(usr.ID, user.UserUpdateRequest{IsEmailVerified: &verified}))
	obtainTokensViaPasswordGrantForClient(t, ts, config.AdminClientID, "reader", "password123")
}
