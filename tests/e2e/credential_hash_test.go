package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/eugenioenko/autentico/pkg/client"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/token"
	"github.com/eugenioenko/autentico/pkg/user"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestCredentialHashOptInHTTPFlows(t *testing.T) {
	ts := startTestServer(t)
	testutils.WithConfigOverride(t, func() { config.Bootstrap.CredentialHashAlg = config.CredentialHashBcrypt })
	_, admin := createTestAdmin(t, ts, "hash-admin", "password123", "admin@example.com")
	legacy := createTestUser(t, "hash-legacy", "password123", "")
	createConfidentialClient(t, ts, admin, "hash-legacy-client", "legacy-secret", []string{"client_credentials"})
	legacyUser, err := user.UserByID(legacy.ID)
	require.NoError(t, err)
	legacyClient, err := client.ClientByClientID("hash-legacy-client")
	require.NoError(t, err)
	config.Bootstrap.CredentialHashAlg = config.CredentialHashArgon2id
	config.Values.AuthAllowSelfSignup = true
	config.Values.ProfileFieldEmail = "hidden"
	// Public signup and the subsequent Authorization Code + PKCE exchange use Argon2id.
	code := performSignupFlow(t, ts, "hash-modern", "password123", "http://localhost:3000/callback", "hash-state")
	resp, err := ts.Client.PostForm(ts.BaseURL+"/oauth2/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"test-client"}, "code": {code},
		"redirect_uri": {"http://localhost:3000/callback"}, "code_verifier": {testCodeVerifier},
	})
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	var tokens token.TokenResponse
	require.NoError(t, json.Unmarshal(body, &tokens))
	require.NotEmpty(t, tokens.AccessToken)
	modern, err := user.UserByUsername("hash-modern")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(modern.Password, "$argon2id$"))
	// Account confirmation verifies that hash; a password change uses the selected format.
	accountTokens := obtainTokensViaPasswordGrantForClient(t, ts, "autentico-account", "hash-modern", "password123")
	change := func(current, newPassword string) int {
		t.Helper()
		payload, err := json.Marshal(map[string]string{"current_password": current, "new_password": newPassword})
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, ts.BaseURL+"/account/api/password", strings.NewReader(string(payload)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+accountTokens.AccessToken)
		res, err := ts.Client.Do(req)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		return res.StatusCode
	}
	require.Equal(t, http.StatusForbidden, change("incorrect", "Replacement123!"))
	require.Equal(t, http.StatusOK, change("password123", "Replacement123!"))
	obtainTokensViaPasswordGrant(t, ts, "hash-modern", "Replacement123!")
	createConfidentialClient(t, ts, admin, "hash-modern-client", "modern-secret", []string{"client_credentials"})
	modernClient, err := client.ClientByClientID("hash-modern-client")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(modernClient.ClientSecret, "$argon2id$"))
	for _, alg := range []string{config.CredentialHashArgon2id, config.CredentialHashBcrypt} {
		config.Bootstrap.CredentialHashAlg = alg
		obtainTokensViaPasswordGrant(t, ts, "hash-legacy", "password123")
		obtainTokensViaPasswordGrant(t, ts, "hash-modern", "Replacement123!")
		for _, c := range []struct{ id, secret string }{{"hash-legacy-client", "legacy-secret"}, {"hash-modern-client", "modern-secret"}} {
			_, status := obtainClientCredentialsToken(t, ts, c.id, c.secret, "read")
			require.Equal(t, http.StatusOK, status)
			_, status = obtainClientCredentialsToken(t, ts, c.id, "wrong", "read")
			require.Equal(t, http.StatusUnauthorized, status)
		}
	}
	afterUser, err := user.UserByID(legacy.ID)
	require.NoError(t, err)
	require.Equal(t, legacyUser.Password, afterUser.Password)
	afterClient, err := client.ClientByClientID("hash-legacy-client")
	require.NoError(t, err)
	require.Equal(t, legacyClient.ClientSecret, afterClient.ClientSecret)
	afterModern, err := client.ClientByClientID("hash-modern-client")
	require.NoError(t, err)
	require.Equal(t, modernClient.ClientSecret, afterModern.ClientSecret)
}
