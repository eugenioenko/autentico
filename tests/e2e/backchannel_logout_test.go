package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eugenioenko/autentico/pkg/backchannel"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/key"
	"github.com/eugenioenko/autentico/pkg/token"
)

type logoutReceiver struct {
	mu     sync.Mutex
	tokens []string
}

func startLogoutReceiver(t *testing.T) (*logoutReceiver, *httptest.Server) {
	t.Helper()
	rec := &logoutReceiver{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		rec.mu.Lock()
		rec.tokens = append(rec.tokens, r.PostForm.Get("logout_token"))
		rec.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return rec, srv
}

func postTokenRequest(t *testing.T, ts *TestServer, form url.Values) token.TokenResponse {
	t.Helper()
	resp, err := ts.Client.PostForm(ts.BaseURL+"/oauth2/token", form)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	var tokens token.TokenResponse
	require.NoError(t, json.Unmarshal(body, &tokens))
	return tokens
}

// OIDC Back-Channel Logout 1.0: the sid in ID Tokens survives refresh and
// matches the sid of the Logout Token sent when the RP-initiated logout ends
// the IdP session.
func TestBackchannelLogout_RPInitiatedLogoutNotifiesRP(t *testing.T) {
	ts := startTestServer(t)
	rec, rp := startLogoutReceiver(t)
	_, err := db.GetDB().Exec(`UPDATE clients SET backchannel_logout_uri = ? WHERE client_id = 'test-client'`, rp.URL+"/logout")
	require.NoError(t, err)

	redirectURI := "http://localhost:3000/callback"
	usr := createTestUser(t, "bcl@test.com", "password123", "bcl@test.com")
	code := performAuthorizationCodeFlowWithScope(t, ts, "test-client", redirectURI, "bcl@test.com", "password123", "s1", "openid offline_access", "")

	first := postTokenRequest(t, ts, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {"test-client"},
		"code_verifier": {testCodeVerifier},
	})
	require.NotEmpty(t, first.IDToken)
	require.NotEmpty(t, first.RefreshToken)
	sid, _ := decodeJWTPayload(t, first.IDToken)["sid"].(string)
	require.NotEmpty(t, sid)

	refreshed := postTokenRequest(t, ts, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {first.RefreshToken},
		"client_id":     {"test-client"},
	})
	require.NotEmpty(t, refreshed.IDToken)
	assert.Equal(t, sid, decodeJWTPayload(t, refreshed.IDToken)["sid"], "Back-Channel Logout 1.0 §2.1: sid is stable for the session")

	resp, err := ts.Client.Get(ts.BaseURL + "/oauth2/logout?" + url.Values{"id_token_hint": {refreshed.IDToken}}.Encode())
	require.NoError(t, err)
	_ = resp.Body.Close()
	backchannel.Wait()

	rec.mu.Lock()
	defer rec.mu.Unlock()
	require.Len(t, rec.tokens, 1)
	claims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(rec.tokens[0], claims, func(*jwt.Token) (any, error) {
		return key.VerificationKey(), nil
	}, jwt.WithValidMethods([]string{key.Alg()}), jwt.WithAudience("test-client"), jwt.WithIssuer(config.GetBootstrap().AppAuthIssuer))
	require.NoError(t, err)
	assert.Equal(t, backchannel.TokenType, parsed.Header["typ"])
	assert.Equal(t, sid, claims["sid"])
	assert.Equal(t, usr.ID, claims["sub"])
	assert.Contains(t, claims["events"], backchannel.EventURI)
}

func TestBackchannelLogout_AdminDeactivateUserNotifiesRP(t *testing.T) {
	ts := startTestServer(t)
	rec, rp := startLogoutReceiver(t)
	_, err := db.GetDB().Exec(`UPDATE clients SET backchannel_logout_uri = ? WHERE client_id = 'test-client'`, rp.URL)
	require.NoError(t, err)

	_, adminToken := createTestAdmin(t, ts, "admin@test.com", "password123", "admin@test.com")
	usr := createTestUser(t, "victim@test.com", "password123", "victim@test.com")
	redirectURI := "http://localhost:3000/callback"
	code := performAuthorizationCodeFlowWithScope(t, ts, "test-client", redirectURI, "victim@test.com", "password123", "s1", "openid", "")
	postTokenRequest(t, ts, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {"test-client"},
		"code_verifier": {testCodeVerifier},
	})

	req, err := http.NewRequest(http.MethodPost, ts.BaseURL+"/admin/api/users/"+usr.ID+"/deactivate", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := ts.Client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	backchannel.Wait()

	rec.mu.Lock()
	defer rec.mu.Unlock()
	require.Len(t, rec.tokens, 1)
	claims := decodeJWTPayload(t, rec.tokens[0])
	assert.Equal(t, usr.ID, claims["sub"])
	_, hasSid := claims["sid"]
	assert.False(t, hasSid, "Back-Channel Logout 1.0 §2.4: no sid logs out every session of sub")
}

// RP-Initiated Logout §2 and Back-Channel Logout §§2.3–2.4: a matching
// ID token ends both browser logins. Session-specific RPs get each sid,
// while the other RP gets just one notification for the subject.
func TestBackchannelLogout_AllDevices(t *testing.T) {
	ts := startTestServer(t)
	saved := *config.Get()
	defer config.Publish(saved)
	cfg := saved
	cfg.LogoutAllSessions = true
	config.Publish(cfg)
	rec, rp := startLogoutReceiver(t)
	_, err := db.GetDB().Exec(`UPDATE clients SET backchannel_logout_uri=?,
        backchannel_logout_session_required=(client_id='test-client')
        WHERE client_id IN ('test-client','autentico-admin')`, rp.URL)
	require.NoError(t, err)
	usr := createTestUser(t, "devices@example.com", "password123", "devices@example.com")
	authorize := func(browser *TestServer, clientID, redirect string) url.Values {
		t.Helper()
		var code string
		if clientID == "test-client" {
			code = performAuthorizationCodeFlowWithScope(t, browser, clientID, redirect, usr.Username, "password123", "state", "openid offline_access", "")
		} else {
			// The second RP reuses the same browser's SSO session.
			resp, err := browser.Client.Get(authorizeURL(browser, clientID, redirect, "sso") + "&scope=openid")
			require.NoError(t, err)
			_ = resp.Body.Close()
			require.Equal(t, http.StatusFound, resp.StatusCode)
			location, err := resp.Location()
			require.NoError(t, err)
			code = location.Query().Get("code")
			require.NotEmpty(t, code)
		}
		return url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
			"client_id": {clientID}, "code_verifier": {testCodeVerifier},
		}
	}
	second := *ts
	second.Client = newClientWithJar()
	var ids []string
	var hint string
	for _, device := range []*TestServer{ts, &second} {
		tokens := postTokenRequest(t, device, authorize(device, "test-client", "http://localhost:3000/callback"))
		hint = tokens.IDToken
		sid, _ := decodeJWTPayload(t, hint)["sid"].(string)
		require.NotEmpty(t, sid)
		ids = append(ids, sid)
		postTokenRequest(t, device, authorize(device, "autentico-admin", "http://localhost:3000/admin/callback"))
	}
	require.NotEqual(t, ids[0], ids[1])
	// Leave a code pending on the first browser while the second logs out.
	pending := authorize(ts, "autentico-admin", "http://localhost:3000/admin/callback")
	resp, err := second.Client.Get(ts.BaseURL + "/oauth2/logout?" + url.Values{"id_token_hint": {hint}}.Encode())
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), "signed out on all devices")
	status, result := postToken(t, ts, pending)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", result["error"])
	require.NotContains(t, result, "access_token")
	for _, query := range []string{
		"SELECT COUNT(*) FROM idp_sessions WHERE user_id=? AND deactivated_at IS NULL",
		"SELECT COUNT(*) FROM sessions WHERE user_id=? AND deactivated_at IS NULL",
		"SELECT COUNT(*) FROM tokens WHERE user_id=? AND revoked_at IS NULL",
	} {
		var active int
		require.NoError(t, db.GetDB().QueryRow(query, usr.ID).Scan(&active))
		require.Zero(t, active, query)
	}
	backchannel.Wait()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	require.Len(t, rec.tokens, 3)
	var notified []string
	for _, raw := range rec.tokens {
		claims := decodeJWTPayload(t, raw)
		require.Equal(t, usr.ID, claims["sub"])
		if claims["aud"] == "autentico-admin" {
			require.NotContains(t, claims, "sid")
		} else {
			require.Equal(t, "test-client", claims["aud"])
			sid, _ := claims["sid"].(string)
			require.NotEmpty(t, sid)
			notified = append(notified, sid)
		}
	}
	require.ElementsMatch(t, ids, notified)
}
