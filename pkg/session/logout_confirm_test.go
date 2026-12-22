package session

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/eugenioenko/autentico/pkg/backchannel"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/idpsession"
	"github.com/eugenioenko/autentico/pkg/key"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

const logoutURI = "https://example.com/signed-out?keep=a&keep=b"

func setupGlobalLogout(t *testing.T) {
	t.Helper()
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() {
		config.Values.LogoutAllSessions = true
		config.Bootstrap.AuthCSRFProtectionSecretKey = "test-global-logout-secret"
	})
	createTestClient(t, "rp", []string{logoutURI})
	_, err := db.GetDB().Exec(`INSERT INTO users (id,username,email,password) VALUES
        ('u1','alice','alice@test.com','unused'),('u2','bob','bob@test.com','unused')`)
	require.NoError(t, err)
	for id, uid := range map[string]string{"browser-one": "u1", "browser-two": "u1", "unrelated": "u2"} {
		require.NoError(t, idpsession.CreateIdpSession(idpsession.IdpSession{ID: id, UserID: uid}))
	}
}

func logoutRequest(method, cookie string, v url.Values) *httptest.ResponseRecorder {
	path := "/oauth2/logout"
	if method == http.MethodGet {
		path += "?" + v.Encode()
	}
	req := httptest.NewRequest(method, path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: config.GetBootstrap().AuthIdpSessionCookieName, Value: cookie})
	}
	rr := httptest.NewRecorder()
	if method == http.MethodGet {
		HandleRpInitiatedLogout(rr, req)
	} else {
		HandleLogout(rr, req)
	}
	return rr
}

func confirmationFrom(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, rr.Code)
	require.Empty(t, rr.Header().Get("Set-Cookie"))
	require.Contains(t, rr.Body.String(), "Sign out on all devices?")
	require.NotContains(t, rr.Body.String(), "browser-one")
	token := regexp.MustCompile(`name="logout_confirmation" value="([^"]+)"`).FindStringSubmatch(rr.Body.String())
	require.Len(t, token, 2)
	return token[1]
}

func requireSession(t *testing.T, id string, live bool) {
	t.Helper()
	_, err := idpsession.IdpSessionByID(id)
	if live {
		require.NoError(t, err)
	} else {
		require.ErrorIs(t, err, idpsession.ErrSessionNotFound)
	}
}

func TestGlobalLogoutConfirmation(t *testing.T) {
	setupGlobalLogout(t)
	state := "one&two=+ #\nø"
	initial := url.Values{"client_id": {"rp"}, "post_logout_redirect_uri": {logoutURI}, "state": {state}}
	token := confirmationFrom(t, logoutRequest("GET", "browser-one", initial))
	requireSession(t, "browser-one", true)
	requireSession(t, "browser-two", true)
	expired := logoutCallback{}.confirmation("browser-one", time.Now().Add(-6*time.Minute))
	for _, bad := range []struct{ cookie, value string }{
		{"browser-one", token + "x"}, {"browser-one", expired}, {"browser-two", token}, {"unrelated", token}, {"", token},
	} {
		rr := logoutRequest("POST", bad.cookie, url.Values{"logout_confirmation": {bad.value}})
		require.Equal(t, http.StatusForbidden, rr.Code)
		require.Empty(t, rr.Header().Get("Location"))
		require.Empty(t, rr.Header().Get("Set-Cookie"))
	}
	requireSession(t, "browser-one", true)
	requireSession(t, "browser-two", true)
	form := url.Values{"logout_confirmation": {token}, "post_logout_redirect_uri": {"https://evil.example/"}, "state": {"changed"}}
	rr := logoutRequest("POST", "browser-one", form)
	require.Equal(t, http.StatusFound, rr.Code)
	target, err := url.Parse(rr.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "example.com", target.Host)
	require.Equal(t, []string{"a", "b"}, target.Query()["keep"])
	require.Equal(t, []string{state}, target.Query()["state"])
	requireSession(t, "browser-one", false)
	requireSession(t, "browser-two", false)
	requireSession(t, "unrelated", true)
	require.NoError(t, idpsession.CreateIdpSession(idpsession.IdpSession{ID: "later", UserID: "u1"}))
	require.Equal(t, http.StatusForbidden, logoutRequest("POST", "browser-one", form).Code)
	requireSession(t, "later", true)
}

func TestGlobalLogoutHintBinding(t *testing.T) {
	setupGlobalLogout(t)
	sign := func(sub, sid, iss, typ string) string {
		now := time.Now()
		raw, err := key.Sign(jwt.MapClaims{"sub": sub, "iss": iss, "aud": "rp", "sid": sid,
			"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix()}, typ)
		require.NoError(t, err)
		return raw
	}
	issuer := config.GetBootstrap().AppAuthIssuer
	sid := backchannel.SessionID("browser-one", "rp")
	valid := sign("u1", sid, issuer, "")
	for _, hint := range []string{"invalid", sign("u2", sid, issuer, ""), sign("u1", sid, "other", ""),
		sign("u1", backchannel.SessionID("browser-two", "rp"), issuer, ""), sign("u1", sid, issuer, backchannel.TokenType)} {
		rr := logoutRequest("POST", "browser-one", url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {logoutURI}})
		confirmationFrom(t, rr)
		require.NotContains(t, rr.Body.String(), hint)
	}
	confirmationFrom(t, logoutRequest("GET", "browser-one", url.Values{"id_token_hint": {valid}, "client_id": {"other"}}))
	for _, cookie := range []string{"", "unknown"} {
		rr := logoutRequest("GET", cookie, url.Values{"id_token_hint": {valid}})
		require.NotContains(t, rr.Body.String(), "all devices")
		requireSession(t, "browser-two", true)
	}
	// RP-Initiated Logout §2: accept an expired ID token for the current login.
	rr := logoutRequest("POST", "browser-one", url.Values{"id_token_hint": {valid}})
	require.Contains(t, rr.Body.String(), "You have been signed out on all devices.")
	requireSession(t, "browser-one", false)
	requireSession(t, "browser-two", false)
	requireSession(t, "unrelated", true)
}

func TestGlobalLogoutRevalidatesAtConfirmation(t *testing.T) {
	for _, change := range []string{"disabled", "expired", "rollback", "unregistered", "invalid hint"} {
		t.Run(change, func(t *testing.T) {
			setupGlobalLogout(t)
			initial := url.Values{"client_id": {"rp"}, "post_logout_redirect_uri": {logoutURI}}
			if change == "invalid hint" {
				initial.Set("id_token_hint", "bad")
			}
			token := confirmationFrom(t, logoutRequest("POST", "browser-one", initial))
			want := http.StatusForbidden
			switch change {
			case "disabled":
				config.Values.LogoutAllSessions = false
			case "expired":
				config.Values.AuthSsoSessionIdleTimeout = time.Nanosecond
			case "rollback":
				_, err := db.GetDB().Exec(`CREATE TRIGGER fail_logout BEFORE UPDATE ON idp_sessions BEGIN SELECT RAISE(ABORT,'failed'); END`)
				require.NoError(t, err)
				want = http.StatusInternalServerError
			case "unregistered":
				_, err := db.GetDB().Exec(`UPDATE clients SET post_logout_redirect_uris='[]'`)
				require.NoError(t, err)
				want = http.StatusOK
			case "invalid hint":
				want = http.StatusOK
			}
			rr := logoutRequest("POST", "browser-one", url.Values{"logout_confirmation": {token}})
			require.Equal(t, want, rr.Code)
			require.Empty(t, rr.Header().Get("Location"))
			requireSession(t, "browser-two", want != http.StatusOK)
			if want != http.StatusOK {
				require.Empty(t, rr.Header().Get("Set-Cookie"))
			}
		})
	}
}
