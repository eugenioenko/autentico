package backchannel

import (
	"bufio"
	"database/sql"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/key"
	"github.com/eugenioenko/autentico/pkg/utils"
	testutils "github.com/eugenioenko/autentico/tests/utils"
)

func init() {
	config.Bootstrap.PrivateKeyBase64 = testutils.SigningKey()
}

func insertBackchannelClient(t *testing.T, clientID, uri string, sessionRequired bool) {
	t.Helper()
	testutils.InsertTestClient(t, clientID, []string{"https://rp.example/cb"})
	_, err := db.GetDB().Exec(`UPDATE clients SET backchannel_logout_uri = ?, backchannel_logout_session_required = ? WHERE client_id = ?`,
		uri, sessionRequired, clientID)
	require.NoError(t, err)
}

func insertLogin(t *testing.T, sessionID, userID, idpSessionID, clientID string) {
	t.Helper()
	accessToken := "at-" + sessionID
	var idp any
	if idpSessionID != "" {
		idp = idpSessionID
	}
	_, err := db.GetDB().Exec(`INSERT INTO sessions (id, user_id, access_token_hash, refresh_token_hash, expires_at, idp_session_id)
		VALUES (?, ?, ?, ?, ?, ?)`,
		sessionID, userID, utils.HashToken(accessToken), utils.HashToken(accessToken+"-r"), time.Now().Add(time.Hour), idp)
	require.NoError(t, err)
	_, err = db.GetDB().Exec(`INSERT INTO tokens (id, user_id, access_token_hash, refresh_token_hash, access_token_type,
			refresh_token_expires_at, access_token_expires_at, issued_at, scope, grant_type, client_id, acr)
		VALUES (?, ?, ?, ?, 'Bearer', ?, ?, ?, 'openid', 'authorization_code', ?, '1')`,
		"tok-"+sessionID, userID, utils.HashToken(accessToken), utils.HashToken(accessToken+"-r"),
		time.Now().Add(24*time.Hour), time.Now().Add(time.Hour), time.Now(), clientID)
	require.NoError(t, err)
}

func withTx(t *testing.T, fn func(tx *sql.Tx)) {
	t.Helper()
	tx, err := db.GetDB().Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	fn(tx)
}

func parseLogoutToken(t *testing.T, raw string) (*jwt.Token, jwt.MapClaims) {
	t.Helper()
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) {
		return key.VerificationKey(), nil
	}, jwt.WithValidMethods([]string{key.Alg()}))
	require.NoError(t, err)
	return tok, claims
}

func TestSessionID_StablePerClientAndOpaque(t *testing.T) {
	a := SessionID("idp-1", "client-a")
	assert.Equal(t, a, SessionID("idp-1", "client-a"))
	assert.NotEqual(t, a, SessionID("idp-1", "client-b"))
	assert.NotEqual(t, a, SessionID("idp-2", "client-a"))
	assert.NotContains(t, a, "idp-1")
	assert.Regexp(t, `^[A-Za-z0-9_-]+$`, a)
}

func TestNewLogoutToken_Claims(t *testing.T) {
	now := time.Now()
	raw, err := NewLogoutToken(Target{ClientID: "client-a", Subject: "user-1", SessionID: "sid-1"}, now)
	require.NoError(t, err)

	tok, claims := parseLogoutToken(t, raw)
	assert.Equal(t, TokenType, tok.Header["typ"])
	assert.Equal(t, config.GetBootstrap().AuthJwkCertKeyID, tok.Header["kid"])
	assert.Equal(t, config.GetBootstrap().AppAuthIssuer, claims["iss"])
	assert.Equal(t, "client-a", claims["aud"])
	assert.Equal(t, "user-1", claims["sub"])
	assert.Equal(t, "sid-1", claims["sid"])
	assert.NotEmpty(t, claims["jti"])
	assert.EqualValues(t, now.Unix(), claims["iat"])
	assert.EqualValues(t, now.Add(2*time.Minute).Unix(), claims["exp"])
	events, ok := claims["events"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, map[string]any{}, events[EventURI])
	_, hasNonce := claims["nonce"]
	assert.False(t, hasNonce, "Back-Channel Logout 1.0 §2.4: nonce is prohibited")
}

func TestNewLogoutToken_SubOnlyOmitsSid(t *testing.T) {
	raw, err := NewLogoutToken(Target{ClientID: "client-a", Subject: "user-1"}, time.Now())
	require.NoError(t, err)
	_, claims := parseLogoutToken(t, raw)
	_, hasSid := claims["sid"]
	assert.False(t, hasSid)
}

func TestNewLogoutToken_RequiresSubOrSid(t *testing.T) {
	_, err := NewLogoutToken(Target{ClientID: "client-a"}, time.Now())
	assert.Error(t, err)
}

func TestNewLogoutToken_UniqueJti(t *testing.T) {
	target := Target{ClientID: "client-a", Subject: "user-1"}
	a, err := NewLogoutToken(target, time.Now())
	require.NoError(t, err)
	b, err := NewLogoutToken(target, time.Now())
	require.NoError(t, err)
	_, ca := parseLogoutToken(t, a)
	_, cb := parseLogoutToken(t, b)
	assert.NotEqual(t, ca["jti"], cb["jti"])
}

func TestForIdpSessionTx_SelectsLoggedInRPs(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.InsertTestUser(t, "user-1")
	insertBackchannelClient(t, "rp-a", "https://a.example/logout", false)
	insertBackchannelClient(t, "rp-b", "https://b.example/logout", true)
	testutils.InsertTestClient(t, "rp-none", []string{"https://none.example/cb"})
	insertBackchannelClient(t, "rp-inactive", "https://inactive.example/logout", false)
	_, err := db.GetDB().Exec(`UPDATE clients SET is_active = 0 WHERE client_id = 'rp-inactive'`)
	require.NoError(t, err)

	insertLogin(t, "s-a1", "user-1", "idp-1", "rp-a")
	insertLogin(t, "s-a2", "user-1", "idp-1", "rp-a")
	insertLogin(t, "s-b", "user-1", "idp-1", "rp-b")
	insertLogin(t, "s-none", "user-1", "idp-1", "rp-none")
	insertLogin(t, "s-inactive", "user-1", "idp-1", "rp-inactive")
	insertLogin(t, "s-other", "user-1", "idp-2", "rp-a")
	insertLogin(t, "s-dead", "user-1", "idp-1", "rp-dead")
	insertBackchannelClient(t, "rp-dead", "https://dead.example/logout", false)
	_, err = db.GetDB().Exec(`UPDATE sessions SET deactivated_at = CURRENT_TIMESTAMP WHERE id = 's-dead'`)
	require.NoError(t, err)

	withTx(t, func(tx *sql.Tx) {
		targets, err := ForIdpSessionTx(tx, "idp-1")
		require.NoError(t, err)
		assert.ElementsMatch(t, []Target{
			{ClientID: "rp-a", URI: "https://a.example/logout", Subject: "user-1", SessionID: SessionID("idp-1", "rp-a")},
			{ClientID: "rp-b", URI: "https://b.example/logout", Subject: "user-1", SessionID: SessionID("idp-1", "rp-b")},
		}, targets)
	})
}

func TestForUserTx_FullRevocation(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.InsertTestUser(t, "user-1")
	insertBackchannelClient(t, "rp-a", "https://a.example/logout", false)
	insertBackchannelClient(t, "rp-b", "https://b.example/logout", true)
	insertLogin(t, "s-a1", "user-1", "idp-1", "rp-a")
	insertLogin(t, "s-a2", "user-1", "idp-2", "rp-a")
	insertLogin(t, "s-a3", "user-1", "", "rp-a")
	insertLogin(t, "s-b1", "user-1", "idp-1", "rp-b")
	insertLogin(t, "s-b2", "user-1", "", "rp-b")

	withTx(t, func(tx *sql.Tx) {
		targets, err := ForUserTx(tx, "user-1", "")
		require.NoError(t, err)
		assert.ElementsMatch(t, []Target{
			{ClientID: "rp-a", URI: "https://a.example/logout", Subject: "user-1"},
			{ClientID: "rp-b", URI: "https://b.example/logout", Subject: "user-1", SessionID: SessionID("idp-1", "rp-b")},
			{ClientID: "rp-b", URI: "https://b.example/logout", Subject: "user-1", SessionID: "s-b2"},
		}, targets)
	})
}

func TestForUserTx_KeepsCurrentSession(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.InsertTestUser(t, "user-1")
	insertBackchannelClient(t, "rp-a", "https://a.example/logout", false)
	insertBackchannelClient(t, "rp-b", "https://b.example/logout", false)
	insertLogin(t, "s-keep", "user-1", "idp-keep", "rp-a")
	insertLogin(t, "s-keep-old", "user-1", "idp-keep", "rp-a")
	insertLogin(t, "s-sibling", "user-1", "idp-keep", "rp-b")
	insertLogin(t, "s-other", "user-1", "idp-other", "rp-a")
	insertLogin(t, "s-ropc", "user-1", "", "rp-a")

	withTx(t, func(tx *sql.Tx) {
		targets, err := ForUserTx(tx, "user-1", utils.HashToken("at-s-keep"))
		require.NoError(t, err)
		assert.ElementsMatch(t, []Target{
			{ClientID: "rp-a", URI: "https://a.example/logout", Subject: "user-1", SessionID: SessionID("idp-other", "rp-a")},
			{ClientID: "rp-b", URI: "https://b.example/logout", Subject: "user-1", SessionID: SessionID("idp-keep", "rp-b")},
			{ClientID: "rp-a", URI: "https://a.example/logout", Subject: "user-1", SessionID: "s-ropc"},
		}, targets)
	})
}

func TestForUserTx_SkipsRotatedSessions(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.InsertTestUser(t, "user-1")
	insertBackchannelClient(t, "rp-a", "https://a.example/logout", true)
	insertLogin(t, "s-old", "user-1", "", "rp-a")
	insertLogin(t, "s-new", "user-1", "", "rp-a")
	_, err := db.GetDB().Exec(`UPDATE tokens SET revoked_at = CURRENT_TIMESTAMP WHERE id = 'tok-s-old'`)
	require.NoError(t, err)

	withTx(t, func(tx *sql.Tx) {
		targets, err := ForUserTx(tx, "user-1", "")
		require.NoError(t, err)
		assert.Equal(t, []Target{
			{ClientID: "rp-a", URI: "https://a.example/logout", Subject: "user-1", SessionID: "s-new"},
		}, targets)
	})
}

type recorder struct {
	mu       sync.Mutex
	requests []*http.Request
	forms    []url.Values
}

func (r *recorder) handler(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		form, _ := url.ParseQuery(string(body))
		r.mu.Lock()
		r.requests = append(r.requests, req)
		r.forms = append(r.forms, form)
		r.mu.Unlock()
		w.WriteHeader(status)
	}
}

func auditReasons(t *testing.T, clientID string) []string {
	t.Helper()
	rows, err := db.GetDB().Query(`SELECT detail FROM audit_logs WHERE event = 'backchannel_logout_failed' AND target_id = ?`, clientID)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		require.NoError(t, rows.Scan(&d))
		out = append(out, d)
	}
	return out
}

func auditCount(t *testing.T, clientID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.GetDB().QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE event = 'backchannel_logout_failed' AND target_id = ?`, clientID).Scan(&n))
	return n
}

func enableAudit(t *testing.T) {
	testutils.WithConfigOverride(t, func() { config.Values.AuditLogRetentionStr = "720h" })
}

func TestNotify_PostsLogoutToken(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(http.StatusOK))
	defer srv.Close()

	Notify([]Target{{ClientID: "rp-a", URI: srv.URL + "/logout?tenant=1", Subject: "user-1", SessionID: "sid-1"}})
	Wait()

	require.Len(t, rec.requests, 1)
	req := rec.requests[0]
	assert.Equal(t, http.MethodPost, req.Method)
	assert.Equal(t, "application/x-www-form-urlencoded", req.Header.Get("Content-Type"))
	assert.Equal(t, "tenant=1", req.URL.RawQuery, "Back-Channel Logout 1.0 §2.2: registered query is retained")
	_, claims := parseLogoutToken(t, rec.forms[0].Get("logout_token"))
	assert.Equal(t, "sid-1", claims["sid"])
	assert.Equal(t, 0, auditCount(t, "rp-a"))
}

func TestNotify_Accepts204(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(http.StatusNoContent))
	defer srv.Close()

	Notify([]Target{{ClientID: "rp-a", URI: srv.URL, Subject: "user-1"}})
	Wait()

	require.Len(t, rec.requests, 1)
	assert.Equal(t, 0, auditCount(t, "rp-a"))
}

func TestNotify_FailureIsAuditedAndNotRetried(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	rec := &recorder{}
	srv := httptest.NewServer(rec.handler(http.StatusBadRequest))
	defer srv.Close()

	Notify([]Target{{ClientID: "rp-a", URI: srv.URL, Subject: "user-1"}})
	Wait()

	assert.Len(t, rec.requests, 1, "Back-Channel Logout 1.0 §2.5: no retransmission")
	assert.Equal(t, 1, auditCount(t, "rp-a"))
}

func TestNotify_DoesNotFollowRedirects(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	internal := &recorder{}
	internalSrv := httptest.NewServer(internal.handler(http.StatusOK))
	defer internalSrv.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internalSrv.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	Notify([]Target{{ClientID: "rp-a", URI: redirector.URL, Subject: "user-1"}})
	Wait()

	assert.Empty(t, internal.requests)
	assert.Equal(t, 1, auditCount(t, "rp-a"))
}

func TestNotify_UnreachableIsAudited(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()

	Notify([]Target{{ClientID: "rp-a", URI: addr, Subject: "user-1"}})
	Wait()

	assert.Equal(t, 1, auditCount(t, "rp-a"))
}

func TestNotify_CapsConcurrency(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	var active, peak, total atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		active.Add(-1)
		total.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	targets := make([]Target, 3*maxConcurrent)
	for i := range targets {
		targets[i] = Target{ClientID: "rp-a", URI: srv.URL, Subject: "user-1"}
	}
	Notify(targets)
	Wait()

	assert.EqualValues(t, len(targets), total.Load())
	assert.LessOrEqual(t, peak.Load(), int32(maxConcurrent))
}

func TestNotify_FailureReasonOmitsResponseContent(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = conn.Write([]byte("HTTP/1.1 SECRET-MARKER OK\r\n\r\n"))
	}()

	Notify([]Target{{ClientID: "rp-a", URI: "http://" + ln.Addr().String(), Subject: "user-1"}})
	Wait()

	reasons := auditReasons(t, "rp-a")
	require.Len(t, reasons, 1)
	assert.NotContains(t, reasons[0], "SECRET-MARKER")
	assert.Contains(t, reasons[0], "request failed")
}

func TestNotify_UnreachableReasonIsCategorized(t *testing.T) {
	testutils.WithTestDB(t)
	enableAudit(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()

	Notify([]Target{{ClientID: "rp-a", URI: addr, Subject: "user-1"}})
	Wait()

	reasons := auditReasons(t, "rp-a")
	require.Len(t, reasons, 1)
	assert.Contains(t, reasons[0], "connection refused")
}

func TestNotifyConcurrentBatchesDrainAndRestart(t *testing.T) {
	testutils.WithTestDB(t)
	var hits atomic.Int32
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer rp.Close()
	target := Target{ClientID: "rp", URI: rp.URL, Subject: "user"}
	for round := 1; round <= 2; round++ {
		var callers sync.WaitGroup
		for range maxConcurrent {
			callers.Go(func() { Notify([]Target{target, target}) })
		}
		callers.Wait()
		Wait()
		require.EqualValues(t, round*2*maxConcurrent, hits.Load())
	}
}
