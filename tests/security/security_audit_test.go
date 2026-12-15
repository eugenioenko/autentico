package security

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/eugenioenko/autentico/pkg/client"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/middleware"
	"github.com/eugenioenko/autentico/pkg/signupinvite"
	"github.com/eugenioenko/autentico/pkg/user"
	"github.com/eugenioenko/autentico/pkg/utils"
	testutils "github.com/eugenioenko/autentico/tests/utils"
)

func TestClientAccessPolicyAudit(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Values.AuditLogRetentionStr = "-1" })
	testutils.InsertTestUser(t, "private-user")
	testutils.InsertTestGroup(t, "private-group", "Staff")
	_, err := client.CreateClientWithID("app", client.ClientCreateRequest{ClientName: "Private name", RedirectURIs: []string{"https://app.example/callback"}})
	require.NoError(t, err)

	for _, tc := range []struct {
		body   string
		status int
		detail string
	}{
		{`{"restrict_access":true,"allowed_users":["private-user"],"allowed_groups":["private-group"]}`, 200, `{"restrict_access":"enabled","allowed_users":"changed","allowed_groups":"changed"}`},
		{`{"client_name":"Cosmetic"}`, 200, ""},
		{`{"allowed_users":[]}`, 200, `{"allowed_users":"changed"}`},
		{`{"restrict_access":false,"allowed_users":["missing"]}`, 400, ""},
		{`{"restrict_access":false,"allowed_groups":["private-group"]}`, 200, `{"restrict_access":"disabled"}`},
	} {
		req := httptest.NewRequest(http.MethodPut, "/admin/api/clients/app", strings.NewReader(tc.body))
		req.SetPathValue("client_id", "app")
		w := httptest.NewRecorder()
		client.HandleUpdateClient(w, req)
		require.Equal(t, tc.status, w.Code, w.Body.String())
		var count int
		var detail string
		require.NoError(t, db.GetDB().QueryRow(`SELECT COUNT(*),COALESCE(MAX(detail),'') FROM audit_logs WHERE event='client_updated' AND target_type='client' AND target_id='app'`).Scan(&count, &detail))
		if tc.status == 400 {
			require.Zero(t, count)
		} else {
			require.Equal(t, 1, count)
			if tc.detail == "" {
				require.Empty(t, detail)
			} else {
				require.JSONEq(t, tc.detail, detail)
			}
		}
		_, err = db.GetDB().Exec("DELETE FROM audit_logs")
		require.NoError(t, err)
	}
}

// Optionally reject DATA or close during QUIT after accepting the message.
func inviteSMTP(t *testing.T, failAt string) <-chan struct{} {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	host, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	testutils.WithConfigOverride(t, func() {
		config.Values.AuditLogRetentionStr = "-1"
		config.Values.SmtpHost = host
		config.Values.SmtpPort = port
		config.Values.SmtpFrom = "sender@example.org"
		config.Values.SmtpUsername = ""
	})
	received := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tp := textproto.NewConn(conn)
		_ = tp.PrintfLine("220 localhost")
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch line {
			case "DATA":
				_ = tp.PrintfLine("354 send message")
				if _, err = tp.ReadDotBytes(); err != nil {
					return
				}
				close(received)
				if failAt == "DATA" {
					_ = tp.PrintfLine("451 private SMTP response")
					return
				}
			case "QUIT":
				if failAt == "QUIT" {
					return
				}
				_ = tp.PrintfLine("221 bye")
				return
			}
			_ = tp.PrintfLine("250 OK")
		}
	}()
	return received
}

func TestInviteRetryAudit(t *testing.T) {
	for _, tc := range []struct {
		name, failAt, event string
		status              int
	}{
		{"accepted", "", "signup_invite_resent", 204},
		{"rejected", "DATA", "signup_invite_delivery_failed", 502},
		{"accepted but disconnected", "QUIT", "signup_invite_resent", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutils.WithTestDB(t)
			received := inviteSMTP(t, tc.failAt)
			_, err := db.GetDB().Exec(`INSERT INTO signup_invites(id,token_hash,kind,delivery_method,email,max_uses,expires_at)
				VALUES('invite',?,'personal','email','private@example.org',1,datetime('now','+1 day'))`, utils.HashToken("old-secret"))
			require.NoError(t, err)
			open := func() int {
				w := httptest.NewRecorder()
				signupinvite.HandleOpen(w, httptest.NewRequest(http.MethodGet, "/oauth2/invite?token=old-secret", nil))
				return w.Code
			}
			require.Equal(t, http.StatusSeeOther, open())
			req := httptest.NewRequest(http.MethodPost, "/admin/api/signup-invites/invite/retry", nil)
			req.SetPathValue("id", "invite")
			req = middleware.WithAuthInfo(req, &middleware.AuthInfo{User: &user.User{ID: "admin-id", Username: "admin"}})
			w := httptest.NewRecorder()
			signupinvite.HandleRetry(w, req)
			require.Equal(t, tc.status, w.Code)
			if tc.failAt == "QUIT" {
				require.Contains(t, w.Body.String(), "accepted the invitation")
			}
			select {
			case <-received:
			default:
				t.Fatal("retry did not reach SMTP DATA")
			}
			require.Equal(t, http.StatusGone, open())

			rows, err := db.GetDB().Query("SELECT event,actor_id,target_type,target_id,detail FROM audit_logs ORDER BY rowid")
			require.NoError(t, err)
			defer func() { _ = rows.Close() }()
			var events []string
			for rows.Next() {
				var event, actor, kind, id, detail string
				require.NoError(t, rows.Scan(&event, &actor, &kind, &id, &detail))
				require.Equal(t, "admin-id", actor)
				require.Equal(t, "signup_invite", kind)
				require.Equal(t, "invite", id)
				if event == "signup_invite_delivery_failed" {
					require.JSONEq(t, `{"reason":"smtp_failure"}`, detail)
				} else {
					require.Empty(t, detail)
				}
				events = append(events, event)
			}
			require.NoError(t, rows.Err())
			require.Equal(t, []string{"signup_invite_rotated", tc.event}, events)
		})
	}
}
