package security

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/eugenioenko/autentico/pkg/backchannel"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/idpsession"
	testutils "github.com/eugenioenko/autentico/tests/utils"
)

func TestBackchannelBoundedDelivery(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Values.AuditLogRetentionStr = "720h" })
	const workers, pending = 8, 256
	var hits atomic.Int32
	started := make(chan struct{}, workers)
	stopped := make(chan struct{}, workers)
	release := make(chan struct{})
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if hits.Add(1) > workers {
			t.Error("unexpected additional delivery")
			return
		}
		started <- struct{}{}
		select {
		case <-r.Context().Done():
			stopped <- struct{}{}
		case <-release:
		}
	}))
	defer func() {
		close(release)
		backchannel.Wait()
		rp.Close()
	}()

	testutils.InsertTestUser(t, "u")
	testutils.InsertTestClient(t, "rp", []string{"https://rp.example/cb"})
	_, err := db.GetDB().Exec("UPDATE clients SET backchannel_logout_uri=? WHERE client_id='rp'", rp.URL)
	require.NoError(t, err)
	require.NoError(t, idpsession.CreateIdpSession(idpsession.IdpSession{ID: "login", UserID: "u", UserAgent: "ua", IPAddress: "127.0.0.1"}))
	_, err = db.GetDB().Exec(`INSERT INTO sessions (id,user_id,access_token_hash,refresh_token_hash,expires_at,idp_session_id)
		VALUES ('s','u','at','rt',?,'login')`, time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = db.GetDB().Exec(`INSERT INTO tokens (id,user_id,access_token_hash,refresh_token_hash,access_token_type,refresh_token_expires_at,access_token_expires_at,issued_at,scope,grant_type,client_id,acr)
		VALUES ('tok','u','at','rt','Bearer',?,?,?,'openid','authorization_code','rp','1')`, time.Now().Add(time.Hour), time.Now().Add(time.Hour), time.Now())
	require.NoError(t, err)

	// Back-Channel Logout §2.3: block all receivers and fill the pending queue
	// across separate calls so a batch cannot hide extra waiting targets.
	target := backchannel.Target{ClientID: "slow", URI: rp.URL, Subject: "private-subject", SessionID: "private-sid"}
	for range workers {
		backchannel.Notify([]backchannel.Target{target})
	}
	for range workers {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("delivery did not start")
		}
	}
	for range pending {
		backchannel.Notify([]backchannel.Target{target})
	}

	// Back-Channel Logout §2.5: overflow is recorded, without the token or session data.
	backchannel.Notify([]backchannel.Target{target})
	var detail string
	require.NoError(t, db.GetDB().QueryRow("SELECT detail FROM audit_logs WHERE event='backchannel_logout_failed' AND target_id='slow'").Scan(&detail))
	require.JSONEq(t, `{"reason":"queue full"}`, detail)

	// Even at capacity the revocation transaction commits and returns while the RP is blocked.
	begin := time.Now()
	require.NoError(t, idpsession.DeactivateWithCascade("login"))
	require.Less(t, time.Since(begin), time.Second)
	var revoked bool
	require.NoError(t, db.GetDB().QueryRow("SELECT revoked_at IS NOT NULL FROM tokens WHERE id='tok'").Scan(&revoked))
	require.True(t, revoked)
	var failures int
	require.NoError(t, db.GetDB().QueryRow("SELECT COUNT(*) FROM audit_logs WHERE event='backchannel_logout_failed'").Scan(&failures))
	require.Equal(t, 2, failures)

	// The drain deadline must interrupt active HTTP requests and discard the backlog.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	begin = time.Now()
	backchannel.Drain(ctx)
	require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
	require.Less(t, time.Since(begin), time.Second)
	for range workers {
		select {
		case <-stopped:
		case <-time.After(time.Second):
			t.Fatal("receiver still waiting after shutdown")
		}
	}
	backchannel.Wait()
	require.EqualValues(t, workers, hits.Load())
}
