package client

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func deleteRequest(t *testing.T, id string, status int) {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/admin/api/clients/"+id, nil)
	req.SetPathValue("client_id", id)
	w := httptest.NewRecorder()
	HandleDeleteClient(w, req)
	require.Equal(t, status, w.Code, w.Body.String())
}

func TestDeleteClient(t *testing.T) {
	seedAccessFixtures(t)
	testutils.WithConfigOverride(t, func() { config.Values.AuditLogRetentionStr = "-1" })
	d := db.GetDB()
	_, err := d.Exec(`INSERT INTO idp_sessions (id, user_id) VALUES ('shared', 'u-direct')`)
	require.NoError(t, err)
	_, err = d.Exec(`INSERT INTO audit_logs (id, event, target_type, target_id) VALUES ('old', 'client_created', 'client', 'app')`)
	require.NoError(t, err)
	grants := []string{
		`INSERT INTO tokens (id, user_id, client_id, access_token_hash, refresh_token_hash, access_token_type,
			refresh_token_expires_at, access_token_expires_at, scope, grant_type)
			VALUES (?1, 'u-direct', ?1, ?1, ?1, 'Bearer', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'openid', 'password')`,
		`INSERT INTO auth_codes (code, client_id, user_id, redirect_uri, expires_at)
			VALUES (?1, ?1, 'u-direct', 'https://app.example/callback', CURRENT_TIMESTAMP)`,
		`INSERT INTO device_codes (code, user_code, client_id, expires_at) VALUES (?1, ?1, ?1, CURRENT_TIMESTAMP)`,
		`INSERT INTO user_consents (id, client_id, user_id, scopes) VALUES (?1, ?1, 'u-direct', 'openid')`,
	}
	for _, id := range []string{"app", "other"} {
		createAccessClient(t, id, ClientCreateRequest{ClientType: "public", AllowedGroups: []string{"g-staff"}, AllowedUsers: []string{"u-direct"}})
		for _, query := range grants {
			_, err := d.Exec(query, id)
			require.NoError(t, err)
		}
		_, err := d.Exec(`INSERT INTO sessions (id, user_id, access_token_hash, refresh_token_hash, idp_session_id)
			VALUES (?1, 'u-direct', ?1, ?1, 'shared')`, id)
		require.NoError(t, err)
	}

	require.NoError(t, UpdateClient("app", ClientUpdateRequest{IsActive: boolPtr(false)}))
	deleteRequest(t, "app", http.StatusNoContent)
	require.ErrorIs(t, DeleteClient("app"), ErrClientNotFound)
	for _, table := range []string{"clients", "tokens", "auth_codes", "device_codes", "user_consents", "client_allowed_groups", "client_allowed_users"} {
		var remaining string
		require.NoError(t, d.QueryRow("SELECT group_concat(client_id) FROM "+table).Scan(&remaining))
		require.Equal(t, "other", remaining, table)
	}
	var remaining, parent string
	require.NoError(t, d.QueryRow(`SELECT group_concat(s.id), i.id FROM sessions s JOIN idp_sessions i ON s.idp_session_id = i.id`).Scan(&remaining, &parent))
	require.Equal(t, "other", remaining)
	require.Equal(t, "shared", parent)
	var count int
	require.NoError(t, d.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE target_id='app'`).Scan(&count))
	require.Equal(t, 2, count)
	var detail string
	require.NoError(t, d.QueryRow(`SELECT detail FROM audit_logs WHERE event='client_deleted' AND target_id='app'`).Scan(&detail))
	require.JSONEq(t, `{"client_name":"Access app"}`, detail)

	// Simulate previously validated requests reaching the writer after deletion.
	for _, query := range grants {
		_, err := d.Exec(query, "app")
		require.ErrorContains(t, err, "client ID has been retired")
	}
}

func TestDeleteClientRollback(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Values.AuditLogRetentionStr = "-1" })
	createAccessClient(t, "app", ClientCreateRequest{ClientType: "public"})
	d := db.GetDB()
	_, err := d.Exec(`
		INSERT INTO device_codes (code, user_code, client_id, expires_at) VALUES ('code', 'user', 'app', CURRENT_TIMESTAMP);
		INSERT INTO user_consents (id, user_id, client_id, scopes) VALUES ('c', 'user', 'app', 'openid');
		CREATE TRIGGER fail_cleanup BEFORE DELETE ON user_consents BEGIN SELECT RAISE(ABORT, 'fail cleanup'); END;`)
	require.NoError(t, err)
	deleteRequest(t, "app", http.StatusInternalServerError)
	require.True(t, loadClient(t, "app").IsActive)
	var codes, retired, events int
	require.NoError(t, d.QueryRow(`SELECT (SELECT count(*) FROM device_codes), (SELECT count(*) FROM retired_client_ids),
		(SELECT count(*) FROM audit_logs WHERE event='client_deleted')`).Scan(&codes, &retired, &events))
	require.Equal(t, 1, codes)
	require.Zero(t, retired)
	require.Zero(t, events)
}

func TestDeleteClientProtectedApp(t *testing.T) {
	testutils.WithTestDB(t)
	createAccessClient(t, "linked", ClientCreateRequest{ClientType: "public"})
	_, err := db.GetDB().Exec(`INSERT INTO protected_apps (id, name, origin, allowed_return_paths, client_id)
		VALUES ('app', 'app', 'https://app.example', '[]', 'linked')`)
	require.NoError(t, err)
	deleteRequest(t, "linked", http.StatusConflict)
	require.True(t, loadClient(t, "linked").IsActive)
}

func TestDeleteClientBuiltIns(t *testing.T) {
	testutils.WithTestDB(t)
	for _, id := range []string{config.AdminClientID, config.AccountClientID} {
		createAccessClient(t, id, ClientCreateRequest{ClientType: "public"})
		deleteRequest(t, id, http.StatusForbidden)
		require.True(t, loadClient(t, id).IsActive)
		require.NoError(t, UpdateClient(id, ClientUpdateRequest{IsActive: boolPtr(false)}))
		deleteRequest(t, id, http.StatusForbidden)
		require.False(t, loadClient(t, id).IsActive)
	}
}
