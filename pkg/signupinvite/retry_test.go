package signupinvite

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/middleware"
	"github.com/eugenioenko/autentico/pkg/user"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestRetryAuditRequiresRotation(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() {
		config.Values.AuditLogRetentionStr = "-1"
		config.Values.SmtpHost = "localhost"
	})
	req := httptest.NewRequest(http.MethodPost, "/admin/api/signup-invites/missing/retry", nil)
	req.SetPathValue("id", "missing")
	w := httptest.NewRecorder()
	HandleRetry(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
	req = middleware.WithAuthInfo(req, &middleware.AuthInfo{User: &user.User{ID: "admin"}})
	w = httptest.NewRecorder()
	HandleRetry(w, req)
	require.Equal(t, http.StatusConflict, w.Code)
	var events int
	require.NoError(t, db.GetDB().QueryRow("SELECT COUNT(*) FROM audit_logs").Scan(&events))
	require.Zero(t, events)
}
