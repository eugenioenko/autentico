package cleanup

import (
	"context"
	"log/slog"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/idpsession"
)

// Run deletes expired records older than the retention threshold from all
// transient tables. It is safe to call concurrently and is idempotent.
func Run(retention time.Duration) {
	deactivateIdleIdpSessions()
	deactivateExpiredMaxAgeIdpSessions()
	deleteExpiredTransientRows(time.Now().Add(-retention))
	deleteExpiredAuditLogs()
}

var transientTables = []struct {
	table string
	sql   string
}{
	{"auth_codes", `DELETE FROM auth_codes WHERE expires_at < ?`},
	{"mfa_challenges", `DELETE FROM mfa_challenges WHERE expires_at < ?`},
	{"passkey_challenges", `DELETE FROM passkey_challenges WHERE expires_at < ?`},
	{"trusted_devices", `DELETE FROM trusted_devices WHERE expires_at < ?`},
	{"forward_auth_sessions", `DELETE FROM forward_auth_sessions WHERE expires_at < ?`},
	{"idp_sessions", `DELETE FROM idp_sessions WHERE deactivated_at IS NOT NULL AND deactivated_at < ?`},
	{"password_reset_tokens", `DELETE FROM password_reset_tokens WHERE expires_at < ?`},
	{"device_codes", `DELETE FROM device_codes WHERE expires_at < ?`},
}

func deleteExpiredTransientRows(threshold time.Time) {
	if err := cleanFederationFlows(threshold); err != nil {
		slog.Error("cleanup: failed to clean federation flows", "error", err)
	}
	if err := cleanMagicLinkTokens(threshold); err != nil {
		slog.Error("cleanup: failed to clean magic link tokens", "error", err)
	}
	if err := cleanTokenSessions(threshold); err != nil {
		slog.Error("cleanup: failed to clean tokens and sessions", "error", err)
	}
	for _, q := range transientTables {
		res, err := db.GetDB().Exec(q.sql, threshold)
		if err != nil {
			slog.Error("cleanup: failed to clean table", "table", q.table, "error", err)
			continue
		}
		n, _ := res.RowsAffected()
		if n > 0 {
			slog.Info("cleanup: deleted expired rows", "table", q.table, "count", n)
		}
	}
}

func deleteExpiredAuditLogs() {
	retention := config.Get().AuditLogRetentionStr
	if retention == "" || retention == "0" || retention == "-1" {
		return
	}
	d, err := time.ParseDuration(retention)
	if err != nil {
		return
	}
	res, err := db.GetDB().Exec(`DELETE FROM audit_logs WHERE created_at < ?`, time.Now().Add(-d))
	if err != nil {
		slog.Error("cleanup: failed to clean table", "table", "audit_logs", "error", err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		slog.Info("cleanup: deleted expired rows", "table", "audit_logs", "count", n)
	}
}

func deactivateIdleIdpSessions() {
	idle := config.Get().AuthSsoSessionIdleTimeout
	if idle <= 0 {
		return
	}
	n, err := idpsession.DeactivateIdle(idle)
	if err != nil {
		slog.Error("cleanup: failed to deactivate idle idp_sessions", "error", err)
		return
	}
	if n > 0 {
		slog.Info("cleanup: deactivated idle idp_sessions", "count", n)
	}
}

func deactivateExpiredMaxAgeIdpSessions() {
	maxAge := config.Get().AuthSsoSessionMaxAge
	if maxAge <= 0 {
		return
	}
	n, err := idpsession.DeactivateExpiredMaxAge(maxAge)
	if err != nil {
		slog.Error("cleanup: failed to deactivate expired max-age idp_sessions", "error", err)
		return
	}
	if n > 0 {
		slog.Info("cleanup: deactivated expired max-age idp_sessions", "count", n)
	}
}

// Start launches a background goroutine that calls Run every interval.
// Optional hooks are called on every tick alongside the DB cleanup.
// The returned channel closes after cancellation and the last cleanup run.
func Start(ctx context.Context, interval, retention time.Duration, hooks ...func()) <-chan struct{} {
	done := make(chan struct{})
	runAll := func() {
		Run(retention)
		for _, h := range hooks {
			h()
		}
	}

	go func() {
		defer close(done)
		// Run once immediately on startup to clean up any backlog.
		runAll()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				runAll()
			case <-ctx.Done():
				return
			}
		}
	}()
	return done
}
