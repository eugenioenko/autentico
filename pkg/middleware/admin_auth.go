package middleware

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/jwtutil"
	"github.com/eugenioenko/autentico/pkg/session"
	"github.com/eugenioenko/autentico/pkg/token"
	"github.com/eugenioenko/autentico/pkg/user"
	"github.com/eugenioenko/autentico/pkg/utils"
)

// AdminAuthMiddleware requires a live bearer token and the current admin role.
func AdminAuthMiddleware(next http.Handler) http.Handler {
	// Admin API access (#659): no directory handler on admin-only routes.
	return adminAuthMiddleware(next, nil)
}

// DirectoryAuthMiddleware selects the response using the current database role.
// Only explicitly registered directory reads may supply a directory handler.
func DirectoryAuthMiddleware(admin, directory http.HandlerFunc) http.Handler {
	// Admin API access (#659): share audience, session and revocation checks.
	return adminAuthMiddleware(admin, directory)
}

func adminAuthMiddleware(admin http.Handler, directory http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realm := config.GetBootstrap().AppAuthIssuer
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			// RFC 6750 §3.1: MUST include WWW-Authenticate on 401 responses
			utils.WriteBearerUnauthorized(w, realm, "", "")
			return
		}

		// RFC 6750 §2.1 / RFC 7235: scheme name is case-insensitive
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			// RFC 6750 §3.1: MUST include WWW-Authenticate on 401 responses
			utils.WriteBearerUnauthorized(w, realm, "invalid_request", "Invalid Authorization header format")
			return
		}

		tokenString := parts[1]
		claims, err := jwtutil.ValidateAccessToken(tokenString)
		if err != nil {
			slog.Warn("admin_auth: invalid or expired token", "error", err, "ip", utils.GetClientIP(r))
			// RFC 6750 §3.1: MUST include WWW-Authenticate on 401 responses
			utils.WriteBearerUnauthorized(w, realm, "invalid_token", "Invalid or expired token")
			return
		}

		// Enforce that the token was issued for the admin API.
		// Tokens from the autentico-admin client naturally include "autentico-admin" in aud.
		// Other clients can be granted access by adding "autentico-admin" to their allowed_audiences.
		if err := jwtutil.ValidateAudience(claims.Audience, []string{config.AdminClientID}); err != nil {
			slog.Warn("admin_auth: token not issued for admin API", "aud", claims.Audience, "ip", utils.GetClientIP(r))
			utils.WriteErrorResponse(w, http.StatusForbidden, "forbidden", "Token not issued for admin API")
			return
		}

		// Admin API access (#659): role changes apply even to previously issued tokens.
		usr, err := user.UserByID(claims.UserID)
		if err != nil {
			slog.Warn("admin_auth: user not found", "user_id", claims.UserID, "ip", utils.GetClientIP(r))
			// RFC 6750 §3.1: MUST include WWW-Authenticate on 401 responses
			utils.WriteBearerUnauthorized(w, realm, "invalid_token", "User not found")
			return
		}

		// RFC 6750 §3.1: insufficient privileges. GET routes also serve HEAD.
		var next http.Handler
		switch {
		case usr.Role == "admin":
			next = admin
		case usr.Role == "directory" && directory != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			next = directory
		default:
			slog.Warn("admin_auth: insufficient privileges", "user_id", claims.UserID, "ip", utils.GetClientIP(r))
			utils.WriteErrorResponse(w, http.StatusForbidden, "forbidden", "Admin access required")
			return
		}

		// Check if the session associated with this token is still active
		sess, err := session.SessionByAccessToken(tokenString)
		if err != nil || sess == nil || sess.DeactivatedAt != nil {
			slog.Warn("admin_auth: deactivated session", "user_id", claims.UserID, "ip", utils.GetClientIP(r))
			// RFC 6750 §3.1: MUST include WWW-Authenticate on 401 responses
			utils.WriteBearerUnauthorized(w, realm, "invalid_token", "Session has been deactivated")
			return
		}

		// TokenByAccessToken filters revoked rows; any error is a rejection.
		if _, err := token.TokenByAccessToken(tokenString); err != nil {
			slog.Warn("admin_auth: token lookup failed or revoked", "user_id", claims.UserID, "error", err, "ip", utils.GetClientIP(r))
			utils.WriteBearerUnauthorized(w, realm, "invalid_token", "Token has been revoked")
			return
		}

		r = setAuthInfo(r, &AuthInfo{
			User:    usr,
			Token:   tokenString,
			Claims:  claims,
			Session: sess,
		})
		// Admin API access (#659): dispatch only after both liveness checks.
		next.ServeHTTP(w, r)
	})
}
