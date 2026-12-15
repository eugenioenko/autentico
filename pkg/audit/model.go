package audit

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/jwtutil"
)

// Actor represents the user performing an action. Pass nil when the actor
// is unknown (e.g. failed login attempts). The user.User type satisfies
// this interface via GetID() and GetUsername() methods.
type Actor interface {
	GetID() string
	GetUsername() string
}

// TargetType identifies the kind of entity affected by an audit event.
type TargetType string

const (
	TargetSignupInvite TargetType = "signup_invite"
	TargetUser         TargetType = "user"
	TargetClient       TargetType = "client"
	TargetSession      TargetType = "session"
	TargetToken        TargetType = "token"
	TargetSettings     TargetType = "settings"
	TargetFederation   TargetType = "federation"
	TargetGroup        TargetType = "group"
	TargetProtectedApp TargetType = "protected_app"
)

// SimpleActor is a lightweight Actor for cases where importing the user
// package would cause circular dependencies.
type SimpleActor struct {
	ID       string
	Username string
}

func (a SimpleActor) GetID() string       { return a.ID }
func (a SimpleActor) GetUsername() string { return a.Username }

// ActorFromRequest extracts the actor from a request's bearer token.
// Returns nil if the token is missing or invalid. Safe to use in packages
// that can't import pkg/user due to circular dependencies.
func ActorFromRequest(r *http.Request) Actor {
	token := r.Header.Get("Authorization")
	if token == "" {
		return nil
	}
	parts := strings.SplitN(token, " ", 2)
	if len(parts) != 2 {
		return nil
	}
	claims, err := jwtutil.ValidateAccessToken(parts[1])
	if err != nil {
		return nil
	}
	var username string
	if err := db.GetDB().QueryRow("SELECT username FROM users WHERE id = ?", claims.UserID).Scan(&username); err != nil {
		slog.Warn("audit: failed to look up username for actor", "error", err, "user_id", claims.UserID)
	}
	return SimpleActor{ID: claims.UserID, Username: username}
}

// Event identifies the type of audit event.
type Event string

const (
	EventLoginSuccess           Event = "login_success"
	EventLoginFailed            Event = "login_failed"
	EventMfaSuccess             Event = "mfa_success"
	EventMfaFailed              Event = "mfa_failed"
	EventPasskeyLoginSuccess    Event = "passkey_login_success"
	EventPasskeyLoginFailed     Event = "passkey_login_failed"
	EventPasswordChanged        Event = "password_changed"
	EventPasswordResetRequested Event = "password_reset_requested"
	EventPasswordResetCompleted Event = "password_reset_completed"
	EventMagicLinkRequested     Event = "magic_link_requested"
	EventMagicLinkLoginSuccess  Event = "magic_link_login_success"
	EventUserCreated            Event = "user_created"
	EventUserUpdated            Event = "user_updated"
	EventUserDeactivated        Event = "user_deactivated"
	EventUserReactivated        Event = "user_reactivated"
	EventUserDeleted            Event = "user_deleted"
	EventUserUnlocked           Event = "user_unlocked"
	EventMfaEnrolled            Event = "mfa_enrolled"
	EventMfaDisabled            Event = "mfa_disabled"
	EventPasskeyAdded           Event = "passkey_added"
	EventPasskeyRemoved         Event = "passkey_removed"
	EventLogout                 Event = "logout"
	EventSessionRevoked         Event = "session_revoked"
	EventClientCreated          Event = "client_created"
	EventClientUpdated          Event = "client_updated"
	EventClientDeleted          Event = "client_deleted"
	EventClientAccessDenied     Event = "client_access_denied"
	EventSettingsUpdated        Event = "settings_updated"
	EventSettingsImported       Event = "settings_imported"
	EventProtectedAppCreated    Event = "protected_app_created"
	EventProtectedAppUpdated    Event = "protected_app_updated"
	EventProtectedAppDeleted    Event = "protected_app_deleted"
	EventFederationCreated      Event = "federation_created"
	EventFederationUpdated      Event = "federation_updated"
	EventFederationDeleted      Event = "federation_deleted"
	EventAllUserSessionsRevoked Event = "all_user_sessions_revoked"
	EventOtherSessionsRevoked   Event = "other_sessions_revoked"
	EventTokenRevoked           Event = "token_revoked"
	EventDeletionApproved       Event = "deletion_approved"
	EventGroupCreated           Event = "group_created"
	EventGroupUpdated           Event = "group_updated"
	EventGroupDeleted           Event = "group_deleted"
	EventGroupMemberAdded       Event = "group_member_added"
	EventGroupMemberRemoved     Event = "group_member_removed"
	EventGroupClaimUpserted     Event = "group_claim_upserted"
	EventGroupClaimDeleted      Event = "group_claim_deleted"
	EventUserClaimUpserted      Event = "user_claim_upserted"
	EventUserClaimDeleted       Event = "user_claim_deleted"

	EventSignupInviteRotated        Event = "signup_invite_rotated"
	EventSignupInviteResent         Event = "signup_invite_resent"
	EventSignupInviteDeliveryFailed Event = "signup_invite_delivery_failed"

	EventBackchannelLogoutFailed Event = "backchannel_logout_failed"
)

// Detail builds a detail map from key-value string pairs.
// Pass nil for events with no detail.
func Detail(kv ...string) map[string]string {
	m := make(map[string]string, len(kv)/2)
	for i := 0; i < len(kv)-1; i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// AuditLog represents a single audit event stored in the database.
type AuditLog struct {
	ID            string
	Event         string
	ActorID       *string
	ActorUsername string
	TargetType    string
	TargetID      string
	Detail        string
	IPAddress     string
	CreatedAt     time.Time
}

// AuditLogResponse is the JSON representation of an audit event.
type AuditLogResponse struct {
	ID            string  `json:"id"`
	Event         string  `json:"event"`
	ActorID       *string `json:"actor_id"`
	ActorUsername string  `json:"actor_username"`
	TargetType    string  `json:"target_type"`
	TargetID      string  `json:"target_id"`
	Detail        string  `json:"detail"`
	IPAddress     string  `json:"ip_address"`
	CreatedAt     string  `json:"created_at"`
}

func (a *AuditLog) ToResponse() AuditLogResponse {
	return AuditLogResponse{
		ID:            a.ID,
		Event:         a.Event,
		ActorID:       a.ActorID,
		ActorUsername: a.ActorUsername,
		TargetType:    a.TargetType,
		TargetID:      a.TargetID,
		Detail:        a.Detail,
		IPAddress:     a.IPAddress,
		CreatedAt:     a.CreatedAt.Format(time.RFC3339),
	}
}
