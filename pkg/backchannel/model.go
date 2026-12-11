package backchannel

import "time"

const (
	// EventURI is the events member that declares a JWT to be a Logout Token
	// (OIDC Back-Channel Logout 1.0 §2.4).
	EventURI = "http://schemas.openid.net/event/backchannel-logout"
	// TokenType is the explicit typ header (Back-Channel Logout 1.0 §2.4 / §4.1).
	TokenType = "logout+jwt"
	// Back-Channel Logout 1.0 §4: short expiration, preferably at most two minutes.
	tokenLifetime  = 2 * time.Minute
	requestTimeout = 5 * time.Second
	maxConcurrent  = 8
)

// Target is one Logout Token delivery to one RP. An empty SessionID asks the
// RP to log out every session of Subject (Back-Channel Logout 1.0 §2.4).
type Target struct {
	ClientID  string
	URI       string
	Subject   string
	SessionID string
}
