package backchannel

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"

	"github.com/eugenioenko/autentico/pkg/config"
)

// SessionID returns the sid issued to clientID for an IdP session. It stays the
// same across refreshes so it matches later Logout Tokens, differs per client so
// RPs cannot correlate users, and never reveals the IdP session id, which is the
// SSO cookie value. Back-Channel Logout 1.0 §2.1: the value is opaque to the RP
// and need only be unique for this issuer.
func SessionID(idpSessionID, clientID string) string {
	mac := hmac.New(sha256.New, []byte(config.GetBootstrap().AuthCSRFProtectionSecretKey))
	mac.Write([]byte("autentico-backchannel-sid\x00" + idpSessionID + "\x00" + clientID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
