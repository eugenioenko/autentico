package wellknown

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// OIDC Back-Channel Logout 1.0 §2.1: support is advertised in discovery.
func TestDiscoveryAdvertisesBackchannelLogout(t *testing.T) {
	rr := httptest.NewRecorder()
	HandleWellKnownConfig(rr, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, true, body["backchannel_logout_supported"])
	assert.Equal(t, true, body["backchannel_logout_session_supported"])
}
