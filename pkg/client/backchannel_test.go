package client

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateBackchannelLogoutURI(t *testing.T) {
	cases := []struct {
		name       string
		uri        string
		clientType string
		ok         bool
	}{
		{"empty disables", "", "public", true},
		{"https public", "https://rp.example/logout", "public", true},
		{"https with query", "https://rp.example/logout?tenant=a", "confidential", true},
		{"http confidential", "http://10.0.0.5:8080/logout", "confidential", true},
		{"http public", "http://rp.example/logout", "public", false},
		{"fragment", "https://rp.example/logout#frag", "confidential", false},
		{"empty fragment", "https://rp.example/logout#", "confidential", false},
		{"relative", "/logout", "confidential", false},
		{"no host", "https:///logout", "confidential", false},
		{"other scheme", "ftp://rp.example/logout", "confidential", false},
		{"userinfo", "https://user:pass@rp.example/logout", "confidential", false},
		{"whitespace", "https://rp.example/log out", "confidential", false},
		{"too long", "https://rp.example/" + strings.Repeat("a", 2048), "confidential", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBackchannelLogoutURI(tc.uri, tc.clientType)
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.True(t, errors.Is(err, ErrInvalidClientMetadata), "got %v", err)
			}
		})
	}
}

func TestCreateClient_BackchannelLogoutMetadata(t *testing.T) {
	testutils.WithTestDB(t)

	resp, err := CreateClient(ClientCreateRequest{
		ClientName:                       "RP",
		RedirectURIs:                     []string{"https://rp.example/cb"},
		ClientType:                       "confidential",
		BackchannelLogoutURI:             "http://rp.internal/logout",
		BackchannelLogoutSessionRequired: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "http://rp.internal/logout", resp.BackchannelLogoutURI)
	assert.True(t, resp.BackchannelLogoutSessionRequired)

	stored, err := ClientByClientID(resp.ClientID)
	require.NoError(t, err)
	assert.Equal(t, "http://rp.internal/logout", stored.BackchannelLogoutURI)
	assert.True(t, stored.BackchannelLogoutSessionRequired)
	info := stored.ToInfoResponse()
	assert.Equal(t, "http://rp.internal/logout", info.BackchannelLogoutURI)
	assert.True(t, info.BackchannelLogoutSessionRequired)
}

func TestCreateClient_RejectsHttpBackchannelForPublicClient(t *testing.T) {
	testutils.WithTestDB(t)

	_, err := CreateClient(ClientCreateRequest{
		ClientName:           "SPA",
		RedirectURIs:         []string{"https://spa.example/cb"},
		ClientType:           "public",
		BackchannelLogoutURI: "http://spa.example/logout",
	})
	assert.ErrorIs(t, err, ErrInvalidClientMetadata)
}

func TestUpdateClient_BackchannelLogoutMetadata(t *testing.T) {
	testutils.WithTestDB(t)
	resp, err := CreateClient(ClientCreateRequest{
		ClientName:   "RP",
		RedirectURIs: []string{"https://rp.example/cb"},
		ClientType:   "public",
	})
	require.NoError(t, err)

	uri := "https://rp.example/logout"
	required := true
	require.NoError(t, UpdateClient(resp.ClientID, ClientUpdateRequest{BackchannelLogoutURI: &uri, BackchannelLogoutSessionRequired: &required}))
	stored, err := ClientByClientID(resp.ClientID)
	require.NoError(t, err)
	assert.Equal(t, uri, stored.BackchannelLogoutURI)
	assert.True(t, stored.BackchannelLogoutSessionRequired)

	require.NoError(t, UpdateClient(resp.ClientID, ClientUpdateRequest{ClientName: "Renamed"}))
	stored, err = ClientByClientID(resp.ClientID)
	require.NoError(t, err)
	assert.Equal(t, uri, stored.BackchannelLogoutURI, "omitted field is unchanged")

	insecure := "http://rp.example/logout"
	assert.ErrorIs(t, UpdateClient(resp.ClientID, ClientUpdateRequest{BackchannelLogoutURI: &insecure}), ErrInvalidClientMetadata)

	empty := ""
	require.NoError(t, UpdateClient(resp.ClientID, ClientUpdateRequest{BackchannelLogoutURI: &empty}))
	stored, err = ClientByClientID(resp.ClientID)
	require.NoError(t, err)
	assert.Empty(t, stored.BackchannelLogoutURI)
}

func TestHandleRegister_InvalidBackchannelLogoutURI(t *testing.T) {
	testutils.WithTestDB(t)
	body := `{"client_name":"RP","redirect_uris":["https://rp.example/cb"],"client_type":"confidential","backchannel_logout_uri":"https://rp.example/logout#x"}`
	rr := testutils.MockApiRequestWithAuth(t, body, http.MethodPost, "/oauth2/register", HandleRegister, "")
	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), "invalid_client_metadata")
}
