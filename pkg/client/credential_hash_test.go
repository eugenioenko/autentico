package client

import (
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestClientSecretsUseSelectedHashAndVerifyBothFormats(t *testing.T) {
	for _, alg := range []string{config.CredentialHashBcrypt, config.CredentialHashArgon2id} {
		t.Run(alg, func(t *testing.T) {
			testutils.WithTestDB(t)
			testutils.WithConfigOverride(t, func() { config.Bootstrap.CredentialHashAlg = alg })
			for _, secret := range []string{"", "caller-supplied-secret"} {
				created, err := CreateClient(ClientCreateRequest{ClientName: "Hash test", ClientSecret: secret, RedirectURIs: []string{"http://localhost/callback"}})
				require.NoError(t, err)
				stored, err := ClientByClientID(created.ClientID)
				require.NoError(t, err)
				require.NotEqual(t, created.ClientSecret, stored.ClientSecret)
				if alg == config.CredentialHashArgon2id {
					require.Contains(t, stored.ClientSecret, "$argon2id$")
				} else {
					require.Contains(t, stored.ClientSecret, "$2a$")
				}
				for _, selected := range []string{config.CredentialHashBcrypt, config.CredentialHashArgon2id} {
					config.Bootstrap.CredentialHashAlg = selected
					_, err = AuthenticateClient(created.ClientID, created.ClientSecret)
					require.NoError(t, err)
					_, err = AuthenticateClient(created.ClientID, "wrong")
					require.Error(t, err)
					after, err := ClientByClientID(created.ClientID)
					require.NoError(t, err)
					require.Equal(t, stored.ClientSecret, after.ClientSecret, "authentication must never migrate stored secrets")
				}
				config.Bootstrap.CredentialHashAlg = alg
			}
		})
	}
}
