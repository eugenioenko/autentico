package config

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBootstrapCredentialHashAlgorithm(t *testing.T) {
	saved := Bootstrap
	t.Cleanup(func() { Bootstrap = saved })
	t.Chdir(t.TempDir())
	for _, value := range []string{"bcrypt", "argon2id", "ARGON2ID", "sha256", ""} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("AUTENTICO_CREDENTIAL_HASH_ALG", value)
			before := Bootstrap
			err := InitBootstrap()
			if value == "bcrypt" || value == "argon2id" {
				require.NoError(t, err)
				require.Equal(t, value, Bootstrap.CredentialHashAlg)
			} else {
				require.ErrorContains(t, err, "invalid AUTENTICO_CREDENTIAL_HASH_ALG")
				require.Equal(t, before, Bootstrap, "invalid input must not partially replace configuration")
			}
		})
	}
	t.Setenv("AUTENTICO_CREDENTIAL_HASH_ALG", "unused")
	require.NoError(t, os.Unsetenv("AUTENTICO_CREDENTIAL_HASH_ALG"))
	require.NoError(t, InitBootstrap())
	require.Equal(t, CredentialHashBcrypt, Bootstrap.CredentialHashAlg)
}
