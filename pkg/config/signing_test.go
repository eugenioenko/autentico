package config

import (
	"github.com/stretchr/testify/require"
	"os"
	"testing"
)

func TestBootstrapSigningAlgorithm(t *testing.T) {
	saved := Bootstrap
	t.Cleanup(func() { Bootstrap = saved })
	for _, value := range []string{"RS256", "ML-DSA-65", "ml-dsa-65", "ES256", "ES384", "es256", "ES512", "ML-DSA-87", "none", ""} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("AUTENTICO_JWT_SIGNING_ALG", value)
			err := InitBootstrap()
			if value == "RS256" || value == "ES256" || value == "ES384" || value == "ML-DSA-65" {
				require.NoError(t, err)
				require.Equal(t, value, Bootstrap.JwtSigningAlg)
			} else {
				require.ErrorContains(t, err, "invalid AUTENTICO_JWT_SIGNING_ALG")
			}
		})
	}
	t.Setenv("AUTENTICO_JWT_SIGNING_ALG", "unused")
	require.NoError(t, os.Unsetenv("AUTENTICO_JWT_SIGNING_ALG"))
	require.NoError(t, InitBootstrap())
	require.Equal(t, SigningAlgRS256, Bootstrap.JwtSigningAlg)
}
