package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAutoSetupSigningPrecedence(t *testing.T) {
	for _, tc := range []struct{ name, env, flag, want string }{
		{"environment", "ML-DSA-65", "", "ML-DSA-65"},
		{"flag", "ML-DSA-65", "RS256", "RS256"},
		{"normalized flag", "RS256", "ml-dsa-65", "ML-DSA-65"},
		{"default", "", "", "RS256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUTENTICO_JWT_SIGNING_ALG", tc.env)
			path := filepath.Join(t.TempDir(), ".env")
			require.NoError(t, autoGenerateConfig(path, "http://localhost:9999", true, tc.flag))
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Contains(t, string(data), "AUTENTICO_JWT_SIGNING_ALG="+tc.want+"\n")
		})
	}
	path := filepath.Join(t.TempDir(), ".env")
	require.Error(t, autoGenerateConfig(path, "", true, "ES256"))
	_, err := os.Stat(path)
	require.True(t, os.IsNotExist(err))
}
