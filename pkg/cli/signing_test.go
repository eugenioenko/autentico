package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAutoSetupSigningAlgorithm(t *testing.T) {
	for _, tc := range []struct {
		name, env, flag, want, wantErr string
		unsetEnv                       bool
	}{
		{name: "default", unsetEnv: true, want: "RS256"},
		{name: "rsa environment", env: "RS256", want: "RS256"},
		{name: "quantum environment", env: "ML-DSA-65", want: "ML-DSA-65"},
		{name: "es256 environment", env: "ES256", want: "ES256"},
		{name: "es384 flag", unsetEnv: true, flag: "es384", want: "ES384"},
		{name: "matching ec", env: "ES256", flag: "es256", want: "ES256"},
		{name: "conflicting curves", env: "ES384", flag: "ES256", wantErr: "conflicts"},
		{name: "rsa flag", unsetEnv: true, flag: "rs256", want: "RS256"},
		{name: "quantum flag", unsetEnv: true, flag: "ml-dsa-65", want: "ML-DSA-65"},
		{name: "matching rsa", env: "RS256", flag: "rs256", want: "RS256"},
		{name: "matching quantum", env: "ML-DSA-65", flag: "ml-dsa-65", want: "ML-DSA-65"},
		{name: "rsa flag conflict", env: "ML-DSA-65", flag: "RS256", wantErr: "conflicts"},
		{name: "quantum flag conflict", env: "RS256", flag: "ML-DSA-65", wantErr: "conflicts"},
		{name: "invalid flag", unsetEnv: true, flag: "ES512", wantErr: "invalid --signing-algorithm"},
		{name: "invalid environment", env: "ES512", wantErr: "invalid AUTENTICO_JWT_SIGNING_ALG"},
		{name: "lowercase environment", env: "ml-dsa-65", wantErr: "invalid AUTENTICO_JWT_SIGNING_ALG"},
		{name: "empty environment", env: "", wantErr: "invalid AUTENTICO_JWT_SIGNING_ALG"},
		{name: "flag does not hide invalid environment", env: "ES512", flag: "RS256", wantErr: "invalid AUTENTICO_JWT_SIGNING_ALG"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUTENTICO_JWT_SIGNING_ALG", tc.env)
			if tc.unsetEnv {
				require.NoError(t, os.Unsetenv("AUTENTICO_JWT_SIGNING_ALG"))
			}
			path := filepath.Join(t.TempDir(), ".env")
			err := autoGenerateConfig(path, "http://localhost:9999", true, tc.flag)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.NoFileExists(t, path)
			} else {
				require.NoError(t, err)
				data, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Contains(t, string(data), "AUTENTICO_JWT_SIGNING_ALG="+tc.want+"\n")
			}
			env, present := os.LookupEnv("AUTENTICO_JWT_SIGNING_ALG")
			require.Equal(t, !tc.unsetEnv, present)
			require.Equal(t, tc.env, env)
		})
	}
}
