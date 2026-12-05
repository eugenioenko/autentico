package cli

import (
	"flag"
	"path/filepath"
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/user"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v2"
)

func TestInvalidCredentialHashFailsBeforeOpeningDatabase(t *testing.T) {
	for _, value := range []string{"", "sha256"} {
		t.Run(value, func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("AUTENTICO_CREDENTIAL_HASH_ALG", value)
			path := filepath.Join(t.TempDir(), "must-not-exist.db")
			t.Setenv("AUTENTICO_DB_FILE_PATH", path)
			ctx := cli.NewContext(&cli.App{}, flag.NewFlagSet("start", flag.ContinueOnError), nil)
			err := RunStart(ctx)
			require.ErrorContains(t, err, "invalid AUTENTICO_CREDENTIAL_HASH_ALG")
			require.NoFileExists(t, path)
		})
	}
}

func TestExecuteOnboardUsesArgon2id(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Bootstrap.CredentialHashAlg = config.CredentialHashArgon2id })
	require.NoError(t, executeOnboard("argon-admin", "password123", "admin@example.com"))
	stored, err := user.UserByUsername("argon-admin")
	require.NoError(t, err)
	require.Contains(t, stored.Password, "$argon2id$")
	_, err = user.AuthenticateUser("argon-admin", "password123")
	require.NoError(t, err)
}
