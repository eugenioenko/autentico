package passwordreset

import (
	"context"
	"testing"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/user"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestResetPasswordUsesArgon2id(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Bootstrap.CredentialHashAlg = config.CredentialHashBcrypt })
	created, err := user.CreateUser("reset-argon", "OldPassword123!", "")
	require.NoError(t, err)
	_, hash, err := generateToken()
	require.NoError(t, err)
	require.NoError(t, createResetToken(created.ID, hash, time.Now().Add(time.Hour)))
	config.Bootstrap.CredentialHashAlg = config.CredentialHashArgon2id
	require.NoError(t, resetPassword(context.Background(), hash, "NewPassword123!"))
	updated, err := user.UserByID(created.ID)
	require.NoError(t, err)
	require.Contains(t, updated.Password, "$argon2id$")
	require.NoError(t, user.VerifyPassword(created.ID, "NewPassword123!"))
	require.Error(t, user.VerifyPassword(created.ID, "OldPassword123!"))
	require.ErrorIs(t, resetPassword(context.Background(), hash, "AnotherPassword123!"), errResetUnavailable)
}
