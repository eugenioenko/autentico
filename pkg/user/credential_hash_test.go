package user

import (
	"testing"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestCredentialHashOptInAndNoLoginMigration(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Bootstrap.CredentialHashAlg = config.CredentialHashBcrypt })
	legacy, err := CreateUser("legacy", "password123", "legacy@example.com")
	require.NoError(t, err)
	before, err := UserByID(legacy.ID)
	require.NoError(t, err)
	require.Contains(t, before.Password, "$2a$")
	config.Bootstrap.CredentialHashAlg = config.CredentialHashArgon2id
	_, err = AuthenticateUser("legacy", "password123")
	require.NoError(t, err)
	unchanged, err := UserByID(legacy.ID)
	require.NoError(t, err)
	require.Equal(t, before.Password, unchanged.Password)
	modern, err := CreateUser("modern", "password123", "modern@example.com")
	require.NoError(t, err)
	current, err := UserByID(modern.ID)
	require.NoError(t, err)
	require.Contains(t, current.Password, "$argon2id$")
	require.NoError(t, VerifyPassword(modern.ID, "password123"))
	require.Error(t, VerifyPassword(modern.ID, "incorrect"))
	require.NoError(t, UpdateUser(legacy.ID, UserUpdateRequest{Password: "replacement"}))
	updated, err := UserByID(legacy.ID)
	require.NoError(t, err)
	require.Contains(t, updated.Password, "$argon2id$")
	require.NoError(t, VerifyPassword(legacy.ID, "replacement"))
	require.Error(t, VerifyPassword(legacy.ID, "password123"))
	// Switching the write policy back must not strand existing Argon2id accounts.
	config.Bootstrap.CredentialHashAlg = config.CredentialHashBcrypt
	_, err = AuthenticateUser("modern", "password123")
	require.NoError(t, err)
	require.NoError(t, UpdateUser(modern.ID, UserUpdateRequest{Password: "bcrypt-again"}))
	updated, err = UserByID(modern.ID)
	require.NoError(t, err)
	require.Contains(t, updated.Password, "$2a$")
}

func TestArgon2idPreservesLockoutAndCredentialRechecks(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() {
		config.Bootstrap.CredentialHashAlg = config.CredentialHashArgon2id
		config.Values.AuthAccountLockoutMaxAttempts = 2
		config.Values.AuthAccountLockoutDuration = time.Minute
	})
	created, err := CreateUser("argon-lockout", "password123", "")
	require.NoError(t, err)
	snapshot, err := UserByID(created.ID)
	require.NoError(t, err)
	require.Error(t, verifyPasswordWithLockout(snapshot, "wrong"))
	require.Error(t, verifyPasswordWithLockout(snapshot, "wrong"))
	require.ErrorIs(t, verifyPasswordWithLockout(snapshot, "password123"), ErrAccountLocked)
	_, err = db.GetDB().Exec(`UPDATE users SET locked_until=NULL,failed_login_attempts=0,password='replacement' WHERE id=?`, created.ID)
	require.NoError(t, err)
	require.Error(t, verifyPasswordWithLockout(snapshot, "password123"), "a stale successful hash check cannot authorize changed credentials")
	_, err = AuthenticateUser("missing", "password123")
	require.ErrorContains(t, err, "invalid username or password")
	passkey, err := CreatePasskeyUser("passwordless", "")
	require.NoError(t, err)
	require.Error(t, VerifyPassword(passkey.ID, "anything"))
}
