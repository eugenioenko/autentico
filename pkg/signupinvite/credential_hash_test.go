package signupinvite

import (
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/user"
	"github.com/eugenioenko/autentico/pkg/utils"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestInvitePasswordUsesArgon2id(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() { config.Bootstrap.CredentialHashAlg = config.CredentialHashArgon2id })
	hash := utils.HashToken("argon-invite")
	_, err := db.GetDB().Exec(`INSERT INTO signup_invites(id,token_hash,kind,delivery_method,max_uses) VALUES('argon',?,'shared','link',1)`, hash)
	require.NoError(t, err)
	invite := Invite{ID: "argon", hash: hash}
	created, err := invite.CreatePasswordUser(t.Context(), "invited-argon", "password123", "", user.UserUpdateRequest{})
	require.NoError(t, err)
	stored, err := user.UserByID(created.ID)
	require.NoError(t, err)
	require.Contains(t, stored.Password, "$argon2id$")
	require.NoError(t, user.VerifyPassword(created.ID, "password123"))
	_, err = invite.CreatePasswordUser(t.Context(), "second-user", "password123", "", user.UserUpdateRequest{})
	require.ErrorIs(t, err, ErrUnavailable)
}
