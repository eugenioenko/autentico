package credentialhash

import (
	"strings"
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func selectAlgorithm(t *testing.T, alg string) {
	t.Helper()
	previous := config.Bootstrap.CredentialHashAlg
	config.Bootstrap.CredentialHashAlg = alg
	t.Cleanup(func() { config.Bootstrap.CredentialHashAlg = previous })
}

func TestHashAndVerifyBothFormats(t *testing.T) {
	for _, alg := range []string{config.CredentialHashBcrypt, config.CredentialHashArgon2id} {
		t.Run(alg, func(t *testing.T) {
			selectAlgorithm(t, alg)
			hash, err := Hash("correct-password")
			require.NoError(t, err)
			second, err := Hash("correct-password")
			require.NoError(t, err)
			require.NotEqual(t, hash, second, "each hash needs an independent random salt")
			if alg == config.CredentialHashArgon2id {
				require.True(t, strings.HasPrefix(hash, argonPrefix))
			} else {
				cost, err := bcrypt.Cost([]byte(hash))
				require.NoError(t, err)
				require.Equal(t, 10, cost)
			}
			for _, selected := range []string{config.CredentialHashBcrypt, config.CredentialHashArgon2id} {
				config.Bootstrap.CredentialHashAlg = selected
				require.NoError(t, Verify(hash, "correct-password"))
				require.Error(t, Verify(hash, "wrong-password"))
			}
		})
	}
}

// This PHC vector was generated independently with libargon2's argon2id_hash_raw.
func TestArgon2idReferenceVector(t *testing.T) {
	const hash = "$argon2id$v=19$m=19456,t=2,p=1$cmVmZXJlbmNlLXNhbHQhIQ$gB0uELk05E7f1Q87hOZPBwwJ1opoY3QEnSCFbx9JdSs"
	require.NoError(t, Verify(hash, "reference-password"))
	require.Error(t, Verify(hash, "reference-password!"))
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	const salt = "cmVmZXJlbmNlLXNhbHQhIQ"
	const tag = "gB0uELk05E7f1Q87hOZPBwwJ1opoY3QEnSCFbx9JdSs"
	valid := argonPrefix + salt + "$" + tag
	for _, hash := range []string{
		"", "plaintext", "$scrypt$anything", "$2a$10$broken", "$argon2id$",
		strings.Replace(valid, "v=19", "v=16", 1),
		strings.Replace(valid, "argon2id", "argon2i", 1),
		strings.Replace(valid, "m=19456", "m=99999", 1),
		strings.Replace(valid, "t=2", "t=0", 1),
		strings.Replace(valid, "p=1", "p=0", 1),
		strings.Replace(valid, "m=19456,t=2,p=1", "m=4294967295,t=4294967295,p=255", 1),
		argonPrefix + salt[:21] + "$" + tag,
		argonPrefix + salt + "$" + tag[:42],
		argonPrefix + "!" + salt[1:] + "$" + tag,
		argonPrefix + salt + "$!" + tag[1:],
		argonPrefix + salt + "==$" + tag + "=",
		argonPrefix + salt + "$" + tag + "$extra",
		argonPrefix + salt[:21] + "R$" + tag, // noncanonical trailing base64 bits
	} {
		t.Run(hash, func(t *testing.T) { require.Error(t, Verify(hash, "reference-password")) })
	}
}

func TestHashSelectionAndInputLimits(t *testing.T) {
	selectAlgorithm(t, "")
	hash, err := Hash("password")
	require.NoError(t, err)
	require.NoError(t, bcrypt.CompareHashAndPassword([]byte(hash), []byte("password")))
	_, err = Hash(strings.Repeat("x", 73))
	require.ErrorIs(t, err, bcrypt.ErrPasswordTooLong)
	config.Bootstrap.CredentialHashAlg = config.CredentialHashArgon2id
	long := strings.Repeat("x", 200)
	hash, err = Hash(long)
	require.NoError(t, err)
	require.NoError(t, Verify(hash, long))
	require.Error(t, Verify(hash, long[:199]))
	config.Bootstrap.CredentialHashAlg = "unsupported"
	_, err = Hash("password")
	require.Error(t, err)
}

func TestVerifyLegacyBcryptVersions(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("legacy"), bcrypt.MinCost)
	require.NoError(t, err)
	for _, version := range []string{"$2$", "$2a$", "$2b$", "$2y$"} {
		require.NoError(t, Verify(version+string(hash)[4:], "legacy"))
	}
}

func TestDummyHashesUseSupportedFormats(t *testing.T) {
	require.NoError(t, Verify(dummyArgon, "anti-timing-dummy"))
	require.NoError(t, Verify(string(dummyBcrypt), "anti-timing-dummy"))
	require.Error(t, Verify(dummyArgon, "incorrect"))
}
