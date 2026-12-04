package key

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func resetForTest() {
	once = sync.Once{}
	privateKey, publicKey, signingKey, verificationKey, loadErr = nil, nil, nil, nil, nil
	algorithm = ""
}

func TestMLDSASigning(t *testing.T) {
	seed, err := GenerateMLDSASeed()
	require.NoError(t, err)
	pk, sk := mldsa65.NewKeyFromSeed((*[32]byte)(seed))
	otherSeed, err := GenerateMLDSASeed()
	require.NoError(t, err)
	other, _ := mldsa65.NewKeyFromSeed((*[32]byte)(otherSeed))
	method := SigningMethodMLDSA65
	sig, err := method.Sign("header.payload", sk)
	require.NoError(t, err)
	require.NoError(t, method.Verify("header.payload", sig, pk))
	require.ErrorIs(t, method.Verify("header.changed", sig, pk), jwt.ErrSignatureInvalid)
	require.ErrorIs(t, method.Verify("header.payload", sig, other), jwt.ErrSignatureInvalid)
	require.ErrorIs(t, method.Verify("header.payload", sig[:30], pk), jwt.ErrSignatureInvalid)
	sig[0] ^= 1
	require.ErrorIs(t, method.Verify("header.payload", sig, pk), jwt.ErrSignatureInvalid)
	_, err = method.Sign("x", &rsa.PrivateKey{})
	require.ErrorIs(t, err, jwt.ErrInvalidKeyType)
	require.ErrorIs(t, method.Verify("x", sig, &rsa.PublicKey{}), jwt.ErrInvalidKeyType)
	require.ErrorIs(t, jwt.SigningMethodRS256.Verify("x", sig, pk), jwt.ErrInvalidKeyType)
}

func TestSigningKeyLoading(t *testing.T) {
	saved := config.Bootstrap
	t.Cleanup(func() { config.Bootstrap = saved; resetForTest(); require.NoError(t, Init()) })
	seed, err := GenerateMLDSASeed()
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	encoded := EncodeMLDSASeedToBase64(seed)
	for _, tc := range []struct {
		name, alg, value string
		mismatch         bool
	}{
		{"seed", config.SigningAlgMLDSA65, encoded, false},
		{"empty", config.SigningAlgMLDSA65, "", false},
		{"bad seed", config.SigningAlgMLDSA65, EncodeMLDSASeedToBase64(seed[:3]), false},
		{"bad encoding", config.SigningAlgMLDSA65, "!", false},
		{"rsa", config.SigningAlgRS256, EncodeKeyToBase64(rsaKey), false},
		{"rsa mismatch", config.SigningAlgMLDSA65, EncodeKeyToBase64(rsaKey), true},
		{"mldsa mismatch", config.SigningAlgRS256, encoded, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetForTest()
			config.Bootstrap.JwtSigningAlg = tc.alg
			config.Bootstrap.PrivateKeyBase64 = tc.value
			err := Init()
			if tc.mismatch {
				keyAlg := config.SigningAlgRS256
				if tc.alg == config.SigningAlgRS256 {
					keyAlg = config.SigningAlgMLDSA65
				}
				require.EqualError(t, err, "signing key uses "+keyAlg+", but AUTENTICO_JWT_SIGNING_ALG="+tc.alg+"; set AUTENTICO_JWT_SIGNING_ALG="+keyAlg)
				require.Nil(t, SigningKey())
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.alg, Alg())
			jwk := PublicJWK("kid")
			require.Equal(t, tc.alg, jwk["alg"])
			if tc.alg == config.SigningAlgMLDSA65 {
				require.Equal(t, "AKP", jwk["kty"])
				require.Equal(t, "sig", jwk["use"])
				require.Equal(t, "kid", jwk["kid"])
				pub, err := base64.RawURLEncoding.DecodeString(jwk["pub"])
				require.NoError(t, err)
				require.Len(t, pub, 1952)
				data, err := json.Marshal(jwk)
				require.NoError(t, err)
				require.NotContains(t, string(data), `"n"`)
				require.NotContains(t, string(data), `"e"`)
				if tc.name == "seed" {
					expected, _ := mldsa65.NewKeyFromSeed((*[32]byte)(seed))
					require.Equal(t, expected.Bytes(), pub)
				}
				require.Nil(t, GetPrivateKey())
				require.Nil(t, GetPublicKey())
			}
			tok, err := jwt.NewWithClaims(SigningMethod(), jwt.MapClaims{"sub": "test"}).SignedString(SigningKey())
			require.NoError(t, err)
			_, err = jwt.Parse(tok, func(*jwt.Token) (any, error) { return VerificationKey(), nil }, jwt.WithValidMethods([]string{Alg()}))
			require.NoError(t, err)
		})
	}
}
