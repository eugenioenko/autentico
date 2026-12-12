package key

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/eugenioenko/autentico/pkg/config"
)

func TestECSigningKeys(t *testing.T) {
	saved := config.Bootstrap
	t.Cleanup(func() { config.Bootstrap = saved; resetForTest(); require.NoError(t, Init()) })
	for _, tc := range []struct {
		alg, other string
		curve      elliptic.Curve
	}{
		{"ES256", "ES384", elliptic.P256()},
		{"ES384", "ES256", elliptic.P384()},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			encoded, err := GenerateEncodedECKey(tc.alg)
			require.NoError(t, err)
			var persisted *ecdsa.PublicKey
			for _, value := range []string{encoded, "", "!", encoded} {
				resetForTest()
				config.Bootstrap.JwtSigningAlg = tc.alg
				config.Bootstrap.PrivateKeyBase64 = value
				require.NoError(t, Init())
				pub := VerificationKey().(*ecdsa.PublicKey)
				require.Equal(t, tc.curve, pub.Curve)
				if persisted == nil {
					persisted = pub
				}
				require.Equal(t, value == encoded, persisted.Equal(pub))
				require.Nil(t, GetPrivateKey())
				require.Nil(t, GetPublicKey())
				point, err := pub.Bytes()
				require.NoError(t, err)
				size := tc.curve.Params().BitSize / 8
				require.Equal(t, map[string]string{
					"alg": tc.alg, "kty": "EC", "kid": "test", "use": "sig",
					"crv": tc.curve.Params().Name,
					"x":   base64.RawURLEncoding.EncodeToString(point[1 : 1+size]),
					"y":   base64.RawURLEncoding.EncodeToString(point[1+size:]),
				}, PublicJWK("test"))
				raw, err := Sign(jwt.MapClaims{"sub": "test"}, "logout+jwt")
				require.NoError(t, err)
				token, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return pub, nil }, jwt.WithValidMethods([]string{tc.alg}))
				require.NoError(t, err)
				require.Equal(t, "logout+jwt", token.Header["typ"])
			}
			resetForTest()
			config.Bootstrap.JwtSigningAlg = tc.other
			require.ErrorContains(t, Init(), "signing key uses "+tc.alg)
			require.Nil(t, SigningKey())
			require.Nil(t, VerificationKey())
		})
	}
}

func TestRejectUnsupportedCurve(t *testing.T) {
	saved := config.Bootstrap
	t.Cleanup(func() { config.Bootstrap = saved; resetForTest(); require.NoError(t, Init()) })
	resetForTest()
	k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	config.Bootstrap.JwtSigningAlg = "ES256"
	config.Bootstrap.PrivateKeyBase64 = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	require.ErrorContains(t, Init(), "unsupported signing key curve")
	require.Nil(t, SigningKey())
	_, err = GenerateEncodedECKey("ES512")
	require.Error(t, err)
}
