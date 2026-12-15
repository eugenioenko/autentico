package key

import (
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	config.Bootstrap.PrivateKeyBase64 = testutils.SigningKey()
}

func TestGetPrivateKey(t *testing.T) {
	pk := GetPrivateKey()
	assert.NotNil(t, pk)
}

func TestGetPublicKey(t *testing.T) {
	pub := GetPublicKey()
	assert.NotNil(t, pub)
}

func TestGetRSAPublicKeyJWK(t *testing.T) {
	jwk := GetRSAPublicKeyJWK("test-kid")
	assert.NotNil(t, jwk)
	assert.Equal(t, "RSA", jwk["kty"])
	assert.Equal(t, "test-kid", jwk["kid"])
	assert.Equal(t, "sig", jwk["use"])
	assert.Equal(t, "RS256", jwk["alg"])
	assert.NotEmpty(t, jwk["n"])
	assert.NotEmpty(t, jwk["e"])
}

func TestBigIntToBytes(t *testing.T) {
	result := bigIntToBytes(65537)
	assert.NotEmpty(t, result)
	// 65537 = 0x010001
	assert.Equal(t, []byte{0x01, 0x00, 0x01}, result)
}

func TestBigIntToBytes_Zero(t *testing.T) {
	result := bigIntToBytes(0)
	assert.Empty(t, result)
}

func TestEncodeKeyToBase64(t *testing.T) {
	pk := GetPrivateKey()
	encoded := EncodeKeyToBase64(pk)
	assert.NotEmpty(t, encoded)
}

func TestDecodeBase64PEM(t *testing.T) {
	pk := GetPrivateKey()
	encoded := EncodeKeyToBase64(pk)

	decoded := decodeBase64PEM(encoded)
	assert.NotNil(t, decoded)
	assert.Equal(t, pk.N, decoded.N)
	assert.Equal(t, pk.D, decoded.D)
}

func TestDecodeBase64PEM_Invalid(t *testing.T) {
	assert.Nil(t, decodeBase64PEM("invalid-base64"))
	assert.Nil(t, decodeBase64PEM("bm90LWEtcGVtLWtleQ==")) // "not-a-pem-key" in base64
}

func TestRejectInvalidSigningKey(t *testing.T) {
	saved := config.Bootstrap
	t.Cleanup(func() { config.Bootstrap = saved; resetForTest(); require.NoError(t, Init()) })
	invalidPEM := func(label string) string {
		return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: []byte("invalid")}))
	}
	for _, tc := range []struct{ name, alg, value string }{
		{"missing", "RS256", ""},
		{"bad base64", "ES256", "!"},
		{"bad PEM", "ES384", base64.StdEncoding.EncodeToString([]byte("not PEM"))},
		{"unknown type", "RS256", invalidPEM("PRIVATE KEY")},
		{"bad RSA", "RS256", invalidPEM("RSA PRIVATE KEY")},
		{"bad EC", "ES256", invalidPEM("EC PRIVATE KEY")},
		{"bad seed", "ML-DSA-65", EncodeMLDSASeedToBase64([]byte("short"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetForTest()
			config.Bootstrap.JwtSigningAlg = tc.alg
			config.Bootstrap.PrivateKeyBase64 = tc.value
			err := Init()
			require.ErrorContains(t, err, "AUTENTICO_PRIVATE_KEY")
			if tc.value != "" {
				require.NotContains(t, err.Error(), tc.value)
			}
			require.Nil(t, SigningKey())
			require.Nil(t, VerificationKey())
			require.Nil(t, PublicJWK("test"))
		})
	}
}

func TestDecodeBase64PEM_Error(t *testing.T) {
	res := decodeBase64PEM("not-base64")
	assert.Nil(t, res)
}
