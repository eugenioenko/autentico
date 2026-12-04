package key

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/golang-jwt/jwt/v5"
)

type signingMethodMLDSA65 struct{}

var SigningMethodMLDSA65 jwt.SigningMethod = &signingMethodMLDSA65{}

func init() {
	jwt.RegisterSigningMethod(config.SigningAlgMLDSA65, func() jwt.SigningMethod { return SigningMethodMLDSA65 })
}

// Alg identifies the pure ML-DSA parameter set (RFC 9964 §5).
func (*signingMethodMLDSA65) Alg() string { return config.SigningAlgMLDSA65 }
func (*signingMethodMLDSA65) Sign(input string, key any) ([]byte, error) {
	// RFC 8725 §3.1: use only a key of the correct type.
	sk, ok := key.(*mldsa65.PrivateKey)
	if !ok || sk == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	sig := make([]byte, mldsa65.SignatureSize)
	// FIPS 204 §5.2 / RFC 9964 §5 / RFC 7515 §5.1: pure mode, empty context,
	// hedged signing over the exact JWS signing input.
	if err := mldsa65.SignTo(sk, []byte(input), nil, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}
func (*signingMethodMLDSA65) Verify(input string, sig []byte, key any) error {
	// RFC 8725 §3.1: reject key type confusion.
	pk, ok := key.(*mldsa65.PublicKey)
	if !ok || pk == nil {
		return jwt.ErrInvalidKeyType
	}
	// FIPS 204 §5.3 / RFC 9964 §5 / RFC 7515 §5.2: raw signature, empty context.
	if len(sig) != mldsa65.SignatureSize || !mldsa65.Verify(pk, []byte(input), nil, sig) {
		return jwt.ErrSignatureInvalid
	}
	return nil
}
