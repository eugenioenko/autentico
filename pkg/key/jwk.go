package key

import (
	"crypto/ecdsa"
	"encoding/base64"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/eugenioenko/autentico/pkg/config"
)

// PublicJWK publishes only public material (RFC 9964 §§3,5; RFC 7517 §4).
func PublicJWK(kid string) map[string]string {
	switch Alg() {
	case config.SigningAlgES256, config.SigningAlgES384:
		// RFC 7518 §6.2.1: use the full-width coordinates, including leading zeros.
		pk, ok := VerificationKey().(*ecdsa.PublicKey)
		if !ok {
			return nil
		}
		point, err := pk.Bytes()
		if err != nil {
			return nil
		}
		// SEC 1 §2.3.3: uncompressed points are 0x04 || X || Y.
		coords := point[1:]
		mid := len(coords) / 2
		return map[string]string{
			"kty": "EC", "kid": kid, "use": "sig", "alg": Alg(),
			"crv": pk.Curve.Params().Name,
			"x":   base64.RawURLEncoding.EncodeToString(coords[:mid]),
			"y":   base64.RawURLEncoding.EncodeToString(coords[mid:]),
		}
	case config.SigningAlgMLDSA65:
		pk, ok := VerificationKey().(*mldsa65.PublicKey)
		if !ok {
			return nil
		}
		return map[string]string{"kty": "AKP", "kid": kid, "use": "sig", "alg": Alg(), "pub": base64.RawURLEncoding.EncodeToString(pk.Bytes())}
	}
	return GetRSAPublicKeyJWK(kid)
}

func GetRSAPublicKeyJWK(kid string) map[string]string {
	pub := GetPublicKey()
	if pub == nil {
		return nil
	}
	return map[string]string{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(bigIntToBytes(pub.E)),
	}
}

func bigIntToBytes(e int) []byte {
	b := make([]byte, 0)
	for e > 0 {
		b = append([]byte{byte(e & 0xff)}, b...)
		e >>= 8
	}
	return b
}
