package key

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"

	"github.com/eugenioenko/autentico/pkg/config"
)

func generateECKey(alg string) (*ecdsa.PrivateKey, error) {
	// RFC 7518 §3.4: each ECDSA algorithm requires a specific curve.
	switch alg {
	case config.SigningAlgES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case config.SigningAlgES384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		// RFC 8725 §3.1: reject any other algorithm.
		return nil, fmt.Errorf("unsupported EC signing algorithm %q", alg)
	}
}

// GenerateEncodedECKey creates an installation key for AUTENTICO_PRIVATE_KEY.
func GenerateEncodedECKey(alg string) (string, error) {
	// RFC 7518 §3.4: only persist a key generated for the selected curve.
	k, err := generateECKey(alg)
	if err != nil {
		return "", err
	}
	// RFC 5915 §§2–3: wrap the DER ECPrivateKey in EC PRIVATE KEY PEM.
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}
