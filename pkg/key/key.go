package key

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"

	"github.com/eugenioenko/autentico/pkg/config"
)

var (
	privateKey      *rsa.PrivateKey
	publicKey       *rsa.PublicKey
	once            sync.Once
	loadErr         error
	signingKey      any
	verificationKey any
	algorithm       string
)

// Init loads the one installation signing key. Startup must check its error.
func Init() error { once.Do(initKeys); return loadErr }

func initKeys() {
	bs := config.GetBootstrap()
	algorithm = bs.JwtSigningAlg
	if algorithm == "" {
		algorithm = config.SigningAlgRS256
	}
	if !config.IsSigningAlgorithm(algorithm) {
		// RFC 8725 §3.1: fail closed for unsupported algorithms.
		loadErr = fmt.Errorf("unsupported signing algorithm %q", algorithm)
		return
	}
	// Security invariants §JWT signing algorithm: only fresh setup may generate a key.
	if bs.PrivateKeyBase64 == "" {
		loadErr = fmt.Errorf("AUTENTICO_PRIVATE_KEY is required")
		return
	}
	raw, decodeErr := base64.StdEncoding.DecodeString(bs.PrivateKeyBase64)
	var block *pem.Block
	if decodeErr == nil {
		block, _ = pem.Decode(raw)
	}
	keyAlg := ""
	if block != nil {
		switch block.Type {
		case "RSA PRIVATE KEY":
			if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				privateKey, publicKey = k, &k.PublicKey
				signingKey, verificationKey = k, &k.PublicKey
				keyAlg = config.SigningAlgRS256
			}
		case "EC PRIVATE KEY":
			// RFC 5915 §§2–3 / RFC 7518 §3.4: derive the algorithm from the stored curve.
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				switch k.Curve {
				case elliptic.P256():
					keyAlg = config.SigningAlgES256
				case elliptic.P384():
					keyAlg = config.SigningAlgES384
				default:
					// RFC 8725 §3.1: a recognized but unsupported curve is a mismatch.
					loadErr = fmt.Errorf("unsupported signing key curve %s", k.Curve.Params().Name)
					return
				}
				signingKey, verificationKey = k, &k.PublicKey
			}
		case "ML-DSA-65 SEED":
			// RFC 9964 §4: seeds must contain exactly 32 bytes.
			if len(block.Bytes) == mldsa65.SeedSize {
				seed := [mldsa65.SeedSize]byte(block.Bytes)
				pk, sk := mldsa65.NewKeyFromSeed(&seed)
				signingKey, verificationKey = sk, pk
				keyAlg = config.SigningAlgMLDSA65
			}
		}
	}
	// Security invariants §JWT signing algorithm: reject every decoding or parsing failure.
	if keyAlg == "" {
		loadErr = fmt.Errorf("AUTENTICO_PRIVATE_KEY must be a valid base64-encoded signing key PEM for %s", algorithm)
		return
	}
	// RFC 8725 §3.1: key and configured algorithm must agree.
	if keyAlg != algorithm {
		loadErr = fmt.Errorf(
			"signing key uses %s, but AUTENTICO_JWT_SIGNING_ALG=%s; set AUTENTICO_JWT_SIGNING_ALG=%s",
			keyAlg, algorithm, keyAlg,
		)
		signingKey, verificationKey, privateKey, publicKey = nil, nil, nil, nil
	}
}

func SigningMethod() jwt.SigningMethod {
	// RFC 7518 §3.4 / RFC 8725 §3.1: bind each curve to its JWS method.
	switch Alg() {
	case config.SigningAlgES256:
		return jwt.SigningMethodES256
	case config.SigningAlgES384:
		return jwt.SigningMethodES384
	case config.SigningAlgMLDSA65:
		return SigningMethodMLDSA65
	}
	return jwt.SigningMethodRS256
}
func SigningKey() any      { _ = Init(); return signingKey }
func VerificationKey() any { _ = Init(); return verificationKey }
func Alg() string          { _ = Init(); return algorithm }

// GenerateMLDSASeed generates the FIPS 204 §6.1 32-byte key generation seed.
func GenerateMLDSASeed() ([]byte, error) {
	seed := make([]byte, mldsa65.SeedSize)
	_, err := rand.Read(seed)
	return seed, err
}

// EncodeMLDSASeedToBase64 uses Autentico's internal seed PEM format.
func EncodeMLDSASeedToBase64(seed []byte) string {
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-65 SEED", Bytes: seed}))
}

// decodeBase64PEM decodes a base64-encoded PEM block into an RSA private key.
func decodeBase64PEM(b64 string) *rsa.PrivateKey {
	pemBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		return nil
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil
	}
	return key
}

// EncodeKeyToBase64 encodes an RSA private key to a base64-encoded PEM string.
// Used by the init command when generating a new .env file.
func EncodeKeyToBase64(key *rsa.PrivateKey) string {
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	return base64.StdEncoding.EncodeToString(pemBytes)
}

// GetPrivateKey is RS256-only; it returns nil for other algorithms.
func GetPrivateKey() *rsa.PrivateKey {
	once.Do(initKeys)
	return privateKey
}

// GetPublicKey is RS256-only; it returns nil for other algorithms.
func GetPublicKey() *rsa.PublicKey {
	once.Do(initKeys)
	return publicKey
}

// Sign signs claims with the installation key and its kid. An empty typ keeps
// the library default ("JWT"); explicit types such as logout+jwt follow RFC 8725 §3.11.
func Sign(claims jwt.Claims, typ string) (string, error) {
	t := jwt.NewWithClaims(SigningMethod(), claims)
	t.Header["kid"] = config.GetBootstrap().AuthJwkCertKeyID
	if typ != "" {
		t.Header["typ"] = typ
	}
	return t.SignedString(SigningKey())
}
