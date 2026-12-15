package testutils

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"sync"
)

// SigningKey returns a test-only RS256 fixture shared across a test process,
// matching the lifetime of the signing key cached by pkg/key.
var SigningKey = sync.OnceValue(func() string {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(block))
})
