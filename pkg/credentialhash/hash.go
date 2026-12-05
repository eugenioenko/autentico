// Package credentialhash hashes passwords and client secrets without migrating stored credentials.
package credentialhash

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/eugenioenko/autentico/pkg/config"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	memory      = 19 * 1024 // KiB; OWASP Password Storage §Argon2id.
	iterations  = 2
	parallelism = 1
	saltSize    = 16
	tagSize     = 32
	argonPrefix = "$argon2id$v=19$m=19456,t=2,p=1$"
)

// Credential hashing §2: bound concurrent memory use, including dummy verifications.
var argonSlots = make(chan struct{}, 4)

var dummyBcrypt, _ = bcrypt.GenerateFromPassword([]byte("anti-timing-dummy"), bcrypt.DefaultCost)

// Credential hashing §3: a public dummy credential, never stored for an account.
const dummyArgon = "$argon2id$v=19$m=19456,t=2,p=1$YXV0ZW50aWNvLWR1bW15IQ$hsTOo0lyH0mfpMb9m1R9asoEHdSnx3XmarcSgr9rR8M"

// Hash uses the configured algorithm for new credentials only (credential hashing §1).
func Hash(plaintext string) (string, error) {
	switch config.GetBootstrap().CredentialHashAlg {
	case "", config.CredentialHashBcrypt:
		// Credential hashing §2: preserve the existing bcrypt cost and input behavior.
		hash, err := bcrypt.GenerateFromPassword([]byte(plaintext), bcrypt.DefaultCost)
		return string(hash), err
	case config.CredentialHashArgon2id:
		salt := make([]byte, saltSize)
		// RFC 9106 §3.1: generate a unique 16-byte salt for each credential.
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
		return encodeArgon(plaintext, salt), nil
	default:
		// Credential hashing §1: never silently fall back for unsupported configuration.
		return "", errors.New("unsupported credential hashing algorithm")
	}
}

func deriveArgon(plaintext string, salt []byte) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	// RFC 9106 §3.1 / OWASP Password Storage §Argon2id: version 19, fixed cost profile.
	return argon2.IDKey([]byte(plaintext), salt, iterations, memory, parallelism, tagSize)
}

func encodeArgon(plaintext string, salt []byte) string {
	tag := deriveArgon(plaintext, salt)
	return argonPrefix + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(tag)
}

// Verify selects by the stored format, independently of configuration (credential hashing §1).
func Verify(hash, plaintext string) error {
	if strings.HasPrefix(hash, "$2") {
		// Credential hashing §1: legacy bcrypt hashes stay usable in either mode.
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plaintext))
	}
	// Credential hashing §2: accept only the supported PHC profile, with exact encoded sizes.
	if !strings.HasPrefix(hash, argonPrefix) || len(hash) != len(argonPrefix)+22+1+43 {
		return errors.New("invalid credential hash")
	}
	parts := strings.Split(strings.TrimPrefix(hash, argonPrefix), "$")
	if len(parts) != 2 || len(parts[0]) != 22 || len(parts[1]) != 43 {
		return errors.New("invalid credential hash")
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[0])
	if err != nil || len(salt) != saltSize {
		return errors.New("invalid credential hash")
	}
	tag, err := base64.RawStdEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(tag) != tagSize {
		return errors.New("invalid credential hash")
	}
	// RFC 9106 §4 / credential hashing §2: compare the entire tag in constant time.
	if subtle.ConstantTimeCompare(deriveArgon(plaintext, salt), tag) != 1 {
		return bcrypt.ErrMismatchedHashAndPassword
	}
	return nil
}

// DummyVerify preserves expensive work for unknown usernames (credential hashing §3).
func DummyVerify(plaintext string) {
	if config.GetBootstrap().CredentialHashAlg == config.CredentialHashArgon2id {
		_ = Verify(dummyArgon, plaintext)
		return
	}
	_ = Verify(string(dummyBcrypt), plaintext)
}
