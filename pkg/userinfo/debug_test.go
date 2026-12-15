package userinfo

import (
	"testing"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/jwtutil"
	"github.com/eugenioenko/autentico/pkg/key"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

func init() {
	config.Bootstrap.PrivateKeyBase64 = testutils.SigningKey()
}

func TestTokenValidation_Manual(t *testing.T) {
	claims := &jwtutil.AccessTokenClaims{
		UserID:    "u1",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tokenString, err := token.SignedString(key.GetPrivateKey())
	assert.NoError(t, err)

	parsed, err := jwtutil.ValidateAccessToken(tokenString)
	assert.NoError(t, err)
	assert.Equal(t, "u1", parsed.UserID)
}
