package token

import (
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/stretchr/testify/require"
	"testing"
)

// Published vectors: OpenID Connect Token Hash Algorithm Implementer's Guide
// 1.0 draft 00 §3, Table 2. Verify digest selection independently of signing.
func TestAccessTokenHashAlgorithms(t *testing.T) {
	const access = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL"
	require.Equal(t, "xsZZrUssMXjL3FBlzoSh2g", accessTokenHash(access, config.SigningAlgRS256))
	require.Equal(t, "xsZZrUssMXjL3FBlzoSh2g", accessTokenHash(access, config.SigningAlgES256))
	require.Equal(t, "adt46pcdiB-l6eTNifgoVM-5AIJAxq84", accessTokenHash(access, config.SigningAlgES384))
	require.Equal(t, "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I", accessTokenHash(access, config.SigningAlgMLDSA65))
}
