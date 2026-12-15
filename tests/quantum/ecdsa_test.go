package quantum

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
)

func TestECDSAInstallation(t *testing.T) {
	for _, alg := range []string{"ES256", "ES384"} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			out, err := run(t, dir, "init", "--dev", "--signing-algorithm", alg)
			require.NoError(t, err, out)
			out, err = run(t, dir, "onboard", "--username", "admin", "--password", "test-password-123", "--email", "admin@test.com", "--enable-admin-password-grant")
			require.NoError(t, err, out)
			base := start(t, dir)
			ctx := t.Context()
			provider, err := oidc.NewProvider(ctx, base+"/oauth2")
			require.NoError(t, err)
			var discovery struct {
				Algs []string `json:"id_token_signing_alg_values_supported"`
				JWKS string   `json:"jwks_uri"`
			}
			require.NoError(t, provider.Claims(&discovery))
			require.Equal(t, []string{alg}, discovery.Algs)
			resp, err := http.PostForm(provider.Endpoint().TokenURL, url.Values{
				"grant_type": {"password"}, "client_id": {"autentico-admin"},
				"username": {"admin"}, "password": {"test-password-123"}, "scope": {"openid profile"},
			})
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			var pair tokens
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&pair))

			// Use a separate OIDC implementation to verify both signatures from the published EC key.
			id, err := provider.Verifier(&oidc.Config{ClientID: "autentico-admin"}).Verify(ctx, pair.ID)
			require.NoError(t, err)
			require.NotEmpty(t, id.AccessTokenHash)
			require.NoError(t, id.VerifyAccessToken(pair.Access))
			_, err = oidc.NewRemoteKeySet(ctx, discovery.JWKS).VerifySignature(ctx, pair.Access)
			require.NoError(t, err)
			_, err = provider.Verifier(&oidc.Config{ClientID: "autentico-admin", SupportedSigningAlgs: []string{"RS256"}}).Verify(ctx, pair.ID)
			require.Error(t, err)

			checkUserInfo := func(access string, wantStatus int) {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/oauth2/userinfo", nil)
				require.NoError(t, err)
				req.Header.Set("Authorization", "Bearer "+access)
				info, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				defer func() { _ = info.Body.Close() }()
				require.Equal(t, wantStatus, info.StatusCode)
			}
			checkUserInfo(pair.Access, http.StatusOK)
			checkUserInfo(pair.Access[:len(pair.Access)-4], http.StatusUnauthorized)
		})
	}
}
