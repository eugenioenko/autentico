package view

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoginSubmitAuthMode(t *testing.T) {
	for _, authMode := range []string{"password", "password_and_passkey", "passkey_only"} {
		for _, loginMode := range []string{"username_first", "discoverable", "conditional", "passkey_only"} {
			t.Run(authMode+"/"+loginMode, func(t *testing.T) {
				tmpl, err := ParseTemplate("login")
				require.NoError(t, err)
				var out bytes.Buffer
				require.NoError(t, tmpl.ExecuteTemplate(&out, "layout", map[string]any{
					"AuthMode": authMode, "PasskeyLoginMode": loginMode,
					"ShowLoginButton":   authMode != "passkey_only",
					"HidePasswordField": authMode == "passkey_only",
					"HideUsernameField": authMode == "passkey_only" && loginMode == "passkey_only",
				}))
				html := out.String()
				if authMode == "passkey_only" {
					require.Contains(t, html, "event.preventDefault();")
					require.Contains(t, html, "btn.click();")
					require.NotContains(t, html, `type="password"`)
				} else {
					require.NotContains(t, html, "event.preventDefault();")
					require.NotContains(t, html, "btn.click();")
					require.Contains(t, html, `type="submit">Log In`)
				}
			})
		}
	}
}
