package cli

import (
	"flag"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/urfave/cli/v2"
)

func TestRunInit(t *testing.T) {
	// Create a temporary directory for the test to avoid messing with real .env
	tmpDir, err := os.MkdirTemp("", "autentico-cli-test")
	assert.NoError(t, err)
	defer func() { _ = os.RemoveAll(tmpDir) }()

	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	defer func() { _ = os.Chdir(origDir) }()

	app := &cli.App{Name: "test"}
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.String("url", "http://test.com", "")
	set.Bool("dev", false, "")
	set.String("output", ".", "")
	ctx := cli.NewContext(app, set, nil)

	err = RunInit(ctx)
	assert.NoError(t, err)

	// Verify .env was created in CWD
	_, err = os.Stat(".env")
	assert.NoError(t, err)

	// Verify .env content roughly
	content, _ := os.ReadFile(".env")
	sContent := string(content)
	assert.Contains(t, sContent, "AUTENTICO_APP_URL=http://test.com")
	assert.Contains(t, sContent, "AUTENTICO_PRIVATE_KEY=")
	assert.Contains(t, sContent, "AUTENTICO_CREDENTIAL_HASH_ALG=bcrypt")
	// Production mode: secure cookies must be true
	assert.Contains(t, sContent, "AUTENTICO_CSRF_SECURE_COOKIE=true")
	assert.Contains(t, sContent, "AUTENTICO_REFRESH_TOKEN_COOKIE_ONLY=false")
	assert.Contains(t, sContent, "AUTENTICO_IDP_SESSION_SECURE=true")
	assert.Contains(t, sContent, "AUTENTICO_CSRF_COOKIE_NAME=_gorilla_csrf")
	assert.Contains(t, sContent, "AUTENTICO_TRUSTED_DEVICE_COOKIE_NAME=autentico_trusted_device")
	assert.Contains(t, sContent, "AUTENTICO_FEDERATION_COOKIE_NAME=autentico_federation")
	assert.Contains(t, sContent, "AUTENTICO_PASSKEY_REGISTRATION_COOKIE_NAME=autentico_passkey_registration")
	assert.Contains(t, sContent, "AUTENTICO_FORWARD_AUTH_COOKIE_PREFIX=autentico_fa_")
	assert.Contains(t, sContent, "AUTENTICO_TRUSTED_PROXIES=\n")

	// Re-init preserves the complete file, including existing keys.
	err = RunInit(ctx)
	assert.NoError(t, err)
	again, err := os.ReadFile(".env")
	assert.NoError(t, err)
	assert.Equal(t, content, again)
}

func TestRunInit_WithOutput(t *testing.T) {
	// When --output is explicitly set, .env should be written there (not ./data/)
	tmpDir, err := os.MkdirTemp("", "autentico-cli-output-test")
	assert.NoError(t, err)
	defer func() { _ = os.RemoveAll(tmpDir) }()

	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	defer func() { _ = os.Chdir(origDir) }()

	app := &cli.App{Name: "test"}
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.String("url", "http://test.com", "")
	set.Bool("dev", false, "")
	set.String("output", ".", "")
	_ = set.Set("output", ".")
	ctx := cli.NewContext(app, set, nil)

	err = RunInit(ctx)
	assert.NoError(t, err)

	// .env should be at root, not in ./data/
	_, err = os.Stat(".env")
	assert.NoError(t, err)
	_, err = os.Stat("./data/.env")
	assert.Error(t, err, "./data/.env should not exist when --output is set")

	content, _ := os.ReadFile(".env")
	assert.Contains(t, string(content), "AUTENTICO_APP_URL=http://test.com")
}

func TestRunInit_DevMode(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "autentico-cli-dev-test")
	assert.NoError(t, err)
	defer func() { _ = os.RemoveAll(tmpDir) }()

	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	defer func() { _ = os.Chdir(origDir) }()

	app := &cli.App{Name: "test"}
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.String("url", "http://localhost:9999", "")
	set.Bool("dev", false, "")
	set.String("output", ".", "")
	ctx := cli.NewContext(app, set, nil)
	_ = set.Set("dev", "true")

	err = RunInit(ctx)
	assert.NoError(t, err)

	content, _ := os.ReadFile(".env")
	sContent := string(content)
	// Dev mode: all secure cookie flags must be false
	assert.Contains(t, sContent, "AUTENTICO_CSRF_SECURE_COOKIE=false")
	assert.Contains(t, sContent, "AUTENTICO_REFRESH_TOKEN_COOKIE_ONLY=false")
	assert.Contains(t, sContent, "AUTENTICO_IDP_SESSION_SECURE=false")
	// Secrets must still be generated
	assert.Contains(t, sContent, "AUTENTICO_PRIVATE_KEY=")
	assert.NotContains(t, sContent, "AUTENTICO_CSRF_SECURE_COOKIE=true")
}

func TestRunInit_InvalidURL(t *testing.T) {
	app := &cli.App{Name: "test"}
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.String("url", "invalid-url-no-scheme", "")
	ctx := cli.NewContext(app, set, nil)

	err := RunInit(ctx)
	assert.Error(t, err)
}

func TestRunInit_DefaultURL(t *testing.T) {
	tmpDir, _ := os.MkdirTemp("", "autentico-cli-default-test")
	defer func() { _ = os.RemoveAll(tmpDir) }()
	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	defer func() { _ = os.Chdir(origDir) }()

	app := &cli.App{Name: "test"}
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.String("output", ".", "")
	ctx := cli.NewContext(app, set, nil)

	err := RunInit(ctx)
	assert.NoError(t, err)

	content, _ := os.ReadFile(".env")
	assert.Contains(t, string(content), "AUTENTICO_APP_URL=http://localhost:9999")
}

func TestRandomHex(t *testing.T) {
	h1, err := randomHex(16)
	assert.NoError(t, err)
	assert.Len(t, h1, 32) // 16 bytes = 32 hex chars

	h2, _ := randomHex(16)
	assert.NotEqual(t, h1, h2)
}

func TestRunInit_URLParsingError(t *testing.T) {
	// Use a temporary directory
	tmpDir, _ := os.MkdirTemp("", "autentico-cli-parsing-test")
	defer func() { _ = os.RemoveAll(tmpDir) }()
	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	defer func() { _ = os.Chdir(origDir) }()

	// Invalid URL (unparseable)
	app := &cli.App{Name: "test"}
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.String("url", "http://[::1]:80:80", "") // Invalid port
	ctx := cli.NewContext(app, set, nil)

	err := RunInit(ctx)
	assert.Error(t, err)

	// Missing scheme/host
	_ = set.Set("url", "just-a-string")
	err = RunInit(ctx)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "must include scheme and host")
}

func TestRunInit_EnvDirectoryError(t *testing.T) {
	// Create a temporary directory for the test
	tmpDir, _ := os.MkdirTemp("", "autentico-cli-write-test")
	defer func() { _ = os.RemoveAll(tmpDir) }()

	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	defer func() { _ = os.Chdir(origDir) }()

	// Create .env as a directory so WriteFile fails
	_ = os.Mkdir(".env", 0755)

	app := &cli.App{Name: "test"}
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.String("url", "http://test.com", "")
	ctx := cli.NewContext(app, set, nil)

	err := RunInit(ctx)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "regular .env file")
}
