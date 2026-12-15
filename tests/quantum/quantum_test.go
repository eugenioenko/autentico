// Package quantum exercises new installations through the compiled CLI and HTTP only.
package quantum

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha3"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "quantum-cli-")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "autentico")
	cmd := exec.Command("go", "build", "-o", binary, "../..")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n%s", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
func cliEnv() []string {
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "AUTENTICO_") {
			env = append(env, v)
		}
	}
	return append(env, "AUTENTICO_RATE_LIMIT_RPS=0", "AUTENTICO_RATE_LIMIT_RPM=0", "AUTENTICO_ANTI_TIMING_MIN_MS=0", "AUTENTICO_ANTI_TIMING_MAX_MS=0")
}
func run(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	return runWithEnv(t, dir, nil, args...)
}
func runWithEnv(t *testing.T, dir string, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	cmd.Env = append(cliEnv(), extraEnv...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, ctx.Err(), string(out))
	return string(out), err
}
func readEnv(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ".env"))
	require.NoError(t, err)
	return string(b)
}
func envValue(content, name string) string {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, name+"=") {
			return strings.TrimPrefix(line, name+"=")
		}
	}
	return ""
}
func TestInitAlgorithms(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256", "es384", "ML-DSA-65", "ml-dsa-65"} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"init", "--dev"}
			if alg != "RS256" {
				args = append(args, "--signing-algorithm", alg)
			}
			out, err := run(t, dir, args...)
			require.NoError(t, err, out)
			before := readEnv(t, dir)
			require.Equal(t, strings.ToUpper(alg), envValue(before, "AUTENTICO_JWT_SIGNING_ALG"))
			raw, err := base64.StdEncoding.DecodeString(envValue(before, "AUTENTICO_PRIVATE_KEY"))
			require.NoError(t, err)
			block, _ := pem.Decode(raw)
			require.NotNil(t, block)
			switch strings.ToUpper(alg) {
			case "RS256":
				require.Equal(t, "RSA PRIVATE KEY", block.Type)
			case "ES256", "ES384":
				require.Equal(t, "EC PRIVATE KEY", block.Type)
			default:
				require.Equal(t, "ML-DSA-65 SEED", block.Type)
				require.Len(t, block.Bytes, 32)
			}
			out, err = run(t, dir, "init", "--signing-algorithm", alg)
			require.Error(t, err, out)
			require.Contains(t, out, "already exists")
			require.Equal(t, before, readEnv(t, dir))
			out, err = run(t, dir, "init")
			require.NoError(t, err, out)
			require.Equal(t, before, readEnv(t, dir))
			// Flipping only the algorithm must fail before creating a database.
			other := "RS256"
			if alg == "RS256" {
				other = "ML-DSA-65"
			}
			changed := strings.Replace(before, "AUTENTICO_JWT_SIGNING_ALG="+strings.ToUpper(alg), "AUTENTICO_JWT_SIGNING_ALG="+other, 1)
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".env"), []byte(changed), 0600))
			out, err = run(t, dir, "start")
			require.Error(t, err, out)
			require.Contains(t, out, "signing key uses "+strings.ToUpper(alg)+", but AUTENTICO_JWT_SIGNING_ALG="+other+"; set AUTENTICO_JWT_SIGNING_ALG="+strings.ToUpper(alg))
			_, err = os.Stat(filepath.Join(dir, "autentico.db"))
			require.True(t, os.IsNotExist(err))
		})
	}
	for _, invalid := range []string{"ES512", "", "ML-DSA-87", "none"} {
		dir := t.TempDir()
		out, err := run(t, dir, "init", "--signing-algorithm", invalid)
		require.Error(t, err, out)
		_, err = os.Stat(filepath.Join(dir, ".env"))
		require.True(t, os.IsNotExist(err))
	}
	dir := t.TempDir()
	out, err := run(t, dir, "start", "--auto-setup", "--signing-algorithm", "")
	require.Error(t, err, out)
	_, err = os.Stat(filepath.Join(dir, ".env"))
	require.True(t, os.IsNotExist(err))
}

func TestStartupRequiresSigningKey(t *testing.T) {
	// RFC 5915 §3: a SEC 1 key with a named curve Go cannot parse (secp256k1).
	scalar := make([]byte, 32)
	scalar[31] = 1
	der, err := asn1.Marshal(struct {
		Version    int
		PrivateKey []byte
		Curve      asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	}{1, scalar, asn1.ObjectIdentifier{1, 3, 132, 0, 10}})
	require.NoError(t, err)
	unsupported := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))

	for _, tc := range []struct{ name, alg, value string }{
		{"missing", "RS256", ""},
		{"undecodable", "ML-DSA-65", "invalid-base64!"},
		{"unsupported curve", "ES256", unsupported},
		{"unsupported curve with default algorithm", "RS256", unsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			out, err := run(t, dir, "init", "--dev", "--signing-algorithm", tc.alg)
			require.NoError(t, err, out)
			before := readEnv(t, dir)
			line := "AUTENTICO_PRIVATE_KEY=" + envValue(before, "AUTENTICO_PRIVATE_KEY") + "\n"
			replacement := ""
			if tc.value != "" {
				replacement = "AUTENTICO_PRIVATE_KEY=" + tc.value + "\n"
			}
			changed := strings.Replace(before, line, replacement, 1)
			require.True(t, before != changed, "expected to replace the signing key")
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".env"), []byte(changed), 0600))
			for _, args := range [][]string{{"start"}, {"start", "--auto-setup"}} {
				out, err = run(t, dir, args...)
				require.Error(t, err, out)
				require.Contains(t, out, "AUTENTICO_PRIVATE_KEY")
				require.NoFileExists(t, filepath.Join(dir, "autentico.db"))
				require.True(t, changed == readEnv(t, dir), "startup changed the configuration")
			}
		})
	}
}

func start(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return startWithEnv(t, dir, nil, args...)
}
func startWithEnv(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	base := fmt.Sprintf("http://localhost:%d", port)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary, append([]string{"start"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(cliEnv(), fmt.Sprintf("AUTENTICO_LISTEN_PORT=%d", port), "AUTENTICO_APP_URL="+base)
	cmd.Env = append(cmd.Env, extraEnv...)
	logFile, err := os.Create(filepath.Join(dir, "server.log"))
	require.NoError(t, err)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { cancel(); _ = cmd.Wait(); _ = logFile.Close() })
	client := &http.Client{Timeout: time.Second}
	require.Eventually(t, func() bool {
		r, e := client.Get(base + "/healthz")
		if e != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == 200
	}, 15*time.Second, 50*time.Millisecond)
	return base
}

func TestAutoSetupPersistsSigningKey(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256", "ES384", "ML-DSA-65"} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			var firstJWKS []byte
			t.Run("fresh", func(t *testing.T) {
				base := start(t, dir, "--auto-setup", "--dev", "--signing-algorithm", alg)
				firstJWKS = readJWKS(t, base)
				require.Contains(t, string(firstJWKS), alg)
			})
			if firstJWKS == nil {
				return // The fresh setup subtest was filtered out or failed.
			}
			before := readEnv(t, dir)
			require.NotEmpty(t, envValue(before, "AUTENTICO_PRIVATE_KEY"))
			base := start(t, dir)
			require.JSONEq(t, string(firstJWKS), string(readJWKS(t, base)))
			require.True(t, before == readEnv(t, dir), "startup changed the configuration")
		})
	}
}

func readJWKS(t *testing.T, base string) []byte {
	t.Helper()
	resp, err := http.Get(base + "/oauth2/.well-known/jwks.json")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return body
}

func TestAutoSetupQuantum(t *testing.T) {
	for _, tc := range []struct{ name, env, flag string }{
		{"flag", "", "ml-dsa-65"},
		{"environment", "ML-DSA-65", ""},
		{"matching environment and normalized flag", "ML-DSA-65", "ml-dsa-65"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"--auto-setup", "--dev"}
			if tc.flag != "" {
				args = append(args, "--signing-algorithm", tc.flag)
			}
			var env []string
			if tc.env != "" {
				env = append(env, "AUTENTICO_JWT_SIGNING_ALG="+tc.env)
			}
			base := startWithEnv(t, dir, env, args...)
			require.Equal(t, "ML-DSA-65", envValue(readEnv(t, dir), "AUTENTICO_JWT_SIGNING_ALG"))
			r, err := http.Get(base + "/.well-known/openid-configuration")
			require.NoError(t, err)
			defer func() { _ = r.Body.Close() }()
			var discovery map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&discovery))
			require.Equal(t, []any{"ML-DSA-65"}, discovery["id_token_signing_alg_values_supported"])
		})
	}
}

func TestAutoSetupRejectsSigningConflict(t *testing.T) {
	for _, tc := range []struct{ env, flag string }{
		{"RS256", "ML-DSA-65"},
		{"ML-DSA-65", "RS256"},
	} {
		for _, envFile := range []string{".env", "custom.env"} {
			t.Run(tc.flag+"/"+envFile, func(t *testing.T) {
				dir := t.TempDir()
				args := []string{"start", "--auto-setup", "--dev", "--signing-algorithm", tc.flag}
				if envFile != ".env" {
					args = append(args, "--env-file", envFile)
				}
				out, err := runWithEnv(t, dir, []string{"AUTENTICO_JWT_SIGNING_ALG=" + tc.env}, args...)
				require.Error(t, err, out)
				require.Contains(t, out, "conflicts")
				require.Contains(t, out, "unset the environment variable or make it match the flag")
				require.NoFileExists(t, filepath.Join(dir, envFile))
				require.NoFileExists(t, filepath.Join(dir, "autentico.db"))
			})
		}
	}
}

type tokens struct {
	Access  string `json:"access_token"`
	ID      string `json:"id_token"`
	Refresh string `json:"refresh_token"`
}

func TestQuantumInstallationFlow(t *testing.T) {
	dir := t.TempDir()
	out, err := run(t, dir, "init", "--dev", "--signing-algorithm", "ML-DSA-65")
	require.NoError(t, err, out)
	out, err = run(t, dir, "onboard", "--username", "admin", "--password", "quantum-password-123", "--email", "admin@test.com", "--enable-admin-password-grant")
	require.NoError(t, err, out)
	base := start(t, dir)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request := func(method, path, body, bearer, basic string) (int, http.Header, []byte) {
		req, e := http.NewRequest(method, base+path, strings.NewReader(body))
		require.NoError(t, e)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Referer", base+"/oauth2/authorize")
		req.Header.Set("Origin", base)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if basic != "" {
			req.SetBasicAuth("quantum-client", basic)
		}
		resp, e := client.Do(req)
		require.NoError(t, e)
		defer func() { _ = resp.Body.Close() }()
		data, e := io.ReadAll(resp.Body)
		require.NoError(t, e)
		return resp.StatusCode, resp.Header, data
	}
	status, _, body := request("POST", "/oauth2/token", url.Values{"grant_type": {"password"}, "client_id": {"autentico-admin"}, "username": {"admin"}, "password": {"quantum-password-123"}, "scope": {"openid profile email"}}.Encode(), "", "")
	require.Equal(t, 200, status, string(body))
	var admin tokens
	require.NoError(t, json.Unmarshal(body, &admin))
	// Register the relying party through the public admin API, without database fixtures.
	payload := `{"client_id":"quantum-client","client_name":"Quantum test","client_secret":"quantum-secret","client_type":"confidential","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["http://localhost:3000/callback"],"post_logout_redirect_uris":["http://localhost:3000/logout"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scopes":"openid profile email offline_access","require_consent":false}`
	req, err := http.NewRequest("POST", base+"/admin/api/clients", strings.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+admin.Access)
	resp, err := client.Do(req)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Contains(t, []int{200, 201}, resp.StatusCode, string(body))
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	params := url.Values{"response_type": {"code"}, "client_id": {"quantum-client"}, "redirect_uri": {"http://localhost:3000/callback"}, "scope": {"openid profile email offline_access"}, "state": {"quantum-state"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}
	status, _, body = request("GET", "/oauth2/authorize?"+params.Encode(), "", "", "")
	require.Equal(t, 200, status, string(body))
	for _, name := range []string{"gorilla.csrf.Token", "authorize_sig", "prompt", "max_age"} {
		re := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `"[^>]*value="([^"]*)"`)
		match := re.FindSubmatch(body)
		if len(match) > 1 {
			params.Set(name, html.UnescapeString(string(match[1])))
		}
	}
	params.Set("username", "admin")
	params.Set("password", "quantum-password-123")
	status, headers, body := request("POST", "/oauth2/login", params.Encode(), "", "")
	require.Equal(t, 302, status, string(body))
	callback, err := url.Parse(headers.Get("Location"))
	require.NoError(t, err)
	code := callback.Query().Get("code")
	require.NotEmpty(t, code, headers.Get("Location"))
	require.Equal(t, "quantum-state", callback.Query().Get("state"))
	status, _, body = request("POST", "/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://localhost:3000/callback"}, "code_verifier": {verifier}}.Encode(), "", "quantum-secret")
	require.Equal(t, 200, status, string(body))
	var pair tokens
	require.NoError(t, json.Unmarshal(body, &pair))
	require.NotEmpty(t, pair.ID)
	require.NotEmpty(t, pair.Refresh)
	status, _, body = request("GET", "/oauth2/.well-known/jwks.json", "", "", "")
	require.Equal(t, 200, status)
	var jwks struct {
		Keys []map[string]string `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(body, &jwks))
	require.Len(t, jwks.Keys, 1)
	jwk := jwks.Keys[0]
	require.Equal(t, "AKP", jwk["kty"])
	require.Equal(t, "ML-DSA-65", jwk["alg"])
	require.NotContains(t, jwk, "n")
	require.NotContains(t, jwk, "e")
	require.NotContains(t, jwk, "priv")
	publicBytes, err := base64.RawURLEncoding.DecodeString(jwk["pub"])
	require.NoError(t, err)
	require.Len(t, publicBytes, 1952)
	var public mldsa65.PublicKey
	require.NoError(t, public.UnmarshalBinary(publicBytes))
	verify := func(raw string) {
		parts := strings.Split(raw, ".")
		require.Len(t, parts, 3)
		signature, e := base64.RawURLEncoding.DecodeString(parts[2])
		require.NoError(t, e)
		require.True(t, mldsa65.Verify(&public, []byte(parts[0]+"."+parts[1]), nil, signature))
		header, e := base64.RawURLEncoding.DecodeString(parts[0])
		require.NoError(t, e)
		var h map[string]string
		require.NoError(t, json.Unmarshal(header, &h))
		require.Equal(t, "ML-DSA-65", h["alg"])
		require.Equal(t, jwk["kid"], h["kid"])
	}
	verify(pair.Access)
	verify(pair.ID)
	idPayload, err := base64.RawURLEncoding.DecodeString(strings.Split(pair.ID, ".")[1])
	require.NoError(t, err)
	var issuedIDClaims map[string]any
	require.NoError(t, json.Unmarshal(idPayload, &issuedIDClaims))
	digest := sha3.SumSHAKE256([]byte(pair.Access), 64)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:32]), issuedIDClaims["at_hash"])
	require.Less(t, len(pair.Access), 6*1024)
	check := func(access string) {
		status, _, body = request("GET", "/oauth2/userinfo", "", access, "")
		require.Equal(t, 200, status, string(body))
		status, _, body = request("POST", "/oauth2/introspect", url.Values{"token": {access}}.Encode(), "", "quantum-secret")
		require.Equal(t, 200, status, string(body))
		var active map[string]any
		require.NoError(t, json.Unmarshal(body, &active))
		require.Equal(t, true, active["active"])
	}
	check(pair.Access)
	// Algorithm confusion and signatures from another key must fail at bearer verification.
	parts := strings.Split(pair.Access, ".")
	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims jwt.MapClaims
	require.NoError(t, json.Unmarshal(claimBytes, &claims))
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaToken, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(rsaKey)
	require.NoError(t, err)
	hsToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(publicBytes)
	require.NoError(t, err)
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	seed := [32]byte{}
	_, other := mldsa65.NewKeyFromSeed(&seed)
	sig := make([]byte, mldsa65.SignatureSize)
	require.NoError(t, mldsa65.SignTo(other, []byte(parts[0]+"."+parts[1]), nil, true, sig))
	forged := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
	for _, bad := range []string{rsaToken, hsToken, none, forged, parts[0] + "." + parts[1] + "." + strings.Split(rsaToken, ".")[2]} {
		status, _, _ = request("GET", "/oauth2/userinfo", "", bad, "")
		require.Equal(t, 401, status)
	}
	hint := pair.ID
	// RP-Initiated Logout §2: an expired, correctly signed ID-token hint is accepted.
	idParts := strings.Split(hint, ".")
	idClaimsBytes, err := base64.RawURLEncoding.DecodeString(idParts[1])
	require.NoError(t, err)
	var idClaims map[string]any
	require.NoError(t, json.Unmarshal(idClaimsBytes, &idClaims))
	idClaims["exp"] = 1
	idClaimsBytes, err = json.Marshal(idClaims)
	require.NoError(t, err)
	expiredInput := idParts[0] + "." + base64.RawURLEncoding.EncodeToString(idClaimsBytes)
	privatePEM, err := base64.StdEncoding.DecodeString(envValue(readEnv(t, dir), "AUTENTICO_PRIVATE_KEY"))
	require.NoError(t, err)
	block, _ := pem.Decode(privatePEM)
	require.NotNil(t, block)
	require.Len(t, block.Bytes, 32)
	_, installedKey := mldsa65.NewKeyFromSeed((*[32]byte)(block.Bytes))
	expiredSig := make([]byte, mldsa65.SignatureSize)
	require.NoError(t, mldsa65.SignTo(installedKey, []byte(expiredInput), nil, true, expiredSig))
	hint = expiredInput + "." + base64.RawURLEncoding.EncodeToString(expiredSig)
	status, _, body = request("POST", "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {pair.Refresh}}.Encode(), "", "quantum-secret")
	require.Equal(t, 200, status, string(body))
	require.NoError(t, json.Unmarshal(body, &pair))
	verify(pair.Access)
	check(pair.Access)
	status, headers, body = request("GET", "/oauth2/logout?"+url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"http://localhost:3000/logout"}, "state": {"logout-state"}}.Encode(), "", "", "")
	require.Equal(t, 302, status, string(body))
	require.Equal(t, "http://localhost:3000/logout?state=logout-state", headers.Get("Location"))
}

func TestDefaultServerRejectsMLDSA(t *testing.T) {
	dir := t.TempDir()
	out, err := run(t, dir, "init", "--dev")
	require.NoError(t, err, out)
	base := start(t, dir)
	for _, path := range []string{"/.well-known/openid-configuration", "/oauth2/.well-known/jwks.json"} {
		resp, err := http.Get(base + path)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, 200, resp.StatusCode)
		require.Contains(t, string(body), "RS256")
		require.NotContains(t, string(body), "ML-DSA-65")
	}
	seed := [32]byte{}
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-65","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"admin","exp":%d}`, time.Now().Add(time.Hour).Unix())))
	input := header + "." + claims
	sig := make([]byte, mldsa65.SignatureSize)
	require.NoError(t, mldsa65.SignTo(sk, []byte(input), nil, true, sig))
	req, err := http.NewRequest("GET", base+"/oauth2/userinfo", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+input+"."+base64.RawURLEncoding.EncodeToString(sig))
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, 401, resp.StatusCode)
}
