package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/joho/godotenv"
)

const (
	AdminClientID   = "autentico-admin"
	AccountClientID = "autentico-account"
)

// Supported installation JWT signing algorithms.
const (
	SigningAlgRS256   = "RS256"
	SigningAlgES256   = "ES256"
	SigningAlgES384   = "ES384"
	SigningAlgMLDSA65 = "ML-DSA-65"
)

// IsSigningAlgorithm checks the installation allowlist (RFC 8725 §3.1).
func IsSigningAlgorithm(alg string) bool {
	return alg == SigningAlgRS256 || alg == SigningAlgES256 || alg == SigningAlgES384 || alg == SigningAlgMLDSA65
}

// Supported credential hashing algorithms for new passwords and client secrets.
const (
	CredentialHashBcrypt   = "bcrypt"
	CredentialHashArgon2id = "argon2id"
)

// LDAPConfig is immutable for the lifetime of the listeners (rfc/ldap.md §1).
type LDAPConfig struct {
	Enabled                          bool
	ListenAddr, LDAPSListenAddr      string
	TLSPrivateKey, TLSCertificate    string
	BaseDN, BindDN, BindPasswordHash string
	AllowedGroups                    string
}

// BootstrapConfig holds immutable infrastructure settings loaded from environment
// variables at startup. AppDomain, AppHost, AppPort, and AppAuthIssuer are derived
// from AppURL and AppOAuthPath — they are not read from env vars directly.
type BootstrapConfig struct {
	LDAP              LDAPConfig
	JwtSigningAlg     string
	CredentialHashAlg string // AUTENTICO_CREDENTIAL_HASH_ALG; verification always supports both formats.
	DbFilePath        string
	AppURL            string // AUTENTICO_APP_URL
	AppOAuthPath      string // AUTENTICO_APP_OAUTH_PATH
	// Derived from AppURL — not set by env vars
	AppDomain     string
	AppHost       string
	AppPort       string
	AppAuthIssuer string
	// AUTENTICO_LISTEN_PORT overrides the port the server binds to,
	// while AppURL (and AppAuthIssuer) remain unchanged. Useful when
	// a reverse proxy handles TLS and the public URL differs from the
	// local listen port.
	AppListenPort string
	// Secrets and cookies
	AuthAccessTokenSecret             string
	AuthRefreshTokenSecret            string
	AuthCSRFProtectionSecretKey       string
	AuthCSRFSecureCookie              bool
	AuthCSRFCookieName                string
	AuthTrustedDeviceCookieName       string
	AuthFederationCookieName          string
	AuthSignupInviteCookieName        string
	AuthPasskeyRegistrationCookieName string
	AuthForwardAuthCookiePrefix       string
	AuthJwkCertKeyID                  string
	AuthRefreshTokenCookieName        string
	AuthRefreshTokenCookieOnly        bool
	AuthIdpSessionCookieName          string
	AuthIdpSessionSecureCookie        bool
	// Required signing key (base64-encoded PEM) for server startup.
	PrivateKeyBase64 string
	// Persistent base64 AES-256 key for TOTP seed encryption; never generated at startup.
	TotpEncryptionKey string
	// Rate limiting (per-IP, applied to auth endpoints). RPS <= 0 disables.
	TrustedProxies    []netip.Prefix // AUTENTICO_TRUSTED_PROXIES; empty trusts no forwarding headers
	RateLimitRPS      float64
	RateLimitBurst    int
	RateLimitRPM      float64
	RateLimitRPMBurst int
	// Anti-timing delay (ms) added to auth responses to prevent user enumeration.
	// Both set to 0 disables the delay.
	AntiTimingMinMs int
	AntiTimingMaxMs int
	// DbReadPoolSize sets the number of SQLite read connections.
	// 0 means auto: min(available CPUs, 4).
	DbReadPoolSize int
}

// FooterLink is a single admin-configured link shown in the login/signup footer.
type FooterLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// ThemeConfig holds theme-related display settings.
type ThemeConfig struct {
	CssFile         string `json:"themeCssFile"`
	CssInline       string `json:"themeCssInline"`
	LogoUrl         string `json:"themeLogoUrl"`
	LogoOrigin      string `json:"-"`
	Title           string `json:"themeTitle"`
	BrandColor      string `json:"themeBrandColor"`
	Tagline         string `json:"themeTagline"`
	EmailFooterText string `json:"themeEmailFooterText"`
}

// Config holds soft settings loaded from the settings DB table. These can be
// updated at runtime via the admin-ui without restarting the server.
type Config struct {
	AuthAccessTokenExpiration          time.Duration
	AuthAccessTokenExpirationStr       string
	AuthRefreshTokenExpiration         time.Duration
	AuthRefreshTokenExpirationStr      string
	AuthAuthorizationCodeExpiration    time.Duration
	AuthAuthorizationCodeExpirationStr string
	AuthAccessTokenAudience            []string
	AuthAllowSelfSignup                bool
	AuthSsoEnabled                     bool
	AuthSsoSessionIdleTimeout          time.Duration
	AuthSsoSessionIdleTimeoutStr       string
	AuthSsoSessionMaxAge               time.Duration
	AuthSsoSessionMaxAgeStr            string
	AuthAccountLockoutMaxAttempts      int
	AuthAccountLockoutDuration         time.Duration
	AuthAccountLockoutDurationStr      string
	AuthMode                           string
	PasskeyRPName                      string
	PasskeyLoginMode                   string
	TrustDeviceEnabled                 bool
	TrustDeviceExpiration              time.Duration
	TrustDeviceExpirationStr           string
	CleanupInterval                    time.Duration
	CleanupIntervalStr                 string
	CleanupRetention                   time.Duration
	CleanupRetentionStr                string
	AccountAllowHTTPSImages            bool
	AuthPKCEEnforceSHA256              bool
	RequireMfa                         bool
	MfaMethod                          string
	RequireEmailVerification           bool
	EmailVerificationExpiration        time.Duration
	EmailVerificationExpirationStr     string
	PasswordResetExpiration            time.Duration
	PasswordResetExpirationStr         string
	MagicLinkEnabled                   bool
	MagicLinkExpiration                time.Duration
	MagicLinkExpirationStr             string
	AuditLogRetention                  time.Duration
	AuditLogRetentionStr               string
	SmtpHost                           string
	SmtpPort                           string
	SmtpUsername                       string
	SmtpPassword                       string
	SmtpFrom                           string
	ValidationMinUsernameLength        int
	ValidationMaxUsernameLength        int
	ValidationMinPasswordLength        int
	ValidationMaxPasswordLength        int
	Theme                              ThemeConfig
	ThemeCssResolved                   string
	FooterLinks                        []FooterLink
	// When true, users can delete their own account immediately without admin approval.
	AllowSelfServiceDeletion bool
	// When false (default), users cannot change their own username via the account portal.
	AllowUsernameChange bool
	// When false (default), users cannot change their own email via the account portal.
	AllowEmailChange bool
	// Device Authorization Grant (RFC 8628)
	DeviceCodeExpiration      time.Duration
	DeviceCodeExpirationStr   string
	DeviceCodePollingInterval int
	// CORS: parsed from the "cors_allowed_origins" runtime setting.
	CORSAllowedOrigins []string
	CORSAllowAll       bool
	// When false (default), optional profile fields are hidden on the signup form
	// to keep it minimal. Required fields are always shown regardless.
	SignupShowOptionalFields bool
	// Copy given_name and family_name from the IdP only when federation creates a user.
	FederationCopyNameClaims bool
	// Emit inherited group claims under local names as merged arrays instead of group.claim strings.
	MergeGroupClaims bool
	// Link shown on the signed-out page when no client home URL is known.
	// Empty values fall back to /account/ and "Go to your profile".
	LogoutAllSessions  bool
	LogoutSuccessURL   string
	LogoutSuccessLabel string
	// Profile field visibility: "hidden" | "optional" | "required"
	// ProfileFieldEmail also accepts "is_username" (username field doubles as email)
	ProfileFieldEmail      string
	ProfileFieldGivenName  string
	ProfileFieldFamilyName string
	ProfileFieldMiddleName string
	ProfileFieldNickname   string
	ProfileFieldPhone      string
	ProfileFieldPicture    string
	ProfileFieldWebsite    string
	ProfileFieldGender     string
	ProfileFieldBirthdate  string
	ProfileFieldProfileURL string
	ProfileFieldLocale     string
	ProfileFieldAddress    string
}

var defaultConfig = Config{
	AuthAccessTokenExpiration:          15 * time.Minute,
	AuthAccessTokenExpirationStr:       "15m",
	AuthRefreshTokenExpiration:         30 * 24 * time.Hour,
	AuthRefreshTokenExpirationStr:      "720h",
	AuthAuthorizationCodeExpiration:    10 * time.Minute,
	AuthAuthorizationCodeExpirationStr: "10m",
	AuthAccessTokenAudience:            []string{},
	AuthAllowSelfSignup:                false,
	AuthSsoEnabled:                     true,
	AuthSsoSessionIdleTimeout:          4 * time.Hour,
	AuthSsoSessionIdleTimeoutStr:       "4h",
	AuthSsoSessionMaxAge:               30 * 24 * time.Hour,
	AuthSsoSessionMaxAgeStr:            "720h",
	AuthAccountLockoutMaxAttempts:      5,
	AuthAccountLockoutDuration:         15 * time.Minute,
	AuthAccountLockoutDurationStr:      "15m",
	AuthMode:                           "password",
	PasskeyRPName:                      "Autentico",
	PasskeyLoginMode:                   "username_first",
	TrustDeviceEnabled:                 false,
	TrustDeviceExpiration:              30 * 24 * time.Hour,
	TrustDeviceExpirationStr:           "720h",
	CleanupInterval:                    6 * time.Hour,
	CleanupIntervalStr:                 "6h",
	CleanupRetention:                   24 * time.Hour,
	CleanupRetentionStr:                "24h",
	AuthPKCEEnforceSHA256:              true,
	RequireMfa:                         false,
	MfaMethod:                          "totp",
	RequireEmailVerification:           false,
	EmailVerificationExpiration:        24 * time.Hour,
	EmailVerificationExpirationStr:     "24h",
	PasswordResetExpiration:            1 * time.Hour,
	PasswordResetExpirationStr:         "1h",
	MagicLinkEnabled:                   false,
	MagicLinkExpiration:                15 * time.Minute,
	MagicLinkExpirationStr:             "15m",
	SmtpPort:                           "587",
	ValidationMinUsernameLength:        4,
	ValidationMaxUsernameLength:        64,
	ValidationMinPasswordLength:        6,
	ValidationMaxPasswordLength:        64,
	DeviceCodeExpiration:               10 * time.Minute,
	DeviceCodeExpirationStr:            "10m",
	DeviceCodePollingInterval:          5,
	Theme:                              ThemeConfig{Title: "Autentico"},
	AllowSelfServiceDeletion:           false,
	AllowUsernameChange:                false,
	AllowEmailChange:                   false,
	SignupShowOptionalFields:           false,
	FederationCopyNameClaims:           false,
	MergeGroupClaims:                   false,
	ProfileFieldEmail:                  "optional",
	ProfileFieldGivenName:              "optional",
	ProfileFieldFamilyName:             "optional",
	ProfileFieldMiddleName:             "hidden",
	ProfileFieldNickname:               "hidden",
	ProfileFieldPhone:                  "optional",
	ProfileFieldPicture:                "optional",
	ProfileFieldWebsite:                "hidden",
	ProfileFieldGender:                 "hidden",
	ProfileFieldBirthdate:              "hidden",
	ProfileFieldProfileURL:             "hidden",
	ProfileFieldLocale:                 "optional",
	ProfileFieldAddress:                "optional",
}

var (
	Bootstrap = BootstrapConfig{
		DbFilePath:                        "./autentico.db",
		AppURL:                            "http://localhost:9999",
		AppOAuthPath:                      "/oauth2",
		AppDomain:                         "localhost",
		AppHost:                           "localhost:9999",
		AppPort:                           "9999",
		AppAuthIssuer:                     "http://localhost:9999/oauth2",
		AuthAccessTokenSecret:             "",
		AuthRefreshTokenSecret:            "",
		AuthCSRFProtectionSecretKey:       "",
		AuthCSRFSecureCookie:              false,
		AuthCSRFCookieName:                "_gorilla_csrf",
		AuthTrustedDeviceCookieName:       "autentico_trusted_device",
		AuthFederationCookieName:          "autentico_federation",
		AuthSignupInviteCookieName:        "autentico_signup_invite",
		AuthPasskeyRegistrationCookieName: "autentico_passkey_registration",
		AuthForwardAuthCookiePrefix:       "autentico_fa_",
		AuthJwkCertKeyID:                  "autentico-key-1",
		JwtSigningAlg:                     SigningAlgRS256,
		CredentialHashAlg:                 CredentialHashBcrypt,
		AuthRefreshTokenCookieName:        "autentico_refresh_token",
		AuthRefreshTokenCookieOnly:        false,
		AuthIdpSessionCookieName:          "autentico_idp_session",
		AuthIdpSessionSecureCookie:        false,
		RateLimitRPS:                      5,
		RateLimitBurst:                    10,
		RateLimitRPM:                      20,
		RateLimitRPMBurst:                 20,
	}
	valuesMu sync.RWMutex
	// Values is directly mutable only in single-threaded test setup.
	Values = defaultConfig
)

func GetBootstrap() *BootstrapConfig { return &Bootstrap }

// Get returns a consistent snapshot across settings reloads. Slice contents
// are shared and read-only. Loaders replace them instead of editing in place.
func Get() *Config {
	cfg := snapshot()
	return &cfg
}

func snapshot() Config {
	valuesMu.RLock()
	defer valuesMu.RUnlock()
	return Values
}

// Publish makes a complete policy visible to all readers at once.
func Publish(cfg Config) {
	valuesMu.Lock()
	Values = cfg
	valuesMu.Unlock()
}

// GetOriginal returns the default soft config for test override purposes.
func GetOriginal() Config { return defaultConfig }

// ParseDuration parses a duration string with a fallback value.
func ParseDuration(s string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return fallback
	}
	return d
}

// InitBootstrap loads environment variables (from .env file if present, then
// OS env) and populates Bootstrap. AppDomain, AppHost, AppPort and AppAuthIssuer
// are derived from AppURL — they do not need to be set manually.
// Invalid trusted-proxy CIDRs or new cookie namespaces fail before replacing Bootstrap.
// Explicit env files replace the default .env and must load successfully.
// Existing OS environment variables take precedence over file values.
func InitBootstrap(envFiles ...string) error {
	if len(envFiles) == 0 {
		_ = godotenv.Load() // silent if no .env in CWD
	} else if err := godotenv.Load(envFiles...); err != nil {
		return fmt.Errorf("failed to load env file: %w", err)
	}

	// RFC 8725 §3.1: only explicitly supported signing algorithms are accepted.
	alg, present := os.LookupEnv("AUTENTICO_JWT_SIGNING_ALG")
	if !present {
		alg = SigningAlgRS256
	}
	if !IsSigningAlgorithm(alg) {
		return fmt.Errorf("invalid AUTENTICO_JWT_SIGNING_ALG %q: must be RS256, ES256, ES384 or ML-DSA-65", alg)
	}
	// Credential hashing §1: reject invalid selections before opening the database.
	credentialAlg, present := os.LookupEnv("AUTENTICO_CREDENTIAL_HASH_ALG")
	if !present {
		credentialAlg = CredentialHashBcrypt
	}
	if credentialAlg != CredentialHashBcrypt && credentialAlg != CredentialHashArgon2id {
		return fmt.Errorf("invalid AUTENTICO_CREDENTIAL_HASH_ALG %q: must be bcrypt or argon2id", credentialAlg)
	}
	trustedProxies, err := parseTrustedProxies(getEnv("AUTENTICO_TRUSTED_PROXIES", ""))
	if err != nil {
		return err
	}

	appURL := getEnv("AUTENTICO_APP_URL", "http://localhost:9999")
	oauthPath := getEnv("AUTENTICO_APP_OAUTH_PATH", "/oauth2")

	// Derive domain/host/port from the URL
	domain := "localhost"
	host := "localhost:9999"
	port := "9999"
	if u, err := url.Parse(appURL); err == nil {
		domain = u.Hostname()
		host = u.Host
		port = u.Port()
		if port == "" {
			// Standard ports (80/443) don't appear in u.Host
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
	}

	// RFC 4513 §5.1.3: LDAP credentials and listeners are bootstrap-only.
	ldapEnabled, err := strconv.ParseBool(getEnv("AUTENTICO_LDAP_ENABLED", "false"))
	if err != nil {
		return fmt.Errorf("invalid AUTENTICO_LDAP_ENABLED: expected a boolean")
	}
	next := BootstrapConfig{
		LDAP: LDAPConfig{
			Enabled:          ldapEnabled,
			ListenAddr:       getEnv("AUTENTICO_LDAP_LISTEN_ADDR", ":389"),
			LDAPSListenAddr:  getEnv("AUTENTICO_LDAPS_LISTEN_ADDR", ":636"),
			TLSPrivateKey:    getEnv("AUTENTICO_LDAP_TLS_PRIVATE_KEY", ""),
			TLSCertificate:   getEnv("AUTENTICO_LDAP_TLS_CERTIFICATE", ""),
			BaseDN:           getEnv("AUTENTICO_LDAP_BASE_DN", "dc=autentico,dc=local"),
			BindDN:           getEnv("AUTENTICO_LDAP_BIND_DN", ""),
			BindPasswordHash: getEnv("AUTENTICO_LDAP_BIND_PASSWORD_HASH", ""),
			AllowedGroups:    getEnv("AUTENTICO_LDAP_ALLOWED_GROUPS", ""),
		},
		DbFilePath:                        getEnv("AUTENTICO_DB_FILE_PATH", "./autentico.db"),
		AppURL:                            appURL,
		AppOAuthPath:                      oauthPath,
		AppDomain:                         domain,
		AppHost:                           host,
		AppPort:                           port,
		AppListenPort:                     getEnv("AUTENTICO_LISTEN_PORT", port),
		AppAuthIssuer:                     appURL + oauthPath,
		AuthAccessTokenSecret:             getEnv("AUTENTICO_ACCESS_TOKEN_SECRET", ""),
		AuthRefreshTokenSecret:            getEnv("AUTENTICO_REFRESH_TOKEN_SECRET", ""),
		AuthCSRFProtectionSecretKey:       getEnv("AUTENTICO_CSRF_SECRET_KEY", ""),
		AuthCSRFSecureCookie:              getEnvBool("AUTENTICO_CSRF_SECURE_COOKIE", true),
		AuthCSRFCookieName:                getEnv("AUTENTICO_CSRF_COOKIE_NAME", "_gorilla_csrf"),
		AuthTrustedDeviceCookieName:       getEnv("AUTENTICO_TRUSTED_DEVICE_COOKIE_NAME", "autentico_trusted_device"),
		AuthFederationCookieName:          getEnv("AUTENTICO_FEDERATION_COOKIE_NAME", "autentico_federation"),
		AuthSignupInviteCookieName:        getEnv("AUTENTICO_SIGNUP_INVITE_COOKIE_NAME", "autentico_signup_invite"),
		AuthPasskeyRegistrationCookieName: getEnv("AUTENTICO_PASSKEY_REGISTRATION_COOKIE_NAME", "autentico_passkey_registration"),
		AuthForwardAuthCookiePrefix:       getEnv("AUTENTICO_FORWARD_AUTH_COOKIE_PREFIX", "autentico_fa_"),
		JwtSigningAlg:                     alg,
		CredentialHashAlg:                 credentialAlg,
		PrivateKeyBase64:                  getEnv("AUTENTICO_PRIVATE_KEY", ""),
		TotpEncryptionKey:                 getEnv("AUTENTICO_TOTP_ENCRYPTION_KEY", ""),
		AuthJwkCertKeyID:                  getEnv("AUTENTICO_JWK_CERT_KEY_ID", "autentico-key-1"),
		AuthRefreshTokenCookieName:        getEnv("AUTENTICO_REFRESH_TOKEN_COOKIE_NAME", "autentico_refresh_token"),
		AuthRefreshTokenCookieOnly:        getEnvBool("AUTENTICO_REFRESH_TOKEN_COOKIE_ONLY", false),
		AuthIdpSessionCookieName:          getEnv("AUTENTICO_IDP_SESSION_COOKIE_NAME", "autentico_idp_session"),
		AuthIdpSessionSecureCookie:        getEnvBool("AUTENTICO_IDP_SESSION_SECURE", true),
		TrustedProxies:                    trustedProxies,
		RateLimitRPS:                      getEnvFloat("AUTENTICO_RATE_LIMIT_RPS", 5),
		RateLimitBurst:                    getEnvInt("AUTENTICO_RATE_LIMIT_BURST", 10),
		RateLimitRPM:                      getEnvFloat("AUTENTICO_RATE_LIMIT_RPM", 20),
		RateLimitRPMBurst:                 getEnvInt("AUTENTICO_RATE_LIMIT_RPM_BURST", 20),
		AntiTimingMinMs:                   getEnvInt("AUTENTICO_ANTI_TIMING_MIN_MS", 50),
		AntiTimingMaxMs:                   getEnvInt("AUTENTICO_ANTI_TIMING_MAX_MS", 150),
		DbReadPoolSize:                    getEnvInt("AUTENTICO_DB_READ_POOL_SIZE", 0),
	}
	if err := next.validateCookieNames(); err != nil {
		return err
	}
	Bootstrap = next
	return nil
}

// GetForClient returns a copy of the current soft Config with any non-nil
// per-client overrides applied. Pass the overrides as a ClientOverrides struct.
func GetForClient(overrides ClientOverrides) Config {
	cfg := snapshot()
	if overrides.AccessTokenExpiration != nil {
		cfg.AuthAccessTokenExpiration = ParseDuration(*overrides.AccessTokenExpiration, cfg.AuthAccessTokenExpiration)
	}
	if overrides.RefreshTokenExpiration != nil {
		cfg.AuthRefreshTokenExpiration = ParseDuration(*overrides.RefreshTokenExpiration, cfg.AuthRefreshTokenExpiration)
	}
	if overrides.AuthorizationCodeExpiration != nil {
		cfg.AuthAuthorizationCodeExpiration = ParseDuration(*overrides.AuthorizationCodeExpiration, cfg.AuthAuthorizationCodeExpiration)
	}
	if overrides.AllowedAudiences != nil {
		// RFC 9068 §2.2: resolving another client must not overwrite a pending
		// request's audience policy through the shared global slice backing array.
		cfg.AuthAccessTokenAudience = append(append([]string(nil), cfg.AuthAccessTokenAudience...), overrides.AllowedAudiences...)
	}
	if overrides.AllowSelfSignup != nil {
		cfg.AuthAllowSelfSignup = *overrides.AllowSelfSignup
	}
	if overrides.SsoSessionIdleTimeout != nil {
		cfg.AuthSsoSessionIdleTimeout = ParseDuration(*overrides.SsoSessionIdleTimeout, cfg.AuthSsoSessionIdleTimeout)
	}
	if overrides.TrustDeviceEnabled != nil {
		cfg.TrustDeviceEnabled = *overrides.TrustDeviceEnabled
	}
	if overrides.TrustDeviceExpiration != nil {
		cfg.TrustDeviceExpiration = ParseDuration(*overrides.TrustDeviceExpiration, cfg.TrustDeviceExpiration)
	}
	return cfg
}

// ClientOverrides holds nullable per-client config fields. A nil pointer means
// "use the global setting"; a non-nil pointer overrides it.
type ClientOverrides struct {
	AccessTokenExpiration       *string
	RefreshTokenExpiration      *string
	AuthorizationCodeExpiration *string
	AllowedAudiences            []string
	AllowSelfSignup             *bool
	SsoSessionIdleTimeout       *string
	TrustDeviceEnabled          *bool
	TrustDeviceExpiration       *string
}

// getEnv returns the value of the environment variable or the fallback.
func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

// getEnvBool parses a boolean environment variable with a fallback.
func getEnvBool(key string, fallback bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

// getEnvFloat parses a float64 environment variable with a fallback.
func getEnvFloat(key string, fallback float64) float64 {
	v, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return fallback
	}
	return f
}

// getEnvInt parses an int environment variable with a fallback.
func getEnvInt(key string, fallback int) int {
	v, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
