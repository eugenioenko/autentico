package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	validation "github.com/go-ozzo/ozzo-validation"
	"github.com/go-ozzo/ozzo-validation/is"
)

// noHTMLPattern rejects strings containing HTML tag characters as defense-in-depth
// against stored XSS in fields that may be rendered in UI contexts.
var noHTMLPattern = regexp.MustCompile(`^[^<>]*$`)

// Client represents an OAuth2/OIDC client in the database
type Client struct {
	ID                      string    `db:"id"`
	ClientID                string    `db:"client_id"`
	ClientSecret            string    `db:"client_secret"`
	ClientName              string    `db:"client_name"`
	ClientType              string    `db:"client_type"`
	RedirectURIs            string    `db:"redirect_uris"`
	PostLogoutRedirectURIs  string    `db:"post_logout_redirect_uris"`
	GrantTypes              string    `db:"grant_types"`
	ResponseTypes           string    `db:"response_types"`
	Scopes                  string    `db:"scopes"`
	TokenEndpointAuthMethod string    `db:"token_endpoint_auth_method"`
	IsActive                bool      `db:"is_active"`
	CreatedAt               time.Time `db:"created_at"`
	UpdatedAt               time.Time `db:"updated_at"`
	// Per-client overrides — nil means "use global setting"
	AccessTokenExpiration       *string `db:"access_token_expiration"`
	RefreshTokenExpiration      *string `db:"refresh_token_expiration"`
	AuthorizationCodeExpiration *string `db:"authorization_code_expiration"`
	AllowedAudiences            *string `db:"allowed_audiences"` // JSON array
	AllowSelfSignup             *bool   `db:"allow_self_signup"`
	SsoSessionIdleTimeout       *string `db:"sso_session_idle_timeout"`
	TrustDeviceEnabled          *bool   `db:"trust_device_enabled"`
	TrustDeviceExpiration       *string `db:"trust_device_expiration"`
	ConsentRequired             *bool   `db:"consent_required"`
	Description                 string  `db:"description"`
	LogoURI                     string  `db:"logo_uri"`
	ClientURI                   string  `db:"client_uri"`
	ShowInAccount               bool    `db:"show_in_account"`
	RestrictAccess              bool    `db:"restrict_access"`

	// OIDC Back-Channel Logout 1.0 §2.2: empty means back-channel logout is disabled.
	BackchannelLogoutURI             string `db:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired bool   `db:"backchannel_logout_session_required"`
}

// ClientCreateRequest represents the request body for client registration
type ClientCreateRequest struct {
	ClientID                string   `json:"client_id,omitempty"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	ClientType              string   `json:"client_type,omitempty"` // Optional extension: inferred public for auth method none, otherwise confidential.
	Scopes                  string   `json:"scopes,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"` // Public clients use none; confidential clients use client_secret_basic or client_secret_post.
	// Per-client overrides
	AccessTokenExpiration       *string  `json:"access_token_expiration,omitempty"`
	RefreshTokenExpiration      *string  `json:"refresh_token_expiration,omitempty"`
	AuthorizationCodeExpiration *string  `json:"authorization_code_expiration,omitempty"`
	AllowedAudiences            []string `json:"allowed_audiences,omitempty"`
	AllowSelfSignup             *bool    `json:"allow_self_signup,omitempty"`
	SsoSessionIdleTimeout       *string  `json:"sso_session_idle_timeout,omitempty"`
	TrustDeviceEnabled          *bool    `json:"trust_device_enabled,omitempty"`
	TrustDeviceExpiration       *string  `json:"trust_device_expiration,omitempty"`
	ConsentRequired             *bool    `json:"consent_required,omitempty"`
	Description                 string   `json:"description,omitempty"`
	LogoURI                     string   `json:"logo_uri,omitempty"` // Dashboard image. Use a root-relative path, HTTPS URL or loopback HTTP URL. External origins appear in the public Account UI CSP.
	ClientURI                   string   `json:"client_uri,omitempty"`
	ShowInAccount               bool     `json:"show_in_account,omitempty"`
	// Access restriction: only listed users and members of listed groups may sign in.
	RestrictAccess bool     `json:"restrict_access,omitempty"`
	AllowedGroups  []string `json:"allowed_groups,omitempty"`
	AllowedUsers   []string `json:"allowed_users,omitempty"`

	// OIDC Back-Channel Logout 1.0 §2.2: registration metadata.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required,omitempty"`
}

// Optional records whether a JSON field was present. Omitted means unchanged,
// null means clear (inherit the global setting), and a value means set.
type Optional[T any] struct {
	Set   bool
	Value *T
}

// UnmarshalJSON marks the field as present; null leaves Value nil.
func (o *Optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(b) == "null" {
		o.Value = nil
		return nil
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

// ClientUpdateRequest represents the request body for updating a client
type ClientUpdateRequest struct {
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scopes                  string   `json:"scopes,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"` // Public clients use none; confidential clients use client_secret_basic or client_secret_post.
	IsActive                *bool    `json:"is_active,omitempty"`
	// Per-client overrides: omitted leaves the override unchanged; null clears it (inherits global); a value sets it.
	AccessTokenExpiration       Optional[string] `json:"access_token_expiration,omitzero"`
	RefreshTokenExpiration      Optional[string] `json:"refresh_token_expiration,omitzero"`
	AuthorizationCodeExpiration Optional[string] `json:"authorization_code_expiration,omitzero"`
	AllowedAudiences            []string         `json:"allowed_audiences,omitempty"`
	AllowSelfSignup             Optional[bool]   `json:"allow_self_signup,omitzero"`
	SsoSessionIdleTimeout       Optional[string] `json:"sso_session_idle_timeout,omitzero"`
	TrustDeviceEnabled          Optional[bool]   `json:"trust_device_enabled,omitzero"`
	TrustDeviceExpiration       Optional[string] `json:"trust_device_expiration,omitzero"`
	ConsentRequired             *bool            `json:"consent_required,omitempty"`
	Description                 *string          `json:"description,omitempty"`
	LogoURI                     *string          `json:"logo_uri,omitempty"` // Dashboard image. Use a root-relative path, HTTPS URL or loopback HTTP URL. External origins appear in the public Account UI CSP.
	ClientURI                   *string          `json:"client_uri,omitempty"`
	ShowInAccount               *bool            `json:"show_in_account,omitempty"`
	// Access restriction: omitted fields are unchanged; an empty list clears it.
	RestrictAccess *bool     `json:"restrict_access,omitempty"`
	AllowedGroups  *[]string `json:"allowed_groups,omitempty"`
	AllowedUsers   *[]string `json:"allowed_users,omitempty"`

	// OIDC Back-Channel Logout 1.0 §2.2: omitted is unchanged; an empty URI disables it.
	BackchannelLogoutURI             *string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired *bool   `json:"backchannel_logout_session_required,omitempty"`
}

// ClientResponse represents the response for client operations
// ClientResponse is the registration response per RFC 7591 §3.2.1.
// The server MUST return all registered metadata about this client.
type ClientResponse struct {
	// RFC 7591 §3.2.1: client_id is REQUIRED.
	ClientID string `json:"client_id"`
	// RFC 7591 §3.2.1: client_secret is OPTIONAL (issued for confidential clients).
	ClientSecret string `json:"client_secret,omitempty"`
	// RFC 7591 §3.2.1: REQUIRED if client_secret is issued. 0 means no expiration.
	ClientSecretExpiresAt int `json:"client_secret_expires_at"`
	// RFC 7591 §3.2.1: OPTIONAL. Time at which the client_id was issued (Unix timestamp).
	ClientIDIssuedAt int64 `json:"client_id_issued_at"`

	ClientName              string   `json:"client_name"`
	ClientType              string   `json:"client_type"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scopes                  string   `json:"scopes"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Description             string   `json:"description,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	ShowInAccount           bool     `json:"show_in_account"`
	RestrictAccess          bool     `json:"restrict_access"`
	AllowedGroups           []string `json:"allowed_groups"`
	AllowedUsers            []string `json:"allowed_users"`

	// OIDC Back-Channel Logout 1.0 §2.2: registered back-channel logout metadata.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required"`
}

// ClientInfoResponse represents the response for getting client info (without secret)
type ClientInfoResponse struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientType              string   `json:"client_type"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scopes                  string   `json:"scopes"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	IsActive                bool     `json:"is_active"`
	// Per-client overrides
	AccessTokenExpiration       *string  `json:"access_token_expiration,omitempty"`
	RefreshTokenExpiration      *string  `json:"refresh_token_expiration,omitempty"`
	AuthorizationCodeExpiration *string  `json:"authorization_code_expiration,omitempty"`
	AllowedAudiences            []string `json:"allowed_audiences,omitempty"`
	AllowSelfSignup             *bool    `json:"allow_self_signup,omitempty"`
	SsoSessionIdleTimeout       *string  `json:"sso_session_idle_timeout,omitempty"`
	TrustDeviceEnabled          *bool    `json:"trust_device_enabled,omitempty"`
	TrustDeviceExpiration       *string  `json:"trust_device_expiration,omitempty"`
	ConsentRequired             *bool    `json:"consent_required,omitempty"`
	Description                 string   `json:"description"`
	LogoURI                     string   `json:"logo_uri"`
	ClientURI                   string   `json:"client_uri"`
	ShowInAccount               bool     `json:"show_in_account"`
	RestrictAccess              bool     `json:"restrict_access"`
	AllowedGroups               []string `json:"allowed_groups"`
	AllowedUsers                []string `json:"allowed_users"`

	// OIDC Back-Channel Logout 1.0 §2.2: registered back-channel logout metadata.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required"`
}

// GetRedirectURIs parses and returns the redirect URIs as a slice
func (c *Client) GetRedirectURIs() []string {
	var uris []string
	_ = json.Unmarshal([]byte(c.RedirectURIs), &uris)
	return uris
}

// GetPostLogoutRedirectURIs parses and returns the post-logout redirect URIs as a slice
func (c *Client) GetPostLogoutRedirectURIs() []string {
	var uris []string
	if c.PostLogoutRedirectURIs == "" {
		return []string{}
	}
	_ = json.Unmarshal([]byte(c.PostLogoutRedirectURIs), &uris)
	return uris
}

// GetGrantTypes parses and returns the grant types as a slice
func (c *Client) GetGrantTypes() []string {
	var types []string
	_ = json.Unmarshal([]byte(c.GrantTypes), &types)
	return types
}

// GetResponseTypes parses and returns the response types as a slice
func (c *Client) GetResponseTypes() []string {
	var types []string
	_ = json.Unmarshal([]byte(c.ResponseTypes), &types)
	return types
}

// ToInfoResponse converts a Client to a ClientInfoResponse
func (c *Client) ToInfoResponse() *ClientInfoResponse {
	resp := &ClientInfoResponse{
		ClientID:                    c.ClientID,
		ClientName:                  c.ClientName,
		ClientType:                  c.ClientType,
		RedirectURIs:                c.GetRedirectURIs(),
		PostLogoutRedirectURIs:      c.GetPostLogoutRedirectURIs(),
		GrantTypes:                  c.GetGrantTypes(),
		ResponseTypes:               c.GetResponseTypes(),
		Scopes:                      c.Scopes,
		TokenEndpointAuthMethod:     c.effectiveTokenEndpointAuthMethod(),
		IsActive:                    c.IsActive,
		AccessTokenExpiration:       c.AccessTokenExpiration,
		RefreshTokenExpiration:      c.RefreshTokenExpiration,
		AuthorizationCodeExpiration: c.AuthorizationCodeExpiration,
		AllowSelfSignup:             c.AllowSelfSignup,
		SsoSessionIdleTimeout:       c.SsoSessionIdleTimeout,
		TrustDeviceEnabled:          c.TrustDeviceEnabled,
		TrustDeviceExpiration:       c.TrustDeviceExpiration,
		ConsentRequired:             c.ConsentRequired,
		Description:                 c.Description,
		LogoURI:                     c.LogoURI,
		ClientURI:                   c.ClientURI,
		ShowInAccount:               c.ShowInAccount,
		RestrictAccess:              c.RestrictAccess,
		AllowedGroups:               []string{},
		AllowedUsers:                []string{},

		BackchannelLogoutURI:             c.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
	}
	if c.AllowedAudiences != nil {
		var aud []string
		if err := json.Unmarshal([]byte(*c.AllowedAudiences), &aud); err == nil {
			resp.AllowedAudiences = aud
		}
	}
	return resp
}

// ToOverrides converts the nullable client override fields into a config.ClientOverrides
// struct, which can be passed to config.GetForClient() to resolve per-client settings.
func (c *Client) ToOverrides() config.ClientOverrides {
	overrides := config.ClientOverrides{
		AccessTokenExpiration:       c.AccessTokenExpiration,
		RefreshTokenExpiration:      c.RefreshTokenExpiration,
		AuthorizationCodeExpiration: c.AuthorizationCodeExpiration,
		AllowSelfSignup:             c.AllowSelfSignup,
		SsoSessionIdleTimeout:       c.SsoSessionIdleTimeout,
		TrustDeviceEnabled:          c.TrustDeviceEnabled,
		TrustDeviceExpiration:       c.TrustDeviceExpiration,
	}
	if c.AllowedAudiences != nil {
		var aud []string
		if err := json.Unmarshal([]byte(*c.AllowedAudiences), &aud); err == nil {
			overrides.AllowedAudiences = aud
		}
	}
	return overrides
}

// ValidateClientCreateRequest validates a client registration request
func ValidateClientCreateRequest(input ClientCreateRequest) error {
	if err := validation.ValidateStruct(&input,
		validation.Field(&input.ClientName, validation.Required, validation.Length(1, 255), validation.Match(noHTMLPattern).Error("must not contain HTML characters (< or >)")),
		validation.Field(&input.RedirectURIs, validation.Required, validation.Length(1, 10)),
		validation.Field(&input.GrantTypes, validation.Each(validation.In("authorization_code", "refresh_token", "client_credentials", "password", "urn:ietf:params:oauth:grant-type:device_code"))),
		// RFC 7591 §2 / RFC 6749 §3.1.1: register only implemented response types.
		validation.Field(&input.ResponseTypes, validation.Each(validation.Required, validation.In("code"))),
		validation.Field(&input.Description, validation.Length(0, 1000), validation.Match(noHTMLPattern).Error("must not contain HTML characters (< or >)")),
		validation.Field(&input.LogoURI, validation.By(validateAccountLogoURI)),
		validation.Field(&input.ClientURI, validation.By(validateWebURI)),
	); err != nil {
		return err
	}
	// RFC 7591 §2 / §3.2.2: reject contradictory registration metadata.
	_, _, err := resolveClientAuthentication(input.ClientType, input.TokenEndpointAuthMethod)
	return err
}

// RFC 7591 §2: create uses string metadata, updates use optional pointers.
func webURIString(value any) string {
	if v, ok := value.(*string); ok && v != nil {
		return *v
	}
	raw, _ := value.(string)
	return raw
}

func validateAccountLogoURI(value any) error {
	_, err := accountLogoOrigin(webURIString(value))
	return err
}

func validateWebURI(value any) error {
	raw := webURIString(value)
	if raw == "" {
		return nil
	}
	if len(raw) > 2048 {
		return errors.New("must be at most 2048 characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || strings.ContainsAny(raw, " \t\r\n<>\"") {
		return errors.New("must be a valid absolute URL")
	}
	return validateWebScheme(u)
}

// RFC 7591 §5: accept only HTTPS or loopback HTTP for web links and images.
func validateWebScheme(u *url.URL) error {
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
	}
	return errors.New("must use https (http is only allowed for localhost)")
}

// validateBackchannelLogoutURI enforces OIDC Back-Channel Logout 1.0 §2.2
// registration rules. Requests go to the stored URL as-is, so the value must be
// a plain absolute http(s) URL.
func validateBackchannelLogoutURI(raw, clientType string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > 2048 {
		return fmt.Errorf("%w: backchannel_logout_uri must be at most 2048 characters", ErrInvalidClientMetadata)
	}
	u, err := url.Parse(raw)
	// Back-Channel Logout 1.0 §2.2: the URI MUST be an absolute URI (RFC 3986 §4.3).
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("%w: backchannel_logout_uri must be an absolute URL", ErrInvalidClientMetadata)
	}
	// Back-Channel Logout 1.0 §2.2: the URI MUST NOT include a fragment component.
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: backchannel_logout_uri must not include a fragment", ErrInvalidClientMetadata)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		// Back-Channel Logout 1.0 §2.2: http MAY be used only when the Client Type is confidential.
		if clientType == "confidential" {
			return nil
		}
		return fmt.Errorf("%w: backchannel_logout_uri must use https for public clients", ErrInvalidClientMetadata)
	}
	return fmt.Errorf("%w: backchannel_logout_uri must use https or http", ErrInvalidClientMetadata)
}

// ValidateRedirectURIs validates that all redirect URIs are valid URLs
func ValidateRedirectURIs(uris []string) error {
	for _, uri := range uris {
		if err := validation.Validate(uri, validation.Required, is.URL); err != nil {
			return err
		}
		// RFC 9700 §2.1: wildcard matching is only the documented, explicit
		// single-segment conformance extension; reject broader patterns at registration.
		if strings.Contains(uri, "*") {
			if _, _, valid := redirectWildcardParts(uri); !valid {
				return errors.New("redirect wildcard must occupy one complete path segment without traversal or fragments")
			}
		}
	}
	return nil
}

// ValidateClientUpdateRequest validates a client update request
func ValidateClientUpdateRequest(input ClientUpdateRequest) error {
	return validation.ValidateStruct(&input,
		validation.Field(&input.ClientName, validation.Length(0, 255), validation.Match(noHTMLPattern).Error("must not contain HTML characters (< or >)")),
		validation.Field(&input.RedirectURIs, validation.Length(0, 10)),
		validation.Field(&input.GrantTypes, validation.Each(validation.In("authorization_code", "refresh_token", "client_credentials", "password", "urn:ietf:params:oauth:grant-type:device_code"))),
		// RFC 7591 §2 / RFC 6749 §3.1.1: register only implemented response types.
		validation.Field(&input.ResponseTypes, validation.Each(validation.Required, validation.In("code"))),
		validation.Field(&input.TokenEndpointAuthMethod, validation.In("", "client_secret_basic", "client_secret_post", "none")),
		validation.Field(&input.Description, validation.Length(0, 1000), validation.Match(noHTMLPattern).Error("must not contain HTML characters (< or >)")),
		validation.Field(&input.LogoURI, validation.By(validateAccountLogoURI)),
		validation.Field(&input.ClientURI, validation.By(validateWebURI)),
	)
}
