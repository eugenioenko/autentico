package client

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	authcode "github.com/eugenioenko/autentico/pkg/auth_code"
	"github.com/eugenioenko/autentico/pkg/credentialhash"
	"github.com/eugenioenko/autentico/pkg/db"
)

func CreateClient(req ClientCreateRequest) (*ClientResponse, error) {
	clientID, err := authcode.GenerateSecureCode()
	if err != nil {
		return nil, fmt.Errorf("failed to generate client id: %w", err)
	}
	return CreateClientWithID(clientID, req)
}

func CreateClientWithID(clientID string, req ClientCreateRequest) (*ClientResponse, error) {
	tx, err := db.GetDB().Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	resp, err := createClientInternal(tx, clientID, req)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}
	// RFC 7591 §2: publish dashboard logo metadata only after commit.
	if req.ShowInAccount && req.LogoURI != "" {
		RefreshAccountLogoOrigins()
	}
	return resp, nil
}

// CreateClientWithIDTx registers a client atomically with its owning integration.
func CreateClientWithIDTx(tx *sql.Tx, clientID string, req ClientCreateRequest) (*ClientResponse, error) {
	return createClientInternal(tx, clientID, req)
}

func createClientInternal(tx *sql.Tx, clientID string, req ClientCreateRequest) (*ClientResponse, error) {
	access := accessUpdate{restrict: &req.RestrictAccess}
	if req.AllowedGroups != nil {
		access.groups = &req.AllowedGroups
	}
	if req.AllowedUsers != nil {
		access.users = &req.AllowedUsers
	}
	if err := validateAccessUpdate(access); err != nil {
		return nil, err
	}
	// RFC 7591 §2 / §3.2.2: resolve and validate metadata before generating a secret.
	clientType, authMethod, err := resolveClientAuthentication(req.ClientType, req.TokenEndpointAuthMethod)
	if err != nil {
		return nil, err
	}
	if err := validateBackchannelLogoutURI(req.BackchannelLogoutURI, clientType); err != nil {
		return nil, err
	}
	issuedAt := time.Now().Unix()

	// RFC 7591 §3.2.1: client_secret OPTIONAL — issued for confidential clients.
	clientSecret := ""
	hashedSecret := ""
	if clientType != "public" {
		if req.ClientSecret != "" {
			// Use the caller-provided secret
			clientSecret = req.ClientSecret
		} else {
			var err error
			clientSecret, err = authcode.GenerateSecureCode()
			if err != nil {
				return nil, fmt.Errorf("failed to generate client secret: %w", err)
			}
		}
		hashed, err := credentialhash.Hash(clientSecret)
		if err != nil {
			return nil, fmt.Errorf("failed to hash client secret: %w", err)
		}
		hashedSecret = hashed
	}

	redirectURIs, _ := json.Marshal(req.RedirectURIs)

	postLogoutURIsSlice := req.PostLogoutRedirectURIs
	if postLogoutURIsSlice == nil {
		postLogoutURIsSlice = []string{}
	}
	postLogoutURIs, _ := json.Marshal(postLogoutURIsSlice)

	// RFC 7591 §2: default grant_types is ["authorization_code"] when omitted.
	finalGrantTypes := req.GrantTypes
	if finalGrantTypes == nil {
		finalGrantTypes = []string{"authorization_code"}
	}
	grantTypes, _ := json.Marshal(finalGrantTypes)

	// RFC 7591 §2: default response_types is ["code"] when omitted.
	finalResponseTypes := req.ResponseTypes
	if finalResponseTypes == nil {
		finalResponseTypes = []string{"code"}
	}
	responseTypes, _ := json.Marshal(finalResponseTypes)

	// RFC 7591 §2: scope — if omitted, server MAY register with a default set of scopes.
	scopes := "openid profile email"
	if req.Scopes != "" {
		scopes = req.Scopes
	}
	var audiences *string
	if req.AllowedAudiences != nil {
		b, _ := json.Marshal(req.AllowedAudiences)
		s := string(b)
		audiences = &s
	}

	id, _ := authcode.GenerateSecureCode()

	query := `
		INSERT INTO clients (
			id, client_id, client_secret, client_name, client_type, redirect_uris,
			post_logout_redirect_uris, grant_types, response_types, scopes,
			token_endpoint_auth_method, access_token_expiration, refresh_token_expiration,
			authorization_code_expiration, allowed_audiences, allow_self_signup,
			sso_session_idle_timeout, trust_device_enabled, trust_device_expiration,
			consent_required, description, logo_uri, client_uri, show_in_account,
			backchannel_logout_uri, backchannel_logout_session_required
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	_, err = tx.Exec(query,
		id, clientID, hashedSecret, req.ClientName, clientType, string(redirectURIs),
		string(postLogoutURIs), string(grantTypes), string(responseTypes), scopes,
		authMethod, req.AccessTokenExpiration, req.RefreshTokenExpiration,
		req.AuthorizationCodeExpiration, audiences, req.AllowSelfSignup,
		req.SsoSessionIdleTimeout, req.TrustDeviceEnabled, req.TrustDeviceExpiration,
		req.ConsentRequired, req.Description, req.LogoURI, req.ClientURI, req.ShowInAccount,
		req.BackchannelLogoutURI, req.BackchannelLogoutSessionRequired,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}
	if err := writeAccess(tx, clientID, access); err != nil {
		return nil, err
	}
	lists, err := accessListsTx(tx, clientID)
	if err != nil {
		return nil, err
	}

	// RFC 7591 §3.2.1: The server MUST return all registered metadata about this client.
	return &ClientResponse{
		ClientID:                clientID,
		ClientSecret:            clientSecret,
		ClientSecretExpiresAt:   0,
		ClientIDIssuedAt:        issuedAt,
		ClientName:              req.ClientName,
		ClientType:              clientType,
		RedirectURIs:            req.RedirectURIs,
		PostLogoutRedirectURIs:  postLogoutURIsSlice,
		GrantTypes:              finalGrantTypes,
		ResponseTypes:           finalResponseTypes,
		Scopes:                  scopes,
		TokenEndpointAuthMethod: authMethod,
		Description:             req.Description,
		LogoURI:                 req.LogoURI,
		ClientURI:               req.ClientURI,
		ShowInAccount:           req.ShowInAccount,
		RestrictAccess:          req.RestrictAccess,
		AllowedGroups:           lists.Groups,
		AllowedUsers:            lists.Users,
		// Back-Channel Logout 1.0 §2.2 / RFC 7591 §3.2.1: echo registered metadata.
		BackchannelLogoutURI:             req.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: req.BackchannelLogoutSessionRequired,
	}, nil
}
