package session

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/eugenioenko/autentico/pkg/backchannel"
	"github.com/eugenioenko/autentico/pkg/client"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/idpsession"
	"github.com/eugenioenko/autentico/pkg/key"
	"github.com/eugenioenko/autentico/view"
	"github.com/golang-jwt/jwt/v5"
)

// HandleLogout godoc
// @Summary RP-Initiated Logout (POST)
// @Description RP-Initiated Logout via POST per OpenID Connect RP-Initiated Logout 1.0 §2. Global logout can require confirmation.
// @Tags oauth2
// @Accept application/x-www-form-urlencoded
// @Produce html
// @Param id_token_hint formData string false "Previously issued ID token"
// @Param client_id formData string false "Client identifier"
// @Param post_logout_redirect_uri formData string false "URI to redirect to after logout"
// @Param state formData string false "Opaque value passed back to post_logout_redirect_uri"
// @Success 200 {string} string "Logout confirmation or signed-out page"
// @Failure 403 {string} string "Invalid or expired logout confirmation"
// @Failure 500 {string} string "Unable to end all sessions"
// @Success 302 {string} string "Redirect to post_logout_redirect_uri"
// @Router /oauth2/logout [post]
func HandleLogout(w http.ResponseWriter, r *http.Request) {
	// RP-Initiated Logout 1.0 §2: OPs MUST support the use of the HTTP GET and
	// POST methods at the Logout Endpoint. If using POST, the request parameters
	// are serialized using Form Serialization.
	parseErr := r.ParseForm()
	if parseErr != nil {
		slog.Warn("session: failed to parse logout POST form")
	}
	// RP-Initiated Logout §§2, 6: only accept confirmations as a form POST.
	if r.PostForm.Has("logout_confirmation") {
		confirmLogout(w, r, parseErr)
		return
	}
	rpInitiatedLogout(w, r,
		r.FormValue("id_token_hint"),
		r.FormValue("post_logout_redirect_uri"),
		r.FormValue("state"),
		r.FormValue("client_id"),
		parseErr != nil,
	)
}

// RP-Initiated Logout §2: verify the signature even for expired ID tokens.
type idTokenHintClaims struct {
	jwt.RegisteredClaims
	ClientID   string `json:"azp"`
	SessionID  string `json:"sid"`
	TokenType  string `json:"typ"`
	headerType string
}

func (c *idTokenHintClaims) clientID() string {
	if c.ClientID != "" {
		return c.ClientID
	}
	if len(c.Audience) > 0 {
		return c.Audience[0]
	}
	return ""
}

// RP-Initiated Logout §2: only an ID token belonging to this browser's
// session with the RP can bypass confirmation. A signature alone also
// authenticates access tokens and Back-Channel Logout tokens.
func (c *idTokenHintClaims) matches(current *idpsession.IdpSession) bool {
	if c == nil || c.headerType != "JWT" || c.TokenType != "" || c.Issuer != config.GetBootstrap().AppAuthIssuer ||
		c.Subject != current.UserID || c.IssuedAt == nil || c.ExpiresAt == nil || len(c.Audience) != 1 ||
		c.clientID() == "" || c.Audience[0] != c.clientID() || c.SessionID != backchannel.SessionID(current.ID, c.clientID()) {
		return false
	}
	_, err := client.ClientByClientID(c.clientID())
	return err == nil
}

// parseIDTokenHint parses an ID token hint without validating expiry.
// Returns nil for an absent or invalid hint. Callers must distinguish a supplied
// invalid hint from an absent hint before allowing a post-logout redirect.
func parseIDTokenHint(hint string) *idTokenHintClaims {
	if hint == "" {
		return nil
	}
	claims := &idTokenHintClaims{}
	// RP-Initiated Logout 1.0 §2: the OP SHOULD accept ID Tokens even when the
	// exp time has passed — skip claims validation, signature is still verified.
	token, err := jwt.ParseWithClaims(hint, claims, func(t *jwt.Token) (interface{}, error) {
		return key.VerificationKey(), nil
	}, jwt.WithoutClaimsValidation(), jwt.WithValidMethods([]string{key.Alg()}))
	if err != nil {
		return nil
	}
	claims.headerType, _ = token.Header["typ"].(string)
	return claims
}

// HandleRpInitiatedLogout godoc
// @Summary RP-Initiated Logout (GET)
// @Description OIDC RP-Initiated Logout per OpenID Connect RP-Initiated Logout 1.0 §2.
// @Description Ends the current browser session by default. Global logout can require confirmation.
// @Tags oauth2
// @Produce html
// @Param id_token_hint query string false "Previously issued ID token"
// @Param post_logout_redirect_uri query string false "URI to redirect to after logout"
// @Param state query string false "Opaque value passed back to post_logout_redirect_uri"
// @Param client_id query string false "Client identifier (used to validate post_logout_redirect_uri when no id_token_hint)"
// @Success 200 {string} string "Logout confirmation or signed-out page"
// @Success 302 {string} string "Redirect"
// @Failure 403 {string} string "Session changed during logout"
// @Failure 500 {string} string "Unable to end all sessions"
// @Router /oauth2/logout [get]
func HandleRpInitiatedLogout(w http.ResponseWriter, r *http.Request) {
	// RP-Initiated Logout 1.0 §2: OPs MUST support the use of the HTTP GET and
	// POST methods at the Logout Endpoint. If using GET, request parameters are
	// serialized using URI Query String Serialization.
	params, parseErr := url.ParseQuery(r.URL.RawQuery)
	rpInitiatedLogout(w, r, params.Get("id_token_hint"), params.Get("post_logout_redirect_uri"), params.Get("state"), params.Get("client_id"), parseErr != nil)
}

// rpInitiatedLogout implements the core RP-Initiated Logout 1.0 logic shared
// by both GET (query params) and POST (form params) handlers.
func rpInitiatedLogout(w http.ResponseWriter, r *http.Request, idTokenHint, postLogoutRedirectURI, state, clientIDParam string, invalidParams bool) {
	// RP-Initiated Logout 1.0 §2: id_token_hint is RECOMMENDED. The OP SHOULD
	// accept ID Tokens when the RP has a current or recent session, even when
	// the exp time has passed.
	hints := parseIDTokenHint(idTokenHint)
	invalidRequest := invalidParams || idTokenHint != "" && hints == nil

	// RP-Initiated Logout 1.0 §2: When an id_token_hint is present, the OP MUST
	// validate that it was the issuer of the ID Token.
	// (parseIDTokenHint verifies the signature against our key, which proves we issued it.)

	// RP-Initiated Logout 1.0 §2: When both client_id and id_token_hint are
	// present, the OP MUST verify that the Client Identifier matches the one
	// used when issuing the ID Token.
	if clientIDParam != "" && hints != nil {
		hintClientID := hints.clientID()
		if hintClientID != "" && hintClientID != clientIDParam {
			// RP-Initiated Logout 1.0 §4: If any validation fails, operations
			// requiring the failed information MUST be aborted and the OP MUST NOT
			// perform post-logout redirection.
			slog.Warn("session: client_id does not match id_token_hint")
			invalidRequest = true
		}
	}

	resolvedClientID := clientIDParam
	if resolvedClientID == "" && hints != nil {
		resolvedClientID = hints.clientID()
	}
	// RP-Initiated Logout §4: invalid hints or client bindings must
	// never turn into an omitted-hint redirect after confirmation.
	callback := logoutCallback{ClientID: resolvedClientID, URI: postLogoutRedirectURI, State: state}
	if invalidRequest {
		callback = logoutCallback{}
	}

	sessionID := idpsession.ReadCookie(r)
	cfg := config.Get()
	if cfg.LogoutAllSessions && sessionID != "" {
		current, err := idpsession.IdpSessionByID(sessionID)
		if err != nil && !errors.Is(err, idpsession.ErrSessionNotFound) {
			view.RenderError(w, r, http.StatusInternalServerError, "Could not check your session. Please try again.")
			return
		}
		// RP-Initiated Logout §2: only a live OP session authorizes global logout.
		if idpsession.IsFresh(current, cfg, time.Now()) {
			if invalidRequest || !hints.matches(current) {
				// §2: "the OP MUST ask the End-User this question" for a
				// missing hint or one that does not belong to this login.
				if hints != nil {
					callback = logoutCallback{}
				}
				askLogout(w, r, current, callback)
				return
			}
			logoutEverywhere(w, r, current, callback, time.Time{})
			return
		}
	}

	// RP-Initiated Logout §2: default to this browser's session only.
	// Missing or expired cookies cannot authorize revoking other devices.
	if sessionID != "" {
		if err := idpsession.DeactivateWithCascade(sessionID); err != nil {
			slog.Warn("session: cascade revocation during logout failed", "error", err)
		}
	}
	idpsession.ClearCookie(w)
	callback.finish(w, r, false)
}

type logoutCallback struct {
	ClientID, URI, State string
}

func (cb logoutCallback) finish(w http.ResponseWriter, r *http.Request, all bool) {
	resolvedClientID, postLogoutRedirectURI, state := cb.ClientID, cb.URI, cb.State
	// RP-Initiated Logout 1.0 §3: post_logout_redirect_uri MUST have been
	// previously registered with the OP. The OP MUST NOT perform post-logout
	// redirection if the value does not exactly match a registered URI.
	if postLogoutRedirectURI != "" && resolvedClientID != "" {
		c, err := client.ClientByClientID(resolvedClientID)
		if err == nil {
			for _, allowed := range c.GetPostLogoutRedirectURIs() {
				if allowed == postLogoutRedirectURI {
					target, err := url.Parse(postLogoutRedirectURI)
					if err != nil {
						// RP-Initiated Logout 1.0 §3: do not redirect to an invalid URI.
						slog.Warn("session: invalid registered post-logout redirect URI", "client_id", resolvedClientID)
						break
					}
					if state != "" {
						// RP-Initiated Logout 1.0 §2: echo opaque state as one query value.
						query := target.Query()
						query.Set("state", state)
						target.RawQuery = query.Encode()
					}
					// RP-Initiated Logout 1.0 §2: redirect to post_logout_redirect_uri
					// with optional state parameter.
					http.Redirect(w, r, target.String(), http.StatusFound)
					return
				}
			}
		}
	}

	// RP-Initiated Logout 1.0 §4: When the OP detects errors or no valid
	// redirect URI is available, the OP MUST NOT perform post-logout redirection.
	// It MAY display a signed-out confirmation page.
	renderLogoutSuccess(w, r, resolvedClientID, all)
}

// logoutSuccessLink picks the link on the signed-out page: the home page of
// the client that initiated logout, then the logout_success_url setting,
// then the account UI.
func logoutSuccessLink(clientID string) (href, label string) {
	if clientID != "" {
		if c, err := client.ClientByClientID(clientID); err == nil && c.ClientURI != "" {
			return c.ClientURI, "Return to " + c.ClientName
		}
	}
	cfg := config.Get()
	href, label = "/account/", "Go to your profile"
	if cfg.LogoutSuccessURL != "" {
		href, label = cfg.LogoutSuccessURL, "Continue"
	}
	if cfg.LogoutSuccessLabel != "" {
		label = cfg.LogoutSuccessLabel
	}
	return href, label
}

func renderLogoutSuccess(w http.ResponseWriter, r *http.Request, clientID string, all bool) {
	cfg := config.Get()
	tmpl, err := view.ParseTemplate("logout_success")
	if err != nil {
		slog.Error("session: failed to parse logout_success template", "error", err)
		http.Error(w, "You have been signed out.", http.StatusOK)
		return
	}
	data := map[string]any{
		"AllSessions":  all,
		"ThemeTitle":   cfg.Theme.Title,
		"ThemeLogoUrl": cfg.Theme.LogoUrl,
	}
	data["LinkHref"], data["LinkLabel"] = logoutSuccessLink(clientID)
	view.InjectNonce(r, data)
	if err = tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		slog.Error("session: failed to execute logout_success template", "error", err)
	}
}
