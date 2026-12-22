package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/idpsession"
	"github.com/eugenioenko/autentico/view"
)

// RP-Initiated Logout §§2, 6 and RFC 6749 §10.12: bind the confirmation
// to the HttpOnly session cookie. Only the signed callback travels through
// the form. Neither the session credential nor the ID token is embedded.
func logoutMAC(sessionID, payload string) string {
	mac := hmac.New(sha256.New, []byte(config.GetBootstrap().AuthCSRFProtectionSecretKey))
	mac.Write([]byte("logout-all-v1\x00" + sessionID + "\x00" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (cb logoutCallback) confirmation(sessionID string, now time.Time) string {
	fields := url.Values{
		"client_id": {cb.ClientID}, "uri": {cb.URI}, "state": {cb.State},
		"exp": {strconv.FormatInt(now.Add(5*time.Minute).Unix(), 10)},
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(fields.Encode()))
	return payload + "." + logoutMAC(sessionID, payload)
}

func askLogout(w http.ResponseWriter, r *http.Request, current *idpsession.IdpSession, cb logoutCallback) {
	// RP-Initiated Logout §6: "obtain explicit confirmation from the End-User".
	w.Header().Set("Cache-Control", "no-store")
	tmpl, err := view.ParseTemplate("logout_confirm")
	if err != nil {
		view.RenderError(w, r, http.StatusInternalServerError, "Could not start sign-out. Please try again.")
		return
	}
	cfg := config.Get()
	data := map[string]any{
		"ThemeTitle": cfg.Theme.Title, "ThemeLogoUrl": cfg.Theme.LogoUrl,
		"Confirmation": cb.confirmation(current.ID, time.Now()),
	}
	view.InjectNonce(r, data)
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		slog.Error("session: failed to render logout confirmation")
	}
}

func confirmLogout(w http.ResponseWriter, r *http.Request, parseErr error) {
	reject := func() {
		view.RenderError(w, r, http.StatusForbidden, "This sign-out request is invalid or has expired. Please start again.")
	}
	sessionID := idpsession.ReadCookie(r)
	payload, signature, ok := strings.Cut(r.PostForm.Get("logout_confirmation"), ".")
	// RFC 6749 §10.12: authenticate the binding before decoding the form.
	if parseErr != nil || sessionID == "" || !ok || len(r.PostForm["logout_confirmation"]) != 1 ||
		!hmac.Equal([]byte(signature), []byte(logoutMAC(sessionID, payload))) {
		reject()
		return
	}
	// RP-Initiated Logout §§2–4: ignore any unsigned redirect or user input.
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		reject()
		return
	}
	fields, err := url.ParseQuery(string(data))
	if err != nil {
		reject()
		return
	}
	expires, err := strconv.ParseInt(fields.Get("exp"), 10, 64)
	if err != nil || time.Now().Unix() >= expires {
		reject()
		return
	}
	current, err := idpsession.IdpSessionByID(sessionID)
	if errors.Is(err, idpsession.ErrSessionNotFound) {
		reject()
		return
	}
	if err != nil {
		view.RenderError(w, r, http.StatusInternalServerError, "Could not check your session. Please try again.")
		return
	}
	cb := logoutCallback{ClientID: fields.Get("client_id"), URI: fields.Get("uri"), State: fields.Get("state")}
	logoutEverywhere(w, r, current, cb, time.Unix(expires, 0))
}

func logoutEverywhere(w http.ResponseWriter, r *http.Request, current *idpsession.IdpSession, cb logoutCallback, deadline time.Time) {
	// RP-Initiated Logout §2: "the OP MUST log out the End-User".
	// Back-Channel Logout §2.3: notify only after successful revocation.
	if err := idpsession.LogoutEverywhere(current, deadline); err != nil {
		if errors.Is(err, idpsession.ErrSessionNotFound) {
			view.RenderError(w, r, http.StatusForbidden, "Your session has changed. Please start again.")
			return
		}
		view.RenderError(w, r, http.StatusInternalServerError, "Could not sign out on all devices. Please try again.")
		return
	}
	idpsession.ClearCookie(w)
	cb.finish(w, r, true)
}
