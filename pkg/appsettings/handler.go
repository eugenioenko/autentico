package appsettings

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/eugenioenko/autentico/pkg/audit"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/email"
	"github.com/eugenioenko/autentico/pkg/middleware"
	"github.com/eugenioenko/autentico/pkg/utils"
)

// durationSettings lists keys whose values must parse as Go durations
// (time.ParseDuration). Values in the slice are non-duration strings that
// are also accepted — e.g. "0" and "-1" on audit_log_retention mean
// "disabled" and "keep forever" respectively.
var durationSettings = map[string][]string{
	"access_token_expiration":       nil,
	"refresh_token_expiration":      nil,
	"authorization_code_expiration": nil,
	"sso_session_idle_timeout":      {"", "0"},
	"sso_session_max_age":           {"", "0"},
	"account_lockout_duration":      nil,
	"trust_device_expiration":       nil,
	"cleanup_interval":              nil,
	"cleanup_retention":             nil,
	"email_verification_expiration": nil,
	"password_reset_expiration":     nil,
	"magic_link_expiration":         nil,
	"audit_log_retention":           {"", "0", "-1"},
}

// validateDurationSettings returns an error if any duration-typed setting
// in updates has a value that neither parses as a Go duration nor matches
// one of its allowed special values.
func validateDurationSettings(updates map[string]string) error {
	for k, allowed := range durationSettings {
		v, ok := updates[k]
		if !ok {
			continue
		}
		if slices.Contains(allowed, v) {
			continue
		}
		if _, err := time.ParseDuration(v); err != nil {
			return fmt.Errorf("setting %q has invalid duration %q (expected a Go duration like 15m, 1h, 24h)", k, v)
		}
	}
	return nil
}

// validateThemeSettings returns an error if theme_logo_url is not a URL the
// login pages can render under the CSP and the template escaper.
func validateThemeSettings(updates map[string]string) error {
	if v, ok := updates["theme_logo_url"]; ok {
		if err := config.ValidateLogoURL(v); err != nil {
			return fmt.Errorf("setting %q: %w", "theme_logo_url", err)
		}
	}
	return nil
}

// urlSettings lists keys whose values are rendered as links on server pages.
var urlSettings = []string{"logout_success_url"}

// validateURLSettings accepts an empty value, a same-origin absolute path,
// an https URL, or an http URL on a loopback host. Other schemes such as
// javascript: and data: are rejected because the value is used as an href.
func validateURLSettings(updates map[string]string) error {
	for _, k := range urlSettings {
		v, ok := updates[k]
		if !ok || v == "" {
			continue
		}
		if !isSafeLinkURL(v) {
			return fmt.Errorf("setting %q must be a path starting with / or an https URL (http only for localhost)", k)
		}
	}
	return nil
}

func isSafeLinkURL(v string) bool {
	if len(v) > 2048 || strings.ContainsAny(v, " \t\r\n<>\"\\") {
		return false
	}
	if strings.HasPrefix(v, "/") {
		return !strings.HasPrefix(v, "//")
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return true
		}
	}
	return false
}

// HandleGetSettings godoc
// @Summary Get system settings
// @Description Retrieve all system settings (except sensitive values).
// @Tags admin-settings
// @Produce json
// @Security AdminAuth
// @Success 200 {object} map[string]string
// @Router /admin/api/settings [get]
func HandleGetSettings(w http.ResponseWriter, _ *http.Request) {
	all, err := GetAllSettings()
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read settings")
		return
	}
	delete(all, "private_key")
	delete(all, "smtp_password")

	utils.SuccessResponse(w, all, http.StatusOK)
}

// HandlePutSettings godoc
// @Summary Update system settings
// @Description Update multiple settings by key-value pairs. Set account_allow_https_images to "true" to allow images from any HTTPS origin in the Account UI only (default "false").
// @Tags admin-settings
// @Accept json
// @Security AdminAuth
// @Success 204
// @Failure 400 {object} model.ApiError
// @Failure 500 {object} model.ApiError
// @Router /admin/api/settings [put]
func HandlePutSettings(w http.ResponseWriter, r *http.Request) {
	var updates map[string]string
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	protected := map[string]bool{"onboarded": true, "private_key": true}
	for k := range updates {
		if protected[k] {
			delete(updates, k)
		}
	}

	if err := validateDurationSettings(updates); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := validateURLSettings(updates); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	if err := validateThemeSettings(updates); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Directory §2: commit and publish the full policy before reporting success.
	if err := applySettings(updates); err != nil {
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to update settings")
		return
	}

	audit.Log(audit.EventSettingsUpdated, audit.ActorFromRequest(r), audit.TargetSettings, "", nil, utils.GetClientIP(r))

	w.WriteHeader(http.StatusNoContent)
}

// settingsExport is the JSON envelope for exported settings.
type settingsExport struct {
	Version    int               `json:"version"`
	ExportedAt time.Time         `json:"exported_at"`
	Settings   map[string]string `json:"settings"`
}

// settingsPreviewRow is one row in the import preview table.
type settingsPreviewRow struct {
	Key      string `json:"key"`
	Current  string `json:"current"`
	Incoming string `json:"incoming"`
}

// settingsPreviewResponse is the response from the import preview endpoint.
type settingsPreviewResponse struct {
	Rows    []settingsPreviewRow `json:"rows"`
	Unknown []string             `json:"unknown"`
}

// HandleExportSettings godoc
// @Summary Export settings
// @Description Export runtime settings as JSON, excluding smtp_password, private_key and onboarding state.
// @Tags admin-settings
// @Produce json
// @Security AdminAuth
// @Success 200 {object} settingsExport
// @Router /admin/api/settings/export [get]
func HandleExportSettings(w http.ResponseWriter, _ *http.Request) {
	all, err := GetAllSettings()
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read settings")
		return
	}
	// OWASP Secrets Management §Secrets Lifecycle: exports expose configuration,
	// not credentials. Absent import keys leave the existing secrets intact.
	delete(all, "smtp_password")
	delete(all, "private_key")
	delete(all, "onboarded")
	export := settingsExport{
		Version:    1,
		ExportedAt: time.Now().UTC(),
		Settings:   all,
	}
	utils.SuccessResponse(w, export, http.StatusOK)
}

// HandleImportPreview godoc
// @Summary Preview settings import
// @Description Returns a diff of current vs incoming values for all known keys, plus unknown keys.
// @Tags admin-settings
// @Accept json
// @Produce json
// @Security AdminAuth
// @Success 200 {object} settingsPreviewResponse
// @Router /admin/api/settings/import/preview [post]
func HandleImportPreview(w http.ResponseWriter, r *http.Request) {
	var payload settingsExport
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	current, err := GetAllSettings()
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read current settings")
		return
	}

	rows := []settingsPreviewRow{}
	unknown := []string{}

	for k, incoming := range payload.Settings {
		if _, known := defaults[k]; !known {
			unknown = append(unknown, k)
			continue
		}
		rows = append(rows, settingsPreviewRow{
			Key:      k,
			Current:  current[k],
			Incoming: incoming,
		})
	}

	utils.SuccessResponse(w, settingsPreviewResponse{Rows: rows, Unknown: unknown}, http.StatusOK)
}

// HandleImportApply godoc
// @Summary Apply settings import
// @Description Applies imported settings, skipping unknown keys and protected fields.
// @Tags admin-settings
// @Accept json
// @Produce json
// @Security AdminAuth
// @Success 204
// @Router /admin/api/settings/import/apply [post]
func HandleImportApply(w http.ResponseWriter, r *http.Request) {
	var payload settingsExport
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
		return
	}

	protected := map[string]bool{"onboarded": true, "private_key": true}

	if err := validateDurationSettings(payload.Settings); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := validateURLSettings(payload.Settings); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	if err := validateThemeSettings(payload.Settings); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	for k := range payload.Settings {
		if _, known := defaults[k]; protected[k] || !known {
			delete(payload.Settings, k)
		}
	}
	// Directory §2: imports use the same atomic update as the settings form.
	if err := applySettings(payload.Settings); err != nil {
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to apply settings")
		return
	}
	audit.Log(audit.EventSettingsImported, audit.ActorFromRequest(r), audit.TargetSettings, "", nil, utils.GetClientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

// HandleTestSmtp godoc
// @Summary Test SMTP configuration
// @Description Sends a test email to the currently authenticated admin's registered email address.
// @Tags admin-settings
// @Produce json
// @Security AdminAuth
// @Success 200 {object} map[string]string
// @Failure 400 {object} model.ApiError
// @Failure 500 {object} model.ApiError
// @Router /admin/api/settings/test-smtp [post]
func HandleTestSmtp(w http.ResponseWriter, r *http.Request) {
	usr := middleware.UserFromContext(r.Context())
	if usr == nil {
		utils.WriteErrorResponse(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	if usr.Email == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "no_email", "Admin account has no registered email address. Add an email to your profile before testing SMTP.")
		return
	}

	if err := email.SendTestEmail(usr.Email); err != nil {
		slog.Error("settings: SMTP test failed", "error", err, "email", usr.Email)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "smtp_error", "Failed to send test email. Check SMTP configuration.")
		return
	}

	utils.SuccessResponse(w, map[string]string{"message": "Test email sent to " + usr.Email}, http.StatusOK)
}
