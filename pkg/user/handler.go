package user

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/eugenioenko/autentico/pkg/api"
	"github.com/eugenioenko/autentico/pkg/audit"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/group"
	"github.com/eugenioenko/autentico/pkg/model"
	"github.com/eugenioenko/autentico/pkg/utils"
)

// HandleCreateUser godoc
// @Summary Create a new user
// @Description Registers a new user in the system (admin only)
// @Tags admin-users
// @Accept json
// @Produce json
// @Param user body UserCreateRequest true "User creation payload"
// @Security AdminAuth
// @Success 201 {object} UserResponse
// @Failure 400 {object} model.ApiError
// @Failure 500 {object} model.ApiError
// @Router /admin/api/users [post]
func HandleCreateUser(w http.ResponseWriter, r *http.Request) {
	var request UserCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid request payload")
		return
	}
	request.Username = strings.TrimSpace(request.Username)
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	err := ValidateUserCreateRequest(request)
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("User validation error. %v", err))
		return
	}
	if config.Get().ProfileFieldEmail == "is_username" && request.Email == "" {
		request.Username = strings.ToLower(request.Username)
		request.Email = request.Username
	}
	response, err := CreateUserWithRole(request.Username, request.Password, request.Email, request.Role)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "A user with that username or email already exists")
			return
		}
		slog.Error("user: failed to create user", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to create user")
		return
	}
	admin := audit.ActorFromRequest(r)
	audit.Log(audit.EventUserCreated, admin, audit.TargetUser, response.ID, audit.Detail("source", "admin"), utils.GetClientIP(r))
	utils.SuccessResponse(w, response, http.StatusCreated)
}

// HandleGetUser godoc
// @Summary Get a user by ID
// @Description Requires the autentico-admin audience. Admins receive full user records. Directory callers receive ID, username, email, profile fields and group names only.
// @Tags admin-users
// @Produce json
// @Param id path string true "User ID"
// @Security AdminAuth
// @Success 200 {object} UserResponse
// @Failure 400 {object} model.ApiError
// @Failure 404 {object} model.ApiError
// @Failure 401 {object} model.AuthErrorResponse
// @Failure 403 {object} model.AuthErrorResponse
// @Router /admin/api/users/{id} [get]
func HandleGetUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	result, err := UserByID(id)
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User not found")
		return
	}
	utils.SuccessResponse(w, result.ToResponse(), http.StatusOK)
}

// HandleUpdateUser godoc
// @Summary Update a user
// @Tags admin-users
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Param user body UserUpdateRequest true "User update payload"
// @Security AdminAuth
// @Success 200 {object} UserResponse
// @Failure 400 {object} model.ApiError
// @Failure 409 {object} model.ApiError "last_active_admin"
// @Failure 500 {object} model.ApiError
// @Router /admin/api/users/{id} [put]
func HandleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	var req UserUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid request payload")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	// In is_username mode, keep username and email in sync
	if config.Get().ProfileFieldEmail == "is_username" && req.Username != "" {
		req.Username = strings.ToLower(req.Username)
		req.Email = req.Username
	}
	if err := ValidateUserUpdateRequest(req); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	err := UpdateUser(id, req)
	if err != nil {
		// OWASP Authorization §Exit Safely: denied mutations preserve admin access.
		if errors.Is(err, ErrLastActiveAdmin) {
			utils.WriteErrorResponse(w, http.StatusConflict, "last_active_admin", err.Error())
			return
		}
		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User not found")
			return
		}
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			utils.WriteErrorResponse(w, http.StatusConflict, "conflict", "A user with that username or email already exists")
			return
		}
		slog.Error("user: failed to update user", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to update user")
		return
	}
	admin := audit.ActorFromRequest(r)
	audit.Log(audit.EventUserUpdated, admin, audit.TargetUser, id, nil, utils.GetClientIP(r))
	result, err := UserByID(id)
	if err != nil {
		slog.Error("user: failed to read user after update", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read user")
		return
	}
	utils.SuccessResponse(w, result.ToResponse(), http.StatusOK)
}

// HandleDeleteUser godoc
// @Summary Permanently delete a user
// @Description Hard-deletes a user and all associated data (tokens, sessions, group memberships, passkeys, etc.)
// @Tags admin-users
// @Produce json
// @Param id path string true "User ID"
// @Security AdminAuth
// @Success 204
// @Failure 400 {object} model.ApiError
// @Failure 404 {object} model.ApiError
// @Failure 409 {object} model.ApiError "last_active_admin"
// @Failure 500 {object} model.ApiError
// @Router /admin/api/users/{id} [delete]
func HandleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	// Check user exists (including deactivated users)
	u, err := UserByIDIncludingDeactivated(id)
	if err != nil || u == nil {
		utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User not found")
		return
	}
	if err := HardDeleteUser(id); err != nil {
		// OWASP Authorization §Exit Safely: denied mutations preserve admin access.
		if errors.Is(err, ErrLastActiveAdmin) {
			utils.WriteErrorResponse(w, http.StatusConflict, "last_active_admin", err.Error())
			return
		}
		slog.Error("user: failed to delete user", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to delete user")
		return
	}
	admin := audit.ActorFromRequest(r)
	audit.Log(audit.EventUserDeleted, admin, audit.TargetUser, id, nil, utils.GetClientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

// HandleDeactivateUser godoc
// @Summary Deactivate a user
// @Description Soft-disables a user account, immediately revoking all tokens and deactivating all sessions.
// @Tags admin-users
// @Produce json
// @Param id path string true "User ID"
// @Security AdminAuth
// @Success 204
// @Failure 400 {object} model.ApiError
// @Failure 404 {object} model.ApiError
// @Failure 409 {object} model.ApiError "last_active_admin"
// @Failure 500 {object} model.ApiError
// @Router /admin/api/users/{id}/deactivate [post]
func HandleDeactivateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	err := DeactivateUser(id)
	if err != nil {
		// OWASP Authorization §Exit Safely: denied mutations preserve admin access.
		if errors.Is(err, ErrLastActiveAdmin) {
			utils.WriteErrorResponse(w, http.StatusConflict, "last_active_admin", err.Error())
			return
		}
		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User not found or already deactivated")
			return
		}
		slog.Error("user: failed to deactivate user", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to deactivate user")
		return
	}
	admin := audit.ActorFromRequest(r)
	audit.Log(audit.EventUserDeactivated, admin, audit.TargetUser, id, nil, utils.GetClientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

// HandleRevokeUserSessions godoc
// @Summary Revoke all sessions for a user
// @Description Force-revokes all tokens, OAuth sessions, and IdP sessions for the specified user without deactivating the account.
// @Tags admin-users
// @Produce json
// @Param id path string true "User ID"
// @Security AdminAuth
// @Success 204
// @Failure 400 {object} model.ApiError
// @Failure 500 {object} model.ApiError
// @Router /admin/api/users/{id}/revoke-sessions [post]
func HandleRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	if err := RevokeAllUserAccess(id); err != nil {
		slog.Error("user: failed to revoke sessions", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to revoke sessions")
		return
	}
	admin := audit.ActorFromRequest(r)
	audit.Log(audit.EventAllUserSessionsRevoked, admin, audit.TargetUser, id, nil, utils.GetClientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

// HandleReactivateUser godoc
// @Summary Reactivate a deactivated user
// @Description Clears the deactivated status, allowing the user to log in again.
// @Tags admin-users
// @Produce json
// @Param id path string true "User ID"
// @Security AdminAuth
// @Success 204
// @Failure 400 {object} model.ApiError
// @Failure 404 {object} model.ApiError
// @Failure 500 {object} model.ApiError
// @Router /admin/api/users/{id}/reactivate [post]
func HandleReactivateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	err := ReactivateUser(id)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User not found or not deactivated")
			return
		}
		slog.Error("user: failed to reactivate user", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to reactivate user")
		return
	}
	admin := audit.ActorFromRequest(r)
	audit.Log(audit.EventUserReactivated, admin, audit.TargetUser, id, nil, utils.GetClientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

// HandleListUsers godoc
// @Summary List all users
// @Description Requires the autentico-admin audience. Admins receive full user records. Directory callers receive ID, username, email, profile fields and group names only. Directory queries support search, profile sorting, paging and group filtering. Role, verification and timestamp parameters are ignored.
// @Tags admin-users
// @Produce json
// @Param sort query string false "Sort field (username, email, created_at, updated_at, role, id, given_name, family_name, middle_name, nickname, phone_number)"
// @Param order query string false "Sort order (asc, desc)" default(desc)
// @Param search query string false "Search across username, email, id, given_name, family_name, middle_name, nickname, phone_number"
// @Param limit query integer false "Max results per page (1–100)" default(100)
// @Param offset query integer false "Number of results to skip" default(0)
// @Param role query string false "Filter by role (admin, directory, user). Admin only"
// @Param is_email_verified query string false "Filter by email verification (0, 1)"
// @Param totp_verified query string false "Filter by MFA enrollment (0, 1)"
// @Param group query string false "Filter by group name"
// @Param created_at_from query string false "Filter users created after (ISO 8601)"
// @Param created_at_to query string false "Filter users created before (ISO 8601)"
// @Security AdminAuth
// @Success 200 {object} model.ListResponse[UserResponse]
// @Failure 500 {object} model.ApiError
// @Failure 401 {object} model.AuthErrorResponse
// @Failure 403 {object} model.AuthErrorResponse
// @Router /admin/api/users [get]
func HandleListUsers(w http.ResponseWriter, r *http.Request) {
	params := api.ParseListParams(r)
	params.Filters = api.ParseFilters(r, userListConfig.AllowedFilters)
	if groupName := r.URL.Query().Get("group"); groupName != "" {
		params.Filters["group"] = groupName
	}
	dateWhere, dateArgs, dateErr := api.ParseDateRange(r, map[string]string{
		"created_at": "users.created_at",
	})
	if dateErr != nil {
		utils.ErrorResponse(w, dateErr.Error(), http.StatusBadRequest)
		return
	}

	users, total, err := ListUsersWithParams(params, dateWhere, dateArgs)
	if err != nil {
		slog.Error("user: failed to list users", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to list users")
		return
	}

	userIDs := make([]string, len(users))
	for i, u := range users {
		userIDs[i] = u.ID
	}
	groupMap, _ := group.GroupNamesByUserIDs(userIDs)

	var items []UserResponse
	for _, u := range users {
		resp := u.ToResponse()
		if names, ok := groupMap[u.ID]; ok {
			resp.Groups = names
		}
		items = append(items, resp)
	}
	if items == nil {
		items = []UserResponse{}
	}

	utils.SuccessResponse(w, model.ListResponse[UserResponse]{
		Items: items,
		Total: total,
	}, http.StatusOK)
}

// HandleUnlockUser unlocks a user account after multiple failed login attempts.
// @Summary Unlock user account
// @Description Resets the failed login attempts and clears the lockout time for a user.
// @Tags admin-users
// @Produce json
// @Param id path string true "User ID"
// @Security AdminAuth
// @Success 200 {object} UserResponse
// @Router /admin/api/users/{id}/unlock [post]
func HandleUnlockUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	err := UnlockUser(id)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User not found")
			return
		}
		slog.Error("user: failed to unlock user", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to unlock user")
		return
	}
	admin := audit.ActorFromRequest(r)
	audit.Log(audit.EventUserUnlocked, admin, audit.TargetUser, id, nil, utils.GetClientIP(r))
	result, err := UserByID(id)
	if err != nil {
		slog.Error("user: failed to read user after unlock", "error", err, "user_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read user")
		return
	}
	utils.SuccessResponse(w, result.ToResponse(), http.StatusOK)
}

// HandleLookupUsers godoc
// @Summary Batch lookup users by identifiers
// @Description Resolves a list of user IDs, emails, and/or usernames into full user profiles in a single call. Maximum 100 identifiers total across all fields per request. Designed for external systems (e.g. ABAC policy engines) that need to resolve known identifiers into user data. Returns both matched users and any identifiers that could not be found.
// @Tags admin-users
// @Accept json
// @Produce json
// @Param body body LookupUsersRequest true "Lookup request with IDs, emails, and/or usernames"
// @Security AdminAuth
// @Success 200 {object} model.ApiResponse[LookupUsersResponse]
// @Failure 400 {object} model.AuthErrorResponse
// @Failure 500 {object} model.AuthErrorResponse
// @Router /admin/api/users/lookup [post]
func HandleLookupUsers(w http.ResponseWriter, r *http.Request) {
	var req LookupUsersRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid request payload")
		return
	}

	totalIdentifiers := len(req.IDs) + len(req.Emails) + len(req.Usernames)
	if totalIdentifiers == 0 {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "At least one identifier (id, email, or username) is required")
		return
	}
	if totalIdentifiers > LookupMaxIdentifiers {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request",
			fmt.Sprintf("Too many identifiers: %d exceeds maximum of %d", totalIdentifiers, LookupMaxIdentifiers))
		return
	}

	for i := range req.Emails {
		req.Emails[i] = strings.ToLower(strings.TrimSpace(req.Emails[i]))
	}
	for i := range req.IDs {
		req.IDs[i] = strings.TrimSpace(req.IDs[i])
	}
	for i := range req.Usernames {
		req.Usernames[i] = strings.TrimSpace(req.Usernames[i])
	}

	users, err := LookupUsers(req.IDs, req.Emails, req.Usernames)
	if err != nil {
		slog.Error("user: failed to lookup users", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to lookup users")
		return
	}

	foundIDs := make(map[string]bool)
	foundEmails := make(map[string]bool)
	foundUsernames := make(map[string]bool)
	userIDs := make([]string, len(users))
	for i, u := range users {
		userIDs[i] = u.ID
		foundIDs[u.ID] = true
		foundEmails[strings.ToLower(u.Email)] = true
		foundUsernames[u.Username] = true
	}

	groupMap, _ := group.GroupNamesByUserIDs(userIDs)

	items := make([]UserResponse, 0, len(users))
	for _, u := range users {
		resp := u.ToResponse()
		if names, ok := groupMap[u.ID]; ok {
			resp.Groups = names
		}
		items = append(items, resp)
	}

	notFound := LookupNotFound{
		IDs:       make([]string, 0),
		Emails:    make([]string, 0),
		Usernames: make([]string, 0),
	}
	for _, id := range req.IDs {
		if !foundIDs[id] {
			notFound.IDs = append(notFound.IDs, id)
		}
	}
	for _, email := range req.Emails {
		if !foundEmails[email] {
			notFound.Emails = append(notFound.Emails, email)
		}
	}
	for _, username := range req.Usernames {
		if !foundUsernames[username] {
			notFound.Usernames = append(notFound.Usernames, username)
		}
	}

	utils.SuccessResponse(w, LookupUsersResponse{
		Items:    items,
		NotFound: notFound,
	})
}
