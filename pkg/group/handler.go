package group

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/eugenioenko/autentico/pkg/api"
	"github.com/eugenioenko/autentico/pkg/audit"
	"github.com/eugenioenko/autentico/pkg/model"
	"github.com/eugenioenko/autentico/pkg/utils"
)

// HandleListGroups godoc
// @Summary List all groups
// @Description Requires the autentico-admin audience and the admin or directory role.
// @Tags admin-groups
// @Produce json
// @Param sort query string false "Sort field (name, created_at, updated_at)"
// @Param order query string false "Sort order (asc, desc)" default(asc)
// @Param search query string false "Search across name and description"
// @Param limit query integer false "Max results per page (1–100)" default(100)
// @Param offset query integer false "Number of results to skip" default(0)
// @Security AdminAuth
// @Success 200 {object} model.ListResponse[GroupResponse]
// @Failure 401 {object} model.AuthErrorResponse
// @Failure 403 {object} model.AuthErrorResponse
// @Router /admin/api/groups [get]
func HandleListGroups(w http.ResponseWriter, r *http.Request) {
	handleListGroups(w, r, false)
}

func HandleDirectoryListGroups(w http.ResponseWriter, r *http.Request) {
	handleListGroups(w, r, true)
}

func handleListGroups(w http.ResponseWriter, r *http.Request, activeOnly bool) {
	params := api.ParseListParams(r)
	params.Filters = api.ParseFilters(r, groupListConfig.AllowedFilters)

	groups, total, err := listGroupsWithParams(params, activeOnly)
	if err != nil {
		slog.Error("group: failed to list groups", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to list groups")
		return
	}
	utils.SuccessResponse(w, model.ListResponse[GroupResponse]{
		Items: groups,
		Total: total,
	}, http.StatusOK)
}

// HandleCreateGroup godoc
// @Summary Create a new group
// @Tags admin-groups
// @Accept json
// @Produce json
// @Param group body GroupCreateRequest true "Group creation payload"
// @Security AdminAuth
// @Success 201 {object} GroupResponse
// @Failure 400 {object} model.ApiError
// @Router /admin/api/groups [post]
func HandleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var request GroupCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid request payload")
		return
	}
	if err := ValidateGroupCreateRequest(request); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	response, err := CreateGroup(request.Name, request.Description)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			utils.WriteErrorResponse(w, http.StatusConflict, "conflict", "A group with that name already exists")
			return
		}
		slog.Error("group: failed to create group", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to create group")
		return
	}
	// OWASP Logging Cheat Sheet (Event attributes): record actor and target after a successful administrative change.
	audit.Log(audit.EventGroupCreated, audit.ActorFromRequest(r), audit.TargetGroup, response.ID, nil, utils.GetClientIP(r))
	utils.SuccessResponse(w, response, http.StatusCreated)
}

// HandleGetGroup godoc
// @Summary Get a group by ID
// @Description Requires the autentico-admin audience and the admin or directory role.
// @Tags admin-groups
// @Produce json
// @Param id path string true "Group ID"
// @Security AdminAuth
// @Success 200 {object} GroupResponse
// @Failure 404 {object} model.ApiError
// @Failure 401 {object} model.AuthErrorResponse
// @Failure 403 {object} model.AuthErrorResponse
// @Router /admin/api/groups/{id} [get]
func HandleGetGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing group id")
		return
	}
	g, err := GroupByID(id)
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "Group not found")
		return
	}
	utils.SuccessResponse(w, g.ToResponse(), http.StatusOK)
}

// HandleUpdateGroup godoc
// @Summary Update a group
// @Tags admin-groups
// @Accept json
// @Produce json
// @Param id path string true "Group ID"
// @Param group body GroupUpdateRequest true "Group update payload"
// @Security AdminAuth
// @Success 200 {object} GroupResponse
// @Failure 400 {object} model.ApiError
// @Failure 404 {object} model.ApiError
// @Router /admin/api/groups/{id} [put]
func HandleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing group id")
		return
	}
	var req GroupUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid request payload")
		return
	}
	if err := ValidateGroupUpdateRequest(req); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := UpdateGroup(id, req); err != nil {
		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "Group not found")
			return
		}
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			utils.WriteErrorResponse(w, http.StatusConflict, "conflict", "A group with that name already exists")
			return
		}
		slog.Error("group: failed to update group", "error", err, "group_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to update group")
		return
	}
	// OWASP Logging Cheat Sheet (Event attributes): the update has succeeded even if the response read fails.
	audit.Log(audit.EventGroupUpdated, audit.ActorFromRequest(r), audit.TargetGroup, id, nil, utils.GetClientIP(r))
	g, err := GroupByID(id)
	if err != nil {
		slog.Error("group: failed to read group after update", "error", err, "group_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read group")
		return
	}
	utils.SuccessResponse(w, g.ToResponse(), http.StatusOK)
}

// HandleDeleteGroup godoc
// @Summary Delete a group
// @Tags admin-groups
// @Produce json
// @Param id path string true "Group ID"
// @Security AdminAuth
// @Success 200 {object} map[string]string
// @Failure 404 {object} model.ApiError
// @Router /admin/api/groups/{id} [delete]
func HandleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing group id")
		return
	}
	if err := DeleteGroup(id); err != nil {
		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "Group not found")
			return
		}
		slog.Error("group: failed to delete group", "error", err, "group_id", id)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to delete group")
		return
	}
	// OWASP Logging Cheat Sheet (Event attributes): record the successful change with its actor and affected target.
	audit.Log(audit.EventGroupDeleted, audit.ActorFromRequest(r), audit.TargetGroup, id, nil, utils.GetClientIP(r))
	utils.SuccessResponse(w, map[string]string{"message": "group deleted"}, http.StatusOK)
}

// HandleListMembers godoc
// @Summary List members of a group
// @Description Requires the autentico-admin audience and the admin or directory role.
// @Tags admin-groups
// @Produce json
// @Param id path string true "Group ID"
// @Security AdminAuth
// @Success 200 {array} GroupMemberResponse
// @Failure 401 {object} model.AuthErrorResponse
// @Failure 403 {object} model.AuthErrorResponse
// @Router /admin/api/groups/{id}/members [get]
func HandleListMembers(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	if groupID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing group id")
		return
	}
	if _, err := GroupByID(groupID); err != nil {
		utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "Group not found")
		return
	}
	members, err := MembersByGroupID(groupID)
	if err != nil {
		slog.Error("group: failed to list members", "error", err, "group_id", groupID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to list members")
		return
	}
	utils.SuccessResponse(w, members, http.StatusOK)
}

// HandleAddMember godoc
// @Summary Add a user to a group
// @Tags admin-groups
// @Accept json
// @Produce json
// @Param id path string true "Group ID"
// @Param member body GroupMemberRequest true "Member payload"
// @Security AdminAuth
// @Success 201 {object} map[string]string
// @Failure 400 {object} model.ApiError
// @Failure 409 {object} model.ApiError
// @Router /admin/api/groups/{id}/members [post]
func HandleAddMember(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	if groupID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing group id")
		return
	}
	var req GroupMemberRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid request payload")
		return
	}
	if req.UserID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user_id")
		return
	}
	if err := AddMember(groupID, req.UserID); err != nil {
		if strings.Contains(err.Error(), "already a member") {
			utils.WriteErrorResponse(w, http.StatusConflict, "conflict", "User is already a member of this group")
			return
		}
		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User or group not found")
			return
		}
		slog.Error("group: failed to add member", "error", err, "group_id", groupID, "user_id", req.UserID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to add member")
		return
	}
	// OWASP Logging Cheat Sheet (Event attributes): record the successful change with its actor and affected target.
	audit.Log(audit.EventGroupMemberAdded, audit.ActorFromRequest(r), audit.TargetGroup, groupID, audit.Detail("user_id", req.UserID), utils.GetClientIP(r))
	utils.SuccessResponse(w, map[string]string{"message": "member added"}, http.StatusCreated)
}

// HandleRemoveMember godoc
// @Summary Remove a user from a group
// @Tags admin-groups
// @Produce json
// @Param id path string true "Group ID"
// @Param user_id path string true "User ID"
// @Security AdminAuth
// @Success 200 {object} map[string]string
// @Failure 404 {object} model.ApiError
// @Router /admin/api/groups/{id}/members/{user_id} [delete]
func HandleRemoveMember(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	userID := r.PathValue("user_id")
	if groupID == "" || userID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing group id or user id")
		return
	}
	if err := RemoveMember(groupID, userID); err != nil {
		if strings.Contains(err.Error(), "not a member") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User is not a member of this group")
			return
		}
		slog.Error("group: failed to remove member", "error", err, "group_id", groupID, "user_id", userID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to remove member")
		return
	}
	// OWASP Logging Cheat Sheet (Event attributes): record the successful change with its actor and affected target.
	audit.Log(audit.EventGroupMemberRemoved, audit.ActorFromRequest(r), audit.TargetGroup, groupID, audit.Detail("user_id", userID), utils.GetClientIP(r))
	utils.SuccessResponse(w, map[string]string{"message": "member removed"}, http.StatusOK)
}

// HandleGetUserGroups godoc
// @Summary Get groups for a user
// @Description Requires the autentico-admin audience and the admin or directory role.
// @Tags admin-groups
// @Produce json
// @Param id path string true "User ID"
// @Security AdminAuth
// @Success 200 {array} GroupResponse
// @Failure 401 {object} model.AuthErrorResponse
// @Failure 403 {object} model.AuthErrorResponse
// @Router /admin/api/users/{id}/groups [get]
func HandleGetUserGroups(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	if userID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Missing user id")
		return
	}
	groups, err := GroupsByUserID(userID)
	if err != nil {
		slog.Error("group: failed to list groups for user", "error", err, "user_id", userID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to list groups")
		return
	}
	utils.SuccessResponse(w, groups, http.StatusOK)
}

// HandleDirectoryGroup reports the same active member count as the directory list.
func HandleDirectoryGroup(w http.ResponseWriter, r *http.Request) {
	groups, err := directoryGroupByID(r.PathValue("id"))
	if err != nil {
		// Security invariants §Admin API access: never fall back to admin data.
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read group")
		return
	}
	if len(groups) == 0 {
		// Security invariants §Admin API access: mirror the admin lookup for unknown groups.
		utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "Group not found")
		return
	}
	utils.SuccessResponse(w, groups[0], http.StatusOK)
}

func HandleDirectoryUserGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := directoryGroupsByUserID(r.PathValue("id"))
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to list groups")
		return
	}
	utils.SuccessResponse(w, groups, http.StatusOK)
}
