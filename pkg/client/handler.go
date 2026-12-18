package client

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/eugenioenko/autentico/pkg/api"
	"github.com/eugenioenko/autentico/pkg/audit"
	"github.com/eugenioenko/autentico/pkg/model"
	"github.com/eugenioenko/autentico/pkg/utils"
)

// HandleRegister handles POST /oauth2/register (RFC 7591) and POST /admin/api/clients - creates a new client
// @Summary Register a new OAuth2 client
// @Description Registers a new OAuth2/OIDC client. Also available at /oauth2/register (RFC 7591 Dynamic Client Registration).
// @Tags admin-client
// @Accept json
// @Produce json
// @Param request body ClientCreateRequest true "Client registration request"
// @Security AdminAuth
// @Success 201 {object} ClientResponse
// @Failure 400 {object} model.AuthErrorResponse
// @Failure 409 {object} model.AuthErrorResponse "Client ID in use or retired"
// @Failure 500 {object} model.AuthErrorResponse
// @Router /oauth2/register [post]
// @Router /admin/api/clients [post]
func HandleRegister(w http.ResponseWriter, r *http.Request) {
	// RFC 7591 §3: The client registration endpoint MUST accept HTTP POST messages
	// with request parameters encoded in the entity body using the 'application/json' format.
	// RFC 7591 §2: The server MUST ignore any client metadata it does not understand.
	// (Go's json.Decoder silently ignores unknown fields by default.)
	var request ClientCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid JSON payload")
		return
	}

	if err := ValidateClientCreateRequest(request); err != nil {
		// RFC 7591 §3.2.2: invalid_client_metadata when a metadata field value is invalid.
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}

	if err := ValidateRedirectURIs(request.RedirectURIs); err != nil {
		// RFC 7591 §3.2.2: invalid_redirect_uri when redirect URI values are invalid.
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_redirect_uri", "Invalid redirect URI: "+err.Error())
		return
	}

	var response *ClientResponse
	var err error
	if request.ClientID != "" {
		response, err = CreateClientWithID(request.ClientID, request)
	} else {
		response, err = CreateClient(request)
	}
	if err != nil {
		// RFC 7591 §3.2.2: reject contradictory authentication metadata.
		if errors.Is(err, ErrInvalidClientMetadata) || errors.Is(err, ErrInvalidAccess) {
			utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
			return
		}

		// RFC 7592 §2.3: a new registration cannot claim a retired client ID.
		if strings.Contains(err.Error(), "client ID has been retired") {
			utils.WriteErrorResponse(w, http.StatusConflict, "conflict", "Client ID has been retired")
			return
		}
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			utils.WriteErrorResponse(w, http.StatusConflict, "conflict", "A client with that ID already exists")
			return
		}
		slog.Error("client: failed to create client", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to create client")
		return
	}

	// RFC 7591 §3.2.1: The server MUST return all registered metadata about this client.
	audit.Log(audit.EventClientCreated, audit.ActorFromRequest(r), audit.TargetClient, response.ClientID, nil, utils.GetClientIP(r))
	utils.WriteApiResponse(w, response, http.StatusCreated)
}

// HandleGetClient handles GET /oauth2/register/{client_id} (RFC 7591) and GET /admin/api/clients/{client_id}
// @Summary Get client information
// @Description Retrieves information about a registered client. Also available at /oauth2/register/{client_id}.
// @Tags admin-client
// @Produce json
// @Param client_id path string true "Client ID"
// @Security AdminAuth
// @Success 200 {object} ClientInfoResponse
// @Failure 404 {object} model.AuthErrorResponse
// @Router /oauth2/register/{client_id} [get]
// @Router /admin/api/clients/{client_id} [get]
func HandleGetClient(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("client_id")
	if clientID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Client ID is required")
		return
	}

	c, err := ClientByClientIDIncludingDisabled(clientID)
	if err != nil {
		utils.WriteErrorResponse(w, http.StatusNotFound, "invalid_client", "Client not found")
		return
	}

	writeClientInfo(w, c, http.StatusOK)
}

func writeClientInfo(w http.ResponseWriter, c *Client, status int) {
	items, err := ToInfoResponseWithAccess([]*Client{c})
	if err != nil {
		slog.Error("client: failed to load access lists", "error", err, "client_id", c.ClientID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to load client")
		return
	}
	utils.WriteApiResponse(w, items[0], status)
}

// HandleUpdateClient handles PUT /oauth2/register/{client_id} (RFC 7591) and PUT /admin/api/clients/{client_id}
// @Summary Update client information
// @Description Updates a registered client. Also available at /oauth2/register/{client_id}. Per-client override fields (access_token_expiration, refresh_token_expiration, authorization_code_expiration, allow_self_signup, sso_session_idle_timeout, trust_device_enabled, trust_device_expiration): omitting a field keeps the stored override, null clears it so the global setting applies, and a value sets it.
// @Description The client_updated audit event identifies changed access policy fields without listing members.
// @Tags admin-client
// @Accept json
// @Produce json
// @Param client_id path string true "Client ID"
// @Param request body ClientUpdateRequest true "Client update request"
// @Security AdminAuth
// @Success 200 {object} ClientInfoResponse
// @Failure 400 {object} model.AuthErrorResponse
// @Failure 404 {object} model.AuthErrorResponse
// @Router /oauth2/register/{client_id} [put]
// @Router /admin/api/clients/{client_id} [put]
func HandleUpdateClient(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("client_id")
	if clientID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Client ID is required")
		return
	}

	var request ClientUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Invalid JSON payload")
		return
	}

	if err := ValidateClientUpdateRequest(request); err != nil {
		// RFC 7591 §3.2.2: invalid_client_metadata when a metadata field value is invalid.
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}

	if len(request.RedirectURIs) > 0 {
		if err := ValidateRedirectURIs(request.RedirectURIs); err != nil {
			// RFC 7591 §3.2.2: invalid_redirect_uri when redirect URI values are invalid.
			utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_redirect_uri", "Invalid redirect URI: "+err.Error())
			return
		}
	}

	detail, err := updateClientWithDetail(clientID, request)
	if err != nil {
		// RFC 7591 §3.2.2: reject contradictory authentication metadata.
		if errors.Is(err, ErrInvalidClientMetadata) || errors.Is(err, ErrInvalidAccess) {
			utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
			return
		}

		if strings.Contains(err.Error(), "not found") {
			utils.WriteErrorResponse(w, http.StatusNotFound, "invalid_client", "Client not found")
			return
		}
		slog.Error("client: failed to update client", "error", err, "client_id", clientID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to update client")
		return
	}

	audit.Log(audit.EventClientUpdated, audit.ActorFromRequest(r), audit.TargetClient, clientID, detail, utils.GetClientIP(r))
	updated, err := ClientByClientIDIncludingDisabled(clientID)
	if errors.Is(err, ErrClientNotFound) {
		utils.WriteErrorResponse(w, http.StatusNotFound, "invalid_client", "Client not found")
		return
	}
	if err != nil {
		slog.Error("client: failed to reload updated client", "error", err, "client_id", clientID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to load client")
		return
	}
	writeClientInfo(w, updated, http.StatusOK)
}

// HandleDeleteClient permanently removes an OAuth registration (RFC 7592 §2.3).
// @Summary Permanently delete a client
// @Description Removes the registration, OAuth sessions, tokens, codes, access lists and consents. The client ID cannot be reused. To disable temporarily, use PUT with is_active=false.
// @Tags admin-client
// @Param client_id path string true "Client ID"
// @Security AdminAuth
// @Success 204 "No Content"
// @Failure 400 {object} model.AuthErrorResponse
// @Failure 403 {object} model.AuthErrorResponse "Built-in client"
// @Failure 404 {object} model.AuthErrorResponse
// @Failure 409 {object} model.AuthErrorResponse "Client belongs to a ForwardAuth app"
// @Failure 500 {object} model.AuthErrorResponse
// @Router /oauth2/register/{client_id} [delete]
// @Router /admin/api/clients/{client_id} [delete]
func HandleDeleteClient(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("client_id")
	// RFC 7592 §2.3: deletion targets a single identified registration.
	if clientID == "" {
		utils.WriteErrorResponse(w, http.StatusBadRequest, "invalid_request", "Client ID is required")
		return
	}

	name, err := deleteClientWithName(clientID)
	switch {
	case errors.Is(err, errBuiltInClient):
		// RFC 7592 §2.3: deletion forbidden by server policy.
		utils.WriteErrorResponse(w, http.StatusForbidden, "access_denied", err.Error())
	case errors.Is(err, errProtectedApp):
		// RFC 7592 §2.3: a linked registration must outlive its protected app.
		utils.WriteErrorResponse(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, ErrClientNotFound):
		// RFC 7592 §2.3: the admin API distinguishes a missing registration from missing credentials.
		utils.WriteErrorResponse(w, http.StatusNotFound, "invalid_client", "Client not found")
	case err != nil:
		// RFC 7592 §2.3: failed cleanup must not signal successful deprovisioning.
		slog.Error("client: failed to delete client", "error", err, "client_id", clientID)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to delete client")
	default:
		// RFC 7592 §2.3: successful deletion returns 204 with no body.
		audit.Log(audit.EventClientDeleted, audit.ActorFromRequest(r), audit.TargetClient, clientID, map[string]string{"client_name": name}, utils.GetClientIP(r))
		w.WriteHeader(http.StatusNoContent)
	}
}

// HandleAdminListClients handles GET /admin/api/clients with search, sort, filter, pagination
// @Summary List clients with pagination
// @Description Lists clients with server-side sorting, filtering, search, and pagination.
// @Tags admin-client
// @Produce json
// @Security AdminAuth
// @Param sort query string false "Sort field (created_at, client_name, client_id, client_type)"
// @Param order query string false "Sort order (asc, desc)"
// @Param search query string false "Search by client_name or client_id"
// @Param client_type query string false "Filter by client type (confidential, public)"
// @Param is_active query string false "Filter by active status (1, 0)"
// @Param limit query integer false "Max results per page (1–100)" default(100)
// @Param offset query integer false "Number of results to skip" default(0)
// @Success 200 {object} model.ListResponse[ClientInfoResponse]
// @Failure 500 {object} model.AuthErrorResponse
// @Router /admin/api/clients [get]
func HandleAdminListClients(w http.ResponseWriter, r *http.Request) {
	params := api.ParseListParams(r)
	params.Filters = api.ParseFilters(r, clientListConfig.AllowedFilters)
	if params.Order == "" {
		params.Order = "desc"
	}

	clients, total, err := ListClientsWithParams(params)
	if err != nil {
		slog.Error("client: failed to list clients", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to list clients")
		return
	}

	items, err := ToInfoResponseWithAccess(clients)
	if err != nil {
		slog.Error("client: failed to load access lists", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to list clients")
		return
	}

	utils.SuccessResponse(w, model.ListResponse[*ClientInfoResponse]{Items: items, Total: total})
}
