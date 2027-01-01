package admin

import (
	"net/http"

	"github.com/eugenioenko/autentico/pkg/group"
	"github.com/eugenioenko/autentico/pkg/middleware"
	"github.com/eugenioenko/autentico/pkg/user"
)

// RegisterDirectoryRoutes is the complete list of shared admin and directory
// reads (security-invariants.md, Admin API access). All writes stay admin-only.
func RegisterDirectoryRoutes(mux *http.ServeMux) {
	read := middleware.DirectoryAuthMiddleware
	mux.Handle("GET /admin/api/users", read(user.HandleListUsers, user.HandleDirectoryUsers))
	mux.Handle("GET /admin/api/users/{id}", read(user.HandleGetUser, user.HandleDirectoryUsers))
	mux.Handle("GET /admin/api/users/{id}/groups", read(group.HandleGetUserGroups, group.HandleDirectoryUserGroups))
	mux.Handle("GET /admin/api/groups", read(group.HandleListGroups, group.HandleDirectoryListGroups))
	mux.Handle("GET /admin/api/groups/{id}", read(group.HandleGetGroup, group.HandleDirectoryGroup))
	mux.Handle("GET /admin/api/groups/{id}/members", read(group.HandleListMembers, group.HandleListMembers))
}
