package user

import (
	"log/slog"
	"net/http"

	"github.com/eugenioenko/autentico/pkg/api"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/group"
	"github.com/eugenioenko/autentico/pkg/model"
	"github.com/eugenioenko/autentico/pkg/utils"
)

// DirectoryUser is an allowlist independent of the administrative UserResponse.
// Security invariants §Admin API access: never fetch credentials or account state.
type DirectoryUser struct {
	ID                string   `json:"id"`
	Username          string   `json:"username"`
	Email             string   `json:"email"`
	Groups            []string `json:"groups,omitempty"`
	GivenName         string   `json:"given_name,omitempty"`
	FamilyName        string   `json:"family_name,omitempty"`
	MiddleName        string   `json:"middle_name,omitempty"`
	Nickname          string   `json:"nickname,omitempty"`
	Website           string   `json:"website,omitempty"`
	Gender            string   `json:"gender,omitempty"`
	Birthdate         string   `json:"birthdate,omitempty"`
	ProfileURL        string   `json:"profile,omitempty"`
	PhoneNumber       string   `json:"phone_number,omitempty"`
	Picture           string   `json:"picture,omitempty"`
	Locale            string   `json:"locale,omitempty"`
	Zoneinfo          string   `json:"zoneinfo,omitempty"`
	AddressStreet     string   `json:"address_street,omitempty"`
	AddressLocality   string   `json:"address_locality,omitempty"`
	AddressRegion     string   `json:"address_region,omitempty"`
	AddressPostalCode string   `json:"address_postal_code,omitempty"`
	AddressCountry    string   `json:"address_country,omitempty"`
}

// Security invariants §Admin API access: hidden fields must not affect matches,
// counts or ordering. Use a stable sort even when many names are identical.
var directoryListConfig = api.ListConfig{
	AllowedSort: map[string]bool{
		"id": true, "username": true, "email": true, "given_name": true,
		"family_name": true, "middle_name": true, "nickname": true, "phone_number": true,
	},
	SearchColumns: []string{"id", "username", "email", "given_name", "family_name", "middle_name", "nickname", "phone_number"},
	DefaultSort:   "username",
	TieBreaker:    "id",
	TableAlias:    "users",
}

func directoryUsers(r *http.Request) (model.ListResponse[DirectoryUser], error) {
	var result model.ListResponse[DirectoryUser]
	from := " FROM users WHERE users.deactivated_at IS NULL"
	var args []any
	var order string
	// Security invariants §Admin API access: detail lookups ignore list parameters.
	if id := r.PathValue("id"); id != "" {
		from += " AND users.id = ?"
		args = append(args, id)
	} else {
		// Only group membership can filter the directory, including the total.
		if name := r.URL.Query().Get("group"); name != "" {
			from += " AND users.id IN (SELECT ug.user_id FROM user_groups ug JOIN groups g ON g.id = ug.group_id WHERE g.name = ?)"
			args = append(args, name)
		}
		list := api.BuildListQuery(api.ParseListParams(r), directoryListConfig)
		from += list.Where
		args = append(args, list.Args...)
		order = list.Order
		if err := db.GetDB().QueryRowContext(r.Context(), "SELECT COUNT(*)"+from, args...).Scan(&result.Total); err != nil {
			return result, err
		}
	}

	const fields = `SELECT id, username, COALESCE(email, ''), given_name, family_name, middle_name,
		nickname, website, gender, birthdate, profile, phone_number, picture, locale, zoneinfo,
		address_street, address_locality, address_region, address_postal_code, address_country`
	rows, err := db.GetDB().QueryContext(r.Context(), fields+from+order, args...)
	if err != nil {
		return result, err
	}
	defer func() { _ = rows.Close() }()

	result.Items = []DirectoryUser{}
	var ids []string
	for rows.Next() {
		var u DirectoryUser
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.GivenName, &u.FamilyName, &u.MiddleName,
			&u.Nickname, &u.Website, &u.Gender, &u.Birthdate, &u.ProfileURL, &u.PhoneNumber, &u.Picture,
			&u.Locale, &u.Zoneinfo, &u.AddressStreet, &u.AddressLocality, &u.AddressRegion, &u.AddressPostalCode, &u.AddressCountry); err != nil {
			return result, err
		}
		ids = append(ids, u.ID)
		result.Items = append(result.Items, u)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	// Security invariants §Admin API access: resolve memberships only for this page.
	names, err := group.GroupNamesByUserIDs(ids)
	if err != nil {
		return result, err
	}
	for i, id := range ids {
		result.Items[i].Groups = names[id]
	}
	return result, nil
}

// HandleDirectoryUsers serves both user reads with the same field allowlist.
func HandleDirectoryUsers(w http.ResponseWriter, r *http.Request) {
	result, err := directoryUsers(r)
	if err != nil {
		// Security invariants §Admin API access: never fall back to admin data.
		slog.Error("directory: failed to read users", "error", err)
		utils.WriteErrorResponse(w, http.StatusInternalServerError, "server_error", "Failed to read users")
		return
	}
	if r.PathValue("id") != "" {
		// Security invariants §Admin API access: missing and inactive users look identical.
		if len(result.Items) == 0 {
			utils.WriteErrorResponse(w, http.StatusNotFound, "not_found", "User not found")
			return
		}
		utils.SuccessResponse(w, result.Items[0], http.StatusOK)
		return
	}
	utils.SuccessResponse(w, result, http.StatusOK)
}
