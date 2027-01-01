package user

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/require"
)

func TestDirectoryRoleValidation(t *testing.T) {
	testutils.WithConfigOverride(t, func() {
		config.Values.ProfileFieldEmail = "optional"
		config.Values.ValidationMinUsernameLength = 3
		config.Values.ValidationMaxUsernameLength = 50
		config.Values.ValidationMinPasswordLength = 6
		config.Values.ValidationMaxPasswordLength = 100
	})
	for _, role := range []string{"directory", "Directory", "directory:read", " directory", "owner"} {
		create := ValidateUserCreateRequest(UserCreateRequest{Username: "reader", Password: "Password123!", Role: role})
		update := ValidateUserUpdateRequest(UserUpdateRequest{Role: role})
		if role == "directory" {
			require.NoError(t, create)
			require.NoError(t, update)
		} else {
			require.ErrorContains(t, create, "role is invalid")
			require.ErrorContains(t, update, "role is invalid")
		}
	}
}

func TestDirectoryCannotReplaceLastAdmin(t *testing.T) {
	testutils.WithTestDB(t)
	insertAdmin(t, "last")
	testutils.InsertTestUser(t, "reader")
	require.NoError(t, UpdateUser("reader", UserUpdateRequest{Role: "directory"}))
	require.ErrorIs(t, UpdateUser("last", UserUpdateRequest{Role: "directory"}), ErrLastActiveAdmin)
	require.ErrorIs(t, DeactivateUser("last"), ErrLastActiveAdmin)
}

func TestDirectoryUserFields(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.InsertTestUser(t, "alice")
	testutils.InsertTestGroup(t, "team", "staff")
	testutils.InsertTestGroupMembership(t, "alice", "team")
	// Deliberately unreadable TOTP data must never reach the profile query.
	_, err := db.GetDB().Exec(`UPDATE users SET role='admin', totp_secret='unreadable', totp_verified=1,
		failed_login_attempts=3, locked_until=CURRENT_TIMESTAMP, is_email_verified=1, phone_number_verified=1,
		given_name='Alice', family_name='Smith', middle_name='Ann', nickname='Al', website='https://example.com',
		gender='female', birthdate='1995-01-02', profile='https://example.com/me', phone_number='12345',
		picture='https://example.com/pic', locale='en', zoneinfo='UTC', address_street='123 Road',
		address_locality='Town', address_region='CA', address_postal_code='90000', address_country='US'`)
	require.NoError(t, err)
	const profile = `{"id":"alice","username":"user_alice","email":"alice@test.com","groups":["staff"],
		"given_name":"Alice","family_name":"Smith","middle_name":"Ann","nickname":"Al","website":"https://example.com",
		"gender":"female","birthdate":"1995-01-02","profile":"https://example.com/me","phone_number":"12345",
		"picture":"https://example.com/pic","locale":"en","zoneinfo":"UTC","address_street":"123 Road",
		"address_locality":"Town","address_region":"CA","address_postal_code":"90000","address_country":"US"}`
	for id, expected := range map[string]string{
		"alice": `{"data":` + profile + `}`,
		"":      `{"data":{"items":[` + profile + `],"total":1}}`,
	} {
		req := httptest.NewRequest(http.MethodGet, "/admin/api/users?group=staff&search=Smith", nil)
		req.SetPathValue("id", id)
		w := httptest.NewRecorder()
		HandleDirectoryUsers(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		require.JSONEq(t, expected, w.Body.String())
	}
}

func TestDirectoryQueryVisibility(t *testing.T) {
	testutils.WithTestDB(t)
	testutils.InsertTestUser(t, "a")
	testutils.InsertTestUser(t, "z")
	_, err := db.GetDB().Exec(`UPDATE users SET role='admin', totp_verified=1, email=NULL,
		is_email_verified=1, created_at='2001-01-01', updated_at='2001-01-01' WHERE id='z'`)
	require.NoError(t, err)
	query := func(params string) []string {
		t.Helper()
		result, err := directoryUsers(httptest.NewRequest(http.MethodGet, "/admin/api/users?"+params, nil))
		require.NoError(t, err)
		require.Len(t, result.Items, result.Total)
		var ids []string
		for _, u := range result.Items {
			ids = append(ids, u.ID)
		}
		return ids
	}
	require.Equal(t, []string{"z", "a"}, query("sort=username&order=desc"))
	require.Equal(t, []string{"a"}, query("search=a@test.com"))
	require.Empty(t, query("search=admin"))
	for _, param := range []string{"role=admin", "is_email_verified=1", "totp_verified=1", "created_at_from=2020-01-01",
		"created_at_to=2002-01-01", "sort=role", "sort=created_at", "sort=updated_at"} {
		require.Equal(t, []string{"a", "z"}, query(param), param)
	}
}
