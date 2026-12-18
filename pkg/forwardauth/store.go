package forwardauth

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/eugenioenko/autentico/pkg/client"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/rs/xid"
)

const appColumns = `id, name, origin, allowed_return_paths, client_id, session_ttl, is_active`

type scanner interface{ Scan(...any) error }

func scanApp(row scanner, listForRecovery bool) (*App, error) {
	a := &App{}
	var paths string
	if err := row.Scan(&a.ID, &a.Name, &a.Origin, &paths, &a.ClientID, &a.SessionTTL, &a.IsActive); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(paths), &a.AllowedReturnPaths); err != nil {
		if !listForRecovery {
			return nil, fmt.Errorf("invalid stored app paths: %w", err)
		}
		// JSON decoding can leave a partially populated slice on a type error.
		// Never present salvaged prefixes as an inferred replacement policy.
		a.AllowedReturnPaths = []string{}
	}
	if listForRecovery && a.AllowedReturnPaths == nil {
		a.AllowedReturnPaths = []string{}
	}
	return a, nil
}

func AppByID(id string) (*App, error) {
	return scanApp(db.GetDB().QueryRow(`SELECT `+appColumns+` FROM protected_apps WHERE id=?`, id), false)
}

func ListApps() ([]App, error) {
	rows, err := db.GetDB().Query(`SELECT ` + appColumns + ` FROM protected_apps ORDER BY name,id LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	apps := []App{}
	for rows.Next() {
		a, err := scanApp(rows, true)
		if err != nil {
			return nil, err
		}
		apps = append(apps, *a)
	}
	return apps, rows.Err()
}

// SaveApp commits the registration and its private integration client together.
func SaveApp(id string, req AppRequest) (*App, error) {
	if err := validate(&req); err != nil {
		return nil, err
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	tx, err := db.GetDB().Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	creating := id == ""
	if creating {
		id = xid.New().String()
	}
	clientID := "forward-auth-" + id
	if !creating {
		// Administration must remain available for registrations that no
		// longer satisfy current authentication policy, or need path repair.
		var origin string
		if err = tx.QueryRow(`SELECT origin,client_id FROM protected_apps WHERE id=?`, id).Scan(&origin, &clientID); err != nil {
			return nil, err
		}
		if req.Origin != origin {
			return nil, errImmutableOrigin
		}
	}
	if creating {
		no := false
		_, err = client.CreateClientWithIDTx(tx, clientID, client.ClientCreateRequest{
			ClientName: req.Name + " (ForwardAuth)", ClientType: "public", TokenEndpointAuthMethod: "none",
			RedirectURIs: []string{req.Origin + "/_autentico/" + id + "/callback"}, Scopes: "openid", ConsentRequired: &no,
		})
		if err != nil {
			return nil, err
		}
		_, err = tx.Exec(`INSERT INTO protected_apps (id,name,origin,allowed_return_paths,client_id,session_ttl,is_active) VALUES(?,?,?,?,?,?,?)`, id, req.Name, req.Origin, pathsJSON(req.AllowedReturnPaths), clientID, req.SessionTTL, active)
	} else {
		// Read/preserve active status in the writer transaction so an ordinary
		// concurrent edit cannot undo another administrator's disable action.
		result, updateErr := tx.Exec(`UPDATE protected_apps SET name=?,allowed_return_paths=?,session_ttl=?,is_active=COALESCE(?,is_active),updated_at=? WHERE id=?`, req.Name, pathsJSON(req.AllowedReturnPaths), req.SessionTTL, req.IsActive, time.Now().UTC(), id)
		if updateErr != nil {
			return nil, updateErr
		}
		n, countErr := result.RowsAffected()
		if countErr != nil {
			return nil, countErr
		}
		if n != 1 {
			return nil, sql.ErrNoRows
		}
		err = tx.QueryRow(`SELECT is_active FROM protected_apps WHERE id=?`, id).Scan(&active)
	}
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(`UPDATE clients SET client_name=?,is_active=?,updated_at=? WHERE client_id=?`, req.Name+" (ForwardAuth)", active, time.Now().UTC(), clientID); err != nil {
		return nil, err
	}
	if !active {
		if _, err = tx.Exec(`UPDATE forward_auth_sessions SET revoked_at=? WHERE app_id=? AND revoked_at IS NULL`, time.Now().UTC(), id); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	// Client access §4: a linked client may have changed activation state.
	client.RefreshAccountLogoOrigins()
	return AppByID(id)
}

func DeleteApp(id string) error {
	tx, err := db.GetDB().Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Decode neither paths nor policy here: even malformed registrations must
	// be removable without a manual database edit.
	var clientID string
	if err = tx.QueryRow(`SELECT client_id FROM protected_apps WHERE id=?`, id).Scan(&clientID); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM protected_apps WHERE id=?`, id); err != nil {
		return err
	}
	// The client remains disabled to preserve historical codes/audit references.
	if _, err = tx.Exec(`UPDATE clients SET is_active=FALSE WHERE client_id=?`, clientID); err != nil {
		return err
	}
	// Client access §4: remove the disabled client's logo after commit.
	if err = tx.Commit(); err != nil {
		return err
	}
	client.RefreshAccountLogoOrigins()
	return nil
}

var errImmutableOrigin = errors.New("origin is immutable; register a new app")

var errDenied = errors.New("session is not active")

// errForbidden reports an authenticated user the application does not admit.
var errForbidden = errors.New("user is not allowed to access this application")
