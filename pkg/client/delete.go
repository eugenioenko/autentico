package client

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
)

var (
	errBuiltInClient = errors.New("built-in clients cannot be deleted")
	errProtectedApp  = errors.New("remove the linked ForwardAuth app before deleting its client")
)

// DeleteClient permanently removes a registration and its grants (RFC 7592 §2.3).
func DeleteClient(clientID string) error {
	_, err := deleteClientWithName(clientID)
	return err
}

func deleteClientWithName(clientID string) (string, error) {
	name, err := deleteClientRegistration(clientID)
	// RFC 7592 §2.3: reload after commit and release of the writer connection.
	if err == nil {
		RefreshAccountLogoOrigins()
	}
	return name, err
}

func deleteClientRegistration(clientID string) (string, error) {
	// RFC 7592 §2.3: built-in registrations are never eligible for deletion.
	if clientID == config.AdminClientID || clientID == config.AccountClientID {
		return "", errBuiltInClient
	}

	ctx := context.Background()
	conn, err := db.GetWriteDB().Conn(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	// RFC 7592 §2.3: take the writer before checking ownership. Access lists
	// cascade with the client. A protected app owns its registration until unlinked.
	var name string
	err = tx.QueryRow(`DELETE FROM clients WHERE client_id = ?
		AND NOT EXISTS (SELECT 1 FROM protected_apps WHERE client_id = clients.client_id)
		RETURNING client_name`, clientID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		var linked bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM protected_apps WHERE client_id = ?)`, clientID).Scan(&linked); err != nil {
			return "", err
		}
		if linked {
			return "", errProtectedApp
		}
		return "", ErrClientNotFound
	}
	if err != nil {
		return "", fmt.Errorf("failed to delete client: %w", err)
	}

	// RFC 7592 §2.3: retire the ID and invalidate grants atomically. Remove
	// OAuth sessions before their token bindings, preserving shared IdP sessions.
	for _, query := range []string{
		`INSERT INTO retired_client_ids (client_id) VALUES (?)`,
		`DELETE FROM sessions WHERE access_token_hash IN
			(SELECT access_token_hash FROM tokens WHERE client_id = ? AND access_token_hash <> '')`,
		`DELETE FROM tokens WHERE client_id = ?`,
		`DELETE FROM auth_codes WHERE client_id = ?`,
		`DELETE FROM device_codes WHERE client_id = ?`,
		`DELETE FROM user_consents WHERE client_id = ?`,
	} {
		if _, err := tx.Exec(query, clientID); err != nil {
			return "", fmt.Errorf("failed to invalidate client grants: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		// SQLite can leave a transaction open after a failed COMMIT even
		// though database/sql has marked the transaction done.
		if _, rollbackErr := conn.ExecContext(ctx, "ROLLBACK"); rollbackErr != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			err = errors.Join(err, rollbackErr)
		}
		return "", err
	}
	// RFC 7592 §2.3: only report success and audit after commit.
	return name, nil
}
