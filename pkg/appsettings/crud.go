package appsettings

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"

	"github.com/eugenioenko/autentico/pkg/db"
)

// GetSetting retrieves a single setting value by key from the settings table.
func GetSetting(key string) (string, error) {
	database := db.GetDB()
	var value string
	err := database.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	return value, err
}

const upsertSetting = `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`

// SetSetting inserts or replaces a single bootstrap or onboarding setting.
func SetSetting(key, value string) error {
	_, err := db.GetDB().Exec(upsertSetting, key, value)
	return err
}

// Directory §2: read the whole policy in the same transaction as the updates.
// A write, read or commit failure must leave the old policy in effect.
func saveSettings(updates map[string]string) (map[string]string, error) {
	ctx := context.Background()
	conn, err := db.GetWriteDB().Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	for k, v := range updates {
		if _, err := tx.Exec(upsertSetting, k, v); err != nil {
			return nil, err
		}
	}
	all, err := readSettings(tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		// SQLite can leave a failed COMMIT open even after sql.Tx is done.
		if _, rollbackErr := conn.ExecContext(ctx, "ROLLBACK"); rollbackErr != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			return nil, errors.Join(err, rollbackErr)
		}
		return nil, err
	}
	return all, nil
}

// GetAllSettings returns all settings as a map.
func GetAllSettings() (map[string]string, error) {
	return readSettings(db.GetDB())
}

func readSettings(q interface {
	Query(string, ...any) (*sql.Rows, error)
}) (map[string]string, error) {
	rows, err := q.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	result := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		result[k] = v
	}
	return result, rows.Err()
}
