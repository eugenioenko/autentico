package migrationstest

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// RFC 2307 §2.2: never transfer ownership to a new account reusing a name.
func TestLDAPNumbersUpgrade(t *testing.T) {
	path, db := fixture(t, 27, "delete", false)
	_, err := db.Exec(`INSERT INTO users(id,username) VALUES ('u','alex');
	INSERT INTO groups(id,name) VALUES ('g','staff')`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	out, err := migrate(t, path)
	require.NoError(t, err, out)
	require.Empty(t, backups(t, path))
	db = openDB(t, path)
	check := func(expected int) {
		t.Helper()
		var uid, gid, count int
		require.NoError(t, db.QueryRow(`SELECT lu.number,lg.number,COUNT(*) FROM ldap_users lu CROSS JOIN ldap_groups lg`).Scan(&uid, &gid, &count))
		require.Equal(t, 1, count)
		require.Equal(t, expected, uid)
		require.Equal(t, expected, gid)
	}
	check(1)
	_, err = db.Exec(`UPDATE users SET username='renamed',deactivated_at=CURRENT_TIMESTAMP;
	UPDATE groups SET name='renamed'`)
	require.NoError(t, err)
	check(1)
	_, err = db.Exec(`DELETE FROM users; DELETE FROM groups;
	INSERT INTO users(id,username) VALUES ('u2','alex');
	INSERT INTO groups(id,name) VALUES ('g2','staff')`)
	require.NoError(t, err)
	check(2)
}
