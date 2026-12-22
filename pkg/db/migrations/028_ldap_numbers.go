package migrations

// RFC 2307 §§2.2, 3: keep numeric ownership stable across renames and
// deactivation. AUTOINCREMENT retains the high-water mark after hard deletion.
// The LDAP projection adds 10000 to keep out of the system ID range.
const migration028 = `
CREATE TABLE ldap_users (
    number INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE ldap_groups (
    number INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL UNIQUE REFERENCES groups(id) ON DELETE CASCADE
);
INSERT INTO ldap_users(user_id) SELECT id FROM users ORDER BY id;
INSERT INTO ldap_groups(group_id) SELECT id FROM groups ORDER BY id;

CREATE TRIGGER ldap_user_number AFTER INSERT ON users
BEGIN INSERT INTO ldap_users(user_id) VALUES (NEW.id); END;
CREATE TRIGGER ldap_group_number AFTER INSERT ON groups
BEGIN INSERT INTO ldap_groups(group_id) VALUES (NEW.id); END;
`
